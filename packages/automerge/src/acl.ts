import {
  applyChanges,
  change,
  clone,
  decodeChange,
  free,
  getActorId,
  getAllChanges,
  getChanges,
  getConflicts,
  getHeads,
  getMissingDeps,
  getObjectId,
  hasHeads,
  init,
  save,
  type Change as BinaryChange,
  type Doc,
} from '@automerge/automerge';
import {
  ACL,
  ACLActorBinding,
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMutationQueue,
  ACLOperationInProgressError,
  ACLProvider,
  CRDTActorBindingError,
  INITIAL_INVITATION_CAPACITY_PROFILE,
  LRUCache,
  PreparedACLChange,
  assertCanonicalP384PublicKeyEncoding,
  canonicalKeychain,
  copyUnsharedUint8Array,
  createPreparedACLChange,
  importCachedACLUsers,
  wrapACLStagedMerge,
} from '@peerborne/core';
import {
  attachAutomergeActorPrefix,
  automergeActorFromDigest,
  detachAutomergeActorPrefix,
} from './actor-binding.js';
import {
  type DecodedAutomergeChange,
  automergeChangeHash,
  encodesOnlyDecodedAutomergeFields,
} from './chunk-header.js';

const { serializeKey }: typeof canonicalKeychain = canonicalKeychain;

export type AutomergeACLDoc = Doc<{
  users?: { [hash: string]: true };
}>;

export const MAX_AUTOMERGE_ACL_CHANGE_BYTES = 1024 * 1024;
export const MAX_AUTOMERGE_ACL_HISTORY_BYTES = 4 * 1024 * 1024;
export const MAX_AUTOMERGE_ACL_CHANGES = 4096;
export const MAX_AUTOMERGE_ACL_OPERATIONS = 8192;
export const MAX_AUTOMERGE_ACL_MEMBERS = 4096;

const AUTOMERGE_ACL_STAGED_USERS_ROOT_ACTOR = '375c6f0a';
const AUTOMERGE_ACL_STAGED_USERS_ROOT_TIME = 0;
const MAX_AUTOMERGE_ACL_CHANGES_WITH_USERS_ROOT_SEED =
  MAX_AUTOMERGE_ACL_CHANGES + 1;

type AutomergeACLChangeRecord = {
  readonly hash: string;
  readonly byteLength: number;
  readonly operationCount: number;
  readonly isCanonicalUsersRootSeed: boolean;
};

type AutomergeACLAdditionActorReservation = {
  readonly actor: string;
  release(): void;
};

type AutomergeACLKeyWrite = {
  readonly changeIndex: number;
  readonly effect: 'add' | 'remove';
};

type AutomergeACLPendingChange = {
  readonly memberKeys: readonly string[];
  readonly usersRootCreations: number;
};

function automergeACLMergeState(doc: AutomergeACLDoc): string {
  return JSON.stringify([
    [...getHeads(doc)].sort(),
    [...getMissingDeps(doc, [])].sort(),
  ]);
}

function withMembership(
  members: ReadonlySet<string>,
  member: string,
  present: boolean,
): ReadonlySet<string> {
  if (members.has(member) === present) return members;
  const next = new Set(members);
  if (present) next.add(member);
  else next.delete(member);
  return next;
}

function isCanonicalAutomergeACLUsersRootSeed(
  binaryChange: BinaryChange,
  decoded: DecodedAutomergeChange,
): boolean {
  const operation = decoded.ops[0];
  return (
    decoded.actor === AUTOMERGE_ACL_STAGED_USERS_ROOT_ACTOR &&
    decoded.seq === 1 &&
    decoded.startOp === 1 &&
    decoded.time === AUTOMERGE_ACL_STAGED_USERS_ROOT_TIME &&
    decoded.message === null &&
    decoded.deps.length === 0 &&
    decoded.ops.length === 1 &&
    operation?.action === 'makeMap' &&
    operation.obj === '_root' &&
    operation.key === 'users' &&
    operation.pred.length === 0 &&
    encodesOnlyDecodedAutomergeFields(binaryChange, decoded)
  );
}

function automergeACLChangeActors(
  changes: BinaryChange[],
): ReadonlySet<string> {
  if (!Array.isArray(changes))
    throw new CRDTActorBindingError('Automerge changes must be a list');
  const actors = new Set<string>();
  for (const binaryChange of changes) {
    const decoded = decodeChange(binaryChange);
    if (!isCanonicalAutomergeACLUsersRootSeed(binaryChange, decoded))
      actors.add(decoded.actor);
  }
  return actors;
}

function hasCanonicalAutomergeACLUsersRootSeed(
  changes: readonly BinaryChange[],
): boolean {
  return changes.some((binaryChange) =>
    isCanonicalAutomergeACLUsersRootSeed(
      binaryChange,
      decodeChange(binaryChange),
    ),
  );
}

function copyAutomergeACLChanges(changes: unknown): BinaryChange[] {
  if (!Array.isArray(changes)) {
    throw new TypeError('Automerge ACL changes must be an array');
  }
  const changeCount = changes.length;
  if (!Number.isSafeInteger(changeCount) || changeCount < 0) {
    throw new TypeError('Invalid Automerge ACL change count');
  }
  if (changeCount > MAX_AUTOMERGE_ACL_CHANGES_WITH_USERS_ROOT_SEED) {
    throw new RangeError(
      `Automerge ACL changes exceed the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
    );
  }

  const stableChanges: BinaryChange[] = [];
  let totalChangeBytes = 0;
  for (let index = 0; index < changeCount; index++) {
    const stableChange = copyUnsharedUint8Array(
      changes[index],
      1,
      MAX_AUTOMERGE_ACL_CHANGE_BYTES,
      'Automerge ACL change',
    );
    if (
      stableChange.byteLength >
      MAX_AUTOMERGE_ACL_HISTORY_BYTES - totalChangeBytes
    ) {
      throw new RangeError(
        `Automerge ACL changes exceed the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte aggregate limit`,
      );
    }
    totalChangeBytes += stableChange.byteLength;
    stableChanges.push(stableChange as BinaryChange);
  }
  if (
    changeCount > MAX_AUTOMERGE_ACL_CHANGES &&
    !hasCanonicalAutomergeACLUsersRootSeed(stableChanges)
  ) {
    throw new RangeError(
      `Automerge ACL changes exceed the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
    );
  }
  return stableChanges;
}

function assertAutomergeACLResourceLimits(
  acl: AutomergeACLDoc,
  operation: string,
): void {
  const history = getAllChanges(acl);
  if (
    history.length > MAX_AUTOMERGE_ACL_CHANGES_WITH_USERS_ROOT_SEED ||
    (history.length > MAX_AUTOMERGE_ACL_CHANGES &&
      !hasCanonicalAutomergeACLUsersRootSeed(history))
  ) {
    throw new RangeError(
      `Cannot ${operation}: Automerge ACL history exceeds the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
    );
  }
  let historyBytes = 0;
  for (const binaryChange of history) {
    if (binaryChange.byteLength > MAX_AUTOMERGE_ACL_CHANGE_BYTES) {
      throw new RangeError(
        `Cannot ${operation}: Automerge ACL history contains an oversized change`,
      );
    }
    if (
      binaryChange.byteLength >
      MAX_AUTOMERGE_ACL_HISTORY_BYTES - historyBytes
    ) {
      throw new RangeError(
        `Cannot ${operation}: Automerge ACL history exceeds the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte limit`,
      );
    }
    historyBytes += binaryChange.byteLength;
  }
  if (save(acl).byteLength > MAX_AUTOMERGE_ACL_HISTORY_BYTES) {
    throw new RangeError(
      `Cannot ${operation}: Automerge ACL retained state exceeds the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte limit`,
    );
  }
  if (Object.keys(acl.users ?? {}).length > MAX_AUTOMERGE_ACL_MEMBERS) {
    throw new RangeError(
      `Cannot ${operation}: Automerge ACL exceeds the ${MAX_AUTOMERGE_ACL_MEMBERS}-member limit`,
    );
  }
}

export class AutomergeACL implements ACL<BinaryChange[], CryptoKey> {
  private _acl: AutomergeACLDoc = init();
  private _members: ReadonlySet<string> = new Set();
  private _revision = 0;
  private _retainedChanges = new Map<string, AutomergeACLChangeRecord>();
  private _retainedChangeBytes = 0;
  private _retainedOperations = 0;
  private _retainedCanonicalUsersRootSeed = false;
  private readonly _keyCache = new LRUCache<string, CryptoKey>(1000);
  private readonly _mutations = new ACLMutationQueue<BinaryChange[]>();
  private readonly _stagedAdditionActors = new Set<string>();
  private _boundActor?: string;

  /** Actors are 16 bytes derived from the signer and an instance nonce. */
  readonly actorBinding: ACLActorBinding<BinaryChange[]> = {
    actorFromDigest: automergeActorFromDigest,
    setLocalActor: (actor) => {
      if (typeof actor !== 'string' || !/^[0-9a-f]{32}$/.test(actor)) {
        throw new TypeError('Automerge ACL actor must be 16 hex-encoded bytes');
      }
      this._boundActor = actor;
    },
    changeActors: automergeACLChangeActors,
    attach: attachAutomergeActorPrefix,
    detach: detachAutomergeActorPrefix,
  };

  private _stagedAdditionBase(base: AutomergeACLDoc): AutomergeACLDoc {
    if (base.users !== undefined) return base;
    return change(
      clone(base, { actor: AUTOMERGE_ACL_STAGED_USERS_ROOT_ACTOR }),
      { time: AUTOMERGE_ACL_STAGED_USERS_ROOT_TIME },
      (doc) => {
        doc.users = {};
      },
    );
  }

  private _reserveStagedAdditionActor(
    base: AutomergeACLDoc,
  ): AutomergeACLAdditionActorReservation {
    if (this._stagedAdditionActors.size >= MAX_AUTOMERGE_ACL_CHANGES) {
      throw new RangeError(
        `Cannot stage an ACL addition: Automerge ACL exceeds the ${MAX_AUTOMERGE_ACL_CHANGES}-actor reservation limit`,
      );
    }
    const bound = this._boundActor;
    if (bound !== undefined) {
      if (this._stagedAdditionActors.has(bound)) {
        throw new ACLActorUnavailableError();
      }
      this._stagedAdditionActors.add(bound);
      let active = true;
      return {
        actor: bound,
        release: () => {
          if (!active) return;
          active = false;
          this._stagedAdditionActors.delete(bound);
        },
      };
    }

    let attempts = 0;
    for (;;) {
      if (attempts++ >= 32) {
        throw new Error(
          'Could not reserve a distinct Automerge ACL addition actor',
        );
      }
      const actor = getActorId(clone(base));
      if (!this._stagedAdditionActors.has(actor)) {
        this._stagedAdditionActors.add(actor);
        let active = true;
        return {
          actor,
          release: () => {
            if (!active) return;
            active = false;
            this._stagedAdditionActors.delete(actor);
          },
        };
      }
    }
  }

  private _assertComplete(operation: string): void {
    if (getMissingDeps(this._acl, []).length > 0) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL has unresolved change ` +
          'dependencies. Replay the complete ACL history.',
      );
    }
  }

  private _assertSingleUsersRoot(
    acl: AutomergeACLDoc,
    operation: string,
  ): void {
    if (getConflicts(acl, 'users') !== undefined) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains conflicting users roots`,
      );
    }
  }

  private _validateUsersHistory(
    acl: AutomergeACLDoc,
    operation: string,
  ): ReadonlySet<string> {
    this._assertSingleUsersRoot(acl, operation);
    const users = acl.users as unknown;
    if (
      users !== undefined &&
      (typeof users !== 'object' || users === null || Array.isArray(users))
    ) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains an invalid users root`,
      );
    }

    const usersObjectId =
      users === undefined
        ? undefined
        : getObjectId(users as Record<string, true>) ?? undefined;
    const ancestryByHash = new Map<string, bigint>();
    const changeByOperation = new Map<string, number>();
    const writesByKey = new Map<string, AutomergeACLKeyWrite[]>();
    const setOpsByKey = new Map<
      string,
      Array<{ opId: string; changeIndex: number; opIndex: number }>
    >();
    const supersededByOp = new Map<string, Set<string>>();
    let usersRootCreations = 0;
    let canonicalUsersRoot = false;

    for (const binaryChange of getAllChanges(acl)) {
      const decoded = decodeChange(binaryChange);
      const changeIndex = ancestryByHash.size;
      let ancestry = 1n << BigInt(changeIndex);
      for (const dependency of decoded.deps) {
        ancestry |= ancestryByHash.get(dependency) ?? 0n;
      }
      ancestryByHash.set(decoded.hash, ancestry);
      for (let index = 0; index < decoded.ops.length; index++)
        changeByOperation.set(
          `${decoded.startOp + index}@${decoded.actor}`,
          changeIndex,
        );

      const writesInChange = new Map<
        string,
        AutomergeACLKeyWrite['effect']
      >();
      const localSupersededByKey = new Map<string, Set<string>>();
      for (let opIndex = 0; opIndex < decoded.ops.length; opIndex++) {
        const operationEntry = decoded.ops[opIndex]!;
        const opId = `${decoded.startOp + opIndex}@${decoded.actor}`;
        if (
          operationEntry.obj === '_root' &&
          operationEntry.key === 'users'
        ) {
          if (operationEntry.action !== 'makeMap') {
            throw new Error(
              `Cannot ${operation}: Automerge ACL history mutates the users root`,
            );
          }
          usersRootCreations++;
          canonicalUsersRoot = isCanonicalAutomergeACLUsersRootSeed(
            binaryChange,
            decoded,
          );
        }
        if (
          usersObjectId !== undefined &&
          operationEntry.obj === usersObjectId
        ) {
          const key = operationEntry.key;
          this._assertValidMembershipOperation(operationEntry, operation);
          const predSet = new Set<string>();
          for (const predecessor of operationEntry.pred) {
            if (predSet.has(predecessor)) {
              throw new Error(
                `Cannot ${operation}: Automerge ACL membership operation lists duplicate predecessors`,
              );
            }
            predSet.add(predecessor);
            const owner = changeByOperation.get(predecessor);
            if (
              owner === undefined ||
              (ancestry & (1n << BigInt(owner))) === 0n
            )
              throw new Error(
                `Cannot ${operation}: Automerge ACL membership operation names a predecessor outside its dependencies`,
              );
          }
          const priorSets = setOpsByKey.get(key) ?? [];
          const visibleSets = priorSets.filter(
            (candidate) =>
              (candidate.changeIndex === changeIndex &&
                candidate.opIndex < opIndex) ||
              (candidate.changeIndex !== changeIndex &&
                (ancestry & (1n << BigInt(candidate.changeIndex))) !== 0n),
          );
          const supersededVisible = new Set<string>();
          for (const [supersederId, targets] of supersededByOp) {
            const owner = changeByOperation.get(supersederId);
            if (
              owner !== undefined &&
              owner !== changeIndex &&
              (ancestry & (1n << BigInt(owner))) !== 0n
            ) {
              for (const target of targets) supersededVisible.add(target);
            }
          }
          for (const target of localSupersededByKey.get(key) ?? []) {
            supersededVisible.add(target);
          }
          const expectedPreds = new Set(
            visibleSets
              .filter((candidate) => !supersededVisible.has(candidate.opId))
              .map((candidate) => candidate.opId),
          );
          if (operationEntry.action === 'del' && expectedPreds.size === 0) {
            throw new Error(
              `Cannot ${operation}: Automerge ACL deletion has no active predecessor`,
            );
          }
          if (
            predSet.size !== expectedPreds.size ||
            [...expectedPreds].some((expected) => !predSet.has(expected))
          ) {
            throw new Error(
              `Cannot ${operation}: Automerge ACL membership operation predecessors do not match active writes`,
            );
          }
          if (predSet.size > 0) {
            supersededByOp.set(opId, predSet);
            const localSuperseded =
              localSupersededByKey.get(key) ?? new Set<string>();
            for (const predecessor of predSet) localSuperseded.add(predecessor);
            localSupersededByKey.set(key, localSuperseded);
          }
          if (operationEntry.action === 'set') {
            priorSets.push({ opId, changeIndex, opIndex });
            setOpsByKey.set(key, priorSets);
          }
          writesInChange.set(
            key,
            operationEntry.action === 'del' ? 'remove' : 'add',
          );
        }
      }

      for (const [key, effect] of writesInChange) {
        const frontier = writesByKey.get(key) ?? [];
        const surviving = frontier.filter(
          ({ changeIndex: priorIndex }) =>
            (ancestry & (1n << BigInt(priorIndex))) === 0n,
        );
        surviving.push({ changeIndex, effect });
        writesByKey.set(key, surviving);
      }
    }

    if (usersRootCreations > 1) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains conflicting users roots`,
      );
    }
    const members = new Set<string>();
    if (users === undefined) return members;
    if (!canonicalUsersRoot) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history requires the canonical users root`,
      );
    }

    for (const [key, frontier] of writesByKey) {
      if (frontier.every(({ effect }) => effect === 'add')) members.add(key);
    }
    for (const [key, value] of Object.entries(users)) {
      assertCanonicalP384PublicKeyEncoding(key);
      if (value !== true) {
        throw new Error(
          `Cannot ${operation}: Automerge ACL membership values must be true`,
        );
      }
    }
    return members;
  }

  private _assertValidMembershipOperation(
    operationEntry: { key?: unknown; action: string; value?: unknown },
    operation: string,
  ): void {
    assertCanonicalP384PublicKeyEncoding(operationEntry.key);
    if (
      operationEntry.action !== 'del' &&
      (operationEntry.action !== 'set' || operationEntry.value !== true)
    ) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL membership values must be true`,
      );
    }
  }

  private _assertValidIncomingUsersOperations(
    acl: AutomergeACLDoc,
    changes: readonly BinaryChange[],
    operation: string,
  ): void {
    const unrelatedObjectIds = new Set<string>();
    const incoming = changes.map((binaryChange) => decodeChange(binaryChange));
    const history = getAllChanges(acl).map((binaryChange) =>
      decodeChange(binaryChange),
    );
    for (const decoded of [...history, ...incoming]) {
      decoded.ops.forEach((operationEntry, index) => {
        if (
          operationEntry.action.startsWith('make') &&
          (operationEntry.obj !== '_root' || operationEntry.key !== 'users')
        ) {
          unrelatedObjectIds.add(`${decoded.startOp + index}@${decoded.actor}`);
        }
      });
    }
    for (const decoded of incoming) {
      for (const operationEntry of decoded.ops) {
        if (operationEntry.obj === '_root') {
          if (
            operationEntry.key === 'users' &&
            operationEntry.action !== 'makeMap'
          ) {
            throw new Error(
              `Cannot ${operation}: Automerge ACL history mutates the users root`,
            );
          }
        } else if (!unrelatedObjectIds.has(operationEntry.obj)) {
          this._assertValidMembershipOperation(operationEntry, operation);
        }
      }
    }
  }

  private _assertPendingChangesFit(
    acl: AutomergeACLDoc,
    changes: readonly BinaryChange[],
    operation: string,
  ): void {
    const pending = new Map<string, AutomergeACLPendingChange>();
    for (const binaryChange of changes) {
      const decoded = decodeChange(binaryChange);
      if (pending.has(decoded.hash) || hasHeads(acl, [decoded.hash])) {
        continue;
      }
      const memberKeys: string[] = [];
      let usersRootCreations = 0;
      for (const operationEntry of decoded.ops) {
        if (operationEntry.obj === '_root') {
          if (operationEntry.key === 'users') usersRootCreations++;
        } else if (
          operationEntry.action === 'set' &&
          typeof operationEntry.key === 'string'
        ) {
          memberKeys.push(operationEntry.key);
        }
      }
      pending.set(decoded.hash, { memberKeys, usersRootCreations });
    }
    let usersRootCreations = acl.users === undefined ? 0 : 1;
    for (const pendingChange of pending.values()) {
      usersRootCreations += pendingChange.usersRootCreations;
    }
    if (usersRootCreations > 1) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains conflicting users roots`,
      );
    }
    const members = new Set(Object.keys(acl.users ?? {}));
    for (const { memberKeys } of pending.values()) {
      for (const key of memberKeys) {
        members.add(key);
        if (members.size > MAX_AUTOMERGE_ACL_MEMBERS) {
          throw new RangeError(
            `Cannot ${operation}: Automerge ACL exceeds the ${MAX_AUTOMERGE_ACL_MEMBERS}-member limit`,
          );
        }
      }
    }
  }

  private _prepareChangeAccounting(
    changes: readonly BinaryChange[],
  ): AutomergeACLChangeRecord[] {
    const records: AutomergeACLChangeRecord[] = [];
    const newHashes = new Set<string>();
    let retainedChangeCount =
      this._retainedChanges.size -
      (this._retainedCanonicalUsersRootSeed ? 1 : 0);
    let hasCanonicalUsersRootSeed = this._retainedCanonicalUsersRootSeed;
    let retainedBytes = this._retainedChangeBytes;
    let retainedOperations = this._retainedOperations;
    for (const binaryChange of changes) {
      const decoded = decodeChange(binaryChange);
      if (
        this._retainedChanges.has(decoded.hash) ||
        newHashes.has(decoded.hash)
      ) {
        continue;
      }
      const record: AutomergeACLChangeRecord = {
        hash: decoded.hash,
        byteLength: binaryChange.byteLength,
        operationCount: decoded.ops.length,
        isCanonicalUsersRootSeed: isCanonicalAutomergeACLUsersRootSeed(
          binaryChange,
          decoded,
        ),
      };
      const usesCanonicalSeedAllowance =
        record.isCanonicalUsersRootSeed && !hasCanonicalUsersRootSeed;
      if (
        !usesCanonicalSeedAllowance &&
        retainedChangeCount + 1 > MAX_AUTOMERGE_ACL_CHANGES
      ) {
        throw new RangeError(
          `Automerge ACL retained history exceeds the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
        );
      }
      if (
        record.byteLength >
        MAX_AUTOMERGE_ACL_HISTORY_BYTES - retainedBytes
      ) {
        throw new RangeError(
          `Automerge ACL retained history exceeds the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte limit`,
        );
      }
      if (
        record.operationCount >
        MAX_AUTOMERGE_ACL_OPERATIONS - retainedOperations
      ) {
        throw new RangeError(
          `Automerge ACL retained history exceeds the ${MAX_AUTOMERGE_ACL_OPERATIONS}-operation limit`,
        );
      }
      if (usesCanonicalSeedAllowance) {
        hasCanonicalUsersRootSeed = true;
      } else {
        retainedChangeCount++;
      }
      newHashes.add(record.hash);
      records.push(record);
      retainedBytes += record.byteLength;
      retainedOperations += record.operationCount;
    }
    return records;
  }

  private _commitChangeAccounting(
    records: readonly AutomergeACLChangeRecord[],
  ): void {
    for (const record of records) {
      this._retainedChanges.set(record.hash, record);
      this._retainedChangeBytes += record.byteLength;
      this._retainedOperations += record.operationCount;
      if (record.isCanonicalUsersRootSeed) {
        this._retainedCanonicalUsersRootSeed = true;
      }
    }
  }

  private _prepareCommittedChangeAccounting(
    records: readonly AutomergeACLChangeRecord[],
  ): {
    readonly retainedChanges: Map<string, AutomergeACLChangeRecord>;
    readonly retainedChangeBytes: number;
    readonly retainedOperations: number;
    readonly retainedCanonicalUsersRootSeed: boolean;
  } {
    const retainedChanges = new Map(this._retainedChanges);
    let retainedChangeBytes = this._retainedChangeBytes;
    let retainedOperations = this._retainedOperations;
    let retainedCanonicalUsersRootSeed =
      this._retainedCanonicalUsersRootSeed;
    for (const record of records) {
      retainedChanges.set(record.hash, record);
      retainedChangeBytes += record.byteLength;
      retainedOperations += record.operationCount;
      if (record.isCanonicalUsersRootSeed) {
        retainedCanonicalUsersRootSeed = true;
      }
    }
    return {
      retainedChanges,
      retainedChangeBytes,
      retainedOperations,
      retainedCanonicalUsersRootSeed,
    };
  }

  async add(publicKey: CryptoKey): Promise<BinaryChange[]> {
    return this._mutations.commitStaged(() => this.prepareAdd(publicKey));
  }

  async prepareAdd(
    publicKey: CryptoKey,
  ): Promise<PreparedACLChange<BinaryChange[]>> {
    this._assertComplete('add an ACL member');
    const hash = await serializeKey(publicKey);
    assertCanonicalP384PublicKeyEncoding(hash);
    this._assertComplete('add an ACL member');
    const baseRevision = this._revision;
    const base = this._acl;
    assertAutomergeACLResourceLimits(base, 'stage an ACL addition');
    const members = this._members;
    const hadMember = members.has(hash);
    const stagingBase = hadMember ? undefined : this._stagedAdditionBase(base);
    let actorReservation: AutomergeACLAdditionActorReservation | undefined;
    try {
      const staged =
        stagingBase === undefined
          ? base
          : change(
              clone(stagingBase, {
                actor: (actorReservation =
                  this._reserveStagedAdditionActor(stagingBase)).actor,
              }),
              { time: undefined },
              (doc) => {
                if (doc.users![hash] !== undefined) delete doc.users![hash];
                doc.users![hash] = true;
              },
            );
      const stagedMembers = withMembership(members, hash, true);
      const privateChanges = getChanges(base, staged);
      const accounting = this._prepareChangeAccounting(privateChanges);
      assertAutomergeACLResourceLimits(staged, 'stage an ACL addition');
      const changes = privateChanges.map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      );
      return createPreparedACLChange({
        changes,
        kind: 'addition',
        isCurrent: () => this._revision === baseRevision && this._acl === base,
        canCommit: (prepared) =>
          !this._mutations.hasPendingMutations ||
          this._mutations.isQueuedCommit(prepared),
        onClaim: () => {
          const committedAccounting =
            privateChanges.length === 0
              ? undefined
              : this._prepareCommittedChangeAccounting(accounting);
          return () => {
            if (committedAccounting !== undefined) {
              this._acl = staged;
              this._members = stagedMembers;
              this._retainedChanges = committedAccounting.retainedChanges;
              this._retainedChangeBytes =
                committedAccounting.retainedChangeBytes;
              this._retainedOperations = committedAccounting.retainedOperations;
              this._retainedCanonicalUsersRootSeed =
                committedAccounting.retainedCanonicalUsersRootSeed;
              this._revision = baseRevision + 1;
            }
            if (actorReservation?.actor === this._boundActor) {
              actorReservation?.release();
            }
          };
        },
      });
    } catch (error) {
      actorReservation?.release();
      throw error;
    }
  }

  async remove(publicKey: CryptoKey): Promise<BinaryChange[]> {
    return this._mutations.commitStaged(() => this.prepareRemove(publicKey));
  }

  async prepareRemove(
    publicKey: CryptoKey,
  ): Promise<PreparedACLChange<BinaryChange[]>> {
    this._assertComplete('remove an ACL member');
    const hash = await serializeKey(publicKey);
    assertCanonicalP384PublicKeyEncoding(hash);
    this._assertComplete('remove an ACL member');
    const baseRevision = this._revision;
    const base = this._acl;
    assertAutomergeACLResourceLimits(base, 'stage an ACL removal');
    const reservation =
      this._boundActor === undefined
        ? undefined
        : this._reserveStagedAdditionActor(base);
    let staged: AutomergeACLDoc;
    let privateChanges: BinaryChange[];
    let accounting: AutomergeACLChangeRecord[];
    try {
      staged = change(
        reservation === undefined
          ? clone(base)
          : clone(base, { actor: reservation.actor }),
        (doc) => {
          if (this._members.has(hash) && doc.users?.[hash] !== undefined) {
            delete doc.users[hash];
          }
        },
      );
      privateChanges = getChanges(base, staged);
      accounting = this._prepareChangeAccounting(privateChanges);
      assertAutomergeACLResourceLimits(staged, 'stage an ACL removal');
    } catch (error) {
      reservation?.release();
      throw error;
    }
    if (privateChanges.length === 0) reservation?.release();
    const stagedMembers = withMembership(this._members, hash, false);
    const changes = privateChanges.map(
      (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
    );
    return createPreparedACLChange({
      changes,
      kind: 'removal',
      isCurrent: () => this._revision === baseRevision && this._acl === base,
      canCommit: (prepared) =>
        !this._mutations.hasPendingMutations ||
        this._mutations.isQueuedCommit(prepared),
      onClaim: () => {
        const committedAccounting =
          privateChanges.length === 0
            ? undefined
            : this._prepareCommittedChangeAccounting(accounting);
        return () => {
          if (committedAccounting !== undefined) {
            this._acl = staged;
            this._members = stagedMembers;
            this._retainedChanges = committedAccounting.retainedChanges;
            this._retainedChangeBytes = committedAccounting.retainedChangeBytes;
            this._retainedOperations = committedAccounting.retainedOperations;
            this._retainedCanonicalUsersRootSeed =
              committedAccounting.retainedCanonicalUsersRootSeed;
            this._revision = baseRevision + 1;
          }
          reservation?.release();
        };
      },
    });
  }

  current(): BinaryChange[] {
    this._assertComplete('read the current ACL history');
    return getAllChanges(this._acl);
  }

  merge(changeBytes: BinaryChange[]): boolean {
    return wrapACLStagedMerge(
      () => this._acl,
      () => this._mergeStaged(changeBytes),
    );
  }

  private _mergeStaged(changeBytes: BinaryChange[]): boolean {
    this._mutations.rejectIfMutating('ACL merge');
    const stableChanges = copyAutomergeACLChanges(changeBytes);
    this._mutations.rejectIfMutating('ACL merge');
    const baseRevision = this._revision;
    const base = this._acl;
    assertAutomergeACLResourceLimits(base, 'merge ACL changes');
    const accounting = this._prepareChangeAccounting(stableChanges);
    const before = automergeACLMergeState(base);
    const cloned = clone(base);
    let doc: AutomergeACLDoc | undefined;
    let adopted = false;
    try {
      [doc] = applyChanges(cloned, stableChanges);
      const members = this._validateUsersHistory(doc, 'merge ACL changes');
      this._assertValidIncomingUsersOperations(
        doc,
        stableChanges,
        'merge ACL changes',
      );
      assertAutomergeACLResourceLimits(doc, 'merge ACL changes');
      this._assertPendingChangesFit(doc, stableChanges, 'merge ACL changes');
      if (this._revision !== baseRevision || this._acl !== base) {
        throw new Error('ACL changed while remote changes were being merged');
      }
      const missing = getMissingDeps(doc, []);
      if (missing.length > 0) {
        throw new ACLMergeDependencyError(() => hasHeads(this._acl, missing));
      }
      if (!hasHeads(doc, stableChanges.map(automergeChangeHash))) {
        throw new Error(
          'Cannot merge ACL changes: Automerge ACL update has an unapplied actor sequence gap',
        );
      }
      if (accounting.length === 0) return false;
      this._acl = doc;
      adopted = true;
      this._members = members;
      this._commitChangeAccounting(accounting);
      this._revision++;
      return automergeACLMergeState(doc) !== before;
    } finally {
      if (!adopted) free(doc ?? cloned);
    }
  }

  async check(publicKey: CryptoKey, _capability?: string): Promise<boolean> {
    this._assertComplete('check ACL membership');
    const hash = await serializeKey(publicKey);
    this._assertComplete('check ACL membership');
    return this._members.has(hash);
  }

  async users(_capability?: string): Promise<CryptoKey[]> {
    this._assertComplete('list ACL members');
    const baseRevision = this._revision;
    const base = this._acl;
    const members = this._members;
    const entries = Object.keys(base.users ?? {}).filter((serializedKey) =>
      members.has(serializedKey),
    );
    return importCachedACLUsers(entries, this._keyCache, () => {
      this._assertComplete('list ACL members');
      if (this._revision !== baseRevision || this._acl !== base) {
        throw new ACLOperationInProgressError(
          'ACL membership listing',
          Promise.resolve(),
        );
      }
    });
  }
}

export class AutomergeACLProvider
  implements ACLProvider<BinaryChange[], CryptoKey>
{
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;

  initialize(): AutomergeACL {
    return new AutomergeACL();
  }
}
