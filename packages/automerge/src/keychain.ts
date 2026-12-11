import {
  applyChanges,
  change,
  clone,
  decodeChange,
  getAllChanges,
  getChanges,
  getConflicts,
  getMissingDeps,
  init,
  type Change as BinaryChange,
  type Doc,
} from '@automerge/automerge';
import {
  CanonicalAppendIntent,
  CanonicalKeychainEntry,
  INITIAL_INVITATION_CAPACITY_PROFILE,
  Keychain,
  KeychainAppendIntent,
  KeychainProvider,
  LRUCache,
  MAX_KEYCHAIN_EPOCHS,
  PreparedKeychainAddition,
  PreparedKeychainEpoch,
  PreparedKeychainMerge,
  canonicalKeychain,
  copyUnsharedUint8Array,
} from '@peerborne/core';
import {
  type DecodedAutomergeChange,
  encodesOnlyDecodedAutomergeFields,
} from './chunk-header.js';

const {
  toHex,
  compareBytes,
  equalBytes,
  serializeKey,
  deserializeKey,
  keyIdToCacheKey,
  cacheKeyToKeyId,
  assertAesGcmDocumentKey,
  validateCanonicalKeychainEntries,
  sameKeychainEntry,
  assertAppendOnlyTransition,
  isKeychainPrefix,
  snapshotAppendIntent,
  stateCommitment: automergeKeychainStateCommitment,
  createMergeClaim,
  generateRandomDocumentKey,
  createEpochKeyClaim,
  assertCanonicalHistorySinceStart,
  hydrateCachedKeychainEntry,
  hydrateCachedKeychainEntries,
  classifyAppendIntentMerge,
}: typeof canonicalKeychain = canonicalKeychain;

export { serializeKey, deserializeKey };

const assertSerializedDocumentKey: typeof canonicalKeychain.assertSerializedDocumentKey =
  canonicalKeychain.assertSerializedDocumentKey;

const assertCanonicalKeychainEntry: typeof canonicalKeychain.assertCanonicalKeychainEntry =
  canonicalKeychain.assertCanonicalKeychainEntry;

export type AutomergeKeychainDoc = Doc<{
  keys: [string, string][];
}>;

const KEY_ID_LENGTH_BYTES = 32;
const MAX_KEYCHAIN_CHANGE_BYTES = 10 * 1024 * 1024;
const KEYCHAIN_SEED_ACTOR = 'ababababababababababababababababababababab';
const KEYCHAIN_PROJECTION_ACTOR_DOMAIN =
  'peerborne:automerge-keychain-projection:v1\0';

function newKeychainDoc(): AutomergeKeychainDoc {
  const seeded = change(
    init<{ keys: [string, string][] }>(KEYCHAIN_SEED_ACTOR),
    { time: 0 },
    (doc) => {
      doc.keys = [];
    },
  );
  return clone(seeded);
}

let projectionTextEncoder: TextEncoder | undefined;

async function currentKeyProjectionActor(
  entry: CanonicalKeychainEntry,
): Promise<string> {
  const identity = (projectionTextEncoder ??= new TextEncoder()).encode(
    `${KEYCHAIN_PROJECTION_ACTOR_DOMAIN}${JSON.stringify(entry)}`,
  );
  return toHex(
    new Uint8Array(await crypto.subtle.digest('SHA-256', identity)),
  );
}

function appendKeychainEntry(
  base: AutomergeKeychainDoc,
  entry: CanonicalKeychainEntry,
  projectionActor?: string,
): AutomergeKeychainDoc {
  const push = (doc: { keys: [string, string][] }) => {
    doc.keys.push([entry[0], entry[1]]);
  };
  return projectionActor === undefined
    ? change(clone(base), push)
    : change(clone(base, projectionActor), { time: 0 }, push);
}

function currentKeyProjection(
  entry: CanonicalKeychainEntry,
  actor: string,
): BinaryChange[] {
  const projection = appendKeychainEntry(newKeychainDoc(), entry, actor);
  validateAutomergeKeychain(projection);
  return getAllChanges(projection).map(
    (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
  );
}

function compareAutomergeHistories(
  left: AutomergeKeychainDoc,
  right: AutomergeKeychainDoc,
): number {
  const leftHistory = getAllChanges(left);
  const rightHistory = getAllChanges(right);
  const sharedLength = Math.min(leftHistory.length, rightHistory.length);
  for (let index = 0; index < sharedLength; index++) {
    const comparison = compareBytes(leftHistory[index], rightHistory[index]);
    if (comparison !== 0) return comparison;
  }
  return leftHistory.length - rightHistory.length;
}

function sameAutomergeHistory(
  changes: readonly Uint8Array[],
  doc: AutomergeKeychainDoc,
): boolean {
  const history = getAllChanges(doc);
  return (
    changes.length === history.length &&
    changes.every((binaryChange, index) =>
      equalBytes(binaryChange, history[index]),
    )
  );
}

function assertNoAutomergeConflicts(
  doc: AutomergeKeychainDoc,
  entries: readonly CanonicalKeychainEntry[],
): void {
  if (getConflicts(doc, 'keys') !== undefined) {
    throw new Error('Keychain history contains conflicting operations');
  }
  for (let index = 0; index < entries.length; index++) {
    if (
      getConflicts(doc.keys, index) !== undefined ||
      getConflicts(doc.keys[index], 0) !== undefined ||
      getConflicts(doc.keys[index], 1) !== undefined
    ) {
      throw new Error('Keychain history contains conflicting operations');
    }
  }
}

type DecodedAutomergeSequenceOperation =
  DecodedAutomergeChange['ops'][number] & {
    readonly elemId?: unknown;
    readonly insert?: unknown;
  };

function automergeOperationId(
  decoded: DecodedAutomergeChange,
  operationIndex: number,
): string {
  return `${decoded.startOp + operationIndex}@${decoded.actor}`;
}

function decodeCanonicalAutomergeAppend(
  binaryChange: BinaryChange,
  decoded: DecodedAutomergeChange,
  expectedPreviousElementId: string,
): { readonly entry: CanonicalKeychainEntry; readonly elementId: string } {
  const structuralOperationCount = 3;
  const keyIdHexLength = 64;
  const keyBase64Length = 44;
  const expectedOperationCount =
    structuralOperationCount + keyIdHexLength + keyBase64Length;
  if (
    decoded.message !== null ||
    decoded.ops.length !== expectedOperationCount ||
    !encodesOnlyDecodedAutomergeFields(binaryChange, decoded)
  ) {
    throw new Error(
      'Keychain history contains unrelated metadata or operations',
    );
  }
  const tuple = decoded.ops[0] as DecodedAutomergeSequenceOperation;
  const idText = decoded.ops[1] as DecodedAutomergeSequenceOperation;
  const keyText = decoded.ops[2] as DecodedAutomergeSequenceOperation;
  const tupleId = automergeOperationId(decoded, 0);
  const idTextId = automergeOperationId(decoded, 1);
  const keyTextId = automergeOperationId(decoded, 2);
  if (
    tuple.action !== 'makeList' ||
    tuple.obj !== `1@${KEYCHAIN_SEED_ACTOR}` ||
    tuple.elemId !== expectedPreviousElementId ||
    tuple.insert !== true ||
    tuple.pred.length !== 0 ||
    idText.action !== 'makeText' ||
    idText.obj !== tupleId ||
    idText.elemId !== '_head' ||
    idText.insert !== true ||
    idText.pred.length !== 0 ||
    keyText.action !== 'makeText' ||
    keyText.obj !== tupleId ||
    keyText.elemId !== idTextId ||
    keyText.insert !== true ||
    keyText.pred.length !== 0
  ) {
    throw new Error('Keychain history contains a non-append operation');
  }

  const readText = (startIndex: number, length: number, objectId: string) => {
    let result = '';
    let previousElementId = '_head';
    for (let offset = 0; offset < length; offset++) {
      const operationIndex = startIndex + offset;
      const operation = decoded.ops[
        operationIndex
      ] as DecodedAutomergeSequenceOperation;
      if (
        operation.action !== 'set' ||
        operation.obj !== objectId ||
        operation.elemId !== previousElementId ||
        operation.insert !== true ||
        operation.pred.length !== 0 ||
        typeof operation.value !== 'string' ||
        operation.value.length !== 1
      ) {
        throw new Error('Keychain history contains a non-append operation');
      }
      result += operation.value;
      previousElementId = automergeOperationId(decoded, operationIndex);
    }
    return result;
  };

  const entry: CanonicalKeychainEntry = [
    readText(structuralOperationCount, keyIdHexLength, idTextId),
    readText(
      structuralOperationCount + keyIdHexLength,
      keyBase64Length,
      keyTextId,
    ),
  ];
  assertCanonicalKeychainEntry(entry);
  return { entry, elementId: tupleId };
}

const validatedAutomergeKeychains = new WeakMap<
  AutomergeKeychainDoc,
  readonly CanonicalKeychainEntry[]
>();

function validateAutomergeKeychain(
  doc: AutomergeKeychainDoc,
): CanonicalKeychainEntry[] {
  const cached = validatedAutomergeKeychains.get(doc);
  if (cached !== undefined) return cached.map(([id, key]) => [id, key]);
  if (
    getMissingDeps(doc, []).length !== 0 ||
    Object.keys(doc).length !== 1 ||
    Object.keys(doc)[0] !== 'keys' ||
    !Array.isArray(doc.keys)
  ) {
    throw new Error('Invalid Automerge keychain document');
  }

  const visibleEntries = validateCanonicalKeychainEntries(doc.keys);
  assertNoAutomergeConflicts(doc, visibleEntries);
  const history = getAllChanges(doc);
  const expectedSeed = getAllChanges(newKeychainDoc())[0];
  if (history.length === 0 || !equalBytes(history[0], expectedSeed)) {
    throw new Error('Invalid Automerge keychain seed');
  }

  const retainedEntries: CanonicalKeychainEntry[] = [];
  let previousElementId = '_head';
  let previousChangeHash: string | undefined;
  for (let index = 0; index < history.length; index++) {
    const binaryChange = history[index];
    const decoded = decodeChange(binaryChange);
    if (index === 0) {
      if (decoded.ops.length !== 1 || decoded.ops[0].action !== 'makeList') {
        throw new Error('Invalid Automerge keychain seed');
      }
    } else {
      if (
        previousChangeHash === undefined ||
        decoded.deps.length !== 1 ||
        decoded.deps[0] !== previousChangeHash
      ) {
        throw new Error('Keychain history is not a linear append sequence');
      }
      const append = decodeCanonicalAutomergeAppend(
        binaryChange,
        decoded,
        previousElementId,
      );
      retainedEntries.push(append.entry);
      previousElementId = append.elementId;
    }
    previousChangeHash = decoded.hash;
  }

  validateCanonicalKeychainEntries(retainedEntries);
  if (
    visibleEntries.length !== retainedEntries.length ||
    visibleEntries.some(
      (entry, index) => !sameKeychainEntry(entry, retainedEntries[index]),
    )
  ) {
    throw new Error('Automerge keychain history does not match visible state');
  }
  validatedAutomergeKeychains.set(
    doc,
    Object.freeze(
      visibleEntries.map(([id, key]) => Object.freeze([id, key] as const)),
    ),
  );
  return visibleEntries;
}

/** Append-only keychain with canonical 32-byte identifiers. */
export class AutomergeKeychain implements Keychain<BinaryChange[], CryptoKey> {
  private readonly _keyCache = new LRUCache<string, CryptoKey>(
    MAX_KEYCHAIN_EPOCHS,
  );
  private _keychain: AutomergeKeychainDoc = newKeychainDoc();
  private _revision = 0;

  async add(): Promise<[Uint8Array, CryptoKey, BinaryChange[]]> {
    const prepared = await this.prepareKey();
    prepared.commit();
    return [new Uint8Array(prepared.keyId), prepared.key, prepared.changes];
  }

  async prepareKey(): Promise<
    PreparedKeychainAddition<BinaryChange[], CryptoKey>
  > {
    if (
      validateAutomergeKeychain(this._keychain).length === MAX_KEYCHAIN_EPOCHS
    ) {
      throw new Error('Keychain exceeds the supported epoch limit');
    }
    const { keyId, key } = await generateRandomDocumentKey();
    const prepared = await this.prepareEpochKey(keyId, key);
    return {
      ...prepared,
      keyId: new Uint8Array(keyId),
      key,
    };
  }

  async addEpochKey(
    epochId: Uint8Array,
    key: CryptoKey,
  ): Promise<BinaryChange[]> {
    const prepared = await this.prepareEpochKey(epochId, key);
    prepared.commit();
    return prepared.changes;
  }

  async prepareEpochKey(
    epochId: Uint8Array,
    key: CryptoKey,
  ): Promise<PreparedKeychainEpoch<BinaryChange[]>> {
    const stableEpochId = copyUnsharedUint8Array(
      epochId,
      KEY_ID_LENGTH_BYTES,
      KEY_ID_LENGTH_BYTES,
      'Epoch ID',
    );
    const epochIdHex = toHex(stableEpochId);
    assertAesGcmDocumentKey(key);
    const serialized = await serializeKey(key);
    assertSerializedDocumentKey(serialized);
    const entry: CanonicalKeychainEntry = [epochIdHex, serialized];
    const projectionActor = await currentKeyProjectionActor(entry);
    const base = this._keychain;
    const baseRevision = this._revision;
    const baseEntries = validateAutomergeKeychain(base);
    if (baseEntries.length === MAX_KEYCHAIN_EPOCHS) {
      throw new Error('Keychain exceeds the supported epoch limit');
    }
    if (baseEntries.some(([keyID]) => keyID === epochIdHex)) {
      throw new Error('Duplicate keychain key ID');
    }
    const finalizeCache = this._keyCache.prepareSet(epochIdHex, key);
    const keychainNew = appendKeychainEntry(
      base,
      entry,
      baseEntries.length === 0 ? projectionActor : undefined,
    );
    const stagedEntries = validateAutomergeKeychain(keychainNew);
    assertAppendOnlyTransition(baseEntries, stagedEntries);
    const changes = getChanges(base, keychainNew);
    const history = getAllChanges(keychainNew).map(
      (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
    );
    const currentKeyChange =
      stagedEntries.length === 1
        ? history.map(
            (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
          )
        : currentKeyProjection(entry, projectionActor);
    const { claimCommit, commit } = createEpochKeyClaim({
      isBaseCurrent: () =>
        this._keychain === base && this._revision === baseRevision,
      finalizeCache,
      publish: () => {
        this._keychain = keychainNew;
        this._revision = baseRevision + 1;
      },
    });
    return {
      changes: changes.map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      ),
      history,
      currentKeyChange,
      claimCommit,
      commit,
    };
  }

  history(): BinaryChange[] {
    validateAutomergeKeychain(this._keychain);
    return getAllChanges(this._keychain);
  }

  async stateCommitment(): Promise<Uint8Array> {
    return await automergeKeychainStateCommitment(
      validateAutomergeKeychain(this._keychain),
    );
  }

  merge(changeBytes: BinaryChange[]): void {
    this.prepareMerge(changeBytes).commit();
  }

  prepareMerge(
    changes: BinaryChange[],
  ): PreparedKeychainMerge<BinaryChange[], CryptoKey> {
    return this._prepareMerge(changes);
  }

  prepareAppend(
    changes: BinaryChange[],
    intent: KeychainAppendIntent,
  ): PreparedKeychainMerge<BinaryChange[], CryptoKey> {
    return this._prepareMerge(changes, snapshotAppendIntent(intent));
  }

  private _prepareMerge(
    changes: BinaryChange[],
    stableAppendIntent?: CanonicalAppendIntent,
  ): PreparedKeychainMerge<BinaryChange[], CryptoKey> {
    if (!Array.isArray(changes)) {
      throw new TypeError('Automerge keychain changes must be an array');
    }
    const changeCount = changes.length;
    if (!Number.isSafeInteger(changeCount) || changeCount < 0) {
      throw new TypeError('Invalid Automerge keychain change count');
    }
    if (changeCount > MAX_KEYCHAIN_EPOCHS + 1) {
      throw new Error('Too many Automerge keychain changes');
    }
    const base = this._keychain;
    const baseRevision = this._revision;
    const baseEntries = validateAutomergeKeychain(base);
    const stableChanges: BinaryChange[] = [];
    let totalChangeBytes = 0;
    for (let index = 0; index < changeCount; index++) {
      const binaryChange = changes[index];
      const stableChange = copyUnsharedUint8Array(
        binaryChange,
        1,
        MAX_KEYCHAIN_CHANGE_BYTES,
        'Automerge keychain change',
      );
      totalChangeBytes += stableChange.byteLength;
      if (totalChangeBytes > MAX_KEYCHAIN_CHANGE_BYTES) {
        throw new Error('Automerge keychain changes exceed the size limit');
      }
      stableChanges.push(stableChange as BinaryChange);
    }
    let merged: AutomergeKeychainDoc | undefined;
    let stagedEntries: CanonicalKeychainEntry[] | undefined;

    let incoming: AutomergeKeychainDoc | undefined;
    let incomingEntries: CanonicalKeychainEntry[] | undefined;
    try {
      [incoming] = applyChanges(newKeychainDoc(), stableChanges);
      incomingEntries = validateAutomergeKeychain(incoming);
    } catch {
      incoming = undefined;
      incomingEntries = undefined;
    }
    if (stableAppendIntent !== undefined) {
      const decision = classifyAppendIntentMerge({
        baseEntries,
        incomingEntries,
        isCanonicalProjection:
          incoming !== undefined &&
          sameAutomergeHistory(stableChanges, incoming),
        projectionErrorMessage:
          'Keychain append intent requires a canonical standalone single-key projection',
        intent: stableAppendIntent,
      });
      if (decision.mode === 'replay') {
        merged = base;
        stagedEntries = baseEntries;
      } else {
        merged = change(clone(base), (doc) => {
          doc.keys.push([decision.projected[0], decision.projected[1]]);
        });
        stagedEntries = validateAutomergeKeychain(merged);
      }
    } else if (incoming && incomingEntries) {
      const current = baseEntries[baseEntries.length - 1];
      if (
        baseEntries.length > 1 &&
        incomingEntries.length === 1 &&
        current !== undefined &&
        sameKeychainEntry(current, incomingEntries[0])
      ) {
        merged = base;
        stagedEntries = baseEntries;
      } else if (
        baseEntries.length === incomingEntries.length &&
        isKeychainPrefix(baseEntries, incomingEntries)
      ) {
        if (compareAutomergeHistories(base, incoming) <= 0) {
          merged = base;
          stagedEntries = baseEntries;
        } else {
          merged = incoming;
          stagedEntries = incomingEntries;
        }
      } else if (isKeychainPrefix(baseEntries, incomingEntries)) {
        merged = incoming;
        stagedEntries = incomingEntries;
      } else if (isKeychainPrefix(incomingEntries, baseEntries)) {
        merged = base;
        stagedEntries = baseEntries;
      } else {
        throw new Error(
          'Standalone keychain history is not an append-only view',
        );
      }
    }

    if (!merged || !stagedEntries) {
      [merged] = applyChanges(clone(base), stableChanges);
      stagedEntries = validateAutomergeKeychain(merged);
    }
    assertAppendOnlyTransition(baseEntries, stagedEntries);
    const committedKeyIds = stagedEntries.map(([keyID]) =>
      cacheKeyToKeyId(keyID),
    );
    const returnedKeyIds = committedKeyIds.map(
      (keyID) => new Uint8Array(keyID),
    );
    const currentKeyId =
      committedKeyIds.length === 0
        ? undefined
        : new Uint8Array(committedKeyIds[committedKeyIds.length - 1]);
    const claim = createMergeClaim({
      stagedEntries,
      deserializeKey: deserializeKey({ name: 'AES-GCM', length: 256 }, [
        'encrypt',
        'decrypt',
      ]),
      isBaseCurrent: () =>
        this._keychain === base && this._revision === baseRevision,
      prepareCacheSet: (entries) => this._keyCache.prepareSetMany(entries),
      publish: () => {
        this._keychain = merged;
        this._revision = baseRevision + 1;
      },
    });
    return {
      changes: stableChanges.map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      ),
      keyIds: returnedKeyIds,
      currentKeyId,
      hydrateKeys: claim.hydrateKeys,
      getKey: claim.getKey,
      stateCommitment: async () =>
        await automergeKeychainStateCommitment(stagedEntries),
      claimCommit: claim.claimCommit,
      commit: claim.commit,
    };
  }

  async keys(): Promise<[Uint8Array, CryptoKey][]> {
    const entries = validateAutomergeKeychain(this._keychain);
    return hydrateCachedKeychainEntries(entries, this._keyCache);
  }

  async current(): Promise<[Uint8Array, CryptoKey]> {
    const entries = validateAutomergeKeychain(this._keychain);
    if (entries.length === 0) {
      throw new Error("Can't get an empty keychain's current value");
    }
    return hydrateCachedKeychainEntry(
      entries[entries.length - 1]!,
      this._keyCache,
    );
  }

  async currentKeyChange(): Promise<BinaryChange[]> {
    const entries = validateAutomergeKeychain(this._keychain);
    if (entries.length === 0) {
      throw new Error("Can't get current key change from an empty keychain");
    }

    if (entries.length === 1) {
      return getAllChanges(this._keychain).map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      );
    }
    const current = entries[entries.length - 1];
    return currentKeyProjection(
      current,
      await currentKeyProjectionActor(current),
    );
  }

  async historySince(keyID: Uint8Array): Promise<BinaryChange[]> {
    const entries = validateAutomergeKeychain(this._keychain);
    assertCanonicalHistorySinceStart(entries, keyID, 'Automerge');
    return getAllChanges(this._keychain);
  }

  getKey(keyIDBytes: Uint8Array): CryptoKey | undefined {
    const cacheKey = keyIdToCacheKey(keyIDBytes);
    return this._keyCache.get(cacheKey);
  }
}

export class AutomergeKeychainProvider
  implements KeychainProvider<BinaryChange[], CryptoKey>
{
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;

  initialize(): AutomergeKeychain {
    return new AutomergeKeychain();
  }

  readonly keyIDLength = KEY_ID_LENGTH_BYTES;
}
