import {
  ACL,
  ACLActorBinding,
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMutationQueue,
  ACLOperationInProgressError,
  ACLProvider,
  LRUCache,
  PreparedACLChange,
  assertCanonicalP384PublicKeyEncoding,
  attachCRDTActorPrefix,
  canonicalKeychain,
  copyUnsharedUint8Array,
  createPreparedACLChange,
  detachCRDTActorPrefix,
  importCachedACLUsers,
  wrapACLStagedMerge,
} from '@peerborne/core';
import {
  AbstractType,
  ContentAny,
  ContentDeleted,
  Doc,
  ID,
  Item,
  Map as YMap,
  Skip,
  applyUpdateV2,
  decodeUpdateV2,
  encodeStateAsUpdateV2,
  encodeStateVector,
  getState,
} from 'yjs';
import { updateClients, yjsActorFromDigest } from './actor-binding.js';

const { compareBytes, serializeKey }: typeof canonicalKeychain =
  canonicalKeychain;

export class YjsACLProvider implements ACLProvider<Uint8Array, CryptoKey> {
  initialize(): ACL<Uint8Array, CryptoKey> {
    return new YjsACL();
  }
}

export const MAX_YJS_ACL_UPDATE_BYTES = 4 * 1024 * 1024;
export const MAX_YJS_ACL_STRUCTURES = 8192;
export const MAX_YJS_ACL_MEMBERS = 4096;

function existingYjsACLMap(doc: Doc, name: 'users' | 'revocations') {
  const map = doc.share.get(name);
  if (
    map !== undefined &&
    map.constructor !== AbstractType &&
    !(map instanceof YMap)
  ) {
    throw new TypeError(`Yjs ACL ${name} must be a map`);
  }
  return map;
}

type YjsACLIdentifierReservation = {
  readonly clientID: number;
  release(): void;
};

interface YjsACLReceiptReference {
  readonly client: number;
  readonly clock: number;
}

interface YjsACLPendingHistory {
  grants: Array<{ member?: string; bases: readonly (readonly string[])[] }>;
  receipts: Map<string, string>;
}

function yjsACLReceiptReference(value: unknown): YjsACLReceiptReference {
  if (typeof value !== 'string' || value.length > 54)
    throw new TypeError('Invalid Yjs ACL revocation receipt ID');
  const match = /^(0|[1-9][0-9]*):(0|[1-9][0-9]*):[0-9a-f]{32}$/.exec(value);
  if (!match) throw new TypeError('Invalid Yjs ACL revocation receipt ID');
  const client = Number(match[1]);
  const clock = Number(match[2]);
  if (!Number.isSafeInteger(client) || clock >= MAX_YJS_ACL_STRUCTURES)
    throw new TypeError('Invalid Yjs ACL revocation receipt ID');
  return { client, clock };
}

function newYjsACLReceiptId(client: number, clock: number): string {
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
  return `${client}:${clock}:${nonce}`;
}

function readYjsACLGrantBases(
  item: Item,
  operation: string,
): readonly (readonly string[])[] {
  if (item.content instanceof ContentDeleted) {
    throw new Error(
      `Cannot ${operation}: Yjs ACL history contains an erased membership value that cannot be authenticated`,
    );
  }
  if (
    !(item.content instanceof ContentAny) ||
    item.length !== item.content.arr.length ||
    item.content.arr.length === 0
  ) {
    throw new Error(
      `Cannot ${operation}: Yjs ACL membership values must be true`,
    );
  }
  return item.content.arr.map((value: unknown) => {
    if (value === true) return [];
    if (
      !Array.isArray(value) ||
      value.length === 0 ||
      value.length > MAX_YJS_ACL_STRUCTURES
    ) {
      throw new Error(
        `Cannot ${operation}: Yjs ACL membership values must be true or a revocation basis`,
      );
    }
    let last = '';
    for (const id of value) {
      yjsACLReceiptReference(id);
      if (id <= last)
        throw new Error(
          `Cannot ${operation}: Yjs ACL revocation basis must be sorted and unique`,
        );
      last = id;
    }
    return value;
  });
}

function assertValidYjsACLMembershipItem(
  item: Item,
  key: string | null,
  operation: string,
): readonly (readonly string[])[] {
  assertCanonicalP384PublicKeyEncoding(key);
  return readYjsACLGrantBases(item, operation);
}

function readYjsACLRevocation(
  item: Item,
  id: string | null,
  operation: string,
): { id: string; member: string } {
  const { client, clock } = yjsACLReceiptReference(id);
  if (
    client !== item.id.client ||
    clock !== item.id.clock ||
    item.origin !== null ||
    item.rightOrigin !== null ||
    item.deleted ||
    item.length !== 1 ||
    !(item.content instanceof ContentAny) ||
    item.content.arr.length !== 1
  ) {
    throw new Error(
      `Cannot ${operation}: Yjs ACL revocation receipt is not immutable`,
    );
  }
  const member: unknown = item.content.arr[0];
  assertCanonicalP384PublicKeyEncoding(member);
  return { id: id!, member };
}

function readPendingYjsACLMembership(
  doc: Doc,
  structs: readonly unknown[],
  operation: string,
): YjsACLPendingHistory {
  const itemsByClient = new Map<number, Item[]>();
  for (const struct of structs) {
    if (!(struct instanceof Item)) continue;
    const items = itemsByClient.get(struct.id.client) ?? [];
    items.push(struct);
    itemsByClient.set(struct.id.client, items);
  }
  for (const items of itemsByClient.values()) {
    items.sort((left, right) => left.id.clock - right.id.clock);
  }
  const findItem = (id: ID): Item | undefined => {
    const items = itemsByClient.get(id.client);
    if (items === undefined) return undefined;
    let low = 0;
    let high = items.length - 1;
    while (low <= high) {
      const middle = (low + high) >>> 1;
      const item = items[middle];
      if (id.clock < item.id.clock) {
        high = middle - 1;
      } else if (id.clock >= item.id.clock + item.length) {
        low = middle + 1;
      } else {
        return item;
      }
    }
    return undefined;
  };

  type ResolvedParent = { parent: unknown; parentSub: string | null } | null;
  const resolved = new Map<Item, ResolvedParent>();
  const resolveParent = (item: Item): ResolvedParent => {
    const chain: Item[] = [];
    const visiting = new Set<Item>();
    let current: Item | undefined = item;
    let result: ResolvedParent = null;
    while (current !== undefined) {
      if (resolved.has(current)) {
        result = resolved.get(current) ?? null;
        break;
      }
      if (visiting.has(current)) break;
      visiting.add(current);
      chain.push(current);
      if (current.parent !== null) {
        result = { parent: current.parent, parentSub: current.parentSub };
        break;
      }
      const neighbor: ID | null = current.origin ?? current.rightOrigin;
      current = neighbor === null ? undefined : findItem(neighbor);
    }
    for (const visited of chain) resolved.set(visited, result);
    return result;
  };

  const members = new Set<string>();
  const deferred: YjsACLPendingHistory = { grants: [], receipts: new Map() };
  const users = existingYjsACLMap(doc, 'users');
  if (users !== undefined) {
    for (const [key, item] of users._map) {
      if (!item.deleted) members.add(key);
    }
  }
  let unkeyedPendingItems = 0;
  for (const [client, items] of itemsByClient) {
    const integratedClock = getState(doc.store, client);
    for (const item of items) {
      const pending = item.id.clock >= integratedClock;
      const resolvedParent = resolveParent(item);
      if (resolvedParent === null) {
        const bases = readYjsACLGrantBases(item, operation);
        if (pending) {
          unkeyedPendingItems++;
          deferred.grants.push({ bases });
        }
      } else if (resolvedParent.parent === 'users') {
        const bases = assertValidYjsACLMembershipItem(
          item,
          resolvedParent.parentSub,
          operation,
        );
        if (pending) {
          const member = resolvedParent.parentSub!;
          members.add(member);
          deferred.grants.push({ member, bases });
        }
      } else if (resolvedParent.parent === 'revocations') {
        const { id, member } = readYjsACLRevocation(
          item,
          resolvedParent.parentSub,
          operation,
        );
        members.add(member);
        if (pending) deferred.receipts.set(id, member);
      }
    }
  }
  if (members.size + unkeyedPendingItems > MAX_YJS_ACL_MEMBERS) {
    throw new RangeError(
      `Cannot ${operation}: Yjs ACL exceeds the ${MAX_YJS_ACL_MEMBERS}-member limit`,
    );
  }
  return deferred;
}

function readYjsACLHistory(
  doc: Doc,
  pending: YjsACLPendingHistory,
  operation: string,
) {
  const users = existingYjsACLMap(doc, 'users');
  const revocations = existingYjsACLMap(doc, 'revocations');
  const grants = new Map<string, Array<readonly string[]>>();
  const receipts = new Map<string, string>();
  const revocationsByMember = new Map<string, Set<string>>();
  for (const structs of doc.store.clients.values()) {
    for (const struct of structs) {
      if (!(struct instanceof Item)) continue;
      if (struct.parent === users) {
        const bases = assertValidYjsACLMembershipItem(
          struct,
          struct.parentSub,
          operation,
        );
        const member = struct.parentSub!;
        const known = grants.get(member) ?? [];
        known.push(...bases);
        grants.set(member, known);
      } else if (struct.parent === revocations) {
        const { id, member } = readYjsACLRevocation(
          struct,
          struct.parentSub,
          operation,
        );
        receipts.set(id, member);
        const known = revocationsByMember.get(member) ?? new Set<string>();
        known.add(id);
        revocationsByMember.set(member, known);
      }
    }
  }
  if (
    new Set([...grants.keys(), ...revocationsByMember.keys()]).size >
    MAX_YJS_ACL_MEMBERS
  ) {
    throw new RangeError(
      `Cannot ${operation}: Yjs ACL exceeds the ${MAX_YJS_ACL_MEMBERS}-member limit`,
    );
  }

  const members = new Set<string>();
  const missingReceipts = new Map<string, YjsACLReceiptReference>();
  const checkBasis = (member: string | undefined, basis: readonly string[]) => {
    let complete = true;
    for (const id of basis) {
      const receiptMember = receipts.get(id);
      const known = receiptMember ?? pending.receipts.get(id);
      if (known !== undefined) {
        if (member !== undefined && known !== member)
          throw new Error(
            `Cannot ${operation}: Yjs ACL grant names an invalid revocation receipt`,
          );
        if (receiptMember === undefined) complete = false;
        continue;
      }
      const reference = yjsACLReceiptReference(id);
      if (getState(doc.store, reference.client) > reference.clock)
        throw new Error(
          `Cannot ${operation}: Yjs ACL grant names an invalid revocation receipt`,
        );
      missingReceipts.set(id, reference);
      complete = false;
    }
    return complete;
  };
  for (const [member, bases] of grants) {
    const count = revocationsByMember.get(member)?.size ?? 0;
    for (const basis of bases) {
      if (checkBasis(member, basis) && basis.length === count)
        members.add(member);
    }
  }
  for (const { member, bases } of pending.grants)
    for (const basis of bases) checkBasis(member, basis);
  return { members, revocationsByMember, missingReceipts };
}

function snapshotBoundedYjsACLState(doc: Doc, operation: string) {
  const state = encodeStateAsUpdateV2(doc);
  if (state.byteLength > MAX_YJS_ACL_UPDATE_BYTES) {
    throw new RangeError(
      `Cannot ${operation}: Yjs ACL retained state exceeds the ${MAX_YJS_ACL_UPDATE_BYTES}-byte limit`,
    );
  }
  const decoded = decodeUpdateV2(state);
  let structureCount = 0;
  for (const struct of decoded.structs) {
    if (
      !Number.isSafeInteger(struct.id.client) ||
      struct.id.client < 0 ||
      !Number.isSafeInteger(struct.id.clock) ||
      struct.id.clock < 0 ||
      !Number.isSafeInteger(struct.length) ||
      struct.length < 1 ||
      !Number.isSafeInteger(struct.id.clock + struct.length) ||
      struct.length > MAX_YJS_ACL_STRUCTURES - structureCount
    ) {
      throw new RangeError(
        `Cannot ${operation}: Yjs ACL retained state exceeds the ${MAX_YJS_ACL_STRUCTURES}-structure limit`,
      );
    }
    structureCount += struct.length;
  }
  for (const [client, ranges] of decoded.ds.clients) {
    if (!Number.isSafeInteger(client) || client < 0) {
      throw new RangeError(
        `Cannot ${operation}: Yjs ACL retained state exceeds safe client bounds`,
      );
    }
    for (const range of ranges) {
      if (
        !Number.isSafeInteger(range.clock) ||
        range.clock < 0 ||
        !Number.isSafeInteger(range.len) ||
        range.len < 1 ||
        !Number.isSafeInteger(range.clock + range.len) ||
        range.len > MAX_YJS_ACL_STRUCTURES - structureCount
      ) {
        throw new RangeError(
          `Cannot ${operation}: Yjs ACL retained state exceeds the ${MAX_YJS_ACL_STRUCTURES}-structure limit`,
        );
      }
      structureCount += range.len;
    }
  }
  const pending = readPendingYjsACLMembership(doc, decoded.structs, operation);
  return { bytes: state, ...readYjsACLHistory(doc, pending, operation) };
}

export class YjsACL implements ACL<Uint8Array, CryptoKey> {
  private _acl = new Doc({ gc: false });
  private _revision = 0;
  private readonly _keyCache = new LRUCache<string, CryptoKey>(1000);
  private readonly _mutations = new ACLMutationQueue<Uint8Array>();
  private _members: ReadonlySet<string> = new Set();
  private readonly _stagedOperations = new Set<string>();
  private readonly _stagedClientIDs = new Set<number>();
  private _boundClientID?: number;

  /** Client IDs are 53-bit values derived from the signer and an instance nonce. */
  readonly actorBinding: ACLActorBinding<Uint8Array> = {
    actorFromDigest: yjsActorFromDigest,
    setLocalActor: (actor) => {
      const clientID = Number(actor);
      if (
        !Number.isSafeInteger(clientID) ||
        clientID < 0 ||
        String(clientID) !== actor
      ) {
        throw new TypeError('Yjs ACL actor must be a canonical client ID');
      }
      this._boundClientID = clientID;
      this._acl.clientID = clientID;
    },
    changeActors: updateClients,
    attach: attachCRDTActorPrefix,
    detach: detachCRDTActorPrefix,
  };

  private _assertComplete(operation: string): void {
    if (
      this._acl.store.pendingStructs !== null ||
      this._acl.store.pendingDs !== null
    ) {
      throw new Error(
        `Cannot ${operation}: Yjs ACL has unresolved update dependencies`,
      );
    }
  }

  private _missingDependencies(
    change: Uint8Array,
    receipts: Iterable<YjsACLReceiptReference>,
  ): ACLMergeDependencyError {
    const { structs, ds } = decodeUpdateV2(change);
    const runs = new Map<number, Array<[number, number]>>();
    for (const struct of structs) {
      if (struct instanceof Skip) continue;
      const list = runs.get(struct.id.client) ?? [];
      list.push([struct.id.clock, struct.id.clock + struct.length]);
      runs.set(struct.id.client, list);
    }
    for (const list of runs.values()) {
      list.sort((left, right) => left[0] - right[0]);
      for (let index = list.length - 1; index > 0; index--) {
        if (list[index - 1]![1] >= list[index]![0]) {
          list[index - 1]![1] = Math.max(list[index - 1]![1], list[index]![1]);
          list.splice(index, 1);
        }
      }
    }
    const required = new Map<number, number>();
    const require = (client: number, state: number) => {
      if (state > (required.get(client) ?? 0)) required.set(client, state);
    };
    for (const [client, list] of runs) require(client, list.at(-1)![0]);
    const carried = (client: number, clock: number) =>
      runs
        .get(client)
        ?.some(([first, end]) => clock >= first && clock < end) === true;
    const external = (id: ID | null) => {
      if (id !== null && !carried(id.client, id.clock))
        require(id.client, id.clock + 1);
    };
    for (const struct of structs) {
      if (!(struct instanceof Item)) continue;
      external(struct.origin);
      external(struct.rightOrigin);
      if (struct.parent instanceof ID) external(struct.parent);
    }
    for (const [client, ranges] of ds.clients) {
      for (const { clock, len } of ranges) {
        let from = clock;
        const to = clock + len;
        for (const [first, end] of runs.get(client) ?? []) {
          if (first >= to) break;
          if (end <= from) continue;
          if (first > from) require(client, first);
          from = Math.max(from, end);
        }
        if (from < to) require(client, to);
      }
    }
    for (const { client, clock } of receipts) require(client, clock + 1);
    return new ACLMergeDependencyError(() => {
      const store = this._acl.store;
      for (const [client, state] of required)
        if (getState(store, client) < state) return false;
      return true;
    });
  }

  private _reserveStagedClientID(
    base: Doc,
    fallbackClientID: number,
  ): YjsACLIdentifierReservation {
    if (this._stagedOperations.size >= MAX_YJS_ACL_STRUCTURES) {
      throw new RangeError(
        `Cannot stage an ACL change: Yjs ACL exceeds the ${MAX_YJS_ACL_STRUCTURES}-identifier reservation limit`,
      );
    }

    let clientID = this._boundClientID ?? base.clientID;
    let clock = getState(base.store, clientID);
    let operationID = `${clientID}:${clock}`;
    if (this._stagedOperations.has(operationID)) {
      if (this._boundClientID !== undefined)
        throw new ACLActorUnavailableError();
      clientID = fallbackClientID;
      let attempts = 0;
      while (
        this._stagedClientIDs.has(clientID) ||
        base.store.clients.has(clientID)
      ) {
        if (attempts++ >= 32) {
          throw new Error(
            'Could not reserve a distinct Yjs ACL operation client ID',
          );
        }
        clientID = new Doc().clientID;
      }
      clock = 0;
      operationID = `${clientID}:${clock}`;
    }
    const clientIDWasReserved = this._stagedClientIDs.has(clientID);
    this._stagedOperations.add(operationID);
    this._stagedClientIDs.add(clientID);
    let active = true;
    return {
      clientID,
      release: () => {
        if (!active) return;
        active = false;
        this._stagedOperations.delete(operationID);
        if (!clientIDWasReserved) {
          this._stagedClientIDs.delete(clientID);
        }
      },
    };
  }

  async add(publicKey: CryptoKey): Promise<Uint8Array> {
    return this._mutations.commitStaged(() => this.prepareAdd(publicKey));
  }

  prepareAdd(publicKey: CryptoKey): Promise<PreparedACLChange<Uint8Array>> {
    return this._prepareMembershipChange(publicKey, 'addition');
  }

  async remove(publicKey: CryptoKey): Promise<Uint8Array> {
    return this._mutations.commitStaged(() => this.prepareRemove(publicKey));
  }

  prepareRemove(publicKey: CryptoKey): Promise<PreparedACLChange<Uint8Array>> {
    return this._prepareMembershipChange(publicKey, 'removal');
  }

  private async _prepareMembershipChange(
    publicKey: CryptoKey,
    kind: 'addition' | 'removal',
  ): Promise<PreparedACLChange<Uint8Array>> {
    const operation = `stage an ACL ${kind}`;
    this._assertComplete(operation);
    const hash = await serializeKey(publicKey);
    assertCanonicalP384PublicKeyEncoding(hash);
    this._assertComplete(operation);
    const baseRevision = this._revision;
    const base = this._acl;
    const baseState = snapshotBoundedYjsACLState(base, operation);
    const staged = new Doc({ gc: false });
    applyUpdateV2(staged, baseState.bytes);
    const adding = kind === 'addition';
    const changed = baseState.members.has(hash) !== adding;
    let reservation: YjsACLIdentifierReservation | undefined;
    try {
      if (changed)
        reservation = this._reserveStagedClientID(base, staged.clientID);
      staged.clientID = reservation?.clientID ?? this._boundClientID ?? base.clientID;
      const beforeSV = encodeStateVector(staged);
      if (changed) {
        if (adding) {
          const basis = [
            ...(baseState.revocationsByMember.get(hash) ?? []),
          ].sort();
          staged.getMap('users').set(hash, basis.length === 0 ? true : basis);
        } else {
          const receipt = newYjsACLReceiptId(
            staged.clientID,
            getState(staged.store, staged.clientID),
          );
          staged.getMap('revocations').set(receipt, hash);
        }
      }
      const changes = new Uint8Array(encodeStateAsUpdateV2(staged, beforeSV));
      const stagedState = snapshotBoundedYjsACLState(staged, operation);
      return createPreparedACLChange({
        changes,
        kind,
        isCurrent: () => this._revision === baseRevision && this._acl === base,
        canCommit: (prepared) =>
          !this._mutations.hasPendingMutations ||
          this._mutations.isQueuedCommit(prepared),
        apply: () => {
          if (changed) {
            this._acl = staged;
            this._members = stagedState.members;
            this._revision = baseRevision + 1;
          }
        },
      });
    } catch (error) {
      reservation?.release();
      throw error;
    }
  }

  current(): Uint8Array {
    this._assertComplete('read the current ACL state');
    return encodeStateAsUpdateV2(this._acl);
  }

  merge(change: Uint8Array): boolean {
    return wrapACLStagedMerge(
      () => this._acl,
      () => this._mergeStaged(change),
    );
  }

  private _mergeStaged(change: Uint8Array): boolean {
    this._mutations.rejectIfMutating('ACL merge');
    const baseRevision = this._revision;
    const base = this._acl;
    const detachedChange = copyUnsharedUint8Array(
      change,
      1,
      MAX_YJS_ACL_UPDATE_BYTES,
      'Yjs ACL update',
    );
    if (
      this._mutations.hasPendingMutations ||
      this._revision !== baseRevision ||
      this._acl !== base
    ) {
      throw new Error('ACL changed while remote changes were being detached');
    }
    const staged = new Doc({ gc: false });
    const baseState = snapshotBoundedYjsACLState(base, 'merge ACL changes');
    applyUpdateV2(staged, baseState.bytes);
    applyUpdateV2(staged, detachedChange);
    staged.clientID = this._boundClientID ?? base.clientID;
    const stagedState = snapshotBoundedYjsACLState(staged, 'merge ACL changes');
    if (
      this._mutations.hasPendingMutations ||
      this._revision !== baseRevision ||
      this._acl !== base
    ) {
      throw new Error('ACL changed while remote changes were being merged');
    }
    if (
      staged.store.pendingStructs !== null ||
      staged.store.pendingDs !== null ||
      stagedState.missingReceipts.size > 0
    ) {
      throw this._missingDependencies(
        detachedChange,
        stagedState.missingReceipts.values(),
      );
    }
    if (compareBytes(baseState.bytes, stagedState.bytes) === 0) return false;
    this._acl = staged;
    this._members = stagedState.members;
    this._revision++;
    return true;
  }

  async check(publicKey: CryptoKey): Promise<boolean> {
    this._assertComplete('check ACL membership');
    const hash = await serializeKey(publicKey);
    this._assertComplete('check ACL membership');
    return this._members.has(hash);
  }

  async users(): Promise<CryptoKey[]> {
    this._assertComplete('list ACL members');
    const baseRevision = this._revision;
    const base = this._acl;
    const entries = [...this._members].sort();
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
