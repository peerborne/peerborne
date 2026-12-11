import type {
  EncryptedGroupState,
  EncryptedKeyPackageState,
  GroupSecurityProtocol,
} from './group-security-provider.js';

export const GROUP_STATE_STORE_ID_LENGTH = 32;
export const MAX_CONSUMED_KEY_PACKAGE_MARKERS = 4096;
export const MAX_PENDING_KEY_PACKAGE_ENTRIES = 32;
export const MAX_PENDING_KEY_PACKAGE_BYTES = 64 * 1024 * 1024;
/** Conservative framed size ceiling for one committed store snapshot. */
export const MAX_GROUP_STATE_STORE_COMMITTED_BYTES = 128 * 1024 * 1024;

export const MAX_OUTBOX_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_CONTROL_RECORD_BYTES = 4 * 1024 * 1024;
export const MAX_KEY_PACKAGE_REFERENCE_BYTES = 512;
export const MAX_GROUP_STATE_METADATA_ENTRIES = 65_536;
export const COMMITTED_STATE_FIXED_OVERHEAD = 1024;

export interface GroupStateStoreKey {
  readonly protocol: GroupSecurityProtocol;
  readonly groupId: Uint8Array;
}

export interface GroupStateOutboxEntry {
  readonly id: Uint8Array;
  readonly kind: string;
  readonly epoch: bigint;
  /** Encoded network delivery; plaintext private provider state is forbidden. */
  readonly payload: Uint8Array;
  readonly createdAt: number;
}

export interface GroupStateReplayEntry {
  readonly recordId: Uint8Array;
  readonly operationId?: Uint8Array;
  readonly epoch: bigint;
  /** Strictly serialized authenticated control record, never private state. */
  readonly controlRecord: Uint8Array;
}

/** Durable idempotency binding for one pending KeyPackage request. */
export interface GroupStatePendingKeyPackageRequest {
  readonly operationId: Uint8Array;
  readonly requestCommitment: Uint8Array;
  readonly keyPackageReference: Uint8Array;
}

/** Durable, canonical evidence that two signed controls share one parent. */
export interface GroupStateForkEvidence {
  readonly epoch: bigint;
  readonly parentRecordId: Uint8Array;
  readonly firstRecordId: Uint8Array;
  readonly firstControlRecord: Uint8Array;
  readonly secondRecordId: Uint8Array;
  readonly secondControlRecord: Uint8Array;
}

export interface GroupStateStoreSnapshot {
  /** Committed per-key revision. Snapshots always have revision >= 1. */
  readonly revision: number;
  readonly encryptedState?: EncryptedGroupState;
  /** Ciphertext-only one-time packages which have not joined a group. */
  readonly pendingKeyPackages: ReadonlyArray<EncryptedKeyPackageState>;
  /** Stable request bindings used to resume ambiguous KeyPackage writes. */
  readonly pendingKeyPackageRequests: ReadonlyArray<GroupStatePendingKeyPackageRequest>;
  /** Irreversible replay tombstones; private package ciphertext is discarded. */
  readonly consumedKeyPackageRefs: ReadonlyArray<Uint8Array>;
  readonly outbox: ReadonlyArray<GroupStateOutboxEntry>;
  readonly replay: ReadonlyArray<GroupStateReplayEntry>;
  readonly forkEvidence?: GroupStateForkEvidence;
}

export interface GroupStateStoreTransaction {
  readonly baseRevision: number;
  readonly encryptedState: EncryptedGroupState | undefined;
  readonly pendingKeyPackages: ReadonlyArray<EncryptedKeyPackageState>;
  readonly pendingKeyPackageRequests: ReadonlyArray<GroupStatePendingKeyPackageRequest>;
  readonly consumedKeyPackageRefs: ReadonlyArray<Uint8Array>;
  readonly outbox: ReadonlyArray<GroupStateOutboxEntry>;
  readonly replay: ReadonlyArray<GroupStateReplayEntry>;
  readonly forkEvidence: GroupStateForkEvidence | undefined;
  setEncryptedState(state: EncryptedGroupState): void;
  /** Returns a strict serialized clone, never the store's live envelope. */
  getPendingKeyPackage(
    reference: Uint8Array,
  ): EncryptedKeyPackageState | undefined;
  /** Inserts an encrypted package; an identical existing envelope is a no-op. */
  putPendingKeyPackage(state: EncryptedKeyPackageState): boolean;
  getPendingKeyPackageRequest(
    operationId: Uint8Array,
  ): GroupStatePendingKeyPackageRequest | undefined;
  /** Binds one operation and request commitment to an existing pending state. */
  bindPendingKeyPackageRequest(
    request: GroupStatePendingKeyPackageRequest,
  ): boolean;
  hasConsumedKeyPackage(reference: Uint8Array): boolean;
  /**
   * Atomically moves a pending package to consumed and returns a strict clone.
   * Its pending request binding is removed in the same transaction. Missing,
   * previously consumed, conflicting, and over-capacity references fail
   * closed. Consumed references cannot be removed or made pending again.
   */
  consumePendingKeyPackage(reference: Uint8Array): EncryptedKeyPackageState;
  enqueueOutbox(entry: GroupStateOutboxEntry): boolean;
  removeOutbox(id: Uint8Array): boolean;
  hasReplayRecord(recordId: Uint8Array): boolean;
  markReplay(entry: GroupStateReplayEntry): boolean;
  removeReplay(recordId: Uint8Array): boolean;
  markFork(evidence: GroupStateForkEvidence): boolean;
}

/**
 * Atomic persistence boundary for encrypted provider state, one-time
 * KeyPackages, durable delivery, and replay metadata.
 *
 * Implementations must serialize transactions independently for each canonical
 * store key. An absent key has logical revision 0 and `load` represents it as
 * `undefined`; a transaction over an absent key therefore observes
 * `baseRevision === 0`. Every successful transaction, including a no-op,
 * commits exactly `baseRevision + 1`. A callback rejection, thrown exception,
 * validation failure, or revision overflow leaves both the prior revision and
 * all prior data unchanged.
 *
 * Count retention for outbox and control-record replay metadata is enforced by
 * the coordinator. Consumed KeyPackage markers are bounded by the store and
 * fail closed at capacity so a consumed reference is never made reusable by
 * eviction.
 */
export interface DurableGroupStateStore {
  load(key: GroupStateStoreKey): Promise<GroupStateStoreSnapshot | undefined>;
  transaction<T>(
    key: GroupStateStoreKey,
    operation: (transaction: GroupStateStoreTransaction) => T | Promise<T>,
  ): Promise<T>;
}

/** @internal Mutable per-group working state for InMemoryGroupStateStore. */
export interface MutableState {
  revision: number;
  encryptedState?: EncryptedGroupState;
  pendingKeyPackages: Map<string, EncryptedKeyPackageState>;
  pendingKeyPackageRequests: Map<string, GroupStatePendingKeyPackageRequest>;
  consumedKeyPackageRefs: Map<string, Uint8Array>;
  outbox: Map<string, GroupStateOutboxEntry>;
  replay: Map<string, GroupStateReplayEntry>;
  operationToRecord: Map<string, string>;
  forkEvidence?: GroupStateForkEvidence;
}
