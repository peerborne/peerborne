import { trackQueuedOperation } from './queued-operation.js';
import {
  adjustStoreBytes,
  nextStoreRevision,
  classifyStoreCommitBaseline,
} from './policy/store-budget.js';
import {
  insertPendingPackage,
  removePendingPackage,
  insertConsumptionMarker,
  bindOperationToRecord,
} from './policy/package-partition.js';
import type {
  EncryptedGroupState,
  EncryptedKeyPackageState,
} from './group-security-provider.js';
import { byteLengthOf, equalBytes } from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';
import { sameProtocol } from './internal/protocol-identifier.js';
import {
  COMMITTED_STATE_FIXED_OVERHEAD,
  MAX_CONSUMED_KEY_PACKAGE_MARKERS,
  MAX_GROUP_STATE_METADATA_ENTRIES,
  MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
  MAX_PENDING_KEY_PACKAGE_BYTES,
  MAX_PENDING_KEY_PACKAGE_ENTRIES,
  type DurableGroupStateStore,
  type GroupStateForkEvidence,
  type GroupStateOutboxEntry,
  type GroupStatePendingKeyPackageRequest,
  type GroupStateReplayEntry,
  type GroupStateStoreKey,
  type GroupStateStoreSnapshot,
  type GroupStateStoreTransaction,
  type MutableState,
} from './group-state-store-types.js';
import {
  cloneEncryptedKeyPackageState,
  cloneEncryptedState,
  cloneFixedId,
  cloneForkEvidence,
  cloneGroupStateStoreKey,
  cloneKeyPackageReference,
  cloneMutableState,
  cloneOutboxEntry,
  clonePendingKeyPackageRequest,
  cloneReplayEntry,
  committedStateBytes,
  emptyState,
  encodeStoreKey,
  encryptedKeyPackageSerializedLength,
  encryptedStateCommittedBytes,
  forkEvidenceCommittedBytes,
  getEncryptedGroupStateValue,
  getEncryptedKeyPackageValue,
  normalizeForkEvidence,
  outboxEntryCommittedBytes,
  pendingEntryCommittedBytes,
  pendingKeyPackageBytes,
  pendingRequestCommittedBytes,
  replayEntryCommittedBytes,
  sameEncryptedKeyPackageState,
  sameForkEvidence,
  sameOutboxEntry,
  samePendingKeyPackageRequest,
  sameReplayEntry,
  snapshot,
  validateAndCloneEncryptedGroupState,
  validateAndCloneEncryptedKeyPackageState,
  validateAndCloneOutboxEntry,
  validateAndClonePendingKeyPackageRequest,
  validateAndCloneReplayEntry,
  validateGroupStateStoreSnapshotSemantics,
} from './group-state-store-validation.js';

export {
  GROUP_STATE_STORE_ID_LENGTH,
  MAX_CONSUMED_KEY_PACKAGE_MARKERS,
  MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
  MAX_PENDING_KEY_PACKAGE_BYTES,
  MAX_PENDING_KEY_PACKAGE_ENTRIES,
  type DurableGroupStateStore,
  type GroupStateForkEvidence,
  type GroupStateOutboxEntry,
  type GroupStatePendingKeyPackageRequest,
  type GroupStateReplayEntry,
  type GroupStateStoreKey,
  type GroupStateStoreSnapshot,
  type GroupStateStoreTransaction,
} from './group-state-store-types.js';
export {
  cloneGroupStateStoreKey,
  validateGroupStateStoreSnapshotSemantics,
} from './group-state-store-validation.js';

/** In-memory reference implementation with transactional rollback semantics. */
export class InMemoryGroupStateStore implements DurableGroupStateStore {
  private readonly groups = new Map<string, MutableState>();
  private readonly tails = new Map<string, Promise<void>>();

  constructor(
    private readonly maximumCommittedBytes = MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
  ) {
    if (
      !Number.isSafeInteger(maximumCommittedBytes) ||
      maximumCommittedBytes < COMMITTED_STATE_FIXED_OVERHEAD ||
      maximumCommittedBytes > MAX_GROUP_STATE_STORE_COMMITTED_BYTES
    ) {
      throw new Error('invalid group-state store committed-byte limit');
    }
  }

  async load(
    key: GroupStateStoreKey,
  ): Promise<GroupStateStoreSnapshot | undefined> {
    const stableKey = cloneGroupStateStoreKey(key);
    const encodedKey = encodeStoreKey(stableKey);
    await (this.tails.get(encodedKey) ?? Promise.resolve());
    const value = this.groups.get(encodedKey);
    return value === undefined ? undefined : snapshot(value);
  }

  transaction<T>(
    key: GroupStateStoreKey,
    operation: (transaction: GroupStateStoreTransaction) => T | Promise<T>,
  ): Promise<T> {
    const stableKey = cloneGroupStateStoreKey(key);
    const encodedKey = encodeStoreKey(stableKey);
    const previous = this.tails.get(encodedKey) ?? Promise.resolve();
    const run = previous.then(async () => {
      const current = this.groups.get(encodedKey) ?? emptyState();
      const working = cloneMutableState(current);
      const transaction = new MemoryTransaction(
        stableKey,
        working,
        this.maximumCommittedBytes,
      );
      try {
        const result = await operation(transaction);
        validateMemoryTransactionBeforeCommit(transaction);
        const revision = nextStoreRevision(current.revision);
        if (revision === -1) {
          throw new Error('group-state store revision limit reached');
        }
        working.revision = revision;
        this.groups.set(encodedKey, cloneMutableState(working));
        return result;
      } finally {
        closeMemoryTransaction(transaction);
      }
    });
    return trackQueuedOperation(this.tails, encodedKey, run);
  }
}

class MemoryTransaction implements GroupStateStoreTransaction {
  #active = true;
  #committedBytes: number;
  readonly #key: GroupStateStoreKey;
  readonly #working: MutableState;
  readonly #maximumCommittedBytes: number;
  readonly #baseRevision: number;
  readonly #baseEpoch: bigint | undefined;

  constructor(
    key: GroupStateStoreKey,
    working: MutableState,
    maximumCommittedBytes: number,
  ) {
    this.#key = key;
    this.#working = working;
    this.#maximumCommittedBytes = maximumCommittedBytes;
    this.#baseRevision = working.revision;
    this.#baseEpoch =
      working.encryptedState === undefined
        ? undefined
        : getEncryptedGroupStateValue(working.encryptedState).epoch;
    this.#committedBytes = committedStateBytes(working, maximumCommittedBytes);
  }

  static validateBeforeCommit(transaction: MemoryTransaction): void {
    transaction.#validateBeforeCommit();
  }

  static close(transaction: MemoryTransaction): void {
    transaction.#active = false;
  }

  get baseRevision(): number {
    this.#assertActive();
    return this.#baseRevision;
  }

  get encryptedState(): EncryptedGroupState | undefined {
    this.#assertActive();
    return this.#working.encryptedState === undefined
      ? undefined
      : cloneEncryptedState(this.#working.encryptedState);
  }

  get pendingKeyPackages(): ReadonlyArray<EncryptedKeyPackageState> {
    this.#assertActive();
    return Array.from(
      this.#working.pendingKeyPackages.values(),
      cloneEncryptedKeyPackageState,
    );
  }

  get pendingKeyPackageRequests(): ReadonlyArray<GroupStatePendingKeyPackageRequest> {
    this.#assertActive();
    return Array.from(
      this.#working.pendingKeyPackageRequests.values(),
      clonePendingKeyPackageRequest,
    );
  }

  get consumedKeyPackageRefs(): ReadonlyArray<Uint8Array> {
    this.#assertActive();
    return Array.from(
      this.#working.consumedKeyPackageRefs.values(),
      (reference) => cloneKeyPackageReference(reference),
    );
  }

  get outbox(): ReadonlyArray<GroupStateOutboxEntry> {
    this.#assertActive();
    return Array.from(this.#working.outbox.values(), cloneOutboxEntry);
  }

  get replay(): ReadonlyArray<GroupStateReplayEntry> {
    this.#assertActive();
    return Array.from(this.#working.replay.values(), cloneReplayEntry);
  }

  get forkEvidence(): GroupStateForkEvidence | undefined {
    this.#assertActive();
    return this.#working.forkEvidence === undefined
      ? undefined
      : cloneForkEvidence(this.#working.forkEvidence);
  }

  setEncryptedState(state: EncryptedGroupState): void {
    this.#assertActive();
    const stateSnapshot = validateAndCloneEncryptedGroupState(state, this.#key);
    const publicState = getEncryptedGroupStateValue(stateSnapshot);
    if (!sameProtocol(publicState.protocol, this.#key.protocol)) {
      throw new Error('encrypted state protocol does not match store key');
    }
    if (!equalBytes(publicState.groupId, this.#key.groupId)) {
      throw new Error('encrypted state groupId does not match store key');
    }
    const previousEpoch =
      this.#working.encryptedState === undefined
        ? undefined
        : getEncryptedGroupStateValue(this.#working.encryptedState).epoch;
    if (previousEpoch !== undefined && publicState.epoch < previousEpoch) {
      throw new Error('encrypted group-state rollback rejected');
    }
    this.#adjustCommittedBytes(
      encryptedStateCommittedBytes(stateSnapshot) -
        (this.#working.encryptedState === undefined
          ? 0
          : encryptedStateCommittedBytes(this.#working.encryptedState)),
    );
    this.#working.encryptedState = stateSnapshot;
  }

  getPendingKeyPackage(
    reference: Uint8Array,
  ): EncryptedKeyPackageState | undefined {
    this.#assertActive();
    const stableReference = cloneKeyPackageReference(reference);
    const state = this.#working.pendingKeyPackages.get(
      bytesToHex(stableReference),
    );
    return state === undefined
      ? undefined
      : cloneEncryptedKeyPackageState(state);
  }

  putPendingKeyPackage(state: EncryptedKeyPackageState): boolean {
    this.#assertActive();
    const stateSnapshot = validateAndCloneEncryptedKeyPackageState(
      state,
      this.#key,
    );
    const reference = getEncryptedKeyPackageValue(stateSnapshot).reference;
    const encodedReference = bytesToHex(reference);
    if (this.#working.consumedKeyPackageRefs.has(encodedReference)) {
      throw new Error('KeyPackage reference has already been consumed');
    }
    const existing = this.#working.pendingKeyPackages.get(encodedReference);
    if (existing !== undefined) {
      if (!sameEncryptedKeyPackageState(existing, stateSnapshot)) {
        throw new Error(
          'KeyPackage reference already exists with different encrypted content',
        );
      }
      return false;
    }
    if (
      this.#working.pendingKeyPackages.size >= MAX_PENDING_KEY_PACKAGE_ENTRIES
    ) {
      throw new Error('pending KeyPackage entry limit reached');
    }
    const projectedBytes =
      pendingKeyPackageBytes(this.#working.pendingKeyPackages.values()) +
      encryptedKeyPackageSerializedLength(stateSnapshot);
    if (projectedBytes > MAX_PENDING_KEY_PACKAGE_BYTES) {
      throw new Error('pending KeyPackage byte limit reached');
    }
    this.#adjustCommittedBytes(pendingEntryCommittedBytes(stateSnapshot));
    this.#working.pendingKeyPackages = insertPendingPackage(
      this.#working.pendingKeyPackages,
      this.#working.consumedKeyPackageRefs,
      encodedReference,
      stateSnapshot,
    );
    return true;
  }

  getPendingKeyPackageRequest(
    operationId: Uint8Array,
  ): GroupStatePendingKeyPackageRequest | undefined {
    this.#assertActive();
    const stableOperationId = cloneFixedId(
      operationId,
      'pending KeyPackage operationId',
    );
    const request = this.#working.pendingKeyPackageRequests.get(
      bytesToHex(stableOperationId),
    );
    return request === undefined
      ? undefined
      : clonePendingKeyPackageRequest(request);
  }

  bindPendingKeyPackageRequest(
    request: GroupStatePendingKeyPackageRequest,
  ): boolean {
    this.#assertActive();
    const stableRequest = validateAndClonePendingKeyPackageRequest(request);
    const encodedOperationId = bytesToHex(stableRequest.operationId);
    const encodedReference = bytesToHex(stableRequest.keyPackageReference);
    const existing =
      this.#working.pendingKeyPackageRequests.get(encodedOperationId);
    if (existing !== undefined) {
      if (!samePendingKeyPackageRequest(existing, stableRequest)) {
        throw new Error(
          'pending KeyPackage operationId has a different request binding',
        );
      }
      return false;
    }
    if (!this.#working.pendingKeyPackages.has(encodedReference)) {
      throw new Error(
        'pending KeyPackage request references missing encrypted state',
      );
    }
    for (const current of this.#working.pendingKeyPackageRequests.values()) {
      if (
        equalBytes(
          current.keyPackageReference,
          stableRequest.keyPackageReference,
        )
      ) {
        throw new Error(
          'pending KeyPackage reference belongs to another operationId',
        );
      }
    }
    if (
      this.#working.pendingKeyPackageRequests.size >=
      MAX_PENDING_KEY_PACKAGE_ENTRIES
    ) {
      throw new Error('pending KeyPackage request limit reached');
    }
    this.#adjustCommittedBytes(pendingRequestCommittedBytes(stableRequest));
    this.#working.pendingKeyPackageRequests.set(
      encodedOperationId,
      stableRequest,
    );
    return true;
  }

  hasConsumedKeyPackage(reference: Uint8Array): boolean {
    this.#assertActive();
    const stableReference = cloneKeyPackageReference(reference);
    return this.#working.consumedKeyPackageRefs.has(
      bytesToHex(stableReference),
    );
  }

  consumePendingKeyPackage(reference: Uint8Array): EncryptedKeyPackageState {
    this.#assertActive();
    const stableReference = cloneKeyPackageReference(reference);
    const encodedReference = bytesToHex(stableReference);
    if (this.#working.consumedKeyPackageRefs.has(encodedReference)) {
      throw new Error('KeyPackage reference has already been consumed');
    }
    const pending = this.#working.pendingKeyPackages.get(encodedReference);
    if (pending === undefined) {
      throw new Error('KeyPackage reference is not pending');
    }
    if (
      this.#working.consumedKeyPackageRefs.size >=
      MAX_CONSUMED_KEY_PACKAGE_MARKERS
    ) {
      throw new Error('consumed KeyPackage marker limit reached');
    }
    this.#adjustCommittedBytes(
      byteLengthOf(stableReference) +
        2 -
        pendingEntryCommittedBytes(pending),
    );
    for (const [operationId, request] of this.#working
      .pendingKeyPackageRequests) {
      if (equalBytes(request.keyPackageReference, stableReference)) {
        this.#adjustCommittedBytes(-pendingRequestCommittedBytes(request));
        this.#working.pendingKeyPackageRequests.delete(operationId);
      }
    }
    const pendingPackages = removePendingPackage(
      this.#working.pendingKeyPackages,
      encodedReference,
    );
    const consumedReferences = insertConsumptionMarker(
      this.#working.consumedKeyPackageRefs,
      encodedReference,
      stableReference,
    );
    this.#working.pendingKeyPackages = pendingPackages;
    this.#working.consumedKeyPackageRefs = consumedReferences;
    return cloneEncryptedKeyPackageState(pending);
  }

  enqueueOutbox(entry: GroupStateOutboxEntry): boolean {
    this.#assertActive();
    const stableEntry = validateAndCloneOutboxEntry(entry);
    const id = bytesToHex(stableEntry.id);
    const existing = this.#working.outbox.get(id);
    if (existing !== undefined) {
      if (!sameOutboxEntry(existing, stableEntry)) {
        throw new Error('outbox id already exists with different content');
      }
      return false;
    }
    if (this.#working.outbox.size >= MAX_GROUP_STATE_METADATA_ENTRIES) {
      throw new Error('outbox entry limit reached');
    }
    this.#adjustCommittedBytes(outboxEntryCommittedBytes(stableEntry));
    this.#working.outbox.set(id, stableEntry);
    return true;
  }

  removeOutbox(id: Uint8Array): boolean {
    this.#assertActive();
    const stableId = cloneFixedId(id, 'outbox id');
    const encodedId = bytesToHex(stableId);
    const existing = this.#working.outbox.get(encodedId);
    if (existing === undefined) return false;
    this.#adjustCommittedBytes(-outboxEntryCommittedBytes(existing));
    this.#working.outbox.delete(encodedId);
    return true;
  }

  hasReplayRecord(recordId: Uint8Array): boolean {
    this.#assertActive();
    const stableRecordId = cloneFixedId(recordId, 'replay recordId');
    return this.#working.replay.has(bytesToHex(stableRecordId));
  }

  markReplay(entry: GroupStateReplayEntry): boolean {
    this.#assertActive();
    const stableEntry = validateAndCloneReplayEntry(entry);
    const recordId = bytesToHex(stableEntry.recordId);
    const existing = this.#working.replay.get(recordId);
    if (existing !== undefined) {
      if (!sameReplayEntry(existing, stableEntry)) {
        throw new Error('replay recordId has different metadata');
      }
      return false;
    }
    if (this.#working.replay.size >= MAX_GROUP_STATE_METADATA_ENTRIES) {
      throw new Error('replay entry limit reached');
    }
    let operationId: string | undefined;
    if (stableEntry.operationId !== undefined) {
      operationId = bytesToHex(stableEntry.operationId);
      const priorRecord = this.#working.operationToRecord.get(operationId);
      if (priorRecord !== undefined && priorRecord !== recordId) {
        throw new Error('operationId belongs to a different replay recordId');
      }
    }
    this.#adjustCommittedBytes(replayEntryCommittedBytes(stableEntry));
    if (operationId !== undefined) {
      this.#working.operationToRecord = bindOperationToRecord(
        this.#working.operationToRecord,
        operationId,
        recordId,
      );
    }
    this.#working.replay.set(recordId, stableEntry);
    return true;
  }

  removeReplay(recordId: Uint8Array): boolean {
    this.#assertActive();
    const stableRecordId = cloneFixedId(recordId, 'replay recordId');
    const recordHex = bytesToHex(stableRecordId);
    const existing = this.#working.replay.get(recordHex);
    if (existing === undefined) return false;
    this.#adjustCommittedBytes(-replayEntryCommittedBytes(existing));
    this.#working.replay.delete(recordHex);
    if (existing.operationId !== undefined) {
      const operationHex = bytesToHex(existing.operationId);
      if (this.#working.operationToRecord.get(operationHex) === recordHex) {
        this.#working.operationToRecord.delete(operationHex);
      }
    }
    return true;
  }

  markFork(evidence: GroupStateForkEvidence): boolean {
    this.#assertActive();
    const normalized = normalizeForkEvidence(evidence);
    if (this.#working.forkEvidence !== undefined) {
      if (!sameForkEvidence(this.#working.forkEvidence, normalized)) {
        throw new Error('group already has different fork evidence');
      }
      return false;
    }
    this.#adjustCommittedBytes(forkEvidenceCommittedBytes(normalized));
    this.#working.forkEvidence = normalized;
    return true;
  }

  #validateBeforeCommit(): void {
    this.#assertActive();
    const finalEpoch =
      this.#working.encryptedState === undefined
        ? undefined
        : getEncryptedGroupStateValue(this.#working.encryptedState).epoch;
    const baseline = classifyStoreCommitBaseline(
      this.#baseRevision,
      this.#working.revision,
      this.#baseEpoch !== undefined,
      finalEpoch !== undefined,
      this.#baseEpoch ?? 0n,
      finalEpoch ?? 0n,
    );
    if (baseline === 'revision')
      throw new Error('group-state transaction baseline revision changed');
    if (baseline === 'rollback') {
      throw new Error('encrypted group-state rollback rejected at commit');
    }
    const recomputedCommittedBytes = committedStateBytes(
      this.#working,
      this.#maximumCommittedBytes,
    );
    if (recomputedCommittedBytes !== this.#committedBytes) {
      throw new Error('group-state store committed-byte accounting mismatch');
    }
    if (
      this.#working.consumedKeyPackageRefs.size >
      MAX_CONSUMED_KEY_PACKAGE_MARKERS
    ) {
      throw new Error('consumed KeyPackage marker limit exceeded');
    }
    if (
      this.#working.outbox.size > MAX_GROUP_STATE_METADATA_ENTRIES ||
      this.#working.replay.size > MAX_GROUP_STATE_METADATA_ENTRIES
    ) {
      throw new Error('group-state metadata entry limit exceeded');
    }
    if (
      this.#working.pendingKeyPackages.size > MAX_PENDING_KEY_PACKAGE_ENTRIES ||
      this.#working.pendingKeyPackageRequests.size >
        MAX_PENDING_KEY_PACKAGE_ENTRIES ||
      pendingKeyPackageBytes(this.#working.pendingKeyPackages.values()) >
        MAX_PENDING_KEY_PACKAGE_BYTES
    ) {
      throw new Error('pending KeyPackage retention limit exceeded');
    }
    for (const [encodedReference, state] of this.#working.pendingKeyPackages) {
      const validated = validateAndCloneEncryptedKeyPackageState(
        state,
        this.#key,
      );
      if (
        bytesToHex(getEncryptedKeyPackageValue(validated).reference) !==
        encodedReference
      ) {
        throw new Error('pending KeyPackage map key does not match reference');
      }
    }
    for (const [encodedOperationId, request] of this.#working
      .pendingKeyPackageRequests) {
      const validated = validateAndClonePendingKeyPackageRequest(request);
      if (bytesToHex(validated.operationId) !== encodedOperationId) {
        throw new Error(
          'pending KeyPackage request map key does not match operationId',
        );
      }
    }
    for (const [encodedReference, reference] of this.#working
      .consumedKeyPackageRefs) {
      cloneKeyPackageReference(reference);
      if (bytesToHex(reference) !== encodedReference) {
        throw new Error('consumed KeyPackage map key does not match reference');
      }
    }
    validateGroupStateStoreSnapshotSemantics(
      snapshot(this.#working),
      this.#key,
    );
  }

  #assertActive(): void {
    if (!this.#active) {
      throw new Error('group-state transaction is no longer active');
    }
  }

  #adjustCommittedBytes(delta: number): void {
    const next = adjustStoreBytes(
      this.#committedBytes,
      delta,
      COMMITTED_STATE_FIXED_OVERHEAD,
      this.#maximumCommittedBytes,
    );
    if (!Number.isSafeInteger(next) || next === -1) {
      throw new Error('group-state store committed-byte limit reached');
    }
    this.#committedBytes = next;
  }
}

const validateMemoryTransactionBeforeCommit =
  MemoryTransaction.validateBeforeCommit;
const closeMemoryTransaction = MemoryTransaction.close;
