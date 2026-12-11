import { adjustStoreBytes } from './policy/store-budget.js';
import {
  EncryptedGroupState,
  EncryptedKeyPackageState,
  GroupKeyPackage,
  GroupSecurityPublicState,
  isEncryptedGroupState,
  isEncryptedKeyPackageState,
} from './group-security-provider.js';
import {
  byteLengthOf,
  compareBytes,
  copyUnsharedUint8Array,
  equalBytes,
  optionalEqualBytes,
} from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';
import { requireU64 } from './internal/big-endian.js';
import {
  optionalOwnDataProperty,
  ownDataProperty,
  requireIntrinsicGetter,
} from './internal/data-property.js';
import { snapshotPlainDataObject } from './internal/plain-data.js';
import {
  isCanonicalIdentifier,
  sameProtocol,
  snapshotCanonicalProtocol,
} from './internal/protocol-identifier.js';
import {
  COMMITTED_STATE_FIXED_OVERHEAD,
  GROUP_STATE_STORE_ID_LENGTH,
  MAX_CONSUMED_KEY_PACKAGE_MARKERS,
  MAX_CONTROL_RECORD_BYTES,
  MAX_GROUP_STATE_METADATA_ENTRIES,
  MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
  MAX_KEY_PACKAGE_REFERENCE_BYTES,
  MAX_OUTBOX_PAYLOAD_BYTES,
  MAX_PENDING_KEY_PACKAGE_BYTES,
  MAX_PENDING_KEY_PACKAGE_ENTRIES,
  type GroupStateForkEvidence,
  type GroupStateOutboxEntry,
  type GroupStatePendingKeyPackageRequest,
  type GroupStateReplayEntry,
  type GroupStateStoreKey,
  type GroupStateStoreSnapshot,
  type MutableState,
} from './group-state-store-types.js';

// Lengths belong only to internally decoded envelopes with immutable private fields.
const clonedEnvelopeLengths = new WeakMap<object, number>();
const serializeEncryptedGroupState = EncryptedGroupState.prototype.serialize;
const deserializeEncryptedGroupState = EncryptedGroupState.deserialize;
const encryptedGroupStateValue = requireIntrinsicGetter(
  EncryptedGroupState.prototype,
  'state',
  'EncryptedGroupState.state',
);
const serializeEncryptedKeyPackageState =
  EncryptedKeyPackageState.prototype.serialize;
const deserializeEncryptedKeyPackageState =
  EncryptedKeyPackageState.deserialize;
const encryptedKeyPackageValue = requireIntrinsicGetter(
  EncryptedKeyPackageState.prototype,
  'keyPackage',
  'EncryptedKeyPackageState.keyPackage',
);

for (const [name, method] of [
  ['EncryptedGroupState.serialize', serializeEncryptedGroupState],
  ['EncryptedGroupState.deserialize', deserializeEncryptedGroupState],
  ['EncryptedKeyPackageState.serialize', serializeEncryptedKeyPackageState],
  ['EncryptedKeyPackageState.deserialize', deserializeEncryptedKeyPackageState],
] as const) {
  if (typeof method !== 'function') {
    throw new Error(`group-state-store requires callable ${name}`);
  }
}

export function emptyState(): MutableState {
  return {
    revision: 0,
    pendingKeyPackages: new Map(),
    pendingKeyPackageRequests: new Map(),
    consumedKeyPackageRefs: new Map(),
    outbox: new Map(),
    replay: new Map(),
    operationToRecord: new Map(),
  };
}

export function cloneMutableState(state: MutableState): MutableState {
  return {
    revision: state.revision,
    encryptedState:
      state.encryptedState === undefined
        ? undefined
        : cloneEncryptedState(state.encryptedState),
    pendingKeyPackages: new Map(
      Array.from(state.pendingKeyPackages, ([reference, keyPackageState]) => [
        reference,
        cloneEncryptedKeyPackageState(keyPackageState),
      ]),
    ),
    pendingKeyPackageRequests: new Map(
      Array.from(state.pendingKeyPackageRequests, ([operationId, request]) => [
        operationId,
        clonePendingKeyPackageRequest(request),
      ]),
    ),
    consumedKeyPackageRefs: new Map(
      Array.from(state.consumedKeyPackageRefs, ([encoded, reference]) => [
        encoded,
        copyUnsharedUint8Array(
          reference,
          1,
          MAX_KEY_PACKAGE_REFERENCE_BYTES,
          'consumed KeyPackage reference',
        ),
      ]),
    ),
    outbox: new Map(
      Array.from(state.outbox, ([id, entry]) => [id, cloneOutboxEntry(entry)]),
    ),
    replay: new Map(
      Array.from(state.replay, ([id, entry]) => [id, cloneReplayEntry(entry)]),
    ),
    operationToRecord: new Map(state.operationToRecord),
    forkEvidence:
      state.forkEvidence === undefined
        ? undefined
        : cloneForkEvidence(state.forkEvidence),
  };
}

export function snapshot(state: MutableState): GroupStateStoreSnapshot {
  return {
    revision: state.revision,
    encryptedState:
      state.encryptedState === undefined
        ? undefined
        : cloneEncryptedState(state.encryptedState),
    pendingKeyPackages: Array.from(
      state.pendingKeyPackages.values(),
      cloneEncryptedKeyPackageState,
    ),
    pendingKeyPackageRequests: Array.from(
      state.pendingKeyPackageRequests.values(),
      clonePendingKeyPackageRequest,
    ),
    consumedKeyPackageRefs: Array.from(
      state.consumedKeyPackageRefs.values(),
      (reference) =>
        copyUnsharedUint8Array(
          reference,
          1,
          MAX_KEY_PACKAGE_REFERENCE_BYTES,
          'consumed KeyPackage reference',
        ),
    ),
    outbox: Array.from(state.outbox.values(), cloneOutboxEntry),
    replay: Array.from(state.replay.values(), cloneReplayEntry),
    forkEvidence:
      state.forkEvidence === undefined
        ? undefined
        : cloneForkEvidence(state.forkEvidence),
  };
}

/** @internal Shared semantic validation for stores and snapshot commitments. */
export function validateGroupStateStoreSnapshotSemantics(
  snapshotValue: GroupStateStoreSnapshot,
  keyValue: GroupStateStoreKey,
): void {
  const key = cloneGroupStateStoreKey(keyValue);
  const encryptedState =
    snapshotValue.encryptedState === undefined
      ? undefined
      : validateAndCloneEncryptedGroupState(snapshotValue.encryptedState, key);
  const epoch =
    encryptedState === undefined
      ? undefined
      : getEncryptedGroupStateValue(encryptedState).epoch;

  if (
    snapshotValue.pendingKeyPackages.length > MAX_PENDING_KEY_PACKAGE_ENTRIES ||
    snapshotValue.pendingKeyPackageRequests.length >
      MAX_PENDING_KEY_PACKAGE_ENTRIES ||
    snapshotValue.consumedKeyPackageRefs.length >
      MAX_CONSUMED_KEY_PACKAGE_MARKERS ||
    snapshotValue.outbox.length > MAX_GROUP_STATE_METADATA_ENTRIES ||
    snapshotValue.replay.length > MAX_GROUP_STATE_METADATA_ENTRIES
  ) {
    throw new Error('group-state snapshot entry limit exceeded');
  }

  const pendingReferences = new Set<string>();
  for (const pending of snapshotValue.pendingKeyPackages) {
    const validated = validateAndCloneEncryptedKeyPackageState(pending, key);
    const encodedReference = bytesToHex(
      getEncryptedKeyPackageValue(validated).reference,
    );
    if (pendingReferences.has(encodedReference)) {
      throw new Error('pending KeyPackage reference is duplicated');
    }
    pendingReferences.add(encodedReference);
  }

  const pendingOperationIds = new Set<string>();
  const requestedReferences = new Set<string>();
  for (const requestValue of snapshotValue.pendingKeyPackageRequests) {
    const request = validateAndClonePendingKeyPackageRequest(requestValue);
    const encodedOperationId = bytesToHex(request.operationId);
    if (pendingOperationIds.has(encodedOperationId)) {
      throw new Error('pending KeyPackage request operationId is duplicated');
    }
    pendingOperationIds.add(encodedOperationId);
    const encodedReference = bytesToHex(request.keyPackageReference);
    if (!pendingReferences.has(encodedReference)) {
      throw new Error('pending KeyPackage request references missing state');
    }
    if (requestedReferences.has(encodedReference)) {
      throw new Error(
        'pending KeyPackage reference has multiple operation bindings',
      );
    }
    requestedReferences.add(encodedReference);
  }
  if (
    requestedReferences.size !== pendingReferences.size ||
    [...pendingReferences].some(
      (encodedReference) => !requestedReferences.has(encodedReference),
    )
  ) {
    throw new Error(
      'every pending KeyPackage must have exactly one request binding ' +
        `(pending=${pendingReferences.size}, bound=${requestedReferences.size})`,
    );
  }

  const consumedReferences = new Set<string>();
  for (const referenceValue of snapshotValue.consumedKeyPackageRefs) {
    const encodedReference = bytesToHex(cloneKeyPackageReference(referenceValue));
    if (consumedReferences.has(encodedReference)) {
      throw new Error('consumed KeyPackage reference is duplicated');
    }
    if (pendingReferences.has(encodedReference)) {
      throw new Error('KeyPackage cannot be both pending and consumed');
    }
    consumedReferences.add(encodedReference);
  }

  const outboxIds = new Set<string>();
  for (const entryValue of snapshotValue.outbox) {
    const entry = validateAndCloneOutboxEntry(entryValue);
    const encodedId = bytesToHex(entry.id);
    if (outboxIds.has(encodedId)) {
      throw new Error('outbox id is duplicated');
    }
    outboxIds.add(encodedId);
    if (epoch !== undefined && entry.epoch > epoch) {
      throw new Error('outbox epoch is newer than encrypted state');
    }
  }

  const replayIds = new Set<string>();
  const replayOperationIds = new Set<string>();
  for (const entryValue of snapshotValue.replay) {
    const entry = validateAndCloneReplayEntry(entryValue);
    const encodedId = bytesToHex(entry.recordId);
    if (replayIds.has(encodedId)) {
      throw new Error('replay recordId is duplicated');
    }
    replayIds.add(encodedId);
    if (entry.operationId !== undefined) {
      const encodedOperationId = bytesToHex(entry.operationId);
      if (replayOperationIds.has(encodedOperationId)) {
        throw new Error('replay operationId is duplicated');
      }
      replayOperationIds.add(encodedOperationId);
    }
    if (epoch !== undefined && entry.epoch > epoch) {
      throw new Error('replay epoch is newer than encrypted state');
    }
  }

  const forkEvidence =
    snapshotValue.forkEvidence === undefined
      ? undefined
      : validateAndCloneForkEvidence(snapshotValue.forkEvidence);
  if (epoch === undefined) {
    if (
      consumedReferences.size > 0 ||
      outboxIds.size > 0 ||
      replayIds.size > 0 ||
      forkEvidence !== undefined
    ) {
      throw new Error(
        'consumed/replay metadata cannot commit without encrypted group state',
      );
    }
  } else if (forkEvidence !== undefined && forkEvidence.epoch > epoch) {
    throw new Error('fork evidence is newer than encrypted state');
  }
}

export function cloneEncryptedState(
  state: EncryptedGroupState,
): EncryptedGroupState {
  const bytes = serializedEncryptedGroupState(state);
  const snapshotValue = deserializeEncryptedGroupState.call(
    EncryptedGroupState,
    bytes,
  );
  clonedEnvelopeLengths.set(snapshotValue, byteLengthOf(bytes));
  return snapshotValue;
}

export function cloneEncryptedKeyPackageState(
  state: EncryptedKeyPackageState,
): EncryptedKeyPackageState {
  const bytes = serializedEncryptedKeyPackageState(state);
  const snapshotValue = deserializeEncryptedKeyPackageState.call(
    EncryptedKeyPackageState,
    bytes,
  );
  clonedEnvelopeLengths.set(snapshotValue, byteLengthOf(bytes));
  return snapshotValue;
}

export function validateAndCloneEncryptedGroupState(
  state: EncryptedGroupState,
  key: GroupStateStoreKey,
): EncryptedGroupState {
  if (!isEncryptedGroupState(state)) {
    throw new Error(
      'group-state store accepts only EncryptedGroupState; plaintext private state is forbidden',
    );
  }
  const snapshotValue = cloneEncryptedState(state);
  const publicState = getEncryptedGroupStateValue(snapshotValue);
  if (!sameProtocol(publicState.protocol, key.protocol)) {
    throw new Error('encrypted state protocol does not match store key');
  }
  if (!equalBytes(publicState.groupId, key.groupId)) {
    throw new Error('encrypted state groupId does not match store key');
  }
  return snapshotValue;
}

export function validateAndCloneEncryptedKeyPackageState(
  state: EncryptedKeyPackageState,
  key: GroupStateStoreKey,
): EncryptedKeyPackageState {
  if (!isEncryptedKeyPackageState(state)) {
    throw new Error(
      'group-state store accepts only EncryptedKeyPackageState; plaintext private KeyPackage state is forbidden',
    );
  }
  const snapshotValue = cloneEncryptedKeyPackageState(state);
  const keyPackage = getEncryptedKeyPackageValue(snapshotValue);
  if (!sameProtocol(keyPackage.protocol, key.protocol)) {
    throw new Error('encrypted KeyPackage protocol does not match store key');
  }
  cloneKeyPackageReference(keyPackage.reference);
  if (!equalBytes(keyPackage.groupId, key.groupId)) {
    throw new Error('encrypted KeyPackage groupId does not match store key');
  }
  return snapshotValue;
}

export function sameEncryptedKeyPackageState(
  first: EncryptedKeyPackageState,
  second: EncryptedKeyPackageState,
): boolean {
  return equalBytes(
    serializedEncryptedKeyPackageState(first),
    serializedEncryptedKeyPackageState(second),
  );
}

export function pendingKeyPackageBytes(
  states: Iterable<EncryptedKeyPackageState>,
): number {
  let total = 0;
  for (const state of states) {
    total += encryptedKeyPackageSerializedLength(state);
    if (total > MAX_PENDING_KEY_PACKAGE_BYTES) return total;
  }
  return total;
}

function serializedEncryptedGroupState(state: EncryptedGroupState): Uint8Array {
  if (!isEncryptedGroupState(state)) {
    throw new Error(
      'group-state store accepts only EncryptedGroupState; plaintext private state is forbidden',
    );
  }
  return copyUnsharedUint8Array(
    serializeEncryptedGroupState.call(state),
    1,
    MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
    'serialized encrypted group state',
  );
}

function serializedEncryptedKeyPackageState(
  state: EncryptedKeyPackageState,
): Uint8Array {
  if (!isEncryptedKeyPackageState(state)) {
    throw new Error(
      'group-state store accepts only EncryptedKeyPackageState; plaintext private KeyPackage state is forbidden',
    );
  }
  return copyUnsharedUint8Array(
    serializeEncryptedKeyPackageState.call(state),
    1,
    MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
    'serialized encrypted KeyPackage state',
  );
}

export function getEncryptedGroupStateValue(
  state: EncryptedGroupState,
): GroupSecurityPublicState {
  return encryptedGroupStateValue.call(state) as GroupSecurityPublicState;
}

export function getEncryptedKeyPackageValue(
  state: EncryptedKeyPackageState,
): GroupKeyPackage {
  return encryptedKeyPackageValue.call(state) as GroupKeyPackage;
}

/** @internal Strictly detach one canonical store key. */
export function cloneGroupStateStoreKey(
  key: GroupStateStoreKey,
): GroupStateStoreKey {
  const record = snapshotPlainDataObject(
    key,
    ['protocol', 'groupId'],
    'store key',
    ['protocol', 'groupId'],
  );
  const protocol = snapshotCanonicalProtocol(
    ownDataProperty(record, 'protocol'),
    'protocol',
  );
  const groupId = copyUnsharedUint8Array(
    ownDataProperty(record, 'groupId'),
    1,
    1024,
    'groupId',
  );
  return {
    protocol,
    groupId,
  };
}

export function cloneOutboxEntry(
  entry: GroupStateOutboxEntry,
): GroupStateOutboxEntry {
  return validateAndCloneOutboxEntry(entry);
}

export function cloneReplayEntry(
  entry: GroupStateReplayEntry,
): GroupStateReplayEntry {
  return validateAndCloneReplayEntry(entry);
}

export function clonePendingKeyPackageRequest(
  request: GroupStatePendingKeyPackageRequest,
): GroupStatePendingKeyPackageRequest {
  return validateAndClonePendingKeyPackageRequest(request);
}

export function cloneForkEvidence(
  evidence: GroupStateForkEvidence,
): GroupStateForkEvidence {
  return validateAndCloneForkEvidence(evidence);
}

export function validateAndCloneOutboxEntry(
  value: GroupStateOutboxEntry,
): GroupStateOutboxEntry {
  const entry = snapshotPlainDataObject(
    value,
    ['id', 'kind', 'epoch', 'payload', 'createdAt'],
    'outbox entry',
    ['id', 'kind', 'epoch', 'payload', 'createdAt'],
  );
  const kind = ownDataProperty(entry, 'kind');
  const epoch = ownDataProperty(entry, 'epoch');
  const createdAt = ownDataProperty(entry, 'createdAt');
  if (!isCanonicalIdentifier(kind)) {
    throw new Error('invalid outbox kind');
  }
  requireU64(epoch, 'outbox epoch');
  if (!Number.isSafeInteger(createdAt) || (createdAt as number) < 0) {
    throw new Error('outbox createdAt must be a non-negative safe integer');
  }
  return {
    id: cloneFixedId(ownDataProperty(entry, 'id'), 'outbox id'),
    kind,
    epoch: epoch as bigint,
    payload: copyUnsharedUint8Array(
      ownDataProperty(entry, 'payload'),
      1,
      MAX_OUTBOX_PAYLOAD_BYTES,
      'outbox payload',
    ),
    createdAt: createdAt as number,
  };
}

export function validateAndCloneReplayEntry(
  value: GroupStateReplayEntry,
): GroupStateReplayEntry {
  const entry = snapshotPlainDataObject(
    value,
    ['recordId', 'operationId', 'epoch', 'controlRecord'],
    'replay entry',
    ['recordId', 'epoch', 'controlRecord'],
  );
  const operationId = optionalOwnDataProperty(entry, 'operationId');
  const epoch = ownDataProperty(entry, 'epoch');
  requireU64(epoch, 'replay epoch');
  return {
    recordId: cloneFixedId(ownDataProperty(entry, 'recordId'), 'replay recordId'),
    operationId:
      operationId === undefined
        ? undefined
        : cloneFixedId(operationId, 'replay operationId'),
    epoch: epoch as bigint,
    controlRecord: copyUnsharedUint8Array(
      ownDataProperty(entry, 'controlRecord'),
      1,
      MAX_CONTROL_RECORD_BYTES,
      'replay controlRecord',
    ),
  };
}

export function validateAndClonePendingKeyPackageRequest(
  value: GroupStatePendingKeyPackageRequest,
): GroupStatePendingKeyPackageRequest {
  const request = snapshotPlainDataObject(
    value,
    ['operationId', 'requestCommitment', 'keyPackageReference'],
    'pending KeyPackage request',
    ['operationId', 'requestCommitment', 'keyPackageReference'],
  );
  return {
    operationId: cloneFixedId(
      ownDataProperty(request, 'operationId'),
      'pending KeyPackage operationId',
    ),
    requestCommitment: cloneFixedId(
      ownDataProperty(request, 'requestCommitment'),
      'pending KeyPackage request commitment',
    ),
    keyPackageReference: cloneKeyPackageReference(
      ownDataProperty(request, 'keyPackageReference') as Uint8Array,
    ),
  };
}

export function samePendingKeyPackageRequest(
  first: GroupStatePendingKeyPackageRequest,
  second: GroupStatePendingKeyPackageRequest,
): boolean {
  return (
    equalBytes(first.operationId, second.operationId) &&
    equalBytes(first.requestCommitment, second.requestCommitment) &&
    equalBytes(first.keyPackageReference, second.keyPackageReference)
  );
}

export function validateAndCloneForkEvidence(
  value: GroupStateForkEvidence,
): GroupStateForkEvidence {
  const evidence = snapshotPlainDataObject(
    value,
    [
      'epoch',
      'parentRecordId',
      'firstRecordId',
      'firstControlRecord',
      'secondRecordId',
      'secondControlRecord',
    ],
    'fork evidence',
    [
      'epoch',
      'parentRecordId',
      'firstRecordId',
      'firstControlRecord',
      'secondRecordId',
      'secondControlRecord',
    ],
  );
  const epoch = ownDataProperty(evidence, 'epoch');
  requireU64(epoch, 'fork epoch');
  const cloned: GroupStateForkEvidence = {
    epoch: epoch as bigint,
    parentRecordId: cloneFixedId(
      ownDataProperty(evidence, 'parentRecordId'),
      'fork parentRecordId',
    ),
    firstRecordId: cloneFixedId(
      ownDataProperty(evidence, 'firstRecordId'),
      'fork firstRecordId',
    ),
    firstControlRecord: copyUnsharedUint8Array(
      ownDataProperty(evidence, 'firstControlRecord'),
      1,
      MAX_CONTROL_RECORD_BYTES,
      'fork firstControlRecord',
    ),
    secondRecordId: cloneFixedId(
      ownDataProperty(evidence, 'secondRecordId'),
      'fork secondRecordId',
    ),
    secondControlRecord: copyUnsharedUint8Array(
      ownDataProperty(evidence, 'secondControlRecord'),
      1,
      MAX_CONTROL_RECORD_BYTES,
      'fork secondControlRecord',
    ),
  };
  if (equalBytes(cloned.firstRecordId, cloned.secondRecordId)) {
    throw new Error('fork record IDs must differ');
  }
  return cloned;
}

export function normalizeForkEvidence(
  evidence: GroupStateForkEvidence,
): GroupStateForkEvidence {
  const cloned = validateAndCloneForkEvidence(evidence);
  const firstComesFirst =
    compareBytes(cloned.firstRecordId, cloned.secondRecordId) < 0;
  return firstComesFirst
    ? cloned
    : {
        epoch: cloned.epoch,
        parentRecordId: cloned.parentRecordId,
        firstRecordId: cloned.secondRecordId,
        firstControlRecord: cloned.secondControlRecord,
        secondRecordId: cloned.firstRecordId,
        secondControlRecord: cloned.firstControlRecord,
      };
}

export function sameForkEvidence(
  first: GroupStateForkEvidence,
  second: GroupStateForkEvidence,
): boolean {
  const a = normalizeForkEvidence(first);
  const b = normalizeForkEvidence(second);
  return (
    a.epoch === b.epoch &&
    equalBytes(a.parentRecordId, b.parentRecordId) &&
    equalBytes(a.firstRecordId, b.firstRecordId) &&
    equalBytes(a.firstControlRecord, b.firstControlRecord) &&
    equalBytes(a.secondRecordId, b.secondRecordId) &&
    equalBytes(a.secondControlRecord, b.secondControlRecord)
  );
}

export function committedStateBytes(
  state: MutableState,
  maximum: number,
): number {
  let total = COMMITTED_STATE_FIXED_OVERHEAD;
  if (state.encryptedState !== undefined) {
    total = addCommittedBytes(
      total,
      encryptedStateCommittedBytes(state.encryptedState),
      maximum,
    );
  }
  for (const pending of state.pendingKeyPackages.values()) {
    total = addCommittedBytes(
      total,
      pendingEntryCommittedBytes(pending),
      maximum,
    );
  }
  for (const request of state.pendingKeyPackageRequests.values()) {
    total = addCommittedBytes(
      total,
      pendingRequestCommittedBytes(request),
      maximum,
    );
  }
  for (const reference of state.consumedKeyPackageRefs.values()) {
    total = addCommittedBytes(
      total,
      byteLengthOf(reference) + 2,
      maximum,
    );
  }
  for (const entry of state.outbox.values()) {
    total = addCommittedBytes(total, outboxEntryCommittedBytes(entry), maximum);
  }
  for (const entry of state.replay.values()) {
    total = addCommittedBytes(total, replayEntryCommittedBytes(entry), maximum);
  }
  if (state.forkEvidence !== undefined) {
    total = addCommittedBytes(
      total,
      forkEvidenceCommittedBytes(state.forkEvidence),
      maximum,
    );
  }
  return total;
}

function addCommittedBytes(
  total: number,
  addition: number,
  maximum: number,
): number {
  const next = adjustStoreBytes(total, addition, 0, maximum);
  if (!Number.isSafeInteger(next) || next === -1) {
    throw new Error('group-state store committed-byte limit reached');
  }
  return next;
}

export function encryptedStateCommittedBytes(
  state: EncryptedGroupState,
): number {
  return (
    (clonedEnvelopeLengths.get(state) ??
      byteLengthOf(serializedEncryptedGroupState(state))) + 4
  );
}

export function encryptedKeyPackageSerializedLength(
  state: EncryptedKeyPackageState,
): number {
  return (
    clonedEnvelopeLengths.get(state) ??
    byteLengthOf(serializedEncryptedKeyPackageState(state))
  );
}

export function pendingEntryCommittedBytes(
  state: EncryptedKeyPackageState,
): number {
  const reference = getEncryptedKeyPackageValue(state).reference;
  return (
    encryptedKeyPackageSerializedLength(state) +
    byteLengthOf(reference) +
    6
  );
}

export function pendingRequestCommittedBytes(
  request: GroupStatePendingKeyPackageRequest,
): number {
  return (
    2 * GROUP_STATE_STORE_ID_LENGTH +
    2 +
    byteLengthOf(request.keyPackageReference)
  );
}

export function outboxEntryCommittedBytes(
  entry: GroupStateOutboxEntry,
): number {
  return (
    GROUP_STATE_STORE_ID_LENGTH +
    2 +
    entry.kind.length +
    8 +
    8 +
    4 +
    byteLengthOf(entry.payload)
  );
}

export function replayEntryCommittedBytes(
  entry: GroupStateReplayEntry,
): number {
  return (
    GROUP_STATE_STORE_ID_LENGTH +
    1 +
    (entry.operationId === undefined
      ? 0
      : 4 + byteLengthOf(entry.operationId)) +
    8 +
    4 +
    byteLengthOf(entry.controlRecord)
  );
}

export function forkEvidenceCommittedBytes(
  evidence: GroupStateForkEvidence,
): number {
  return (
    1 +
    4 +
    8 +
    3 * GROUP_STATE_STORE_ID_LENGTH +
    4 +
    byteLengthOf(evidence.firstControlRecord) +
    4 +
    byteLengthOf(evidence.secondControlRecord)
  );
}

export function cloneFixedId(value: unknown, field: string): Uint8Array {
  return copyUnsharedUint8Array(
    value,
    GROUP_STATE_STORE_ID_LENGTH,
    GROUP_STATE_STORE_ID_LENGTH,
    field,
  );
}

export function cloneKeyPackageReference(reference: unknown): Uint8Array {
  return copyUnsharedUint8Array(
    reference,
    1,
    MAX_KEY_PACKAGE_REFERENCE_BYTES,
    'KeyPackage reference',
  );
}

export function sameOutboxEntry(
  a: GroupStateOutboxEntry,
  b: GroupStateOutboxEntry,
): boolean {
  return (
    a.kind === b.kind &&
    a.epoch === b.epoch &&
    a.createdAt === b.createdAt &&
    equalBytes(a.id, b.id) &&
    equalBytes(a.payload, b.payload)
  );
}

export function sameReplayEntry(
  a: GroupStateReplayEntry,
  b: GroupStateReplayEntry,
): boolean {
  return (
    a.epoch === b.epoch &&
    equalBytes(a.recordId, b.recordId) &&
    optionalEqualBytes(a.operationId, b.operationId) &&
    equalBytes(a.controlRecord, b.controlRecord)
  );
}

export function encodeStoreKey(key: GroupStateStoreKey): string {
  return `${key.protocol.id}:${key.protocol.version}:${bytesToHex(key.groupId)}`;
}
