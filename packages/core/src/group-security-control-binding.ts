import {
  AppliedGroupMembershipDelta,
  GroupSecurityCommit,
  GroupSecurityPublicState,
  GroupWelcome,
  appliedGroupMembershipDeltaHash,
} from './group-security-provider.js';
import {
  GroupStateForkEvidence,
  GroupStateOutboxEntry,
  GroupStateReplayEntry,
  GroupStateStoreKey,
  GroupStateStoreSnapshot,
  GroupStateStoreTransaction,
} from './group-state-store.js';
import {
  GroupSecurityRollbackAnchorValue,
  GroupSecurityRollbackForkPoison,
  cloneGroupSecurityRollbackAnchor,
} from './group-security-rollback-anchor.js';
import { groupSecurityStoreSnapshotCommitment } from './group-security-store-commitment.js';
import {
  MembershipControlRecord,
  serializeMembershipControlRecord,
} from './membership-control-record.js';
import { shouldPruneReplay } from './policy/replay-window.js';
import { bytesToHex } from './internal/hex.js';
import { concatBytes, equalBytes } from './internal/bytes.js';
import {
  encodeU16,
  encodeU64,
  lengthPrefixed16,
  lengthPrefixed32,
} from './internal/big-endian.js';
import { sameProtocol } from './internal/protocol-identifier.js';
import {
  COMMIT_DOMAIN,
  CONTROL_BINDING_DOMAIN,
  CreatePendingKeyPackageInput,
  FIXED_ID_LENGTH,
  FORK_POISON_DOMAIN,
  GENESIS_DOMAIN,
  GENESIS_FORK_PARENT_ID,
  GroupSecurityStateCommitment,
  KEY_PACKAGE_REQUEST_DOMAIN,
  MAX_GROUP_ID_BYTES,
  MAX_PROTOCOL_PAYLOAD_BYTES,
  WELCOME_SET_DOMAIN,
  fail,
} from './group-security-coordinator-types.js';
import {
  cloneCommit,
  validateFixedId,
  validatePublicState,
  validateWelcomes,
} from './group-security-snapshots.js';

export function canonicalGroupSecurityCommit(
  commit: GroupSecurityCommit,
): Uint8Array {
  const snapshot = cloneCommit(commit);
  return concatBytes([
    COMMIT_DOMAIN,
    lengthPrefixed16(new TextEncoder().encode(snapshot.protocol.id)),
    encodeU16(snapshot.protocol.version),
    lengthPrefixed16(snapshot.groupId),
    encodeU64(snapshot.priorEpoch),
    encodeU64(snapshot.epoch),
    lengthPrefixed32(snapshot.payload),
  ]);
}

export async function canonicalGroupSecurityControlPayload(
  commit: GroupSecurityCommit,
  requestDigest: Uint8Array,
  resultingState: GroupSecurityPublicState,
  appliedMembership: AppliedGroupMembershipDelta,
  welcomes: ReadonlyArray<GroupWelcome> = [],
): Promise<Uint8Array> {
  const commitSnapshot = cloneCommit(commit);
  validateFixedId(requestDigest, 'requestDigest');
  validatePublicState(resultingState);
  if (
    !sameProtocol(commitSnapshot.protocol, resultingState.protocol) ||
    !equalBytes(commitSnapshot.groupId, resultingState.groupId) ||
    commitSnapshot.epoch !== resultingState.epoch
  ) {
    throw new Error('resulting state does not match the commit');
  }
  return concatBytes([
    CONTROL_BINDING_DOMAIN,
    new Uint8Array(requestDigest),
    lengthPrefixed16(resultingState.confirmedTranscriptHash),
    lengthPrefixed16(resultingState.treeHash),
    await appliedGroupMembershipDeltaHash(appliedMembership),
    await welcomeSetHash(welcomes, commitSnapshot),
    canonicalGroupSecurityCommit(commitSnapshot),
  ]);
}

export function canonicalGroupSecurityState(
  state: GroupSecurityPublicState,
): Uint8Array {
  validatePublicState(state);
  return concatBytes([
    GENESIS_DOMAIN,
    lengthPrefixed16(new TextEncoder().encode(state.protocol.id)),
    encodeU16(state.protocol.version),
    lengthPrefixed16(state.groupId),
    encodeU64(state.epoch),
    lengthPrefixed16(state.confirmedTranscriptHash),
    lengthPrefixed16(state.treeHash),
  ]);
}

export function rollbackAnchorValue(
  revision: number,
  state: GroupSecurityPublicState,
  controlHead: Uint8Array,
  storeCommitment: Uint8Array,
): GroupSecurityRollbackAnchorValue {
  return cloneGroupSecurityRollbackAnchor({
    revision,
    epoch: state.epoch,
    controlHead: new Uint8Array(controlHead),
    storeCommitment: new Uint8Array(storeCommitment),
    forkPoison: undefined,
    removal: undefined,
  });
}

export async function groupStateTransactionCommitment(
  transaction: GroupStateStoreTransaction,
  storeKey: GroupStateStoreKey,
): Promise<Uint8Array> {
  const baseRevision = transaction.baseRevision;
  if (baseRevision === Number.MAX_SAFE_INTEGER) {
    throw new Error('group-state store revision limit reached');
  }
  return groupSecurityStoreSnapshotCommitment(
    groupStateTransactionSnapshot(transaction, baseRevision + 1),
    storeKey,
  );
}

export function groupStateTransactionSnapshot(
  transaction: GroupStateStoreTransaction,
  revision: number,
): GroupStateStoreSnapshot {
  const snapshot: GroupStateStoreSnapshot = {
    revision,
    encryptedState: transaction.encryptedState,
    pendingKeyPackages: transaction.pendingKeyPackages,
    pendingKeyPackageRequests: transaction.pendingKeyPackageRequests,
    consumedKeyPackageRefs: transaction.consumedKeyPackageRefs,
    outbox: transaction.outbox,
    replay: transaction.replay,
    forkEvidence: transaction.forkEvidence,
  };
  return snapshot;
}

export function validateGenesisControlPayload(
  record: MembershipControlRecord,
  storeKey: GroupStateStoreKey,
): void {
  try {
    if (
      record.action !== 'create' ||
      record.epoch !== 0n ||
      record.parentRecordId !== undefined
    ) {
      throw new Error('genesis record has invalid linkage');
    }
    const payload = record.controlPayload;
    if (
      payload.byteLength < GENESIS_DOMAIN.byteLength ||
      !equalBytes(
        payload.subarray(0, GENESIS_DOMAIN.byteLength),
        GENESIS_DOMAIN,
      )
    ) {
      throw new Error('genesis payload has an invalid domain');
    }
    let offset = GENESIS_DOMAIN.byteLength;
    const protocolId = readBoundedBytes16(
      payload,
      offset,
      'genesis protocol.id',
      1,
      128,
    );
    offset = protocolId.nextOffset;
    if (offset + 2 > payload.byteLength) {
      throw new Error('genesis payload is truncated at protocol.version');
    }
    const protocolVersion = new DataView(
      payload.buffer,
      payload.byteOffset + offset,
      2,
    ).getUint16(0, false);
    offset += 2;
    const group = readBoundedBytes16(
      payload,
      offset,
      'genesis groupId',
      1,
      MAX_GROUP_ID_BYTES,
    );
    offset = group.nextOffset;
    if (offset + 8 > payload.byteLength) {
      throw new Error('genesis payload is truncated at epoch');
    }
    const epoch = new DataView(
      payload.buffer,
      payload.byteOffset + offset,
      8,
    ).getBigUint64(0, false);
    offset += 8;
    const transcript = readBoundedBytes16(
      payload,
      offset,
      'genesis confirmedTranscriptHash',
      0,
      128,
    );
    offset = transcript.nextOffset;
    const tree = readBoundedBytes16(
      payload,
      offset,
      'genesis treeHash',
      1,
      128,
    );
    offset = tree.nextOffset;
    if (
      offset !== payload.byteLength ||
      !equalBytes(
        protocolId.value,
        new TextEncoder().encode(storeKey.protocol.id),
      ) ||
      protocolVersion !== storeKey.protocol.version ||
      !equalBytes(group.value, storeKey.groupId) ||
      epoch !== 0n
    ) {
      throw new Error('genesis payload does not bind the expected group');
    }
    const expected = canonicalGroupSecurityState({
      protocol: { ...storeKey.protocol },
      groupId: new Uint8Array(storeKey.groupId),
      epoch,
      confirmedTranscriptHash: transcript.value,
      treeHash: tree.value,
    });
    if (!equalBytes(payload, expected)) {
      throw new Error('genesis payload is not canonical');
    }
  } catch (error) {
    fail(
      'control-mismatch',
      'invitation genesis does not canonically bind the expected group',
      error,
    );
  }
}

export function requestDigestFromControlRecord(
  record: MembershipControlRecord,
): Uint8Array {
  const minimum = CONTROL_BINDING_DOMAIN.byteLength + FIXED_ID_LENGTH;
  if (
    record.controlPayload.byteLength < minimum ||
    !equalBytes(
      record.controlPayload.subarray(0, CONTROL_BINDING_DOMAIN.byteLength),
      CONTROL_BINDING_DOMAIN,
    )
  ) {
    fail('control-mismatch', 'control payload has no request-digest binding');
  }
  return new Uint8Array(
    record.controlPayload.subarray(
      CONTROL_BINDING_DOMAIN.byteLength,
      CONTROL_BINDING_DOMAIN.byteLength + FIXED_ID_LENGTH,
    ),
  );
}

export function parseControlBinding(
  record: MembershipControlRecord,
  commit?: GroupSecurityCommit,
): GroupSecurityStateCommitment {
  const payload = record.controlPayload;
  requestDigestFromControlRecord(record);
  let offset = CONTROL_BINDING_DOMAIN.byteLength + FIXED_ID_LENGTH;
  const transcript = readBoundedBytes16(
    payload,
    offset,
    'confirmedTranscriptHash',
    1,
    128,
  );
  offset = transcript.nextOffset;
  const tree = readBoundedBytes16(payload, offset, 'treeHash', 1, 128);
  offset = tree.nextOffset;
  if (offset + FIXED_ID_LENGTH * 2 > payload.byteLength) {
    throw new Error('control binding is truncated at membership/Welcome hashes');
  }
  const appliedMembershipDeltaHash = new Uint8Array(
    payload.subarray(offset, offset + FIXED_ID_LENGTH),
  );
  offset += FIXED_ID_LENGTH;
  const welcomeSetHashValue = new Uint8Array(
    payload.subarray(offset, offset + FIXED_ID_LENGTH),
  );
  offset += FIXED_ID_LENGTH;
  const encodedCommit = payload.subarray(offset);
  if (encodedCommit.byteLength === 0) {
    throw new Error('control binding is missing its canonical commit');
  }
  if (commit === undefined) {
    validateEmbeddedControlCommit(record, encodedCommit);
  } else if (!equalBytes(encodedCommit, canonicalGroupSecurityCommit(commit))) {
    throw new Error('control binding does not match the supplied commit');
  }
  return {
    confirmedTranscriptHash: transcript.value,
    treeHash: tree.value,
    appliedMembershipDeltaHash,
    welcomeSetHash: welcomeSetHashValue,
  };
}

export function validateEmbeddedControlCommit(
  record: MembershipControlRecord,
  encodedCommit: Uint8Array,
): void {
  if (
    encodedCommit.byteLength < COMMIT_DOMAIN.byteLength ||
    !equalBytes(
      encodedCommit.subarray(0, COMMIT_DOMAIN.byteLength),
      COMMIT_DOMAIN,
    )
  ) {
    throw new Error('control binding has an invalid commit domain');
  }
  let offset = COMMIT_DOMAIN.byteLength;
  const protocolId = readBoundedBytes16(
    encodedCommit,
    offset,
    'commit protocol.id',
    1,
    128,
  );
  offset = protocolId.nextOffset;
  if (offset + 2 > encodedCommit.byteLength) {
    throw new Error('control binding commit is truncated at protocol.version');
  }
  const protocolVersion = new DataView(
    encodedCommit.buffer,
    encodedCommit.byteOffset + offset,
    2,
  ).getUint16(0, false);
  offset += 2;
  const group = readBoundedBytes16(
    encodedCommit,
    offset,
    'commit groupId',
    1,
    MAX_GROUP_ID_BYTES,
  );
  offset = group.nextOffset;
  if (offset + 16 > encodedCommit.byteLength) {
    throw new Error('control binding commit is truncated at its epochs');
  }
  const epochs = new DataView(
    encodedCommit.buffer,
    encodedCommit.byteOffset + offset,
    16,
  );
  const priorEpoch = epochs.getBigUint64(0, false);
  const epoch = epochs.getBigUint64(8, false);
  offset += 16;
  if (offset + 4 > encodedCommit.byteLength) {
    throw new Error('control binding commit is truncated at payload length');
  }
  const payloadLength = new DataView(
    encodedCommit.buffer,
    encodedCommit.byteOffset + offset,
    4,
  ).getUint32(0, false);
  offset += 4;
  if (
    payloadLength < 1 ||
    payloadLength > MAX_PROTOCOL_PAYLOAD_BYTES ||
    offset + payloadLength !== encodedCommit.byteLength
  ) {
    throw new Error('control binding commit has an invalid payload length');
  }
  const expectedProtocolId = new TextEncoder().encode(record.protocol.id);
  if (
    !equalBytes(protocolId.value, expectedProtocolId) ||
    protocolVersion !== record.protocol.version ||
    !equalBytes(group.value, record.groupId) ||
    epoch !== record.epoch ||
    epoch === 0n ||
    priorEpoch + 1n !== epoch
  ) {
    throw new Error('control binding commit metadata does not match control');
  }
  const payload = new Uint8Array(encodedCommit.subarray(offset));
  if (
    !equalBytes(
      encodedCommit,
      canonicalGroupSecurityCommit({
        protocol: { ...record.protocol },
        groupId: group.value,
        priorEpoch,
        epoch,
        payload,
      }),
    )
  ) {
    throw new Error('control binding commit is not canonical');
  }
}

export function readBoundedBytes16(
  bytes: Uint8Array,
  offset: number,
  field: string,
  minimum: number,
  maximum: number,
): { value: Uint8Array; nextOffset: number } {
  if (offset + 2 > bytes.byteLength) {
    throw new Error(`control binding is truncated at ${field} length`);
  }
  const length = new DataView(
    bytes.buffer,
    bytes.byteOffset + offset,
    2,
  ).getUint16(0, false);
  offset += 2;
  if (
    length < minimum ||
    length > maximum ||
    offset + length > bytes.byteLength
  ) {
    throw new Error(`control binding has invalid ${field} length`);
  }
  return {
    value: new Uint8Array(bytes.subarray(offset, offset + length)),
    nextOffset: offset + length,
  };
}

export function pruneReplayTransaction(
  transaction: GroupStateStoreTransaction,
  currentEpoch: bigint,
  window: bigint,
): void {
  const pending = new Set(
    transaction.outbox.map((entry) => bytesToHex(entry.id)),
  );
  for (const entry of transaction.replay) {
    if (
      shouldPruneReplay(
        entry.epoch,
        currentEpoch,
        window,
        pending.has(bytesToHex(entry.recordId)),
      )
    ) {
      if (transaction.removeReplay(entry.recordId) !== true) {
        fail('store-conflict', 'replay record disappeared during pruning');
      }
    }
  }
}

export function replayIdsToPrune(
  replay: ReadonlyArray<GroupStateReplayEntry>,
  outbox: ReadonlyArray<GroupStateOutboxEntry>,
  currentEpoch: bigint,
  window: bigint,
): Uint8Array[] {
  const pending = new Set(outbox.map((entry) => bytesToHex(entry.id)));
  return replay
    .filter((entry) =>
      shouldPruneReplay(
        entry.epoch,
        currentEpoch,
        window,
        pending.has(bytesToHex(entry.recordId)),
      ),
    )
    .map((entry) => new Uint8Array(entry.recordId));
}

export async function welcomeSetHash(
  welcomes: ReadonlyArray<GroupWelcome>,
  commit?: GroupSecurityCommit,
): Promise<Uint8Array> {
  if (commit === undefined && welcomes.length !== 0) {
    fail('control-mismatch', 'nonempty Welcome hashing requires a commit');
  }
  const snapshots =
    commit === undefined ? [] : validateWelcomes(welcomes, commit);
  const parts: Uint8Array[] = [WELCOME_SET_DOMAIN, encodeU16(snapshots.length)];
  for (const welcome of snapshots) {
    parts.push(
      lengthPrefixed16(new TextEncoder().encode(welcome.protocol.id)),
      encodeU16(welcome.protocol.version),
      lengthPrefixed16(welcome.groupId),
      encodeU64(welcome.epoch),
      lengthPrefixed16(welcome.recipientKeyPackageRef),
      lengthPrefixed32(welcome.payload),
    );
  }
  return new Uint8Array(
    await crypto.subtle.digest('SHA-256', concatBytes(parts) as BufferSource),
  );
}

export async function pendingKeyPackageRequestCommitment(
  input: CreatePendingKeyPackageInput,
  storeKey: GroupStateStoreKey,
): Promise<Uint8Array> {
  const parts: Uint8Array[] = [
    KEY_PACKAGE_REQUEST_DOMAIN,
    input.operationId,
    lengthPrefixed16(new TextEncoder().encode(storeKey.protocol.id)),
    encodeU16(storeKey.protocol.version),
    lengthPrefixed16(input.groupId),
    lengthPrefixed16(input.memberId),
    lengthPrefixed32(input.credential),
  ];
  if (input.extensions === undefined) {
    parts.push(new Uint8Array([0]));
  } else {
    const extensions = [...input.extensions].sort(
      ([left], [right]) => left - right,
    );
    parts.push(new Uint8Array([1]), encodeU16(extensions.length));
    for (const [type, value] of extensions) {
      parts.push(encodeU16(type), lengthPrefixed32(value));
    }
  }
  return new Uint8Array(
    await crypto.subtle.digest('SHA-256', concatBytes(parts) as BufferSource),
  );
}

export async function rollbackForkPoison(
  evidence: GroupStateForkEvidence,
): Promise<GroupSecurityRollbackForkPoison> {
  const branches = [
    {
      recordId: new Uint8Array(evidence.firstRecordId),
      controlRecord: new Uint8Array(evidence.firstControlRecord),
    },
    {
      recordId: new Uint8Array(evidence.secondRecordId),
      controlRecord: new Uint8Array(evidence.secondControlRecord),
    },
  ].sort((left, right) =>
    bytesToHex(left.recordId).localeCompare(bytesToHex(right.recordId)),
  );
  const evidenceHash = new Uint8Array(
    await crypto.subtle.digest(
      'SHA-256',
      concatBytes([
        FORK_POISON_DOMAIN,
        encodeU64(evidence.epoch),
        new Uint8Array(evidence.parentRecordId),
        branches[0].recordId,
        lengthPrefixed32(branches[0].controlRecord),
        branches[1].recordId,
        lengthPrefixed32(branches[1].controlRecord),
      ]) as BufferSource,
    ),
  );
  return {
    epoch: evidence.epoch,
    parentRecordId: new Uint8Array(evidence.parentRecordId),
    firstRecordId: branches[0].recordId,
    secondRecordId: branches[1].recordId,
    evidenceHash,
  };
}

export function makeForkEvidence(
  acceptedRecord: MembershipControlRecord,
  acceptedRecordId: Uint8Array,
  conflictingRecord: MembershipControlRecord,
  conflictingRecordId: Uint8Array,
): GroupStateForkEvidence {
  const genesisFork =
    acceptedRecord.action === 'create' &&
    conflictingRecord.action === 'create' &&
    acceptedRecord.epoch === 0n &&
    conflictingRecord.epoch === 0n &&
    acceptedRecord.parentRecordId === undefined &&
    conflictingRecord.parentRecordId === undefined;
  const ordinaryFork =
    acceptedRecord.action !== 'create' &&
    conflictingRecord.action !== 'create' &&
    acceptedRecord.parentRecordId !== undefined &&
    conflictingRecord.parentRecordId !== undefined &&
    equalBytes(
      acceptedRecord.parentRecordId,
      conflictingRecord.parentRecordId,
    );
  if (
    (!genesisFork && !ordinaryFork) ||
    acceptedRecord.epoch !== conflictingRecord.epoch ||
    equalBytes(acceptedRecordId, conflictingRecordId)
  ) {
    fail('malformed-state', 'invalid same-parent fork evidence');
  }
  const parentRecordId = genesisFork
    ? GENESIS_FORK_PARENT_ID
    : conflictingRecord.parentRecordId!;
  return {
    epoch: conflictingRecord.epoch,
    parentRecordId: new Uint8Array(parentRecordId),
    firstRecordId: new Uint8Array(acceptedRecordId),
    firstControlRecord: serializeMembershipControlRecord(acceptedRecord),
    secondRecordId: new Uint8Array(conflictingRecordId),
    secondControlRecord: serializeMembershipControlRecord(conflictingRecord),
  };
}
