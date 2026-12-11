import {
  AppliedGroupMembershipChange,
  AppliedGroupMembershipDelta,
  CreateGroupCommitInput,
  CreateGroupInput,
  CreateKeyPackageInput,
  EncryptedGroupState,
  EncryptedKeyPackageState,
  GroupKeyPackage,
  GroupSecurityApplyResult,
  GroupSecurityCommit,
  GroupSecurityCommitResult,
  GroupSecurityProtocol,
  GroupSecurityPublicState,
  GroupWelcome,
  canonicalAppliedGroupMembershipDelta,
  isEncryptedGroupState,
  isEncryptedKeyPackageState,
} from './group-security-provider.js';
import {
  GroupStateOutboxEntry,
  GroupStateReplayEntry,
  GroupStateStoreKey,
} from './group-state-store.js';
import {
  MembershipControlAction,
  MembershipControlRecord,
  deserializeMembershipControlRecord,
  serializeMembershipControlRecord,
} from './membership-control-record.js';
import { bytesToHex, tryDecodeLowercaseHex } from './internal/hex.js';
import { requireIntrinsicGetter } from './internal/data-property.js';
import {
  bufferOf,
  byteLengthOf,
  byteOffsetOf,
  equalBytes,
  isSharedArrayBuffer,
  setBytes,
  typedArrayTagOf,
  unsharedUint8ArrayByteLength,
} from './internal/bytes.js';
import { MAX_U64, requireU64 } from './internal/big-endian.js';
import {
  isCanonicalIdentifier,
  isCanonicalProtocol,
  sameProtocol,
} from './internal/protocol-identifier.js';
import {
  CreatePendingKeyPackageInput,
  DEFAULT_GROUP_SECURITY_MAX_OUTBOX_ENTRIES,
  DEFAULT_GROUP_SECURITY_MAX_REPLAY_ENTRIES,
  DEFAULT_GROUP_SECURITY_OUTBOX_DELIVERY_TIMEOUT_MS,
  DEFAULT_GROUP_SECURITY_REPLAY_WINDOW_EPOCHS,
  FIXED_ID_LENGTH,
  GroupSecurityBootstrapControlInput,
  GroupSecurityControlInput,
  GroupSecurityCoordinatorConfig,
  GroupSecurityDelivery,
  GroupSecurityDocumentContext,
  GroupSecurityJoinInvitation,
  MAX_CANONICAL_WELCOME_SET_BYTES,
  MAX_CONFIGURED_ENTRIES,
  MAX_CONTROL_PAYLOAD_BYTES,
  MAX_CONTROL_PREFIX_BYTES,
  MAX_CONTROL_SIGNATURE_BYTES,
  MAX_GROUP_ID_BYTES,
  MAX_IDENTITY_BYTES,
  MAX_MEMBERSHIP_CHANGES,
  MAX_OUTBOX_DELIVERY_TIMEOUT_MS,
  MAX_OUTBOX_PAYLOAD_BYTES,
  MAX_PROTOCOL_PAYLOAD_BYTES,
  MAX_WELCOMES,
  WELCOME_SET_DOMAIN,
  fail,
} from './group-security-coordinator-types.js';

const mapSizeGetter = requireIntrinsicGetter(
  Map.prototype,
  'size',
  'Map.prototype.size',
);
const mapEntries = Map.prototype.entries;

export function snapshotCoordinatorConfig(
  config: GroupSecurityCoordinatorConfig,
): GroupSecurityCoordinatorConfig {
  const raw = exactOwnDataValues(
    config,
    [
      'provider',
      'store',
      'storeKey',
      'rollbackAnchor',
      'protector',
      'actorId',
      'signControlRecord',
      'verifyControlSignature',
      'authorizeControl',
      'outboxCodec',
    ],
    'group-security coordinator config',
    [
      'maxOutboxEntries',
      'maxReplayEntries',
      'replayWindowEpochs',
      'outboxDeliveryTimeoutMs',
      'now',
      'maxDocumentOperations',
      'maxDocumentOperationBytes',
      'maxDocumentOperationInputBytes',
      'documentOperationTimeoutMs',
      'maxPendingControlOperations',
      'maxPendingControlBytes',
    ],
    true,
  );
  const rawConfig = raw as unknown as GroupSecurityCoordinatorConfig;
  const rawStoreKey = exactOwnDataValues(
    rawConfig.storeKey,
    ['protocol', 'groupId'],
    'group-security coordinator store key',
    [],
    true,
  ) as unknown as GroupStateStoreKey;
  const rawProtocol = exactOwnDataValues(
    rawStoreKey.protocol,
    ['id', 'version'],
    'group-security coordinator protocol',
    [],
    true,
  ) as unknown as GroupSecurityProtocol;
  unsharedUint8ArrayByteLength(
    rawStoreKey.groupId,
    1,
    MAX_GROUP_ID_BYTES,
    'groupId',
  );
  validateIdentity(rawConfig.actorId, 'actorId');
  const snapshot: GroupSecurityCoordinatorConfig = {
    ...rawConfig,
    storeKey: {
      protocol: {
        id: rawProtocol.id,
        version: rawProtocol.version,
      },
      groupId: copyControlRecordBytes(
        rawStoreKey.groupId,
        'groupId',
        1,
        MAX_GROUP_ID_BYTES,
      ),
    },
    actorId: copyControlRecordBytes(
      rawConfig.actorId,
      'actorId',
      1,
      MAX_IDENTITY_BYTES,
    ),
  };
  validateCoordinatorConfig(snapshot);
  return snapshot;
}

export function validateCoordinatorConfig(
  config: GroupSecurityCoordinatorConfig,
): void {
  validateProtocol(config.storeKey.protocol);
  unsharedUint8ArrayByteLength(
    config.storeKey.groupId,
    1,
    MAX_GROUP_ID_BYTES,
    'groupId',
  );
  validateIdentity(config.actorId, 'actorId');
  if (
    config.rollbackAnchor === null ||
    typeof config.rollbackAnchor !== 'object' ||
    typeof config.rollbackAnchor.load !== 'function' ||
    typeof config.rollbackAnchor.loadIntents !== 'function' ||
    typeof config.rollbackAnchor.prepare !== 'function' ||
    typeof config.rollbackAnchor.advance !== 'function' ||
    typeof config.rollbackAnchor.poison !== 'function' ||
    typeof config.rollbackAnchor.retire !== 'function'
  ) {
    throw new Error(
      'rollbackAnchor must implement durable load, write-ahead intents, advance, atomic poison, and retirement',
    );
  }
  if (!sameProtocol(config.provider.protocol, config.storeKey.protocol)) {
    fail('protocol-mismatch', 'provider protocol does not match store key');
  }
  const maxOutbox =
    config.maxOutboxEntries ?? DEFAULT_GROUP_SECURITY_MAX_OUTBOX_ENTRIES;
  const maxReplay =
    config.maxReplayEntries ?? DEFAULT_GROUP_SECURITY_MAX_REPLAY_ENTRIES;
  const window =
    config.replayWindowEpochs ??
    DEFAULT_GROUP_SECURITY_REPLAY_WINDOW_EPOCHS;
  validateConfiguredCount(maxOutbox, 'maxOutboxEntries');
  validateConfiguredCount(maxReplay, 'maxReplayEntries');
  if (
    typeof window !== 'bigint' ||
    window < 1n ||
    window >= BigInt(MAX_CONFIGURED_ENTRIES)
  ) {
    throw new Error('replayWindowEpochs is outside configured bounds');
  }
  if (BigInt(maxReplay) < window + 1n) {
    throw new Error(
      'maxReplayEntries must cover replayWindowEpochs plus its authorization anchor',
    );
  }
  const deliveryTimeout =
    config.outboxDeliveryTimeoutMs ??
    DEFAULT_GROUP_SECURITY_OUTBOX_DELIVERY_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(deliveryTimeout) ||
    deliveryTimeout < 1 ||
    deliveryTimeout > MAX_OUTBOX_DELIVERY_TIMEOUT_MS
  ) {
    throw new Error('outboxDeliveryTimeoutMs is outside configured bounds');
  }
}

export function validateConfiguredCount(value: number, field: string): void {
  if (
    !Number.isInteger(value) ||
    value < 1 ||
    value > MAX_CONFIGURED_ENTRIES
  ) {
    throw new Error(`${field} is outside configured bounds`);
  }
}

export function validateControlInput(input: GroupSecurityControlInput): void {
  validateFixedId(input.operationId, 'operationId');
  validateFixedId(input.requestDigest, 'requestDigest');
  validateIdentity(input.subjectId, 'subjectId');
  if (!['add', 'remove', 'update'].includes(input.action)) {
    throw new Error('invalid non-genesis control action');
  }
}

export function validateRequestedMembershipIntent(
  input: CreateGroupCommitInput,
  control: GroupSecurityControlInput,
  storeKey: GroupStateStoreKey,
  actorId: Uint8Array,
): AppliedGroupMembershipChange | undefined {
  if (
    input === null ||
    typeof input !== 'object' ||
    !Array.isArray(input.changes) ||
    input.changes.length > 1
  ) {
    fail(
      'control-mismatch',
      'each authenticated control must contain at most one membership change',
    );
  }
  if (input.authenticatedData !== undefined) {
    unsharedUint8ArrayByteLength(
      input.authenticatedData,
      0,
      MAX_PROTOCOL_PAYLOAD_BYTES,
      'commit authenticatedData',
    );
  }
  if (input.changes.length === 0) {
    if (control.action !== 'update' || !equalBytes(control.subjectId, actorId)) {
      fail(
        'control-mismatch',
        'an empty change set must be a self-update by its actor',
      );
    }
    return undefined;
  }
  const requested = input.changes[0];
  if (requested === null || typeof requested !== 'object') {
    fail('control-mismatch', 'membership change must be an object');
  }
  validateIdentity(requested.memberId, 'membership change memberId');
  if (
    requested.kind !== control.action ||
    !equalBytes(requested.memberId, control.subjectId)
  ) {
    fail(
      'control-mismatch',
      'requested membership change does not match control action/subject',
    );
  }
  if (requested.kind === 'add' || requested.kind === 'update') {
    validateKeyPackage(requested.keyPackage, storeKey);
    return {
      kind: requested.kind,
      memberId: new Uint8Array(requested.memberId),
      keyPackageRef: new Uint8Array(requested.keyPackage.reference),
    };
  }
  return {
    kind: 'remove',
    memberId: new Uint8Array(requested.memberId),
  };
}

export function validateProviderMembershipAgainstRequest(
  delta: AppliedGroupMembershipDelta,
  requested: AppliedGroupMembershipChange | undefined,
  welcomes: ReadonlyArray<GroupWelcome>,
): void {
  if (requested === undefined) {
    if (delta.changes.length !== 0 || welcomes.length !== 0) {
      fail(
        'control-mismatch',
        'self-update must have no membership delta or Welcome',
      );
    }
    return;
  }
  const applied = requireSingleAppliedMembershipChange(delta);
  if (
    applied.kind !== requested.kind ||
    !equalBytes(applied.memberId, requested.memberId)
  ) {
    fail(
      'control-mismatch',
      'provider-applied membership change differs from requested action/subject',
    );
  }
  if (
    (applied.kind === 'add' || applied.kind === 'update') &&
    (requested.kind === 'add' || requested.kind === 'update') &&
    !equalBytes(applied.keyPackageRef, requested.keyPackageRef)
  ) {
    fail(
      'control-mismatch',
      'provider-applied key package differs from the requested change',
    );
  }
  validateWelcomeRecipients(applied, welcomes);
}

export function cloneGroupSecurityControlInput(
  input: GroupSecurityControlInput,
): GroupSecurityControlInput {
  const snapshot = exactOwnDataValues(
    input,
    ['operationId', 'requestDigest', 'action', 'subjectId'],
    'group-security control input',
    [],
    true,
  );
  return {
    operationId: copyControlRecordBytes(
      snapshot.operationId,
      'group-security control operationId',
      FIXED_ID_LENGTH,
      FIXED_ID_LENGTH,
    ),
    requestDigest: copyControlRecordBytes(
      snapshot.requestDigest,
      'group-security control requestDigest',
      FIXED_ID_LENGTH,
      FIXED_ID_LENGTH,
    ),
    action: snapshot.action as GroupSecurityControlInput['action'],
    subjectId: copyControlRecordBytes(
      snapshot.subjectId,
      'group-security control subjectId',
      1,
      MAX_IDENTITY_BYTES,
    ),
  };
}

export function cloneCreateKeyPackageInput(
  input: Omit<CreateKeyPackageInput, 'requestCommitment'>,
  storeKey: GroupStateStoreKey,
): Omit<CreateKeyPackageInput, 'requestCommitment'> {
  const snapshot = exactOwnDataValues(
    input,
    ['groupId', 'memberId', 'credential'],
    'create-KeyPackage input',
    ['extensions'],
    true,
  );
  const groupId = copyControlRecordBytes(
    snapshot.groupId,
    'create-KeyPackage groupId',
    1,
    MAX_GROUP_ID_BYTES,
  );
  if (!equalBytes(groupId, storeKey.groupId)) {
    fail('group-mismatch', 'KeyPackage input is bound to another group');
  }
  const memberId = copyControlRecordBytes(
    snapshot.memberId,
    'create-KeyPackage memberId',
    1,
    MAX_IDENTITY_BYTES,
  );
  const credential = copyControlRecordBytes(
    snapshot.credential,
    'create-KeyPackage credential',
    1,
    MAX_PROTOCOL_PAYLOAD_BYTES,
  );
  let extensions: Map<number, Uint8Array> | undefined;
  const extensionValues = snapshot.extensions;
  if (extensionValues !== undefined) {
    let extensionCount: unknown;
    try {
      extensionCount = Reflect.apply(mapSizeGetter, extensionValues, []);
    } catch {
      throw new Error('create-KeyPackage extensions must be a bounded Map');
    }
    if (
      !Number.isSafeInteger(extensionCount) ||
      (extensionCount as number) < 0 ||
      (extensionCount as number) > 4096
    ) {
      throw new Error('create-KeyPackage extensions must be a bounded Map');
    }
    extensions = new Map();
    let totalBytes = 0;
    let observedEntries = 0;
    const seenTypes = new Set<number>();
    const entries = Reflect.apply(
      mapEntries,
      extensionValues,
      [],
    ) as IterableIterator<[number, Uint8Array]>;
    for (const [type, value] of entries) {
      observedEntries += 1;
      if (observedEntries > 4096 || seenTypes.has(type)) {
        throw new Error(
          'create-KeyPackage extensions contain duplicate or excess entries',
        );
      }
      seenTypes.add(type);
      if (!Number.isInteger(type) || type < 0 || type > 0xffff) {
        throw new Error('create-KeyPackage extension type is invalid');
      }
      const extension = copyControlRecordBytes(
        value,
        'create-KeyPackage extension value',
        0,
        MAX_PROTOCOL_PAYLOAD_BYTES,
      );
      totalBytes += extension.byteLength;
      if (totalBytes > MAX_PROTOCOL_PAYLOAD_BYTES) {
        throw new Error('create-KeyPackage extensions exceed their byte limit');
      }
      extensions.set(type, extension);
    }
    if (observedEntries !== extensionCount) {
      throw new Error('create-KeyPackage extensions changed while cloning');
    }
  }
  return {
    groupId,
    memberId,
    credential,
    extensions,
  };
}

export function cloneCreatePendingKeyPackageInput(
  input: CreatePendingKeyPackageInput,
  storeKey: GroupStateStoreKey,
): CreatePendingKeyPackageInput {
  const snapshot = exactOwnDataValues(
    input,
    ['operationId', 'groupId', 'memberId', 'credential'],
    'create-pending-KeyPackage input',
    ['extensions'],
    true,
  );
  const operationId = copyControlRecordBytes(
    snapshot.operationId,
    'create-pending-KeyPackage operationId',
    FIXED_ID_LENGTH,
    FIXED_ID_LENGTH,
  );
  return {
    ...cloneCreateKeyPackageInput(
      {
        groupId: snapshot.groupId as Uint8Array,
        memberId: snapshot.memberId as Uint8Array,
        credential: snapshot.credential as Uint8Array,
        extensions: snapshot.extensions as ReadonlyMap<number, Uint8Array>,
      },
      storeKey,
    ),
    operationId,
  };
}

export function cloneJoinInvitation(
  invitation: GroupSecurityJoinInvitation,
  maxReplayEntries: number,
): GroupSecurityJoinInvitation {
  const snapshot = exactOwnDataValues(
    invitation,
    ['subjectId', 'keyPackageRef', 'controlPrefix', 'commit', 'welcome'],
    'group-security invitation',
    ['authenticatedData'],
    true,
  );
  const subjectId = copyControlRecordBytes(
    snapshot.subjectId,
    'invitation subjectId',
    1,
    MAX_IDENTITY_BYTES,
  );
  const keyPackageRef = copyControlRecordBytes(
    snapshot.keyPackageRef,
    'invitation keyPackageRef',
    1,
    MAX_IDENTITY_BYTES,
  );
  const prefixRecords = snapshotExactArray(
    snapshot.controlPrefix,
    'invitation control prefix',
    2,
    maxReplayEntries,
  );
  const authenticatedData =
    snapshot.authenticatedData === undefined
      ? undefined
      : copyControlRecordBytes(
          snapshot.authenticatedData,
          'invitation authenticatedData',
          0,
          MAX_PROTOCOL_PAYLOAD_BYTES,
        );
  const commit = cloneCommit(snapshot.commit as GroupSecurityCommit);
  validateCommit(commit);
  const [welcome] = validateWelcomes(
    [snapshot.welcome as GroupWelcome],
    commit,
  );
  const controlPrefix: MembershipControlRecord[] = [];
  let controlPrefixBytes = 0;
  for (let index = 0; index < prefixRecords.length; index++) {
    const record = snapshotControlRecord(
      prefixRecords[index],
      `invitation control prefix record ${index}`,
    );
    const serialized = serializeMembershipControlRecord(record);
    controlPrefixBytes += serialized.byteLength;
    if (controlPrefixBytes > MAX_CONTROL_PREFIX_BYTES) {
      throw new Error('invitation control prefix exceeds its byte bound');
    }
    controlPrefix.push(deserializeMembershipControlRecord(serialized));
  }
  return {
    subjectId,
    keyPackageRef,
    controlPrefix,
    commit,
    welcome,
    authenticatedData,
  };
}

export function snapshotExactArray(
  value: unknown,
  field: string,
  minimum: number,
  maximum: number,
): unknown[] {
  let isArray: boolean;
  let prototype: object | null;
  let lengthDescriptor: PropertyDescriptor | undefined;
  try {
    isArray = Array.isArray(value);
    prototype = isArray ? Object.getPrototypeOf(value) : null;
    lengthDescriptor = isArray
      ? Object.getOwnPropertyDescriptor(value, 'length')
      : undefined;
  } catch {
    throw new Error(`${field} must be a plain bounded array`);
  }
  const lengthValue =
    lengthDescriptor !== undefined && 'value' in lengthDescriptor
      ? lengthDescriptor.value
      : undefined;
  if (
    !isArray ||
    prototype !== Array.prototype ||
    !Number.isSafeInteger(lengthValue) ||
    (lengthValue as number) < minimum ||
    (lengthValue as number) > maximum
  ) {
    throw new Error(`${field} is outside configured bounds`);
  }
  const length = lengthValue as number;
  let keys: PropertyKey[];
  try {
    keys = Reflect.ownKeys(value as object);
  } catch {
    throw new Error(`${field} must be a plain bounded array`);
  }
  if (keys.length !== length + 1) {
    throw new Error(`${field} must not be sparse or have extra properties`);
  }
  const entries: unknown[] = new Array(length);
  for (let index = 0; index < length; index++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !('value' in descriptor)) {
      throw new Error(`${field} must contain only own data properties`);
    }
    entries[index] = descriptor.value;
  }
  return entries;
}

export function captureInputBytes(
  value: unknown,
  field: string,
  minimum: number,
  maximum: number,
): Uint8Array {
  const length = unsharedUint8ArrayByteLength(value, minimum, maximum, field);
  const bytes = value as Uint8Array;
  return new Uint8Array(bufferOf(bytes), byteOffsetOf(bytes), length);
}

export function captureInputProtocol(
  value: unknown,
  allowUnknown = true,
): GroupSecurityProtocol {
  const raw = exactOwnDataValues(
    value,
    ['id', 'version'],
    'input protocol',
    [],
    allowUnknown,
  );
  return { id: raw.id as string, version: raw.version as number };
}

export function captureControlInput(value: unknown): {
  value: MembershipControlRecord;
  bytes: number;
} {
  const raw = exactOwnDataValues(
    value,
    [
      'version',
      'protocol',
      'groupId',
      'epoch',
      'operationId',
      'action',
      'actorId',
      'subjectId',
      'controlPayload',
      'signature',
    ],
    'incoming control budget',
    ['parentRecordId'],
    true,
  );
  const captured: MembershipControlRecord = {
    version: raw.version as number,
    protocol: captureInputProtocol(raw.protocol),
    groupId: captureInputBytes(
      raw.groupId,
      'control group',
      1,
      MAX_GROUP_ID_BYTES,
    ),
    epoch: raw.epoch as bigint,
    operationId: captureInputBytes(
      raw.operationId,
      'control operation',
      32,
      32,
    ),
    action: raw.action as MembershipControlAction,
    actorId: captureInputBytes(
      raw.actorId,
      'control actor',
      1,
      MAX_IDENTITY_BYTES,
    ),
    subjectId: captureInputBytes(
      raw.subjectId,
      'control subject',
      1,
      MAX_IDENTITY_BYTES,
    ),
    controlPayload: captureInputBytes(
      raw.controlPayload,
      'control payload',
      1,
      MAX_CONTROL_PAYLOAD_BYTES,
    ),
    signature: captureInputBytes(
      raw.signature,
      'control signature',
      1,
      MAX_CONTROL_SIGNATURE_BYTES,
    ),
    parentRecordId:
      raw.parentRecordId === undefined
        ? undefined
        : captureInputBytes(raw.parentRecordId, 'control parent', 32, 32),
  };
  return {
    value: captured,
    bytes:
      4096 +
      captured.groupId.byteLength +
      captured.operationId.byteLength +
      captured.actorId.byteLength +
      captured.subjectId.byteLength +
      captured.controlPayload.byteLength +
      captured.signature.byteLength +
      (captured.parentRecordId?.byteLength ?? 0),
  };
}

export function captureCommitInput(value: unknown): {
  value: GroupSecurityCommit;
  bytes: number;
} {
  const raw = exactOwnDataValues(
    value,
    ['protocol', 'groupId', 'priorEpoch', 'epoch', 'payload'],
    'incoming commit budget',
    [],
    true,
  );
  const captured: GroupSecurityCommit = {
    protocol: captureInputProtocol(raw.protocol),
    groupId: captureInputBytes(
      raw.groupId,
      'commit group',
      1,
      MAX_GROUP_ID_BYTES,
    ),
    priorEpoch: raw.priorEpoch as bigint,
    epoch: raw.epoch as bigint,
    payload: captureInputBytes(
      raw.payload,
      'commit payload',
      1,
      MAX_PROTOCOL_PAYLOAD_BYTES,
    ),
  };
  return {
    value: captured,
    bytes: 4096 + captured.groupId.byteLength + captured.payload.byteLength,
  };
}

export function captureWelcomeInputs(value: unknown): {
  value: GroupWelcome[];
  bytes: number;
} {
  const values = snapshotExactArray(
    value,
    'incoming Welcome budget',
    0,
    MAX_WELCOMES,
  );
  const captured: GroupWelcome[] = [];
  let bytes = 0;
  for (const welcome of values) {
    const raw = exactOwnDataValues(
      welcome,
      ['protocol', 'groupId', 'epoch', 'recipientKeyPackageRef', 'payload'],
      'incoming Welcome budget',
    );
    const entry: GroupWelcome = {
      protocol: captureInputProtocol(raw.protocol, false),
      groupId: captureInputBytes(
        raw.groupId,
        'Welcome group',
        1,
        MAX_GROUP_ID_BYTES,
      ),
      epoch: raw.epoch as bigint,
      recipientKeyPackageRef: captureInputBytes(
        raw.recipientKeyPackageRef,
        'Welcome reference',
        1,
        MAX_IDENTITY_BYTES,
      ),
      payload: captureInputBytes(
        raw.payload,
        'Welcome payload',
        1,
        MAX_PROTOCOL_PAYLOAD_BYTES,
      ),
    };
    bytes +=
      entry.groupId.byteLength +
      entry.recipientKeyPackageRef.byteLength +
      entry.payload.byteLength;
    if (bytes > MAX_CANONICAL_WELCOME_SET_BYTES)
      throw new Error('Welcome input exceeds aggregate byte limit');
    captured.push(entry);
  }
  return { value: captured, bytes: bytes + captured.length * 512 };
}

export function snapshotControlRecord(
  value: unknown,
  field: string,
): MembershipControlRecord {
  const record = exactOwnDataValues(
    value,
    [
      'version',
      'protocol',
      'groupId',
      'epoch',
      'operationId',
      'action',
      'actorId',
      'subjectId',
      'controlPayload',
      'signature',
    ],
    field,
    ['parentRecordId'],
    true,
  );
  const protocolValue = exactOwnDataValues(
    record.protocol,
    ['id', 'version'],
    `${field} protocol`,
    [],
    true,
  );
  return {
    version: record.version as number,
    protocol: {
      id: protocolValue.id as string,
      version: protocolValue.version as number,
    },
    groupId: copyControlRecordBytes(
      record.groupId,
      `${field} groupId`,
      1,
      MAX_GROUP_ID_BYTES,
    ),
    epoch: record.epoch as bigint,
    parentRecordId:
      record.parentRecordId === undefined
        ? undefined
        : copyControlRecordBytes(
            record.parentRecordId,
            `${field} parentRecordId`,
            FIXED_ID_LENGTH,
            FIXED_ID_LENGTH,
          ),
    operationId: copyControlRecordBytes(
      record.operationId,
      `${field} operationId`,
      FIXED_ID_LENGTH,
      FIXED_ID_LENGTH,
    ),
    action: record.action as MembershipControlAction,
    actorId: copyControlRecordBytes(
      record.actorId,
      `${field} actorId`,
      1,
      MAX_IDENTITY_BYTES,
    ),
    subjectId: copyControlRecordBytes(
      record.subjectId,
      `${field} subjectId`,
      1,
      MAX_IDENTITY_BYTES,
    ),
    controlPayload: copyControlRecordBytes(
      record.controlPayload,
      `${field} controlPayload`,
      1,
      MAX_CONTROL_PAYLOAD_BYTES,
    ),
    signature: copyControlRecordBytes(
      record.signature,
      `${field} signature`,
      1,
      MAX_CONTROL_SIGNATURE_BYTES,
    ),
  };
}

export function exactOwnDataValues(
  value: unknown,
  fields: ReadonlyArray<string>,
  label: string,
  optionalFields: ReadonlyArray<string> = [],
  allowUnknown = false,
): Record<string, unknown> {
  if (value === null || typeof value !== 'object') {
    throw new Error(`${label} must be a plain object`);
  }
  let prototype: object | null;
  try {
    prototype = Object.getPrototypeOf(value);
  } catch {
    throw new Error(`${label} must be a plain object`);
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new Error(`${label} must be a plain object`);
  }
  let descriptors: PropertyDescriptorMap;
  if (allowUnknown) {
    descriptors = {};
    for (const field of [...fields, ...optionalFields]) {
      let descriptor: PropertyDescriptor | undefined;
      try {
        descriptor = Object.getOwnPropertyDescriptor(value, field);
      } catch {
        throw new Error(`${label} must contain only own data properties`);
      }
      if (descriptor !== undefined) descriptors[field] = descriptor;
    }
  } else {
    try {
      descriptors = Object.getOwnPropertyDescriptors(value);
    } catch {
      throw new Error(`${label} must contain only own data properties`);
    }
    const keys = Reflect.ownKeys(descriptors);
    const expected = new Set([...fields, ...optionalFields]);
    if (
      keys.length < fields.length ||
      keys.length > expected.size ||
      keys.some((key) => typeof key !== 'string' || !expected.has(key))
    ) {
      throw new Error(`${label} has unexpected properties`);
    }
  }
  const result: Record<string, unknown> = {};
  for (const field of [...fields, ...optionalFields]) {
    const descriptor = descriptors[field];
    if (descriptor === undefined) {
      if (optionalFields.includes(field)) continue;
      throw new Error(`${label} is missing ${field}`);
    }
    if (!descriptor.enumerable || !('value' in descriptor)) {
      throw new Error(`${label} must contain only own data properties`);
    }
    result[field] = descriptor.value;
  }
  return result;
}

export function copyControlRecordBytes(
  value: unknown,
  field: string,
  minimum: number,
  maximum: number,
): Uint8Array {
  let length: number;
  let byteOffset: number;
  let buffer: ArrayBufferLike;
  let tag: unknown;
  try {
    const bytes = value as Uint8Array;
    length = byteLengthOf(bytes);
    byteOffset = byteOffsetOf(bytes);
    buffer = bufferOf(bytes);
    tag = typedArrayTagOf(bytes);
  } catch {
    throw new Error(`${field} must be a Uint8Array`);
  }
  if (
    tag !== 'Uint8Array' ||
    isSharedArrayBuffer(buffer) ||
    !Number.isSafeInteger(length) ||
    length < minimum ||
    length > maximum
  ) {
    throw new Error(`${field} must be a bounded unshared Uint8Array`);
  }
  try {
    const out = new Uint8Array(length);
    setBytes(out, new Uint8Array(buffer, byteOffset, length));
    return out;
  } catch {
    throw new Error(`${field} must be a readable Uint8Array`);
  }
}

export function cloneCreateGroupInput(
  input: CreateGroupInput,
  storeKey: GroupStateStoreKey,
): CreateGroupInput {
  const snapshot = exactOwnDataValues(
    input,
    ['groupId', 'creatorMemberId', 'credential'],
    'create-group input',
    ['authenticatedData'],
    true,
  );
  const groupId = copyControlRecordBytes(
    snapshot.groupId,
    'create-group groupId',
    1,
    MAX_GROUP_ID_BYTES,
  );
  if (!equalBytes(groupId, storeKey.groupId)) {
    fail('group-mismatch', 'create-group input is bound to another group');
  }
  const creatorMemberId = copyControlRecordBytes(
    snapshot.creatorMemberId,
    'create-group creatorMemberId',
    1,
    MAX_IDENTITY_BYTES,
  );
  const credential = copyControlRecordBytes(
    snapshot.credential,
    'create-group credential',
    1,
    MAX_PROTOCOL_PAYLOAD_BYTES,
  );
  const authenticatedData =
    snapshot.authenticatedData === undefined
      ? undefined
      : copyControlRecordBytes(
          snapshot.authenticatedData,
          'create-group authenticatedData',
          0,
          MAX_PROTOCOL_PAYLOAD_BYTES,
        );
  return {
    groupId,
    creatorMemberId,
    credential,
    authenticatedData,
  };
}

export function cloneBootstrapControlInput(
  input: GroupSecurityBootstrapControlInput,
): GroupSecurityBootstrapControlInput {
  const snapshot = exactOwnDataValues(
    input,
    ['operationId', 'subjectId'],
    'bootstrap control',
    [],
    true,
  );
  return {
    operationId: copyControlRecordBytes(
      snapshot.operationId,
      'bootstrap control operationId',
      FIXED_ID_LENGTH,
      FIXED_ID_LENGTH,
    ),
    subjectId: copyControlRecordBytes(
      snapshot.subjectId,
      'bootstrap control subjectId',
      1,
      MAX_IDENTITY_BYTES,
    ),
  };
}

export function cloneCreateGroupCommitInput(
  input: CreateGroupCommitInput,
  storeKey: GroupStateStoreKey,
): CreateGroupCommitInput {
  const inputSnapshot = exactOwnDataValues(
    input,
    ['changes'],
    'create-commit input',
    ['authenticatedData'],
    true,
  );
  let changes: unknown[];
  try {
    changes = snapshotExactArray(
      inputSnapshot.changes,
      'create-commit changes',
      0,
      1,
    );
  } catch (error) {
    fail(
      'control-mismatch',
      'create-commit input must contain at most one change',
      error,
    );
  }
  if (changes.length === 0) {
    return {
      changes: [],
      authenticatedData:
        inputSnapshot.authenticatedData === undefined
          ? undefined
          : copyControlRecordBytes(
              inputSnapshot.authenticatedData,
              'create-commit authenticatedData',
              0,
              MAX_PROTOCOL_PAYLOAD_BYTES,
            ),
    };
  }
  const changeSnapshot = exactOwnDataValues(
    changes[0],
    ['kind', 'memberId'],
    'create-commit change',
    ['keyPackage'],
    true,
  );
  const kind = changeSnapshot.kind;
  if (kind !== 'add' && kind !== 'remove' && kind !== 'update') {
    fail('control-mismatch', 'create-commit change has an invalid kind');
  }
  const memberId = copyControlRecordBytes(
    changeSnapshot.memberId,
    'requested memberId',
    1,
    MAX_IDENTITY_BYTES,
  );
  const authenticatedData =
    inputSnapshot.authenticatedData === undefined
      ? undefined
      : copyControlRecordBytes(
          inputSnapshot.authenticatedData,
          'create-commit authenticatedData',
          0,
          MAX_PROTOCOL_PAYLOAD_BYTES,
        );
  let keyPackage: GroupKeyPackage | undefined;
  if (kind !== 'remove') {
    const keyPackageSnapshot = exactOwnDataValues(
      changeSnapshot.keyPackage,
      ['protocol', 'groupId', 'reference', 'payload'],
      'requested keyPackage',
      [],
      true,
    );
    const protocolSnapshot = exactOwnDataValues(
      keyPackageSnapshot.protocol,
      ['id', 'version'],
      'requested keyPackage protocol',
      [],
      true,
    );
    keyPackage = {
      protocol: {
        id: protocolSnapshot.id as string,
        version: protocolSnapshot.version as number,
      },
      groupId: copyControlRecordBytes(
        keyPackageSnapshot.groupId,
        'keyPackage.groupId',
        1,
        MAX_GROUP_ID_BYTES,
      ),
      reference: copyControlRecordBytes(
        keyPackageSnapshot.reference,
        'keyPackage.reference',
        1,
        MAX_IDENTITY_BYTES,
      ),
      payload: copyControlRecordBytes(
        keyPackageSnapshot.payload,
        'keyPackage.payload',
        1,
        MAX_PROTOCOL_PAYLOAD_BYTES,
      ),
    };
    validateKeyPackage(keyPackage, storeKey);
  }
  return {
    changes: [
      kind === 'remove'
        ? {
            kind: 'remove',
            memberId,
          }
        : {
            kind,
            memberId,
            keyPackage: keyPackage!,
          },
    ],
    authenticatedData,
  };
}

export function validateProviderMembershipAgainstControl(
  delta: AppliedGroupMembershipDelta,
  control: MembershipControlRecord,
  welcomes: ReadonlyArray<GroupWelcome>,
): void {
  if (delta.changes.length === 0) {
    if (
      control.action !== 'update' ||
      !equalBytes(control.actorId, control.subjectId) ||
      welcomes.length !== 0
    ) {
      fail(
        'control-mismatch',
        'empty membership delta is only valid for a signed self-update',
      );
    }
    return;
  }
  const applied = requireSingleAppliedMembershipChange(delta);
  if (
    control.action === 'create' ||
    applied.kind !== control.action ||
    !equalBytes(applied.memberId, control.subjectId)
  ) {
    fail(
      'control-mismatch',
      'provider-applied membership change differs from signed action/subject',
    );
  }
  validateWelcomeRecipients(applied, welcomes);
}

export function requireSingleAppliedMembershipChange(
  delta: AppliedGroupMembershipDelta,
): AppliedGroupMembershipChange {
  try {
    canonicalAppliedGroupMembershipDelta(delta);
  } catch (error) {
    fail('control-mismatch', 'provider returned an invalid membership delta', error);
  }
  if (delta.changes.length !== 1) {
    fail(
      'control-mismatch',
      'provider must report exactly one applied membership change',
    );
  }
  return delta.changes[0];
}

export function validateWelcomeRecipients(
  applied: AppliedGroupMembershipChange,
  welcomes: ReadonlyArray<GroupWelcome>,
): void {
  if (applied.kind === 'add') {
    if (
      welcomes.length !== 1 ||
      !equalBytes(
        welcomes[0].recipientKeyPackageRef,
        applied.keyPackageRef,
      )
    ) {
      fail(
        'control-mismatch',
        'an add must produce exactly one Welcome for its applied key package',
      );
    }
  } else if (welcomes.length !== 0) {
    fail(
      'control-mismatch',
      'remove/update transitions must not produce Welcomes',
    );
  }
}

export function validateKeyPackage(
  keyPackage: GroupKeyPackage,
  storeKey: GroupStateStoreKey,
): void {
  if (
    keyPackage === null ||
    typeof keyPackage !== 'object' ||
    !sameProtocol(keyPackage.protocol, storeKey.protocol)
  ) {
    fail('protocol-mismatch', 'key package protocol does not match group');
  }
  unsharedUint8ArrayByteLength(
    keyPackage.groupId,
    1,
    MAX_GROUP_ID_BYTES,
    'keyPackage.groupId',
  );
  if (!equalBytes(keyPackage.groupId, storeKey.groupId)) {
    fail('group-mismatch', 'key package is bound to a different group');
  }
  unsharedUint8ArrayByteLength(
    keyPackage.reference,
    1,
    MAX_IDENTITY_BYTES,
    'keyPackage.reference',
  );
  unsharedUint8ArrayByteLength(
    keyPackage.payload,
    1,
    MAX_PROTOCOL_PAYLOAD_BYTES,
    'keyPackage.payload',
  );
}

export function cloneKeyPackage(keyPackage: GroupKeyPackage): GroupKeyPackage {
  const raw = exactOwnDataValues(
    keyPackage,
    ['protocol', 'groupId', 'reference', 'payload'],
    'KeyPackage',
    [],
    true,
  );
  const rawProtocol = exactOwnDataValues(
    raw.protocol,
    ['id', 'version'],
    'KeyPackage protocol',
    [],
    true,
  );
  const snapshot: GroupKeyPackage = {
    protocol: {
      id: rawProtocol.id as string,
      version: rawProtocol.version as number,
    },
    groupId: copyControlRecordBytes(
      raw.groupId,
      'KeyPackage groupId',
      1,
      MAX_GROUP_ID_BYTES,
    ),
    reference: copyControlRecordBytes(
      raw.reference,
      'KeyPackage reference',
      1,
      MAX_IDENTITY_BYTES,
    ),
    payload: copyControlRecordBytes(
      raw.payload,
      'KeyPackage payload',
      1,
      MAX_PROTOCOL_PAYLOAD_BYTES,
    ),
  };
  validateProtocol(snapshot.protocol);
  unsharedUint8ArrayByteLength(
    snapshot.groupId,
    1,
    MAX_GROUP_ID_BYTES,
    'KeyPackage groupId',
  );
  unsharedUint8ArrayByteLength(
    snapshot.reference,
    1,
    MAX_IDENTITY_BYTES,
    'KeyPackage reference',
  );
  unsharedUint8ArrayByteLength(
    snapshot.payload,
    1,
    MAX_PROTOCOL_PAYLOAD_BYTES,
    'KeyPackage payload',
  );
  return snapshot;
}

export function sameKeyPackage(
  left: GroupKeyPackage,
  right: GroupKeyPackage,
): boolean {
  return (
    sameProtocol(left.protocol, right.protocol) &&
    equalBytes(left.groupId, right.groupId) &&
    equalBytes(left.reference, right.reference) &&
    equalBytes(left.payload, right.payload)
  );
}

export function snapshotEncryptedGroupState(
  state: EncryptedGroupState,
): EncryptedGroupState {
  if (!isEncryptedGroupState(state)) {
    fail('malformed-state', 'provider did not return encrypted group state');
  }
  try {
    return EncryptedGroupState.deserialize(state.serialize());
  } catch (error) {
    fail('malformed-state', 'encrypted provider state is malformed', error);
  }
}

export function validateEncryptedKeyPackage(
  state: EncryptedKeyPackageState,
  expected: GroupKeyPackage | undefined,
  storeKey: GroupStateStoreKey,
): EncryptedKeyPackageState {
  if (!isEncryptedKeyPackageState(state)) {
    fail(
      'control-mismatch',
      'provider did not return encrypted KeyPackage state',
    );
  }
  let snapshot: EncryptedKeyPackageState;
  try {
    snapshot = EncryptedKeyPackageState.deserialize(state.serialize());
  } catch (error) {
    fail(
      'control-mismatch',
      'encrypted KeyPackage state is malformed',
      error,
    );
  }
  validateKeyPackage(snapshot.keyPackage, storeKey);
  if (
    expected !== undefined &&
    !sameKeyPackage(snapshot.keyPackage, expected)
  ) {
    fail(
      'control-mismatch',
      'encrypted KeyPackage state does not match its public package',
    );
  }
  return snapshot;
}

export function validateCommit(commit: GroupSecurityCommit): void {
  if (commit === null || typeof commit !== 'object') {
    throw new Error('group commit must be an object');
  }
  validateProtocol(commit.protocol);
  unsharedUint8ArrayByteLength(
    commit.groupId,
    1,
    MAX_GROUP_ID_BYTES,
    'commit.groupId',
  );
  requireU64(commit.priorEpoch, 'commit.priorEpoch');
  requireU64(commit.epoch, 'commit.epoch');
  unsharedUint8ArrayByteLength(
    commit.payload,
    1,
    MAX_PROTOCOL_PAYLOAD_BYTES,
    'commit.payload',
  );
}

export function validatePublicState(state: GroupSecurityPublicState): void {
  if (state === null || typeof state !== 'object') {
    throw new Error('group public state must be an object');
  }
  validateProtocol(state.protocol);
  unsharedUint8ArrayByteLength(
    state.groupId,
    1,
    MAX_GROUP_ID_BYTES,
    'state.groupId',
  );
  requireU64(state.epoch, 'state.epoch');
  unsharedUint8ArrayByteLength(
    state.confirmedTranscriptHash,
    state.epoch === 0n ? 0 : 1,
    128,
    'transcript hash',
  );
  unsharedUint8ArrayByteLength(state.treeHash, 1, 128, 'tree hash');
}

export function validateWelcomes(
  welcomes: ReadonlyArray<GroupWelcome>,
  commit: GroupSecurityCommit,
): GroupWelcome[] {
  const values = snapshotExactArray(
    welcomes,
    'Welcome list',
    0,
    MAX_WELCOMES,
  );
  const snapshots: GroupWelcome[] = [];
  let canonicalLength = WELCOME_SET_DOMAIN.byteLength + 2;
  for (let index = 0; index < values.length; index++) {
    const welcome = snapshotWelcome(values[index], `Welcome ${index}`);
    if (
      !sameProtocol(welcome.protocol, commit.protocol) ||
      !equalBytes(welcome.groupId, commit.groupId) ||
      welcome.epoch !== commit.epoch
    ) {
      throw new Error('Welcome metadata does not match commit');
    }
    unsharedUint8ArrayByteLength(
      welcome.recipientKeyPackageRef,
      1,
      MAX_IDENTITY_BYTES,
      'recipientKeyPackageRef',
    );
    unsharedUint8ArrayByteLength(
      welcome.payload,
      1,
      MAX_PROTOCOL_PAYLOAD_BYTES,
      'welcome payload',
    );
    canonicalLength +=
      2 +
      new TextEncoder().encode(welcome.protocol.id).byteLength +
      2 +
      2 +
      welcome.groupId.byteLength +
      8 +
      2 +
      welcome.recipientKeyPackageRef.byteLength +
      4 +
      welcome.payload.byteLength;
    if (canonicalLength > MAX_CANONICAL_WELCOME_SET_BYTES) {
      throw new Error('canonical Welcome set exceeds its size limit');
    }
    snapshots.push(welcome);
  }
  return snapshots;
}

export function snapshotWelcome(value: unknown, label: string): GroupWelcome {
  const raw = exactOwnDataValues(
    value,
    ['protocol', 'groupId', 'epoch', 'recipientKeyPackageRef', 'payload'],
    label,
  );
  const rawProtocol = exactOwnDataValues(
    raw.protocol,
    ['id', 'version'],
    `${label} protocol`,
  );
  const welcome: GroupWelcome = {
    protocol: {
      id: rawProtocol.id as string,
      version: rawProtocol.version as number,
    },
    groupId: copyControlRecordBytes(
      raw.groupId,
      `${label} groupId`,
      1,
      MAX_GROUP_ID_BYTES,
    ),
    epoch: raw.epoch as bigint,
    recipientKeyPackageRef: copyControlRecordBytes(
      raw.recipientKeyPackageRef,
      `${label} recipientKeyPackageRef`,
      1,
      MAX_IDENTITY_BYTES,
    ),
    payload: copyControlRecordBytes(
      raw.payload,
      `${label} payload`,
      1,
      MAX_PROTOCOL_PAYLOAD_BYTES,
    ),
  };
  validateProtocol(welcome.protocol);
  requireU64(welcome.epoch, `${label} epoch`);
  return welcome;
}

export function validateReplayEntry(entry: GroupStateReplayEntry): void {
  validateFixedId(entry.recordId, 'replay recordId');
  if (entry.operationId === undefined) {
    fail('malformed-state', 'replay operationId is required');
  }
  validateFixedId(entry.operationId, 'replay operationId');
  requireU64(entry.epoch, 'replay epoch');
  unsharedUint8ArrayByteLength(
    entry.controlRecord,
    1,
    4 * 1024 * 1024,
    'replay controlRecord',
  );
}

export function validateOutboxEntry(entry: GroupStateOutboxEntry): void {
  if (entry === null || typeof entry !== 'object') {
    fail('malformed-state', 'outbox entry must be an object');
  }
  validateFixedId(entry.id, 'outbox id');
  requireU64(entry.epoch, 'outbox epoch');
  if (
    !isCanonicalIdentifier(entry.kind) ||
    !Number.isSafeInteger(entry.createdAt) ||
    entry.createdAt < 0
  ) {
    fail('malformed-state', 'outbox metadata is invalid');
  }
  unsharedUint8ArrayByteLength(
    entry.payload,
    1,
    MAX_OUTBOX_PAYLOAD_BYTES,
    'outbox payload',
  );
}

export function validateProtocol(protocol: GroupSecurityProtocol): void {
  if (
    protocol === null ||
    typeof protocol !== 'object' ||
    !isCanonicalProtocol(protocol.id, protocol.version)
  ) {
    throw new Error('invalid canonical group-security protocol identifier');
  }
}

export function validateIdentity(value: Uint8Array, field: string): void {
  unsharedUint8ArrayByteLength(value, 1, MAX_IDENTITY_BYTES, field);
}

export function validateFixedId(value: Uint8Array, field: string): void {
  unsharedUint8ArrayByteLength(value, FIXED_ID_LENGTH, FIXED_ID_LENGTH, field);
}

export function assertPublicStateMatchesKey(
  state: GroupSecurityPublicState,
  key: GroupStateStoreKey,
): void {
  const snapshot = clonePublicState(state);
  if (!sameProtocol(snapshot.protocol, key.protocol)) {
    fail('protocol-mismatch', 'provider state protocol does not match group');
  }
  if (!equalBytes(snapshot.groupId, key.groupId)) {
    fail('group-mismatch', 'provider state group does not match');
  }
}

export function assertSamePublicStateShape(
  state: GroupSecurityPublicState,
  protocol: GroupSecurityProtocol,
  groupId: Uint8Array,
): void {
  const snapshot = clonePublicState(state);
  if (!sameProtocol(snapshot.protocol, protocol)) {
    fail('protocol-mismatch', 'provider state protocol mismatch');
  }
  if (!equalBytes(snapshot.groupId, groupId)) {
    fail('group-mismatch', 'provider state group mismatch');
  }
}

export function assertSamePublicState(
  actual: GroupSecurityPublicState,
  expected: GroupSecurityPublicState,
): void {
  const actualSnapshot = clonePublicState(actual);
  const expectedSnapshot = clonePublicState(expected);
  if (
    !sameProtocol(actualSnapshot.protocol, expectedSnapshot.protocol) ||
    !equalBytes(actualSnapshot.groupId, expectedSnapshot.groupId) ||
    actualSnapshot.epoch !== expectedSnapshot.epoch ||
    !equalBytes(
      actualSnapshot.confirmedTranscriptHash,
      expectedSnapshot.confirmedTranscriptHash,
    ) ||
    !equalBytes(actualSnapshot.treeHash, expectedSnapshot.treeHash)
  ) {
    fail('malformed-state', 'provider/encrypted public state mismatch');
  }
}

export function assertEnvelopeMatchesKey(
  state: EncryptedGroupState,
  key: GroupStateStoreKey,
): void {
  assertPublicStateMatchesKey(state.state, key);
}

export function incrementEpoch(epoch: bigint): bigint {
  requireU64(epoch, 'epoch');
  if (epoch === MAX_U64) fail('epoch-mismatch', 'group epoch is exhausted');
  return epoch + 1n;
}

export function snapshotDocumentContext(
  input: GroupSecurityDocumentContext,
): GroupSecurityDocumentContext {
  const raw = exactOwnDataValues(
    input,
    ['state', 'controlHead'],
    'document security context',
    [],
    true,
  );
  return {
    state: clonePublicState(raw.state as GroupSecurityPublicState),
    controlHead: copyControlRecordBytes(
      raw.controlHead,
      'document control head',
      32,
      32,
    ),
  };
}

export function documentContextsEqual(
  a: GroupSecurityDocumentContext,
  b: GroupSecurityDocumentContext,
): boolean {
  return (
    sameProtocol(a.state.protocol, b.state.protocol) &&
    equalBytes(a.state.groupId, b.state.groupId) &&
    a.state.epoch === b.state.epoch &&
    equalBytes(a.state.treeHash, b.state.treeHash) &&
    equalBytes(
      a.state.confirmedTranscriptHash,
      b.state.confirmedTranscriptHash,
    ) &&
    equalBytes(a.controlHead, b.controlHead)
  );
}

export function clonePublicState(
  state: GroupSecurityPublicState,
): GroupSecurityPublicState {
  const raw = exactOwnDataValues(
    state,
    [
      'protocol',
      'groupId',
      'epoch',
      'confirmedTranscriptHash',
      'treeHash',
    ],
    'group public state',
    [],
    true,
  );
  const rawProtocol = exactOwnDataValues(
    raw.protocol,
    ['id', 'version'],
    'group public state protocol',
    [],
    true,
  );
  const snapshot: GroupSecurityPublicState = {
    protocol: {
      id: rawProtocol.id as string,
      version: rawProtocol.version as number,
    },
    groupId: copyControlRecordBytes(
      raw.groupId,
      'group public state groupId',
      1,
      MAX_GROUP_ID_BYTES,
    ),
    epoch: raw.epoch as bigint,
    confirmedTranscriptHash: copyControlRecordBytes(
      raw.confirmedTranscriptHash,
      'group public state confirmedTranscriptHash',
      raw.epoch === 0n ? 0 : 1,
      128,
    ),
    treeHash: copyControlRecordBytes(
      raw.treeHash,
      'group public state treeHash',
      1,
      128,
    ),
  };
  validatePublicState(snapshot);
  return snapshot;
}

export function cloneControlRecord(
  record: MembershipControlRecord,
): MembershipControlRecord {
  return deserializeMembershipControlRecord(
    serializeMembershipControlRecord(record),
  );
}

export function cloneCommit(commit: GroupSecurityCommit): GroupSecurityCommit {
  const raw = exactOwnDataValues(
    commit,
    ['protocol', 'groupId', 'priorEpoch', 'epoch', 'payload'],
    'group commit',
    [],
    true,
  );
  const rawProtocol = exactOwnDataValues(
    raw.protocol,
    ['id', 'version'],
    'group commit protocol',
    [],
    true,
  );
  const snapshot: GroupSecurityCommit = {
    protocol: {
      id: rawProtocol.id as string,
      version: rawProtocol.version as number,
    },
    groupId: copyControlRecordBytes(
      raw.groupId,
      'group commit groupId',
      1,
      MAX_GROUP_ID_BYTES,
    ),
    priorEpoch: raw.priorEpoch as bigint,
    epoch: raw.epoch as bigint,
    payload: copyControlRecordBytes(
      raw.payload,
      'group commit payload',
      1,
      MAX_PROTOCOL_PAYLOAD_BYTES,
    ),
  };
  validateCommit(snapshot);
  return snapshot;
}

export function cloneGroupSecurityCommitResult(
  result: GroupSecurityCommitResult,
): GroupSecurityCommitResult {
  const raw = exactOwnDataValues(
    result,
    ['commit', 'welcomes', 'state', 'appliedMembership'],
    'provider commit result',
    [],
    true,
  );
  const commit = cloneCommit(raw.commit as GroupSecurityCommit);
  const state = clonePublicState(raw.state as GroupSecurityPublicState);
  const welcomes = validateWelcomes(
    raw.welcomes as ReadonlyArray<GroupWelcome>,
    commit,
  );
  const appliedMembership = cloneAppliedGroupMembershipDelta(
    raw.appliedMembership as AppliedGroupMembershipDelta,
  );
  return {
    commit,
    welcomes,
    state,
    appliedMembership,
  };
}

export function cloneGroupSecurityApplyResult(
  result: GroupSecurityApplyResult,
): GroupSecurityApplyResult {
  const raw = exactOwnDataValues(
    result,
    ['status', 'appliedMembership'],
    'provider apply result',
    ['state', 'memberId'],
    true,
  );
  if (raw.status === 'removed') {
    if (Object.prototype.hasOwnProperty.call(raw, 'state')) {
      throw new Error('removed provider cannot report a next-epoch state');
    }
    return {
      status: 'removed',
      memberId: copyControlRecordBytes(
        raw.memberId,
        'removed memberId',
        1,
        MAX_IDENTITY_BYTES,
      ),
      appliedMembership: cloneAppliedGroupMembershipDelta(
        raw.appliedMembership as AppliedGroupMembershipDelta,
      ),
    };
  }
  if (raw.status !== 'applied' && raw.status !== 'duplicate') {
    throw new Error('provider apply result is invalid');
  }
  const state = clonePublicState(raw.state as GroupSecurityPublicState);
  const appliedMembership = cloneAppliedGroupMembershipDelta(
    raw.appliedMembership as AppliedGroupMembershipDelta,
  );
  return {
    status: raw.status,
    state,
    appliedMembership,
  };
}

export function cloneAppliedGroupMembershipDelta(
  delta: AppliedGroupMembershipDelta,
): AppliedGroupMembershipDelta {
  const rawDelta = exactOwnDataValues(
    delta,
    ['changes'],
    'applied membership delta',
  );
  const rawChanges = snapshotExactArray(
    rawDelta.changes,
    'applied membership changes',
    0,
    MAX_MEMBERSHIP_CHANGES,
  );
  const changes: AppliedGroupMembershipChange[] = [];
  for (let index = 0; index < rawChanges.length; index++) {
    const label = `applied membership change ${index}`;
    const raw = exactOwnDataValues(
      rawChanges[index],
      ['kind', 'memberId'],
      label,
      ['keyPackageRef'],
    );
    const hasKeyPackageRef = Object.prototype.hasOwnProperty.call(
      raw,
      'keyPackageRef',
    );
    const memberId = copyControlRecordBytes(
      raw.memberId,
      `${label} memberId`,
      1,
      MAX_IDENTITY_BYTES,
    );
    if (raw.kind === 'remove') {
      if (hasKeyPackageRef) {
        throw new Error(`${label} has unexpected properties`);
      }
      changes.push({ kind: 'remove', memberId });
      continue;
    }
    if (
      (raw.kind !== 'add' && raw.kind !== 'update') ||
      !hasKeyPackageRef
    ) {
      throw new Error(`${label} has an invalid kind or shape`);
    }
    changes.push({
      kind: raw.kind,
      memberId,
      keyPackageRef: copyControlRecordBytes(
        raw.keyPackageRef,
        `${label} keyPackageRef`,
        1,
        MAX_IDENTITY_BYTES,
      ),
    });
  }
  const snapshot: AppliedGroupMembershipDelta = { changes };
  canonicalAppliedGroupMembershipDelta(snapshot);
  return snapshot;
}

export function cloneWelcome(welcome: GroupWelcome): GroupWelcome {
  return snapshotWelcome(welcome, 'Welcome');
}

export function cloneDelivery(
  delivery: GroupSecurityDelivery,
): GroupSecurityDelivery {
  const raw = exactOwnDataValues(
    delivery,
    ['controlRecord', 'welcomes'],
    'group-security delivery',
    ['commit'],
  );
  const commit =
    raw.commit === undefined
      ? undefined
      : cloneCommit(raw.commit as GroupSecurityCommit);
  const values = snapshotExactArray(
    raw.welcomes,
    'group-security delivery Welcomes',
    0,
    MAX_WELCOMES,
  );
  if (commit === undefined && values.length !== 0)
    throw new Error('Welcome delivery requires a commit');
  const capturedWelcomes = captureWelcomeInputs(values);
  const welcomes =
    commit === undefined
      ? []
      : validateWelcomes(capturedWelcomes.value, commit);
  return {
    controlRecord: snapshotControlRecord(
      raw.controlRecord,
      'group-security delivery control record',
    ),
    commit,
    welcomes,
  };
}

export function sameDelivery(
  a: GroupSecurityDelivery,
  b: GroupSecurityDelivery,
): boolean {
  const left = cloneDelivery(a);
  const right = cloneDelivery(b);
  if (
    !equalBytes(
      serializeMembershipControlRecord(left.controlRecord),
      serializeMembershipControlRecord(right.controlRecord),
    ) ||
    (left.commit === undefined) !== (right.commit === undefined) ||
    left.welcomes.length !== right.welcomes.length
  ) {
    return false;
  }
  if (left.commit !== undefined && right.commit !== undefined) {
    if (
      !sameProtocol(left.commit.protocol, right.commit.protocol) ||
      !equalBytes(left.commit.groupId, right.commit.groupId) ||
      left.commit.priorEpoch !== right.commit.priorEpoch ||
      left.commit.epoch !== right.commit.epoch ||
      !equalBytes(left.commit.payload, right.commit.payload)
    ) {
      return false;
    }
  }
  for (let index = 0; index < left.welcomes.length; index++) {
    const welcome = left.welcomes[index];
    const other = right.welcomes[index];
    if (
      !(
        sameProtocol(welcome.protocol, other.protocol) &&
        equalBytes(welcome.groupId, other.groupId) &&
        welcome.epoch === other.epoch &&
        equalBytes(
          welcome.recipientKeyPackageRef,
          other.recipientKeyPackageRef,
        ) &&
        equalBytes(welcome.payload, other.payload)
      )
    ) {
      return false;
    }
  }
  return true;
}

export function cloneStoreKey(key: GroupStateStoreKey): GroupStateStoreKey {
  return {
    protocol: { ...key.protocol },
    groupId: new Uint8Array(key.groupId),
  };
}

export function cloneReplayEntry(
  entry: GroupStateReplayEntry,
): GroupStateReplayEntry {
  return {
    recordId: new Uint8Array(entry.recordId),
    operationId:
      entry.operationId === undefined
        ? undefined
        : new Uint8Array(entry.operationId),
    epoch: entry.epoch,
    controlRecord: new Uint8Array(entry.controlRecord),
  };
}

export function compareReplayEntries(
  a: GroupStateReplayEntry,
  b: GroupStateReplayEntry,
): number {
  return a.epoch < b.epoch ? -1 : a.epoch > b.epoch ? 1 : 0;
}

export function compareOutboxEntries(
  a: GroupStateOutboxEntry,
  b: GroupStateOutboxEntry,
): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  if (a.createdAt !== b.createdAt) return a.createdAt - b.createdAt;
  return bytesToHex(a.id).localeCompare(bytesToHex(b.id));
}

export function fromHex(hex: string): Uint8Array {
  const bytes = tryDecodeLowercaseHex(hex, FIXED_ID_LENGTH);
  if (bytes === undefined) throw new Error('invalid fixed hex id');
  return bytes;
}
