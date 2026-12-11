import { defineEnumerableDataProperty } from './internal/data-property.js';
import {
  bufferOf,
  byteLengthOf,
  byteOffsetOf,
  concatBytes,
  copyUnsharedUint8Array,
  equalBytes,
} from './internal/bytes.js';
import {
  asciiBytes,
  encodeU16,
  encodeU64,
  lengthPrefixed16,
  lengthPrefixed32,
  requireU64,
} from './internal/big-endian.js';
import {
  isCanonicalIdentifier,
  isCanonicalProtocol,
} from './internal/protocol-identifier.js';
import {
  ENCRYPTED_GROUP_STATE_VERSION,
  ENCRYPTED_KEY_PACKAGE_STATE_VERSION,
  type AppliedGroupMembershipChange,
  type AppliedGroupMembershipDelta,
  type GroupKeyPackage,
  type GroupSecurityProtocol,
  type GroupSecurityPublicState,
  type GroupStateCiphertext,
} from './group-security-provider-types.js';

export const ENCRYPTED_GROUP_STATE_MAGIC = new Uint8Array([
  0x53, 0x57, 0x4d, 0x47, 0x53, 0x30, 0x30, 0x31,
]);
export const ENCRYPTED_KEY_PACKAGE_STATE_MAGIC = new Uint8Array([
  0x53, 0x57, 0x4d, 0x4b, 0x50, 0x30, 0x30, 0x31,
]);
const APPLIED_MEMBERSHIP_DELTA_DOMAIN = asciiBytes(
  'peerborne/group-security-applied-membership-delta/v1\0',
);

export const MAX_SHORT_BYTES = 0xffff;
export const MAX_GROUP_ID_BYTES = 1024;
export const MAX_HASH_BYTES = 128;
const MAX_MEMBER_ID_BYTES = 512;
export const MAX_KEY_PACKAGE_REFERENCE_BYTES = 512;
export const MAX_KEY_PACKAGE_PAYLOAD_BYTES = 4 * 1024 * 1024;
const MAX_MEMBERSHIP_CHANGES = 4096;
export const MAX_CIPHERTEXT_BYTES = 64 * 1024 * 1024;
const MAX_PROTOCOL_ID_BYTES = 128;
const MAX_PROTECTOR_ALGORITHM_BYTES = 128;
const MAX_PROTECTOR_KEY_ID_BYTES = 256;
export const MAX_ENCRYPTED_KEY_PACKAGE_STATE_SERIALIZED_BYTES =
  32 +
  MAX_PROTOCOL_ID_BYTES +
  MAX_GROUP_ID_BYTES +
  MAX_KEY_PACKAGE_REFERENCE_BYTES +
  MAX_KEY_PACKAGE_PAYLOAD_BYTES +
  MAX_PROTECTOR_ALGORITHM_BYTES +
  MAX_PROTECTOR_KEY_ID_BYTES +
  MAX_SHORT_BYTES +
  MAX_CIPHERTEXT_BYTES;
export const MAX_ENCRYPTED_GROUP_STATE_SERIALIZED_BYTES =
  38 +
  MAX_PROTOCOL_ID_BYTES +
  MAX_GROUP_ID_BYTES +
  MAX_HASH_BYTES * 2 +
  MAX_PROTECTOR_ALGORITHM_BYTES +
  MAX_PROTECTOR_KEY_ID_BYTES +
  MAX_SHORT_BYTES +
  MAX_CIPHERTEXT_BYTES;

const objectGetPrototypeOf = Object.getPrototypeOf;
const objectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const objectGetOwnPropertyDescriptors = Object.getOwnPropertyDescriptors;
const objectPrototype = Object.prototype;
const arrayIsArray = Array.isArray;
const arrayPrototype = Array.prototype;
const numberIsSafeInteger = Number.isSafeInteger;
const reflectApply = Reflect.apply;
const reflectOwnKeys = Reflect.ownKeys;
const uint8ArraySubarray = Uint8Array.prototype.subarray;

function appendArrayValue<T>(target: T[], value: T): void {
  defineEnumerableDataProperty(target, target.length, value);
}

/** Canonical, protocol-neutral encoding used to bind provider-applied changes. */
export function canonicalAppliedGroupMembershipDelta(
  delta: AppliedGroupMembershipDelta,
): Uint8Array {
  const snapshot = snapshotAppliedGroupMembershipDelta(delta);
  const parts: Uint8Array[] = [
    APPLIED_MEMBERSHIP_DELTA_DOMAIN,
    encodeU16(snapshot.changes.length),
  ];
  const memberIds = new Set<string>();
  const keyPackageRefs = new Set<string>();
  for (let index = 0; index < snapshot.changes.length; index++) {
    const change = snapshot.changes[index];
    const label = `applied membership change ${index}`;
    const memberKey = byteKey(change.memberId);
    if (memberIds.has(memberKey)) {
      throw new Error(`${label} duplicates a memberId`);
    }
    memberIds.add(memberKey);
    if (change.kind === 'remove') {
      appendArrayValue(parts, new Uint8Array([2]));
      appendArrayValue(parts, lengthPrefixed16(change.memberId));
      continue;
    }
    const keyPackageRef = byteKey(change.keyPackageRef);
    if (keyPackageRefs.has(keyPackageRef)) {
      throw new Error(`${label} duplicates a keyPackageRef`);
    }
    keyPackageRefs.add(keyPackageRef);
    appendArrayValue(
      parts,
      new Uint8Array([change.kind === 'add' ? 1 : 3]),
    );
    appendArrayValue(parts, lengthPrefixed16(change.memberId));
    appendArrayValue(parts, lengthPrefixed16(change.keyPackageRef));
  }
  return concatBytes(parts);
}

export function snapshotGroupStateCiphertext(
  sealed: unknown,
): GroupStateCiphertext {
  const raw = exactPlainDataValues(
    sealed,
    'sealed group state',
    ['nonce', 'ciphertext'],
  );
  return {
    nonce: copyUnsharedUint8Array(
      raw.nonce,
      1,
      MAX_SHORT_BYTES,
      'nonce',
    ),
    ciphertext: copyUnsharedUint8Array(
      raw.ciphertext,
      1,
      MAX_CIPHERTEXT_BYTES,
      'ciphertext',
    ),
  };
}

function snapshotAppliedGroupMembershipDelta(
  delta: AppliedGroupMembershipDelta,
): AppliedGroupMembershipDelta {
  const deltaValues = exactPlainDataValues(
    delta,
    'applied membership delta',
    ['changes'],
  );
  const values = strictArraySnapshot(
    deltaValues.changes,
    'applied membership delta changes',
    0,
    MAX_MEMBERSHIP_CHANGES,
  );
  const changes: AppliedGroupMembershipChange[] = new Array(values.length);
  for (let index = 0; index < values.length; index++) {
    defineEnumerableDataProperty(
      changes,
      index,
      snapshotAppliedMembershipChange(
        values[index],
        `applied membership change ${index}`,
      ),
    );
  }
  return { changes };
}

function snapshotAppliedMembershipChange(
  value: unknown,
  label: string,
): AppliedGroupMembershipChange {
  const descriptors = plainDataDescriptors(value, label);
  const kind = descriptorDataValue(descriptors, 'kind', label);
  const expected =
    kind === 'remove'
      ? ['kind', 'memberId']
      : kind === 'add' || kind === 'update'
        ? ['kind', 'memberId', 'keyPackageRef']
        : undefined;
  if (expected === undefined) {
    throw new Error(`${label} has an invalid kind`);
  }
  requireExactDescriptorKeys(descriptors, label, expected);
  const memberId = copyUnsharedUint8Array(
    descriptorDataValue(descriptors, 'memberId', label),
    1,
    MAX_MEMBER_ID_BYTES,
    `${label} memberId`,
  );
  if (kind === 'remove') return { kind, memberId };
  return {
    kind: kind as 'add' | 'update',
    memberId,
    keyPackageRef: copyUnsharedUint8Array(
      descriptorDataValue(descriptors, 'keyPackageRef', label),
      1,
      MAX_KEY_PACKAGE_REFERENCE_BYTES,
      `${label} keyPackageRef`,
    ),
  };
}

function exactPlainDataValues(
  value: unknown,
  label: string,
  expectedKeys: ReadonlyArray<string>,
): Record<string, unknown> {
  const descriptors = plainDataDescriptors(value, label);
  requireExactDescriptorKeys(descriptors, label, expectedKeys);
  const result: Record<string, unknown> = {};
  for (let index = 0; index < expectedKeys.length; index++) {
    const key = expectedKeys[index];
    defineEnumerableDataProperty(
      result,
      key,
      descriptorDataValue(descriptors, key, label),
    );
  }
  return result;
}

function plainDataDescriptors(
  value: unknown,
  label: string,
): Record<PropertyKey, PropertyDescriptor> {
  if (value === null || typeof value !== 'object') {
    throw new Error(`${label} must be a plain object`);
  }
  try {
    const prototype = objectGetPrototypeOf(value);
    if (prototype !== objectPrototype && prototype !== null) {
      throw new Error(`${label} must be a plain object`);
    }
    return objectGetOwnPropertyDescriptors(value);
  } catch {
    throw new Error(`${label} must be a plain object`);
  }
}

function descriptorDataValue(
  descriptors: Record<PropertyKey, PropertyDescriptor>,
  key: string,
  label: string,
): unknown {
  const descriptor = descriptors[key];
  if (
    descriptor === undefined ||
    !descriptor.enumerable ||
    !('value' in descriptor)
  ) {
    throw new Error(`${label} must contain only enumerable data properties`);
  }
  return descriptor.value;
}

function requireExactDescriptorKeys(
  descriptors: Record<PropertyKey, PropertyDescriptor>,
  label: string,
  expectedKeys: ReadonlyArray<string>,
): void {
  const keys = reflectOwnKeys(descriptors);
  if (keys.length !== expectedKeys.length) {
    throw new Error(`${label} has unexpected or missing fields`);
  }
  for (let index = 0; index < keys.length; index++) {
    const key = keys[index];
    let expected = false;
    if (typeof key === 'string') {
      for (
        let expectedIndex = 0;
        expectedIndex < expectedKeys.length;
        expectedIndex++
      ) {
        if (key === expectedKeys[expectedIndex]) {
          expected = true;
          break;
        }
      }
    }
    if (!expected) {
      throw new Error(`${label} has unexpected or missing fields`);
    }
  }
}

function strictArraySnapshot(
  value: unknown,
  label: string,
  minimum: number,
  maximum: number,
): unknown[] {
  let isArray: boolean;
  let prototype: object | null;
  let lengthDescriptor: PropertyDescriptor | undefined;
  try {
    isArray = reflectApply(arrayIsArray, Array, [value]) as boolean;
    prototype = isArray ? objectGetPrototypeOf(value) : null;
    lengthDescriptor = isArray
      ? objectGetOwnPropertyDescriptor(value, 'length')
      : undefined;
  } catch {
    throw new Error(`${label} must be a bounded plain array`);
  }
  const length =
    lengthDescriptor !== undefined && 'value' in lengthDescriptor
      ? lengthDescriptor.value
      : undefined;
  if (
    !isArray ||
    prototype !== arrayPrototype ||
    !numberIsSafeInteger(length) ||
    (length as number) < minimum ||
    (length as number) > maximum
  ) {
    throw new Error('applied membership delta has an invalid change count');
  }
  let keys: PropertyKey[];
  try {
    keys = reflectOwnKeys(value as object);
  } catch {
    throw new Error(`${label} must be a bounded plain array`);
  }
  let hasLength = false;
  for (let index = 0; index < keys.length; index++) {
    if (keys[index] === 'length') {
      hasLength = true;
      break;
    }
  }
  if (keys.length !== (length as number) + 1 || !hasLength) {
    throw new Error(`${label} must not be sparse or contain extra properties`);
  }
  const result = new Array<unknown>(length as number);
  for (let index = 0; index < result.length; index++) {
    const descriptor = objectGetOwnPropertyDescriptor(value, index);
    if (
      descriptor === undefined ||
      !descriptor.enumerable ||
      !('value' in descriptor)
    ) {
      throw new Error(`${label} must contain only own data properties`);
    }
    defineEnumerableDataProperty(result, index, descriptor.value);
  }
  return result;
}

function snapshotOwnDataFields(
  value: unknown,
  label: string,
  fields: ReadonlyArray<string>,
): Record<string, unknown> {
  if (value === null || typeof value !== 'object') {
    throw new Error(`${label} must be a plain object`);
  }
  let prototype: object | null;
  try {
    prototype = objectGetPrototypeOf(value);
  } catch {
    throw new Error(`${label} must be a plain object`);
  }
  if (prototype !== objectPrototype && prototype !== null) {
    throw new Error(`${label} must be a plain object`);
  }
  const result: Record<string, unknown> = {};
  for (let index = 0; index < fields.length; index++) {
    const field = fields[index];
    let descriptor: PropertyDescriptor | undefined;
    try {
      descriptor = objectGetOwnPropertyDescriptor(value, field);
    } catch {
      throw new Error(`${label} must contain only own data properties`);
    }
    if (
      descriptor === undefined ||
      !descriptor.enumerable ||
      !('value' in descriptor)
    ) {
      throw new Error(`${label} must contain only own data properties`);
    }
    defineEnumerableDataProperty(result, field, descriptor.value);
  }
  return result;
}

function byteKey(value: Uint8Array): string {
  const hex = '0123456789abcdef';
  let result = '';
  const length = byteLengthOf(value);
  for (let index = 0; index < length; index++) {
    const byte = value[index];
    result += hex[(byte >>> 4) & 0x0f] + hex[byte & 0x0f];
  }
  return result;
}

/** SHA-256 commitment to the domain-separated canonical applied delta. */
export async function appliedGroupMembershipDeltaHash(
  delta: AppliedGroupMembershipDelta,
): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest(
      'SHA-256',
      canonicalAppliedGroupMembershipDelta(delta) as BufferSource,
    ),
  );
}

export function encodeAssociatedData(
  state: GroupSecurityPublicState,
  algorithm: string,
  keyId: string,
): Uint8Array {
  validatePublicState(state);
  validateProtectorIdentity(algorithm, keyId);
  return concatBytes([
    ENCRYPTED_GROUP_STATE_MAGIC,
    encodeU16(ENCRYPTED_GROUP_STATE_VERSION),
    lengthPrefixed16(new TextEncoder().encode(state.protocol.id)),
    encodeU16(state.protocol.version),
    lengthPrefixed16(state.groupId),
    encodeU64(state.epoch),
    lengthPrefixed16(state.confirmedTranscriptHash),
    lengthPrefixed16(state.treeHash),
    lengthPrefixed16(new TextEncoder().encode(algorithm)),
    lengthPrefixed16(new TextEncoder().encode(keyId)),
  ]);
}

export function encodeKeyPackageAssociatedData(
  keyPackage: GroupKeyPackage,
  algorithm: string,
  keyId: string,
): Uint8Array {
  validateKeyPackage(keyPackage);
  validateProtectorIdentity(algorithm, keyId);
  return concatBytes([
    ENCRYPTED_KEY_PACKAGE_STATE_MAGIC,
    encodeU16(ENCRYPTED_KEY_PACKAGE_STATE_VERSION),
    lengthPrefixed16(new TextEncoder().encode(keyPackage.protocol.id)),
    encodeU16(keyPackage.protocol.version),
    lengthPrefixed16(keyPackage.groupId),
    lengthPrefixed16(keyPackage.reference),
    lengthPrefixed32(keyPackage.payload),
    lengthPrefixed16(new TextEncoder().encode(algorithm)),
    lengthPrefixed16(new TextEncoder().encode(keyId)),
  ]);
}

export function cloneKeyPackage(keyPackage: GroupKeyPackage): GroupKeyPackage {
  const raw = snapshotOwnDataFields(
    keyPackage,
    'KeyPackage',
    ['protocol', 'groupId', 'reference', 'payload'],
  );
  const rawProtocol = snapshotOwnDataFields(
    raw.protocol,
    'KeyPackage protocol',
    ['id', 'version'],
  );
  const snapshot: GroupKeyPackage = {
    protocol: {
      id: rawProtocol.id as string,
      version: rawProtocol.version as number,
    },
    groupId: copyUnsharedUint8Array(
      raw.groupId,
      1,
      MAX_GROUP_ID_BYTES,
      'KeyPackage groupId',
    ),
    reference: copyUnsharedUint8Array(
      raw.reference,
      1,
      MAX_KEY_PACKAGE_REFERENCE_BYTES,
      'KeyPackage reference',
    ),
    payload: copyUnsharedUint8Array(
      raw.payload,
      1,
      MAX_KEY_PACKAGE_PAYLOAD_BYTES,
      'KeyPackage payload',
    ),
  };
  validateKeyPackage(snapshot);
  return snapshot;
}

export function validateKeyPackage(keyPackage: GroupKeyPackage): void {
  if (keyPackage === null || typeof keyPackage !== 'object') {
    throw new Error('KeyPackage must be an object');
  }
  validateProtocol(keyPackage.protocol);
  validateBytes(
    keyPackage.groupId,
    'KeyPackage groupId',
    1,
    MAX_GROUP_ID_BYTES,
  );
  validateBytes(
    keyPackage.reference,
    'KeyPackage reference',
    1,
    MAX_KEY_PACKAGE_REFERENCE_BYTES,
  );
  validateBytes(
    keyPackage.payload,
    'KeyPackage payload',
    1,
    MAX_KEY_PACKAGE_PAYLOAD_BYTES,
  );
}

export function clonePublicState(
  state: GroupSecurityPublicState,
): GroupSecurityPublicState {
  const raw = snapshotOwnDataFields(
    state,
    'group public state',
    [
      'protocol',
      'groupId',
      'epoch',
      'confirmedTranscriptHash',
      'treeHash',
    ],
  );
  const rawProtocol = snapshotOwnDataFields(
    raw.protocol,
    'group public state protocol',
    ['id', 'version'],
  );
  const snapshot: GroupSecurityPublicState = {
    protocol: {
      id: rawProtocol.id as string,
      version: rawProtocol.version as number,
    },
    groupId: copyUnsharedUint8Array(
      raw.groupId,
      1,
      MAX_GROUP_ID_BYTES,
      'groupId',
    ),
    epoch: raw.epoch as bigint,
    confirmedTranscriptHash: copyUnsharedUint8Array(
      raw.confirmedTranscriptHash,
      raw.epoch === 0n ? 0 : 1,
      MAX_HASH_BYTES,
      'confirmedTranscriptHash',
    ),
    treeHash: copyUnsharedUint8Array(
      raw.treeHash,
      1,
      MAX_HASH_BYTES,
      'treeHash',
    ),
  };
  validatePublicState(snapshot);
  return snapshot;
}

export function validatePublicState(state: GroupSecurityPublicState): void {
  if (state === null || typeof state !== 'object') {
    throw new Error('group public state must be an object');
  }
  validateProtocol(state.protocol);
  validateBytes(state.groupId, 'groupId', 1, MAX_GROUP_ID_BYTES);
  requireU64(state.epoch, 'epoch');
  validateBytes(
    state.confirmedTranscriptHash,
    'confirmedTranscriptHash',
    state.epoch === 0n ? 0 : 1,
    MAX_HASH_BYTES,
  );
  validateBytes(state.treeHash, 'treeHash', 1, MAX_HASH_BYTES);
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

export function validateProtectorIdentity(
  algorithm: string,
  keyId: string,
): void {
  if (
    !isCanonicalIdentifier(algorithm) ||
    typeof keyId !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,255}$/.test(keyId)
  ) {
    throw new Error('invalid group-state protector algorithm/keyId');
  }
}

export function validateBytes(
  value: Uint8Array,
  field: string,
  minimum: number,
  maximum: number,
): void {
  let length: number;
  try {
    length = byteLengthOf(value);
  } catch {
    throw new Error(`${field} has an invalid length`);
  }
  if (length < minimum || length > maximum) {
    throw new Error(`${field} has an invalid length`);
  }
}

export class ByteReader {
  private offset = 0;
  private readonly bytes: Uint8Array;

  constructor(
    value: Uint8Array,
    private readonly label: string,
    maximumLength: number,
  ) {
    this.bytes = copyUnsharedUint8Array(value, 0, maximumLength, label);
  }

  expect(expected: Uint8Array, field: string): void {
    const actual = this.take(byteLengthOf(expected), field);
    if (!equalBytes(actual, expected)) throw new Error(`invalid ${field}`);
  }

  u16(field: string): number {
    const bytes = this.take(2, field);
    const value = new DataView(bufferOf(bytes), byteOffsetOf(bytes), 2);
    return value.getUint16(0, false);
  }

  u32(field: string): number {
    const bytes = this.take(4, field);
    return new DataView(bufferOf(bytes), byteOffsetOf(bytes), 4).getUint32(
      0,
      false,
    );
  }

  u64(field: string): bigint {
    const bytes = this.take(8, field);
    return new DataView(bufferOf(bytes), byteOffsetOf(bytes), 8).getBigUint64(
      0,
      false,
    );
  }

  bytes16(field: string, minimum: number, maximum: number): Uint8Array {
    const length = this.u16(`${field} length`);
    this.validateLength(length, field, minimum, maximum);
    return new Uint8Array(this.take(length, field));
  }

  bytes32(field: string, minimum: number, maximum: number): Uint8Array {
    const length = this.u32(`${field} length`);
    this.validateLength(length, field, minimum, maximum);
    return new Uint8Array(this.take(length, field));
  }

  string16(field: string): string {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(
      this.bytes16(field, 1, MAX_SHORT_BYTES),
    );
    if (!/^[\x20-\x7e]+$/.test(decoded)) {
      throw new Error(`${field} must be printable ASCII`);
    }
    return decoded;
  }

  done(): void {
    if (this.offset !== byteLengthOf(this.bytes)) {
      throw new Error(`${this.label} has trailing bytes`);
    }
  }

  private take(length: number, field: string): Uint8Array {
    if (length < 0 || this.offset + length > byteLengthOf(this.bytes)) {
      throw new Error(`${this.label} is truncated at ${field}`);
    }
    const value = reflectApply(uint8ArraySubarray, this.bytes, [
      this.offset,
      this.offset + length,
    ]) as Uint8Array;
    this.offset += length;
    return value;
  }

  private validateLength(
    length: number,
    field: string,
    minimum: number,
    maximum: number,
  ): void {
    if (length < minimum || length > maximum) {
      throw new Error(`${field} has an invalid length ${length}`);
    }
  }
}
