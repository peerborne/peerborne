import {
  byteLengthOf,
  concatBytes,
  copyUnsharedUint8Array,
} from './internal/bytes.js';
import { encodeU16, encodeU32 } from './internal/big-endian.js';
import {
  ENCRYPTED_GROUP_STATE_VERSION,
  ENCRYPTED_KEY_PACKAGE_STATE_VERSION,
  type GroupKeyPackage,
  type GroupSecurityPublicState,
  type GroupStateProtector,
} from './group-security-provider-types.js';
import {
  ByteReader,
  cloneKeyPackage,
  clonePublicState,
  encodeAssociatedData,
  encodeKeyPackageAssociatedData,
  ENCRYPTED_GROUP_STATE_MAGIC,
  ENCRYPTED_KEY_PACKAGE_STATE_MAGIC,
  MAX_CIPHERTEXT_BYTES,
  MAX_ENCRYPTED_GROUP_STATE_SERIALIZED_BYTES,
  MAX_ENCRYPTED_KEY_PACKAGE_STATE_SERIALIZED_BYTES,
  MAX_GROUP_ID_BYTES,
  MAX_HASH_BYTES,
  MAX_KEY_PACKAGE_PAYLOAD_BYTES,
  MAX_KEY_PACKAGE_REFERENCE_BYTES,
  MAX_SHORT_BYTES,
  snapshotGroupStateCiphertext,
  validateKeyPackage,
  validateProtectorIdentity,
  validatePublicState,
} from './group-security-provider-codec.js';

const objectGetPrototypeOf = Object.getPrototypeOf;
const objectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const objectPrototypeHasOwnProperty = Object.prototype.hasOwnProperty;
const reflectApply = Reflect.apply;

const encryptedKeyPackageStateInstances = new WeakSet<object>();
const encryptedGroupStateInstances = new WeakSet<object>();
const encryptedKeyPackageStateConstructionToken = {};
const encryptedGroupStateConstructionToken = {};

function hasOwnEnvelopeOverride(
  value: object,
  properties: ReadonlyArray<string>,
): boolean {
  for (let index = 0; index < properties.length; index++) {
    if (
      reflectApply(objectPrototypeHasOwnProperty, value, [properties[index]])
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Ciphertext-only envelope for one pending KeyPackage's private material.
 * The public KeyPackage and intended document group are authenticated as
 * associated data so stored private material cannot be relabeled or reused in
 * another group's join.
 */
export class EncryptedKeyPackageState {
  readonly #keyPackageValue: GroupKeyPackage;
  readonly #algorithm: string;
  readonly #keyId: string;
  readonly #nonceValue: Uint8Array;
  readonly #ciphertextValue: Uint8Array;

  private constructor(
    constructionToken: typeof encryptedKeyPackageStateConstructionToken,
    keyPackageValue: GroupKeyPackage,
    algorithm: string,
    keyId: string,
    nonceValue: Uint8Array,
    ciphertextValue: Uint8Array,
  ) {
    if (constructionToken !== encryptedKeyPackageStateConstructionToken) {
      throw new TypeError('EncryptedKeyPackageState construction is private');
    }
    this.#keyPackageValue = keyPackageValue;
    this.#algorithm = algorithm;
    this.#keyId = keyId;
    this.#nonceValue = nonceValue;
    this.#ciphertextValue = ciphertextValue;
    encryptedKeyPackageStateInstances.add(this);
  }

  get keyPackage(): GroupKeyPackage {
    return cloneKeyPackage(this.#keyPackageValue);
  }

  /** Document group for which this one-time package may be consumed. */
  get groupId(): Uint8Array {
    return new Uint8Array(this.#keyPackageValue.groupId);
  }

  get algorithm(): string {
    return this.#algorithm;
  }

  get keyId(): string {
    return this.#keyId;
  }

  get nonce(): Uint8Array {
    return new Uint8Array(this.#nonceValue);
  }

  get ciphertext(): Uint8Array {
    return new Uint8Array(this.#ciphertextValue);
  }

  static async seal(
    keyPackage: GroupKeyPackage,
    privateState: Uint8Array,
    protector: GroupStateProtector,
  ): Promise<EncryptedKeyPackageState> {
    const snapshot = cloneKeyPackage(keyPackage);
    const privateStateSnapshot = copyUnsharedUint8Array(
      privateState,
      1,
      MAX_CIPHERTEXT_BYTES,
      'private KeyPackage state',
    );
    const algorithm = protector.algorithm;
    const keyId = protector.keyId;
    validateProtectorIdentity(algorithm, keyId);
    const associatedData = encodeKeyPackageAssociatedData(
      snapshot,
      algorithm,
      keyId,
    );
    const sealed = await protector.seal(
      privateStateSnapshot,
      associatedData,
    );
    const sealedSnapshot = snapshotGroupStateCiphertext(sealed);
    return new EncryptedKeyPackageState(
      encryptedKeyPackageStateConstructionToken,
      snapshot,
      algorithm,
      keyId,
      sealedSnapshot.nonce,
      sealedSnapshot.ciphertext,
    );
  }

  async open(protector: GroupStateProtector): Promise<Uint8Array> {
    const algorithm = protector.algorithm;
    const keyId = protector.keyId;
    if (algorithm !== this.algorithm || keyId !== this.keyId) {
      throw new Error(
        'KeyPackage protector does not match the envelope algorithm/keyId',
      );
    }
    const plaintext = await protector.open(
      { nonce: this.nonce, ciphertext: this.ciphertext },
      encodeKeyPackageAssociatedData(
        this.#keyPackageValue,
        this.#algorithm,
        this.#keyId,
      ),
    );
    return copyUnsharedUint8Array(
      plaintext,
      1,
      MAX_CIPHERTEXT_BYTES,
      'opened private KeyPackage state',
    );
  }

  serialize(): Uint8Array {
    return concatBytes([
      encodeKeyPackageAssociatedData(
        this.#keyPackageValue,
        this.#algorithm,
        this.#keyId,
      ),
      encodeU16(byteLengthOf(this.#nonceValue)),
      this.#nonceValue,
      encodeU32(byteLengthOf(this.#ciphertextValue)),
      this.#ciphertextValue,
    ]);
  }

  static deserialize(bytes: Uint8Array): EncryptedKeyPackageState {
    const reader = new ByteReader(
      bytes,
      'encrypted KeyPackage state',
      MAX_ENCRYPTED_KEY_PACKAGE_STATE_SERIALIZED_BYTES,
    );
    reader.expect(ENCRYPTED_KEY_PACKAGE_STATE_MAGIC, 'magic');
    const version = reader.u16('version');
    if (version !== ENCRYPTED_KEY_PACKAGE_STATE_VERSION) {
      throw new Error(`unsupported encrypted KeyPackage-state version ${version}`);
    }
    const keyPackage: GroupKeyPackage = {
      protocol: {
        id: reader.string16('protocol.id'),
        version: reader.u16('protocol.version'),
      },
      groupId: reader.bytes16('groupId', 1, MAX_GROUP_ID_BYTES),
      reference: reader.bytes16(
        'reference',
        1,
        MAX_KEY_PACKAGE_REFERENCE_BYTES,
      ),
      payload: reader.bytes32('payload', 1, MAX_KEY_PACKAGE_PAYLOAD_BYTES),
    };
    const algorithm = reader.string16('algorithm');
    const keyId = reader.string16('keyId');
    const nonce = reader.bytes16('nonce', 1, MAX_SHORT_BYTES);
    const ciphertext = reader.bytes32('ciphertext', 1, MAX_CIPHERTEXT_BYTES);
    reader.done();
    validateKeyPackage(keyPackage);
    validateProtectorIdentity(algorithm, keyId);
    return new EncryptedKeyPackageState(
      encryptedKeyPackageStateConstructionToken,
      keyPackage,
      algorithm,
      keyId,
      nonce,
      ciphertext,
    );
  }
}

Object.freeze(EncryptedKeyPackageState.prototype);
Object.freeze(EncryptedKeyPackageState);

const encryptedKeyPackageStatePrototype = EncryptedKeyPackageState.prototype;
const encryptedKeyPackageStateSerialize =
  encryptedKeyPackageStatePrototype.serialize;

export function isEncryptedKeyPackageState(
  value: unknown,
): value is EncryptedKeyPackageState {
  return (
    value !== null &&
    typeof value === 'object' &&
    encryptedKeyPackageStateInstances.has(value) &&
    objectGetPrototypeOf(value) === encryptedKeyPackageStatePrototype &&
    !hasOwnEnvelopeOverride(value, [
      'keyPackage',
      'groupId',
      'algorithm',
      'keyId',
      'nonce',
      'ciphertext',
      'open',
      'serialize',
    ]) &&
    objectGetOwnPropertyDescriptor(
      encryptedKeyPackageStatePrototype,
      'serialize',
    )?.value === encryptedKeyPackageStateSerialize
  );
}

/** Ciphertext-only, authenticated envelope for durable private group state. */
export class EncryptedGroupState {
  readonly #stateValue: GroupSecurityPublicState;
  readonly #algorithm: string;
  readonly #keyId: string;
  readonly #nonceValue: Uint8Array;
  readonly #ciphertextValue: Uint8Array;

  private constructor(
    constructionToken: typeof encryptedGroupStateConstructionToken,
    stateValue: GroupSecurityPublicState,
    algorithm: string,
    keyId: string,
    nonceValue: Uint8Array,
    ciphertextValue: Uint8Array,
  ) {
    if (constructionToken !== encryptedGroupStateConstructionToken) {
      throw new TypeError('EncryptedGroupState construction is private');
    }
    this.#stateValue = stateValue;
    this.#algorithm = algorithm;
    this.#keyId = keyId;
    this.#nonceValue = nonceValue;
    this.#ciphertextValue = ciphertextValue;
    encryptedGroupStateInstances.add(this);
  }

  get state(): GroupSecurityPublicState {
    return clonePublicState(this.#stateValue);
  }

  get algorithm(): string {
    return this.#algorithm;
  }

  get keyId(): string {
    return this.#keyId;
  }

  get nonce(): Uint8Array {
    return new Uint8Array(this.#nonceValue);
  }

  get ciphertext(): Uint8Array {
    return new Uint8Array(this.#ciphertextValue);
  }

  static async seal(
    state: GroupSecurityPublicState,
    privateState: Uint8Array,
    protector: GroupStateProtector,
  ): Promise<EncryptedGroupState> {
    const snapshot = clonePublicState(state);
    const privateStateSnapshot = copyUnsharedUint8Array(
      privateState,
      1,
      MAX_CIPHERTEXT_BYTES,
      'privateState',
    );
    const algorithm = protector.algorithm;
    const keyId = protector.keyId;
    validateProtectorIdentity(algorithm, keyId);
    const associatedData = encodeAssociatedData(
      snapshot,
      algorithm,
      keyId,
    );
    const sealed = await protector.seal(
      privateStateSnapshot,
      associatedData,
    );
    const sealedSnapshot = snapshotGroupStateCiphertext(sealed);
    return new EncryptedGroupState(
      encryptedGroupStateConstructionToken,
      snapshot,
      algorithm,
      keyId,
      sealedSnapshot.nonce,
      sealedSnapshot.ciphertext,
    );
  }

  async open(protector: GroupStateProtector): Promise<Uint8Array> {
    const algorithm = protector.algorithm;
    const keyId = protector.keyId;
    if (algorithm !== this.algorithm || keyId !== this.keyId) {
      throw new Error(
        'group-state protector does not match the envelope algorithm/keyId',
      );
    }
    const plaintext = await protector.open(
      { nonce: this.nonce, ciphertext: this.ciphertext },
      encodeAssociatedData(
        this.#stateValue,
        this.#algorithm,
        this.#keyId,
      ),
    );
    return copyUnsharedUint8Array(
      plaintext,
      1,
      MAX_CIPHERTEXT_BYTES,
      'opened private group state',
    );
  }

  serialize(): Uint8Array {
    const associatedData = encodeAssociatedData(
      this.#stateValue,
      this.#algorithm,
      this.#keyId,
    );
    return concatBytes([
      associatedData,
      encodeU16(byteLengthOf(this.#nonceValue)),
      this.#nonceValue,
      encodeU32(byteLengthOf(this.#ciphertextValue)),
      this.#ciphertextValue,
    ]);
  }

  static deserialize(bytes: Uint8Array): EncryptedGroupState {
    const reader = new ByteReader(
      bytes,
      'encrypted group state',
      MAX_ENCRYPTED_GROUP_STATE_SERIALIZED_BYTES,
    );
    reader.expect(ENCRYPTED_GROUP_STATE_MAGIC, 'magic');
    const version = reader.u16('version');
    if (version !== ENCRYPTED_GROUP_STATE_VERSION) {
      throw new Error(`unsupported encrypted group-state version ${version}`);
    }
    const protocol = {
      id: reader.string16('protocol.id'),
      version: reader.u16('protocol.version'),
    };
    const groupId = reader.bytes16('groupId', 1, MAX_GROUP_ID_BYTES);
    const epoch = reader.u64('epoch');
    const state: GroupSecurityPublicState = {
      protocol,
      groupId,
      epoch,
      confirmedTranscriptHash: reader.bytes16(
        'confirmedTranscriptHash',
        epoch === 0n ? 0 : 1,
        MAX_HASH_BYTES,
      ),
      treeHash: reader.bytes16('treeHash', 1, MAX_HASH_BYTES),
    };
    const algorithm = reader.string16('algorithm');
    const keyId = reader.string16('keyId');
    const nonce = reader.bytes16('nonce', 1, MAX_SHORT_BYTES);
    const ciphertext = reader.bytes32(
      'ciphertext',
      1,
      MAX_CIPHERTEXT_BYTES,
    );
    reader.done();
    validatePublicState(state);
    validateProtectorIdentity(algorithm, keyId);
    return new EncryptedGroupState(
      encryptedGroupStateConstructionToken,
      state,
      algorithm,
      keyId,
      nonce,
      ciphertext,
    );
  }
}

Object.freeze(EncryptedGroupState.prototype);
Object.freeze(EncryptedGroupState);

const encryptedGroupStatePrototype = EncryptedGroupState.prototype;
const encryptedGroupStateSerialize = encryptedGroupStatePrototype.serialize;

export function isEncryptedGroupState(
  value: unknown,
): value is EncryptedGroupState {
  return (
    value !== null &&
    typeof value === 'object' &&
    encryptedGroupStateInstances.has(value) &&
    objectGetPrototypeOf(value) === encryptedGroupStatePrototype &&
    !hasOwnEnvelopeOverride(value, [
      'state',
      'algorithm',
      'keyId',
      'nonce',
      'ciphertext',
      'open',
      'serialize',
    ]) &&
    objectGetOwnPropertyDescriptor(
      encryptedGroupStatePrototype,
      'serialize',
    )?.value === encryptedGroupStateSerialize
  );
}
