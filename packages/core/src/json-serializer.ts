import { Base64 } from 'js-base64';
import { EPOCH_ID_LENGTH } from './epoch.js';
import { TIPS_HASH_LENGTH } from './tips-hash.js';
import { ECIES_P256_PUBLIC_KEY_LENGTH } from './ecies.js';
import { tryDecodeCanonicalBase64 } from './internal/base64.js';
import {
  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
} from './shared-protocol-request.js';
import { copyUnsharedUint8Array } from './internal/bytes.js';
import {
  serializeLoadSecurityCommitmentsForWire,
  deserializeLoadSecurityCommitmentsFromWire,
} from './load-security-state-wire.js';
import type { LoadSecurityCommitments } from './load-security-state.js';
import { ChangesSerializer } from './changes-serializer.js';
import { validateInitialLoadSignerAuthority } from './initial-load-trust.js';
import { CRDTLoadRequest, snapshotLoadRequest } from './crdt-load-request.js';
import { CRDTSyncMessage, isSyncMessageSignatureContext } from './crdt-sync-message.js';
import {
  LoadMessageSerializer,
  LoadRequestCompletionDetector,
} from './load-request-serializer.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import {
  deserializeInitialLoadChallengeFromWire,
  serializeInitialLoadChallengeForWire,
} from './initial-load-challenge.js';
import {
  CRDTChangeNodeWire,
  describeValue,
  deserializeChangeNodeFromJSON,
  serializeChangeNodeForJSON,
} from './merkle-dag-serialization.js';

function syncBinaryFieldBounds(
  field: string,
): readonly [number, number] | undefined {
  switch (field) {
    case 'welcomeEpochId':
    case 'pathUpdateEpochId':
      return [EPOCH_ID_LENGTH, EPOCH_ID_LENGTH];
    case 'tipsHash':
      return [TIPS_HASH_LENGTH, TIPS_HASH_LENGTH];
    case 'welcomeRecipientKemPublicKey':
      return [ECIES_P256_PUBLIC_KEY_LENGTH, ECIES_P256_PUBLIC_KEY_LENGTH];
    case 'eciesSealed':
      return [1, MAX_SHARED_PROTOCOL_REQUEST_BYTES];
    default:
      return undefined;
  }
}

function serializeSyncBinaryField(field: string, value: unknown): unknown {
  if (value === undefined) return value;
  if (field === 'signerAuthority') {
    validateInitialLoadSignerAuthority(value);
    return value;
  }
  if (field === 'loadChallenge')
    return serializeInitialLoadChallengeForWire(value as Uint8Array);
  if (field === 'loadSecurityState')
    return serializeLoadSecurityCommitmentsForWire(
      value as LoadSecurityCommitments,
    );
  const bounds = syncBinaryFieldBounds(field);
  return bounds === undefined
    ? value
    : Base64.fromUint8Array(
        copyUnsharedUint8Array(value, bounds[0], bounds[1], field),
      );
}

function deserializeSyncBinaryField(field: string, value: unknown): unknown {
  if (value === undefined) return value;
  if (field === 'signerAuthority') {
    validateInitialLoadSignerAuthority(value);
    return value;
  }
  if (field === 'loadChallenge')
    return deserializeInitialLoadChallengeFromWire(value);
  if (field === 'loadSecurityState')
    return deserializeLoadSecurityCommitmentsFromWire(value);
  const bounds = syncBinaryFieldBounds(field);
  if (bounds === undefined) return value;
  const decoded =
    typeof value === 'string'
      ? tryDecodeCanonicalBase64(value, bounds[1])
      : undefined;
  if (decoded === undefined || decoded.byteLength < bounds[0]) {
    throw new TypeError(`${field} must be bounded canonical base64`);
  }
  return decoded;
}

const INVALID_SERIALIZED_JSON = 'Invalid serialized JSON';
const numberValueOf = Number.prototype.valueOf;
const stringValueOf = String.prototype.valueOf;
const booleanValueOf = Boolean.prototype.valueOf;
const bigintValueOf = BigInt.prototype.valueOf;
const objectGetOwnPropertyDescriptors = Object.getOwnPropertyDescriptors;

function isJSONWhitespace(byte: number): boolean {
  return byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d;
}

/**
 * Scan top-level JSON-object framing one byte at a time. JSON.parse remains
 * responsible for syntax and schema validation; this scanner only identifies
 * the first point at which parsing cannot be an incomplete-input retry. UTF-8
 * bytes above ASCII cannot affect JSON structural delimiters.
 */
function createJSONObjectCompletionDetector(): LoadRequestCompletionDetector {
  let started = false;
  let depth = 0;
  let inString = false;
  let escaped = false;
  let complete = false;

  return (chunk: Uint8Array): boolean => {
    for (const byte of chunk) {
      if (complete) {
        if (!isJSONWhitespace(byte)) {
          throw new SyntaxError('Unexpected data after JSON load request');
        }
        continue;
      }

      if (!started) {
        if (isJSONWhitespace(byte)) continue;
        if (byte !== 0x7b) {
          throw new SyntaxError('JSON load request must be an object');
        }
        started = true;
        depth = 1;
        continue;
      }

      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (byte === 0x5c) {
          escaped = true;
        } else if (byte === 0x22) {
          inString = false;
        } else if (byte < 0x20) {
          throw new SyntaxError('Unescaped control byte in JSON string');
        }
        continue;
      }

      if (byte === 0x22) {
        inString = true;
      } else if (byte === 0x7b || byte === 0x5b) {
        depth++;
      } else if (byte === 0x7d || byte === 0x5d) {
        depth--;
        if (depth < 0) {
          throw new SyntaxError('Unexpected JSON closing delimiter');
        }
        complete = depth === 0;
      }
    }
    return complete;
  };
}

type PreparedJSONValue =
  | { readonly kind: 'omitted' }
  | { readonly kind: 'primitive'; readonly serialized: string }
  | { readonly kind: 'object'; readonly value: object };

function prepareJSONValue(holder: object, key: string): PreparedJSONValue {
  let value = Reflect.get(holder, key);
  // Native JSON.stringify uniquely consults BigInt.prototype.toJSON for a
  // primitive bigint before applying its otherwise-throwing bigint rule.
  if (
    (typeof value === 'object' && value !== null) ||
    typeof value === 'function' ||
    typeof value === 'bigint'
  ) {
    const toJSON = Reflect.get(
      typeof value === 'bigint' ? Object(value) : (value as object),
      'toJSON',
    );
    if (typeof toJSON === 'function') {
      value = Reflect.apply(toJSON, value, [key]);
    }
  }

  if (typeof value === 'object' && value !== null) {
    let isBoxedNumber = false;
    try {
      Reflect.apply(numberValueOf, value, []);
      isBoxedNumber = true;
    } catch {
      // Prototype lookalikes and Proxies are ordinary objects to JSON.stringify.
    }
    if (isBoxedNumber) {
      value = Number(value);
    } else {
      let isBoxedString = false;
      try {
        Reflect.apply(stringValueOf, value, []);
        isBoxedString = true;
      } catch {
        // Prototype lookalikes and Proxies are ordinary objects to JSON.stringify.
      }
      if (isBoxedString) {
        value = String(value);
      } else {
        try {
          value = Reflect.apply(booleanValueOf, value, []);
        } catch {
          try {
            value = Reflect.apply(bigintValueOf, value, []);
          } catch {
            // Other objects retain their ordinary JSON.stringify behavior.
          }
        }
      }
    }
  }

  switch (typeof value) {
    case 'string':
    case 'number':
    case 'boolean':
      return {
        kind: 'primitive',
        serialized: JSON.stringify(value)!,
      };
    case 'bigint':
      throw new TypeError('Do not know how to serialize a BigInt');
    case 'undefined':
    case 'function':
    case 'symbol':
      return { kind: 'omitted' };
    case 'object':
      return value === null
        ? { kind: 'primitive', serialized: 'null' }
        : { kind: 'object', value };
  }
}

function isStackOverflowError(err: unknown): boolean {
  // V8 and JavaScriptCore throw RangeError; SpiderMonkey throws InternalError.
  return (
    err instanceof RangeError ||
    (err instanceof Error && err.name === 'InternalError')
  );
}

function requireJSONObject(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new TypeError(`${what} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

/**
 * Stack-safe equivalent of `JSON.stringify(value)` without a replacer or
 * indentation. Primitive encoding is delegated to the native implementation;
 * arrays and objects are walked explicitly so a legitimate long Merkle
 * history cannot exhaust the JavaScript call stack. Object keys retain native
 * `Object.keys` order, unsupported array values become `null`, unsupported
 * object values are omitted, `toJSON` is honored, and ancestor cycles fail.
 */
function stringifyJSONIteratively(value: unknown): string | undefined {
  type ObjectFrame = {
    readonly kind: 'object';
    readonly value: object;
    readonly keys: string[];
    index: number;
    wroteValue: boolean;
  };
  type ArrayFrame = {
    readonly kind: 'array';
    readonly value: unknown[];
    readonly length: number;
    index: number;
  };
  type Task =
    | { readonly kind: 'value'; readonly value: PreparedJSONValue }
    | ObjectFrame
    | ArrayFrame;

  const rootHolder = { '': value };
  const root = prepareJSONValue(rootHolder, '');
  if (root.kind === 'omitted') return undefined;

  const output: string[] = [];
  const active = new WeakSet<object>();
  const pending: Task[] = [{ kind: 'value', value: root }];
  while (pending.length > 0) {
    const task = pending.pop()!;
    if (task.kind === 'value') {
      if (task.value.kind === 'primitive') {
        output.push(task.value.serialized);
        continue;
      }
      if (task.value.kind === 'omitted') {
        // Only container frames enqueue omitted values, and arrays translate
        // them to `null` before enqueueing. Object frames skip them entirely.
        continue;
      }
      const objectValue = task.value.value;
      if (active.has(objectValue)) {
        throw new TypeError('Converting circular structure to JSON');
      }
      active.add(objectValue);
      if (Array.isArray(objectValue)) {
        output.push('[');
        pending.push({
          kind: 'array',
          value: objectValue,
          length: objectValue.length,
          index: 0,
        });
      } else {
        output.push('{');
        pending.push({
          kind: 'object',
          value: objectValue,
          keys: Object.keys(objectValue),
          index: 0,
          wroteValue: false,
        });
      }
      continue;
    }

    if (task.kind === 'array') {
      if (task.index >= task.length) {
        output.push(']');
        active.delete(task.value);
        continue;
      }
      const index = task.index++;
      if (index > 0) output.push(',');
      pending.push(task);
      const prepared = prepareJSONValue(task.value, String(index));
      pending.push(
        prepared.kind === 'omitted'
          ? { kind: 'value', value: { kind: 'primitive', serialized: 'null' } }
          : { kind: 'value', value: prepared },
      );
      continue;
    }

    let prepared: PreparedJSONValue | undefined;
    let key: string | undefined;
    while (task.index < task.keys.length && prepared === undefined) {
      key = task.keys[task.index++]!;
      const candidate = prepareJSONValue(task.value, key);
      if (candidate.kind !== 'omitted') prepared = candidate;
    }
    if (prepared === undefined || key === undefined) {
      output.push('}');
      active.delete(task.value);
      continue;
    }
    if (task.wroteValue) output.push(',');
    task.wroteValue = true;
    output.push(JSON.stringify(key), ':');
    pending.push(task, { kind: 'value', value: prepared });
  }
  return output.join('');
}

/**
 * Transform enumerable own fields without changing their insertion order.
 *
 * Wire signatures cover the exact JSON bytes, so rebuilding an object in
 * schema order is not safe. Defining data properties also keeps keys such as
 * `__proto__` inert. Descriptors let us snapshot values without invoking
 * peer-controlled accessors.
 */
function transformOwnFieldsInOrder(
  source: object,
  transform: (field: string, value: unknown) => unknown,
): Record<string, unknown> {
  const descriptors = Reflect.apply(objectGetOwnPropertyDescriptors, Object, [
    source,
  ]) as PropertyDescriptorMap;
  const result: Record<string, unknown> = {};
  for (const field of Object.keys(descriptors)) {
    const descriptor = descriptors[field]!;
    if (descriptor.enumerable !== true) continue;
    if (!('value' in descriptor)) {
      throw new TypeError(
        `wire field ${JSON.stringify(field)} must be a data property`,
      );
    }
    Object.defineProperty(result, field, {
      configurable: true,
      enumerable: true,
      value: transform(field, descriptor.value),
      writable: true,
    });
  }
  return result;
}

export class JSONSerializer<ChangesType>
  implements
    ChangesSerializer<ChangesType>,
    SyncMessageSerializer<ChangesType>,
    LoadMessageSerializer
{
  /** Keep authenticated JSON field order while dropping unknown wire fields. */
  protected orderDecodedSyncFields(
    wire: Record<string, unknown>,
    decoded: CRDTSyncMessage<ChangesType>,
  ): CRDTSyncMessage<ChangesType> {
    const result = {} as CRDTSyncMessage<ChangesType>;
    for (const field of Object.keys(wire)) {
      const descriptor = Object.getOwnPropertyDescriptor(decoded, field);
      if (descriptor !== undefined && descriptor.value !== undefined) {
        Object.defineProperty(result, field, descriptor);
      }
    }
    return result;
  }

  createLoadRequestCompletionDetector(): LoadRequestCompletionDetector {
    return createJSONObjectCompletionDetector();
  }

  serialize(message: unknown): string {
    const serialized = JSON.stringify(message);
    if (serialized === undefined) {
      throw new TypeError('Top-level value is not JSON-serializable');
    }
    return serialized;
  }

  /**
   * Stack-safe writer for schema-normalized sync-message wire objects.
   *
   * Keep this separate from the public generic serializer: `JSON.stringify`
   * has observable cross-realm and boxed-primitive semantics that a focused
   * protocol writer must not claim to reproduce for arbitrary caller values.
   */
  protected serializeNormalizedSyncWireValue(message: unknown): string {
    const tag = message && typeof message === 'object'
      ? Object.getOwnPropertyDescriptor(message, 'signatureContext') : undefined;
    if (
      !tag ||
      tag.enumerable !== true ||
      !('value' in tag) ||
      !isSyncMessageSignatureContext(tag.value)
    ) {
      throw new TypeError('Sync message requires a supported signatureContext');
    }
    // Native stringify is far faster; the iterative writer only exists for
    // histories deep enough to exhaust the call stack.
    try {
      return JSON.stringify(message) as string;
    } catch (err) {
      if (!isStackOverflowError(err)) throw err;
    }
    return stringifyJSONIteratively(message) as string;
  }
  deserialize(message: string): unknown {
    try {
      return JSON.parse(message);
    } catch {
      console.error(INVALID_SERIALIZED_JSON);
      throw new SyntaxError(INVALID_SERIALIZED_JSON);
    }
  }

  encode(message: string): Uint8Array {
    const encoder = new TextEncoder();
    return encoder.encode(message);
  }
  decode(message: Uint8Array): string {
    const decoder = new TextDecoder();
    return decoder.decode(message);
  }

  serializeChanges(changes: ChangesType): Uint8Array {
    return this.encode(this.serialize(changes));
  }
  deserializeChanges(changes: Uint8Array): ChangesType {
    // Shape validated by subclass overrides; base class trusts JSON.parse output matches ChangesType
    return this.deserialize(this.decode(changes)) as ChangesType;
  }
  serializeSyncMessage(
    message: CRDTSyncMessage<ChangesType>,
  ): Uint8Array {
    const wire = transformOwnFieldsInOrder(message, (field, value) =>
      field === 'changes' && value !== undefined
        ? serializeChangeNodeForJSON(
            value as NonNullable<
              CRDTSyncMessage<ChangesType>['changes']
            >,
            (change) => change,
          )
        : serializeSyncBinaryField(field, value),
    );
    return this.encode(this.serializeNormalizedSyncWireValue(wire));
  }
  deserializeSyncMessage(
    message: Uint8Array,
  ): CRDTSyncMessage<ChangesType> {
    const raw = requireJSONObject(
      this.deserialize(this.decode(message)),
      'Sync message',
    );
    if (!isSyncMessageSignatureContext(raw.signatureContext)) {
      throw new TypeError('Sync message requires a supported signatureContext');
    }
    return transformOwnFieldsInOrder(raw, (field, value) =>
      field === 'changes' && value !== undefined
        ? deserializeChangeNodeFromJSON(
            value as CRDTChangeNodeWire<ChangesType>,
            (change) => change,
          )
        : deserializeSyncBinaryField(field, value),
    ) as CRDTSyncMessage<ChangesType>;
  }
  serializeLoadRequest(message: CRDTLoadRequest): Uint8Array {
    message = snapshotLoadRequest(message);
    const wire = transformOwnFieldsInOrder(message, (field, value) =>
      field === 'loadChallenge' && value !== undefined
        ? serializeInitialLoadChallengeForWire(value as Uint8Array)
        : value,
    );
    return this.encode(this.serialize(wire));
  }
  deserializeLoadRequest(message: Uint8Array): CRDTLoadRequest {
    const raw = requireJSONObject(
      this.deserialize(this.decode(message)),
      'Load request',
    );
    return snapshotLoadRequest(transformOwnFieldsInOrder(raw, (field, value) =>
      field === 'loadChallenge' && value !== undefined
        ? deserializeInitialLoadChallengeFromWire(value)
        : value,
    ));
  }
}

export abstract class EncodedChangesJSONSerializer<
  ChangesType,
  WireChangesType,
> extends JSONSerializer<ChangesType> {
  protected abstract encodeChangesForWire(
    changes: ChangesType,
  ): WireChangesType;

  protected abstract decodeChangesLeafFromWire(
    wire: WireChangesType,
  ): ChangesType;

  protected abstract encodeSnapshotStateForWire(state: unknown): unknown;

  protected abstract decodeSyncChangesFieldFromWire(
    raw: unknown,
    fieldLabel: 'snapshot.state' | 'keychainChanges',
  ): ChangesType;

  protected decodeCanonicalBase64(
    value: unknown,
    field: string,
    minBytes = 0,
    maxBytes = MAX_SHARED_PROTOCOL_REQUEST_BYTES,
  ): Uint8Array {
    if (typeof value !== 'string') {
      throw new Error(
        `Invalid sync message: '${field}' must be a string when present (got ${describeValue(
          value,
        )})`,
      );
    }
    const decoded = tryDecodeCanonicalBase64(value, maxBytes);
    if (decoded === undefined || decoded.byteLength < minBytes) {
      if (minBytes === maxBytes) {
        throw new Error(
          `Invalid sync message: '${field}' must be canonical base64 decoding to exactly ${minBytes} bytes`,
        );
      }
      throw new Error(
        `Invalid sync message: '${field}' must be canonical base64 decoding to ${minBytes}..${maxBytes} bytes`,
      );
    }
    return decoded;
  }

  override serializeSyncMessage(
    message: CRDTSyncMessage<ChangesType>,
  ): Uint8Array {
    if (message.signerAuthority !== undefined) {
      validateInitialLoadSignerAuthority(message.signerAuthority);
    }
    let snapshotForWire: Record<string, unknown> | undefined;
    if (message.snapshot) {
      snapshotForWire = {
        ...(message.snapshot as unknown as Record<string, unknown>),
      };
      const encodedState = this.encodeSnapshotStateForWire(
        snapshotForWire.state,
      );
      if (encodedState !== snapshotForWire.state) {
        snapshotForWire.state = encodedState;
      }
      if (snapshotForWire.signature instanceof Uint8Array) {
        snapshotForWire.signature = Base64.fromUint8Array(
          snapshotForWire.signature,
        );
      }
    }
    return this.encode(
      this.serializeNormalizedSyncWireValue({
        ...message,
        changes:
          message.changes === undefined
            ? undefined
            : serializeChangeNodeForJSON(message.changes, (leaf) =>
                this.encodeChangesForWire(leaf),
              ),
        keychainChanges:
          message.keychainChanges &&
          this.encodeChangesForWire(message.keychainChanges),
        welcomeEpochId:
          message.welcomeEpochId &&
          Base64.fromUint8Array(
            copyUnsharedUint8Array(
              message.welcomeEpochId,
              EPOCH_ID_LENGTH,
              EPOCH_ID_LENGTH,
              'welcomeEpochId',
            ),
          ),
        welcomeRecipient: message.welcomeRecipient,
        welcomeRecipientKemPublicKey:
          message.welcomeRecipientKemPublicKey &&
          Base64.fromUint8Array(
            copyUnsharedUint8Array(
              message.welcomeRecipientKemPublicKey,
              ECIES_P256_PUBLIC_KEY_LENGTH,
              ECIES_P256_PUBLIC_KEY_LENGTH,
              'welcomeRecipientKemPublicKey',
            ),
          ),
        eciesSealed:
          message.eciesSealed &&
          Base64.fromUint8Array(
            copyUnsharedUint8Array(
              message.eciesSealed,
              1,
              MAX_SHARED_PROTOCOL_REQUEST_BYTES,
              'eciesSealed',
            ),
          ),
        pathUpdate: message.pathUpdate,
        pathUpdateEpochId:
          message.pathUpdateEpochId &&
          Base64.fromUint8Array(
            copyUnsharedUint8Array(
              message.pathUpdateEpochId,
              EPOCH_ID_LENGTH,
              EPOCH_ID_LENGTH,
              'pathUpdateEpochId',
            ),
          ),
        tipsHash:
          message.tipsHash &&
          Base64.fromUint8Array(
            copyUnsharedUint8Array(
              message.tipsHash,
              TIPS_HASH_LENGTH,
              TIPS_HASH_LENGTH,
              'tipsHash',
            ),
          ),
        tips: message.tips,
        signerAuthority: message.signerAuthority,
        loadSecurityState:
          message.loadSecurityState === undefined
            ? undefined
            : serializeLoadSecurityCommitmentsForWire(
                message.loadSecurityState,
              ),
        loadChallenge:
          message.loadChallenge === undefined
            ? undefined
            : serializeInitialLoadChallengeForWire(message.loadChallenge),
        snapshot: snapshotForWire,
      }),
    );
  }

  override deserializeSyncMessage(
    message: Uint8Array,
  ): CRDTSyncMessage<ChangesType> {
    const decoded = this.deserialize(this.decode(message));
    if (
      typeof decoded !== 'object' ||
      decoded === null ||
      Array.isArray(decoded)
    ) {
      throw new Error(
        `Invalid sync message: expected a plain object (got ${describeValue(
          decoded,
        )})`,
      );
    }
    const raw = decoded as {
      documentId?: unknown;
      signatureContext?: unknown;
      changeId?: unknown;
      changes?: unknown;
      keychainChanges?: unknown;
      welcomeEpochId?: unknown;
      welcomeRecipient?: unknown;
      welcomeRecipientKemPublicKey?: unknown;
      eciesSealed?: unknown;
      pathUpdate?: unknown;
      pathUpdateEpochId?: unknown;
      tipsHash?: unknown;
      tips?: unknown;
      loadSecurityState?: unknown;
      loadChallenge?: unknown;
      signerAuthority?: unknown;
      snapshot?: unknown;
      signature?: unknown;
    };
    if (typeof raw.documentId !== 'string') {
      throw new Error(
        `Invalid sync message: 'documentId' must be a string (got ${describeValue(
          raw.documentId,
        )})`,
      );
    }
    if (!isSyncMessageSignatureContext(raw.signatureContext)) {
      throw new Error(
        `Invalid sync message: 'signatureContext' is not a supported exact tag (got ${describeValue(
          raw.signatureContext,
        )})`,
      );
    }
    if (raw.changeId !== undefined && typeof raw.changeId !== 'string') {
      throw new Error(
        `Invalid sync message: 'changeId' must be a string when present (got ${describeValue(
          raw.changeId,
        )})`,
      );
    }
    if (raw.signature !== undefined && typeof raw.signature !== 'string') {
      throw new Error(
        `Invalid sync message: 'signature' must be a string when present (got ${describeValue(
          raw.signature,
        )})`,
      );
    }

    let snapshot: Record<string, unknown> | undefined;
    if (raw.snapshot !== undefined) {
      if (
        raw.snapshot === null ||
        typeof raw.snapshot !== 'object' ||
        Array.isArray(raw.snapshot)
      ) {
        throw new Error(
          `Invalid sync message: 'snapshot' must be an object when present (got ${describeValue(
            raw.snapshot,
          )})`,
        );
      }
      snapshot = { ...(raw.snapshot as Record<string, unknown>) };
      if (snapshot.state !== undefined) {
        snapshot.state = this.decodeSyncChangesFieldFromWire(
          snapshot.state,
          'snapshot.state',
        );
      }
      if (snapshot.signature !== undefined) {
        snapshot.signature = this.decodeCanonicalBase64(
          snapshot.signature,
          'snapshot.signature',
          0,
          4096,
        );
      }
    }

    const keychainChanges =
      raw.keychainChanges === undefined
        ? undefined
        : this.decodeSyncChangesFieldFromWire(
            raw.keychainChanges,
            'keychainChanges',
          );

    const decodeOptionalBase64 = (
      value: unknown,
      field: string,
      minBytes: number,
      maxBytes: number,
    ): Uint8Array | undefined => {
      if (value === undefined) return undefined;
      return this.decodeCanonicalBase64(value, field, minBytes, maxBytes);
    };

    const welcomeEpochId = decodeOptionalBase64(
      raw.welcomeEpochId,
      'welcomeEpochId',
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
    );
    let welcomeRecipient: string | undefined;
    if (raw.welcomeRecipient !== undefined) {
      if (typeof raw.welcomeRecipient !== 'string') {
        throw new Error(
          `Invalid sync message: 'welcomeRecipient' must be a string when present (got ${describeValue(
            raw.welcomeRecipient,
          )})`,
        );
      }
      welcomeRecipient = raw.welcomeRecipient;
    }
    const welcomeRecipientKemPublicKey = decodeOptionalBase64(
      raw.welcomeRecipientKemPublicKey,
      'welcomeRecipientKemPublicKey',
      ECIES_P256_PUBLIC_KEY_LENGTH,
      ECIES_P256_PUBLIC_KEY_LENGTH,
    );
    const eciesSealed = decodeOptionalBase64(
      raw.eciesSealed,
      'eciesSealed',
      1,
      MAX_SHARED_PROTOCOL_REQUEST_BYTES,
    );

    let pathUpdate: unknown;
    if (raw.pathUpdate !== undefined) {
      if (
        raw.pathUpdate === null ||
        typeof raw.pathUpdate !== 'object' ||
        Array.isArray(raw.pathUpdate)
      ) {
        throw new Error(
          `Invalid sync message: 'pathUpdate' must be an object when present (got ${describeValue(
            raw.pathUpdate,
          )})`,
        );
      }
      pathUpdate = raw.pathUpdate;
    }
    const pathUpdateEpochId = decodeOptionalBase64(
      raw.pathUpdateEpochId,
      'pathUpdateEpochId',
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
    );
    const tipsHash = decodeOptionalBase64(
      raw.tipsHash,
      'tipsHash',
      TIPS_HASH_LENGTH,
      TIPS_HASH_LENGTH,
    );

    let tips: string[] | undefined;
    if (raw.tips !== undefined) {
      if (!Array.isArray(raw.tips)) {
        throw new Error(
          `Invalid sync message: 'tips' must be an array when present (got ${describeValue(
            raw.tips,
          )})`,
        );
      }
      for (const entry of raw.tips) {
        if (typeof entry !== 'string') {
          throw new Error(
            `Invalid sync message: 'tips' entries must be strings (got ${describeValue(
              entry,
            )})`,
          );
        }
      }
      tips = raw.tips as string[];
    }

    const loadSecurityState =
      raw.loadSecurityState === undefined
        ? undefined
        : deserializeLoadSecurityCommitmentsFromWire(raw.loadSecurityState);
    if (raw.signerAuthority !== undefined) {
      validateInitialLoadSignerAuthority(raw.signerAuthority);
    }
    const loadChallenge =
      raw.loadChallenge === undefined
        ? undefined
        : deserializeInitialLoadChallengeFromWire(raw.loadChallenge);

    return this.orderDecodedSyncFields(raw, {
      documentId: raw.documentId,
      signatureContext: raw.signatureContext,
      changeId: raw.changeId as string | undefined,
      signature: raw.signature as string | undefined,
      changes:
        raw.changes === undefined
          ? undefined
          : deserializeChangeNodeFromJSON(
              raw.changes as CRDTChangeNodeWire<WireChangesType>,
              (leaf) => this.decodeChangesLeafFromWire(leaf),
            ),
      keychainChanges,
      welcomeEpochId,
      welcomeRecipient,
      welcomeRecipientKemPublicKey,
      eciesSealed,
      pathUpdate: pathUpdate as CRDTSyncMessage<ChangesType>['pathUpdate'],
      pathUpdateEpochId,
      tipsHash,
      tips,
      loadSecurityState,
      loadChallenge,
      signerAuthority: raw.signerAuthority as string | undefined,
      snapshot: snapshot as CRDTSyncMessage<ChangesType>['snapshot'],
    });
  }
}
