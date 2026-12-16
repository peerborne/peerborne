import { DistributedSearchSigner, validateApplicationId } from './distributed-auth.js';
import { decodeBase64Url, encodeBase64Url, isRecord } from './encoding.js';
import { canonicalJsonString } from './canonical-hash.js';

export const MAX_DISTRIBUTED_SEARCH_REQUEST_BYTES = 64 * 1024;
const MAX_ENVELOPE_SIGNATURE_BYTES = 1024;

export function canonicalBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalJsonString(value));
}

export function encodeJson(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}

export function parseBoundedJson(input: unknown, maxBytes: number): unknown {
  let bytes: Uint8Array;
  if (typeof input === 'string') {
    if (input.length === 0 || input.length > maxBytes) {
      throw new TypeError('message size is invalid');
    }
    bytes = new TextEncoder().encode(input);
  } else if (input instanceof Uint8Array) {
    bytes = input;
  } else {
    let json: string;
    try {
      json = JSON.stringify(input);
    } catch {
      throw new TypeError('message is not valid JSON');
    }
    if (json === undefined) throw new TypeError('message is not valid JSON');
    bytes = new TextEncoder().encode(json);
  }
  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) throw new TypeError('message size is invalid');
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new TypeError('message is not valid JSON');
  }
}

export interface ParsedSignedEnvelope {
  readonly payload: unknown;
  readonly signerApplicationId: string;
  readonly signature: Uint8Array;
}

export function parseSignedDistributedEnvelope(
  input: unknown,
  payloadKey: string,
  maxBytes: number,
  label: string,
): ParsedSignedEnvelope {
  const parsed = parseBoundedJson(input, maxBytes);
  if (!isRecord(parsed)) throw new TypeError(`${label} must be an object`);
  assertExactKeys(parsed, [payloadKey, 'signerApplicationId', 'signature']);
  validateApplicationId(parsed.signerApplicationId);
  const signature = decodeBase64Url(parsed.signature, MAX_ENVELOPE_SIGNATURE_BYTES);
  return {
    payload: parsed[payloadKey],
    signerApplicationId: parsed.signerApplicationId,
    signature,
  };
}

export async function signDistributedEnvelope<K extends string, T>(
  payloadKey: K,
  payload: T,
  signer: DistributedSearchSigner,
  signingBytes: (signerApplicationId: string, payload: T) => Uint8Array,
): Promise<Record<K, T> & { signerApplicationId: string; signature: string }> {
  validateApplicationId(signer.applicationId);
  const signature = await signer.sign(signingBytes(signer.applicationId, payload));
  return {
    [payloadKey]: payload,
    signerApplicationId: signer.applicationId,
    signature: encodeBase64Url(signature),
  } as Record<K, T> & { signerApplicationId: string; signature: string };
}

export function assertExactKeys(
  value: Record<string, unknown>,
  required: string[],
  optional: string[] = [],
): void {
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) throw new TypeError(`missing property: ${key}`);
  }
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new TypeError(`unknown property: ${key}`);
  }
}

export function validateBoundedText(
  value: unknown,
  label: string,
  maxLength = 4096,
): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength ||
      /[\u0000-\u001f]/.test(value)) {
    throw new TypeError(`${label} is invalid`);
  }
}

export function validateUint64(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || !/^(0|[1-9]\d{0,19})$/.test(value) ||
      BigInt(value) > 18_446_744_073_709_551_615n) {
    throw new TypeError(`${label} must be a uint64 decimal string`);
  }
}
