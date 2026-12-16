/**
 * Lightweight UCAN (User Controlled Authorization Networks) implementation
 * for Peerborne's decentralized authorization.
 *
 * UCANs are self-contained authorization tokens that support:
 * - Delegation chains: authority flows from document creator through intermediaries
 * - Attenuation: delegated permissions can only be narrowed, never broadened
 * - Offline verification: no authority lookup needed
 * - Revocation: revoking a token invalidates all downstream delegations
 */

import { findUnauthorizedCapability } from './capabilities.js';
import { randomHex } from './internal/random.js';

/**
 * A UCAN token for Peerborne document authorization.
 */
export interface UCAN {
  /** Version of the UCAN spec */
  version: '0.1.0';

  /** Issuer's public key (who is granting this capability), Base64-encoded */
  issuer: string;

  /** Audience's public key (who receives this capability), Base64-encoded */
  audience: string;

  /** Capabilities being granted */
  capabilities: UCANCapability[];

  /** Expiration timestamp (seconds since epoch), or null for no expiration */
  expiration: number | null;

  /** Not-before timestamp (seconds since epoch), or null */
  notBefore: number | null;

  /** Nonce for uniqueness */
  nonce: string;

  /** Optional proof chain (parent UCANs that authorize this delegation) */
  proofs: string[]; // Base64-encoded parent UCANs

  /** Signature of the token payload by the issuer */
  signature: string;
}

/**
 * A capability granted by a UCAN.
 */
export interface UCANCapability {
  /** The resource (document ID) */
  resource: string;
  /** The capability (e.g., "/doc/write") */
  ability: string;
}

/**
 * Payload of a UCAN (everything except the signature).
 */
export type UCANPayload = Omit<UCAN, 'signature'>;

/**
 * Create a new UCAN token.
 */
export async function createUCAN(
  issuerPrivateKey: CryptoKey,
  issuerPublicKeyBase64: string,
  audiencePublicKeyBase64: string,
  capabilities: UCANCapability[],
  proofs: string[] = [],
  options?: {
    expiration?: number | null;
    notBefore?: number | null;
  }
): Promise<UCAN> {
  const payload: UCANPayload = {
    version: '0.1.0',
    issuer: issuerPublicKeyBase64,
    audience: audiencePublicKeyBase64,
    capabilities,
    expiration: options?.expiration ?? null,
    notBefore: options?.notBefore ?? null,
    nonce: randomHex(16),
    proofs,
  };

  const payloadBytes = new TextEncoder().encode(canonicalPayloadString(payload));
  const signatureBytes = await crypto.subtle.sign(
    { name: 'ECDSA', hash: { name: 'SHA-384' } },
    issuerPrivateKey,
    payloadBytes
  );

  return {
    ...payload,
    signature: uint8ArrayToBase64(new Uint8Array(signatureBytes)),
  };
}

const MAX_SERIALIZED_UCAN_LENGTH = 64 * 1024;
const MAX_UCAN_CAPABILITIES = 64;
const MAX_UCAN_PROOFS = 16;
const MAX_UCAN_CHAIN_VALIDATIONS = 64;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertValidUCANShape(value: unknown): UCAN {
  if (!isPlainRecord(value)) {
    throw new TypeError('UCAN must be a plain object');
  }
  if (value.version !== '0.1.0') {
    throw new TypeError('UCAN version must be "0.1.0"');
  }
  if (typeof value.issuer !== 'string' || value.issuer.length === 0) {
    throw new TypeError('UCAN issuer must be a non-empty string');
  }
  if (typeof value.audience !== 'string' || value.audience.length === 0) {
    throw new TypeError('UCAN audience must be a non-empty string');
  }
  if (typeof value.nonce !== 'string' || value.nonce.length === 0) {
    throw new TypeError('UCAN nonce must be a non-empty string');
  }
  if (typeof value.signature !== 'string' || value.signature.length === 0) {
    throw new TypeError('UCAN signature must be a non-empty string');
  }
  if (
    value.expiration !== null &&
    (typeof value.expiration !== 'number' || !Number.isFinite(value.expiration))
  ) {
    throw new TypeError('UCAN expiration must be a finite number or null');
  }
  if (
    value.notBefore !== null &&
    (typeof value.notBefore !== 'number' || !Number.isFinite(value.notBefore))
  ) {
    throw new TypeError('UCAN notBefore must be a finite number or null');
  }
  if (!Array.isArray(value.capabilities)) {
    throw new TypeError('UCAN capabilities must be an array');
  }
  if (value.capabilities.length > MAX_UCAN_CAPABILITIES) {
    throw new RangeError(`UCAN capabilities exceed limit of ${MAX_UCAN_CAPABILITIES}`);
  }
  for (const cap of value.capabilities) {
    if (
      !isPlainRecord(cap) ||
      typeof cap.resource !== 'string' ||
      cap.resource.length === 0 ||
      typeof cap.ability !== 'string' ||
      cap.ability.length === 0
    ) {
      throw new TypeError('UCAN capability must have non-empty resource and ability strings');
    }
  }
  if (!Array.isArray(value.proofs)) {
    throw new TypeError('UCAN proofs must be an array');
  }
  if (value.proofs.length > MAX_UCAN_PROOFS) {
    throw new RangeError(`UCAN proofs exceed limit of ${MAX_UCAN_PROOFS}`);
  }
  for (const proof of value.proofs) {
    if (typeof proof !== 'string' || proof.length === 0) {
      throw new TypeError('UCAN proofs must be non-empty strings');
    }
  }
  return value as unknown as UCAN;
}

/**
 * Verify a UCAN token's signature.
 *
 * Note: Uses SHA-384 to match ECDSA P-384 curve strength (not SHA-256,
 * which is used in epoch.ts for HKDF -- different purpose).
 */
export async function verifyUCANSignature(
  ucan: UCAN,
  issuerPublicKey: CryptoKey,
): Promise<boolean> {
  try {
    const validated = assertValidUCANShape(ucan);
    const { signature, ...payload } = validated;
    const payloadBytes = new TextEncoder().encode(canonicalPayloadString(payload));
    const signatureBytes = base64ToUint8Array(signature);

    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: { name: 'SHA-384' } },
      issuerPublicKey,
      signatureBytes as Uint8Array<ArrayBuffer>,
      payloadBytes
    );
  } catch {
    return false;
  }
}

/**
 * Validate a UCAN delegation chain.
 * Checks that each UCAN in the chain:
 * 1. Has a valid signature
 * 2. The audience of each proof matches the issuer of the next
 * 3. Capabilities are properly attenuated (only narrowed, never broadened)
 * 4. The token is not expired
 * 5. The chain does not exceed maxDepth or contain circular delegations
 */
export async function validateUCANChain(
  ucan: UCAN,
  rootPublicKey: CryptoKey,
  resolvePublicKey: (base64Key: string) => Promise<CryptoKey>,
  maxDepth: number = 10,
  visited: Set<string> = new Set(),
  state: {
    remaining: number;
    memo: Map<string, { valid: boolean; error?: string }>;
  } = { remaining: MAX_UCAN_CHAIN_VALIDATIONS, memo: new Map() },
): Promise<{ valid: boolean; error?: string }> {
  if (!Number.isSafeInteger(maxDepth) || maxDepth <= 0) {
    return { valid: false, error: 'UCAN chain exceeds maximum depth' };
  }

  let validated: UCAN;
  try {
    validated = assertValidUCANShape(ucan);
  } catch (error) {
    return {
      valid: false,
      error: error instanceof Error ? error.message : 'Malformed UCAN',
    };
  }

  // Detect circular delegations along the active path using the canonical serialized UCAN
  const fingerprint = serializeUCAN(validated);
  if (visited.has(fingerprint)) {
    return { valid: false, error: 'Circular delegation detected in UCAN chain' };
  }
  const cached = state.memo.get(fingerprint);
  if (cached !== undefined) {
    return cached;
  }
  if (state.remaining <= 0) {
    return { valid: false, error: 'UCAN chain exceeds maximum validation budget' };
  }
  state.remaining--;
  visited.add(fingerprint);

  try {
    const nowSeconds = Date.now() / 1000;

    // Check expiration
    if (validated.expiration !== null && nowSeconds > validated.expiration) {
      return { valid: false, error: 'UCAN has expired' };
    }

    // Check not-before
    if (validated.notBefore !== null && nowSeconds < validated.notBefore) {
      return { valid: false, error: 'UCAN is not yet valid' };
    }

    // Verify signature
    let issuerKey: CryptoKey;
    try {
      issuerKey = await resolvePublicKey(validated.issuer);
    } catch {
      return { valid: false, error: 'Unable to resolve UCAN issuer public key' };
    }
    if ((await verifyUCANSignature(validated, issuerKey)) !== true) {
      return { valid: false, error: 'Invalid UCAN signature' };
    }

    // If no proofs, the issuer must be the root (document creator)
    if (validated.proofs.length === 0) {
      let rootKeyBytes: Uint8Array;
      let issuerKeyBytes: Uint8Array;
      try {
        rootKeyBytes = new Uint8Array(await crypto.subtle.exportKey('raw', rootPublicKey));
        issuerKeyBytes = new Uint8Array(await crypto.subtle.exportKey('raw', issuerKey));
      } catch {
        return { valid: false, error: 'Unable to export UCAN root or issuer public key' };
      }
      if (!arraysEqual(rootKeyBytes, issuerKeyBytes)) {
        return { valid: false, error: 'Root UCAN must be issued by document creator' };
      }
      const ok = { valid: true };
      state.memo.set(fingerprint, ok);
      return ok;
    }

    // Validate proof chain and collect union of parent capabilities across valid proofs
    const parentCapabilities: UCANCapability[] = [];
    for (const proofStr of validated.proofs) {
      let proof: UCAN;
      try {
        proof = deserializeUCAN(proofStr);
      } catch (error) {
        return {
          valid: false,
          error: error instanceof Error ? error.message : 'Malformed proof UCAN',
        };
      }

      if (proof.audience !== validated.issuer) {
        return { valid: false, error: 'Proof audience does not match UCAN issuer' };
      }

      const proofResult = await validateUCANChain(
        proof,
        rootPublicKey,
        resolvePublicKey,
        maxDepth - 1,
        visited,
        state,
      );
      if (proofResult.valid !== true) {
        return proofResult;
      }
      parentCapabilities.push(...proof.capabilities);
    }

    const unauthorized = findUnauthorizedCapability(
      validated.capabilities,
      parentCapabilities,
    );
    if (unauthorized !== -1) {
      const cap = validated.capabilities[unauthorized]!;
      return {
        valid: false,
        error: `Capability ${cap.ability} on ${cap.resource} not authorized by proof`,
      };
    }

    const ok = { valid: true };
    state.memo.set(fingerprint, ok);
    return ok;
  } finally {
    visited.delete(fingerprint);
  }
}

/**
 * Serialize a UCAN to a Base64 string using deterministic key ordering.
 * Header fields come first (version), then payload fields alphabetically,
 * then signature last. This ensures identical UCANs always produce the
 * same serialized output regardless of object key insertion order.
 */
export function serializeUCAN(ucan: UCAN): string {
  return uint8ArrayToBase64(new TextEncoder().encode(deterministicStringify(ucan)));
}

/**
 * Canonical JSON serialization of a UCAN payload (without signature).
 * Used for both signing and verification to ensure deterministic byte
 * representation regardless of JS object key insertion order.
 */
function canonicalPayloadString(payload: UCANPayload): string {
  const ordered: Record<string, unknown> = {
    version: payload.version,
    audience: payload.audience,
    capabilities: payload.capabilities.map(({ resource, ability }) => ({
      resource,
      ability,
    })),
    expiration: payload.expiration,
    issuer: payload.issuer,
    nonce: payload.nonce,
    notBefore: payload.notBefore,
    proofs: payload.proofs,
  };
  return JSON.stringify(ordered);
}

/**
 * Deterministic JSON serialization for UCAN tokens (including signature).
 * Serializes fields in a fixed order: version (header), then payload
 * fields alphabetically, then signature.
 */
function deterministicStringify(ucan: UCAN): string {
  const ordered: Record<string, unknown> = {
    version: ucan.version,
    audience: ucan.audience,
    capabilities: ucan.capabilities.map(({ resource, ability }) => ({
      resource,
      ability,
    })),
    expiration: ucan.expiration,
    issuer: ucan.issuer,
    nonce: ucan.nonce,
    notBefore: ucan.notBefore,
    proofs: ucan.proofs,
    signature: ucan.signature,
  };
  return JSON.stringify(ordered);
}

/**
 * Deserialize a UCAN from a Base64 string.
 */
export function deserializeUCAN(encoded: string): UCAN {
  if (typeof encoded !== 'string' || encoded.length === 0) {
    throw new TypeError('Serialized UCAN must be a non-empty string');
  }
  if (encoded.length > MAX_SERIALIZED_UCAN_LENGTH) {
    throw new RangeError(
      `Serialized UCAN exceeds limit of ${MAX_SERIALIZED_UCAN_LENGTH} characters`,
    );
  }
  const parsed = JSON.parse(new TextDecoder().decode(base64ToUint8Array(encoded)));
  return assertValidUCANShape(parsed);
}

function uint8ArrayToBase64(bytes: Uint8Array): string {
  // Use btoa for browser compatibility
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function arraysEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
