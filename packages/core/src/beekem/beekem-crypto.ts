import { eciesOpen, eciesSeal } from '../ecies.js';
import { asciiBytes } from '../internal/big-endian.js';
import { equalBytes } from '../internal/bytes.js';
import { snapshotDeepEnumerableData } from '../internal/data-snapshot.js';
import type { DeepDataSnapshotLimits } from '../internal/data-snapshot.js';
import { MAX_BEEKEM_TREE_LEAVES } from './types.js';

/** ECDH curve used for tree key pairs. */
export const ECDH_CURVE = 'P-256';
export const ECDH_ALGO = { name: 'ECDH', namedCurve: ECDH_CURVE };
const PATH_KEY_BUNDLE_MAGIC = new Uint8Array([0x53, 0x42, 0x4b, 0x42]);
const PATH_KEY_BUNDLE_VERSION = 1;
export const MAX_PATH_KEYS = 64;
export const MAX_PRIVATE_KEY_BYTES = 4096;
export const SINGLE_MEMBER_ROOT_V2_DOMAIN = asciiBytes(
  'peerborne:beekem:single-member-root:v2',
);

const BEEKEM_RUNTIME_INPUT_SNAPSHOT_LIMITS: DeepDataSnapshotLimits =
  Object.freeze({
    // The deepest supported shape is root -> path nodes -> bundle array ->
    // bundle -> ciphertext. Keep a little headroom without admitting an
    // attacker-controlled recursively nested graph.
    maxDepth: 8,
    // A maximum-width valid update contains the full public tree plus at most
    // one disjoint copath resolution across all path nodes. Count records,
    // arrays, and detached byte views with headroom above that legal shape.
    maxObjects: 12 * MAX_BEEKEM_TREE_LEAVES,
    maxProperties: 24 * MAX_BEEKEM_TREE_LEAVES,
    maxArrayLength: 2 * MAX_BEEKEM_TREE_LEAVES - 1,
    // Match the strict PathUpdate v2 wire decoder's aggregate byte budget.
    maxValueBytes: 8 * 1024 * 1024,
  });

export interface PrivatePathKey {
  nodeIndex: number;
  privateKey: CryptoKey;
}

/** Cast Uint8Array to ArrayBuffer for WebCrypto API compatibility. */
export function toBuffer(data: Uint8Array): ArrayBuffer {
  return (data.buffer as ArrayBuffer).slice(
    data.byteOffset,
    data.byteOffset + data.byteLength,
  );
}

export function snapshotBeeKEMRuntimeInput<T extends object>(
  value: T,
  field: string,
): T {
  const snapshot = snapshotDeepEnumerableData(
    value,
    field,
    BEEKEM_RUNTIME_INPUT_SNAPSHOT_LIMITS,
  );
  if (
    snapshot === null ||
    typeof snapshot !== 'object' ||
    Array.isArray(snapshot)
  ) {
    throw new TypeError(`${field} must be a plain object`);
  }
  return snapshot;
}

/**
 * Encrypt a CryptoKey's PKCS8 representation using the shared ECIES
 * primitive in `ecies.ts` (P-256 ECDH ephemeral + HKDF-SHA-256 +
 * AES-256-GCM). The output format is documented in `ecies.ts`.
 */
export async function encryptNodeKey(
  keyToEncrypt: CryptoKey,
  recipientPublicKey: CryptoKey,
): Promise<Uint8Array> {
  const exportedKey = new Uint8Array(
    await crypto.subtle.exportKey('pkcs8', keyToEncrypt),
  );
  return eciesSeal(exportedKey, recipientPublicKey);
}

/**
 * Decrypt a node key encrypted via `encryptNodeKey` / ECIES, and
 * re-import the result as a P-256 ECDH private key.
 */
export async function decryptNodeKey(
  encryptedData: Uint8Array,
  recipientPrivateKey: CryptoKey,
): Promise<CryptoKey> {
  const plaintext = await eciesOpen(encryptedData, recipientPrivateKey);
  return crypto.subtle.importKey(
    'pkcs8',
    toBuffer(plaintext),
    ECDH_ALGO,
    true,
    ['deriveBits'],
  );
}

export async function encryptPathKeyBundle(
  path: PrivatePathKey[],
  recipientPublicKey: CryptoKey,
  numLeaves: number,
  generation: number,
): Promise<Uint8Array> {
  if (path.length === 0 || path.length > MAX_PATH_KEYS) {
    throw new Error('BeeKEM path-key bundle has an invalid key count');
  }
  const exported = await Promise.all(
    path.map(async (entry) => ({
      nodeIndex: entry.nodeIndex,
      privateKey: new Uint8Array(
        await crypto.subtle.exportKey('pkcs8', entry.privateKey),
      ),
    })),
  );
  for (const entry of exported) {
    if (
      entry.privateKey.byteLength === 0 ||
      entry.privateKey.byteLength > MAX_PRIVATE_KEY_BYTES
    ) {
      throw new Error('BeeKEM path-key bundle private key has invalid size');
    }
  }

  const headerLength = 15;
  const byteLength =
    headerLength +
    exported.reduce((sum, entry) => sum + 8 + entry.privateKey.byteLength, 0);
  const plaintext = new Uint8Array(byteLength);
  plaintext.set(PATH_KEY_BUNDLE_MAGIC, 0);
  const view = new DataView(plaintext.buffer);
  view.setUint8(4, PATH_KEY_BUNDLE_VERSION);
  view.setUint32(5, numLeaves, false);
  view.setUint32(9, generation, false);
  view.setUint16(13, exported.length, false);
  let offset = headerLength;
  for (const entry of exported) {
    view.setUint32(offset, entry.nodeIndex, false);
    view.setUint32(offset + 4, entry.privateKey.byteLength, false);
    offset += 8;
    plaintext.set(entry.privateKey, offset);
    offset += entry.privateKey.byteLength;
  }
  return eciesSeal(plaintext, recipientPublicKey);
}

export async function decryptPathKeyBundle(
  ciphertext: Uint8Array,
  recipientPrivateKey: CryptoKey,
  expectedNumLeaves: number,
  expectedGeneration: number,
): Promise<PrivatePathKey[]> {
  const plaintext = await eciesOpen(ciphertext, recipientPrivateKey);
  if (plaintext.byteLength < 15) {
    throw new Error('Malformed BeeKEM path-key bundle: truncated header');
  }
  if (
    !PATH_KEY_BUNDLE_MAGIC.every((byte, i) => plaintext[i] === byte) ||
    plaintext[4] !== PATH_KEY_BUNDLE_VERSION
  ) {
    throw new Error('Malformed BeeKEM path-key bundle: invalid header');
  }
  const view = new DataView(
    plaintext.buffer,
    plaintext.byteOffset,
    plaintext.byteLength,
  );
  const numLeaves = view.getUint32(5, false);
  const generation = view.getUint32(9, false);
  if (numLeaves !== expectedNumLeaves || generation !== expectedGeneration) {
    throw new Error('Malformed BeeKEM path-key bundle: context mismatch');
  }
  const count = view.getUint16(13, false);
  if (count === 0 || count > MAX_PATH_KEYS) {
    throw new Error('Malformed BeeKEM path-key bundle: invalid key count');
  }

  const result: PrivatePathKey[] = [];
  const seen = new Set<number>();
  let offset = 15;
  for (let i = 0; i < count; i++) {
    if (offset + 8 > plaintext.byteLength) {
      throw new Error('Malformed BeeKEM path-key bundle: truncated entry');
    }
    const nodeIndex = view.getUint32(offset, false);
    const keyLength = view.getUint32(offset + 4, false);
    offset += 8;
    if (
      seen.has(nodeIndex) ||
      keyLength === 0 ||
      keyLength > MAX_PRIVATE_KEY_BYTES ||
      offset + keyLength > plaintext.byteLength
    ) {
      throw new Error('Malformed BeeKEM path-key bundle: invalid entry');
    }
    seen.add(nodeIndex);
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      toBuffer(plaintext.slice(offset, offset + keyLength)),
      ECDH_ALGO,
      true,
      ['deriveBits'],
    );
    result.push({ nodeIndex, privateKey });
    offset += keyLength;
  }
  if (offset !== plaintext.byteLength) {
    throw new Error('Malformed BeeKEM path-key bundle: trailing bytes');
  }
  return result;
}

export async function publicKeyEqualsBytes(
  publicKey: CryptoKey,
  raw: Uint8Array,
): Promise<boolean> {
  const exported = new Uint8Array(
    await crypto.subtle.exportKey('raw', publicKey),
  );
  return equalBytes(exported, raw);
}

export async function publicKeysEqual(
  left: CryptoKey,
  right: CryptoKey,
): Promise<boolean> {
  const [leftRaw, rightRaw] = await Promise.all([
    crypto.subtle.exportKey('raw', left),
    crypto.subtle.exportKey('raw', right),
  ]);
  return equalBytes(new Uint8Array(leftRaw), new Uint8Array(rightRaw));
}

export async function pathKeyPairMatches(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<boolean> {
  // ECDH agreement alone cannot distinguish a point from its negation.
  // Decrypted path keys are extractable so their exact public point can be checked.
  // WebCrypto has no public-only projection of a private ECDH key. The JWK
  // briefly contains the private scalar as an immutable string; retain only
  // public coordinates, never log the JWK, and keep this in the trusted process.
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', privateKey);
  const advertised = await crypto.subtle.exportKey('jwk', publicKey);
  return (
    kty === 'EC' &&
    crv === ECDH_CURVE &&
    advertised.kty === kty &&
    advertised.crv === crv &&
    typeof x === 'string' &&
    typeof y === 'string' &&
    advertised.x === x &&
    advertised.y === y
  );
}

export async function privateKeyMatchesPublicKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<boolean> {
  const challenge = (await crypto.subtle.generateKey(ECDH_ALGO, false, [
    'deriveBits',
  ])) as CryptoKeyPair;
  const privateSide = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'ECDH', public: challenge.publicKey },
      privateKey,
      256,
    ),
  );
  let publicSide: Uint8Array | undefined;
  try {
    publicSide = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'ECDH', public: publicKey },
        challenge.privateKey,
        256,
      ),
    );
    return equalBytes(privateSide, publicSide);
  } finally {
    privateSide.fill(0);
    publicSide?.fill(0);
  }
}
