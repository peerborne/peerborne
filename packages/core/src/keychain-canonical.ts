import {
  sameKeychainEntry,
  isKeychainPrefix,
  firstKeychainRewrite,
  orderKeychainHistory,
  keychainHistoryTailClock,
} from './policy/keychain-order.js';
import { Base64 } from 'js-base64';
import {
  claimPreparedCommit,
  completePreparedCommit,
} from './policy/commit-lifecycle.js';
import {
  compareBytes,
  copyUnsharedUint8Array,
  equalBytes,
} from './internal/bytes.js';
import {
  computeKeychainStateCommitment,
  MAX_KEYCHAIN_EPOCHS,
} from './keychain.js';
import type { KeychainAppendIntent } from './keychain.js';
import type { LRUCache } from './lru-cache.js';
import type { PreparedCommitClaim } from './prepared-commit.js';
import { bytesToHex, tryDecodeLowercaseHex } from './internal/hex.js';

const KEY_ID_LENGTH_BYTES = 32;

/** @internal Detached canonical entries shared by the CRDT adapters. */
export type CanonicalKeychainEntry = readonly [string, string];

/** @internal Captured append intent shared by the CRDT adapters. */
export type CanonicalAppendIntent = {
  readonly previousKeyId: string;
  readonly newKeyId: string;
};

function keyIdToCacheKey(keyIDBytes: Uint8Array): string {
  return bytesToHex(
    copyUnsharedUint8Array(
      keyIDBytes,
      KEY_ID_LENGTH_BYTES,
      KEY_ID_LENGTH_BYTES,
      'Key ID',
    ),
  );
}

function cacheKeyToKeyId(cacheKey: string): Uint8Array {
  const bytes = tryDecodeLowercaseHex(cacheKey, KEY_ID_LENGTH_BYTES);
  if (bytes === undefined) {
    throw new Error(
      'Invalid keychain key ID: expected 64 lowercase hex characters',
    );
  }
  return bytes;
}

function assertAesGcmDocumentKey(key: CryptoKey): void {
  try {
    const algorithm = key.algorithm as AesKeyAlgorithm;
    if (
      key.type !== 'secret' ||
      algorithm.name !== 'AES-GCM' ||
      algorithm.length !== 256 ||
      !key.usages.includes('encrypt') ||
      !key.usages.includes('decrypt')
    ) {
      throw new Error();
    }
  } catch {
    throw new TypeError('Document key must be a 256-bit AES-GCM key');
  }
  if (!key.extractable) {
    throw new TypeError('Document key must be extractable for serialization');
  }
}

function assertSerializedDocumentKey(
  serialized: unknown,
): asserts serialized is string {
  if (
    typeof serialized !== 'string' ||
    !/^[A-Za-z0-9+/]{43}=$/.test(serialized)
  ) {
    throw new Error('Invalid serialized keychain key');
  }
  let raw: Uint8Array;
  try {
    raw = Base64.toUint8Array(serialized);
  } catch {
    throw new Error('Invalid serialized keychain key');
  }
  if (raw.byteLength !== 32 || Base64.fromUint8Array(raw) !== serialized) {
    throw new Error('Invalid serialized keychain key');
  }
}

function assertCanonicalKeychainEntry(
  entry: unknown,
): asserts entry is [string, string] {
  if (
    !Array.isArray(entry) ||
    entry.length !== 2 ||
    typeof entry[0] !== 'string' ||
    typeof entry[1] !== 'string' ||
    !/^[0-9a-f]{64}$/.test(entry[0])
  ) {
    throw new Error('Invalid keychain entry');
  }
  assertSerializedDocumentKey(entry[1]);
}

function validateCanonicalKeychainEntries(
  entries: readonly unknown[],
): CanonicalKeychainEntry[] {
  if (entries.length > MAX_KEYCHAIN_EPOCHS) {
    throw new Error('Keychain exceeds the supported epoch limit');
  }
  const result: CanonicalKeychainEntry[] = [];
  const ids = new Set<string>();
  for (const entry of entries) {
    assertCanonicalKeychainEntry(entry);
    if (ids.has(entry[0])) {
      throw new Error('Duplicate keychain key ID');
    }
    ids.add(entry[0]);
    result.push([entry[0], entry[1]]);
  }
  return result;
}

function assertAppendOnlyTransition(
  before: readonly CanonicalKeychainEntry[],
  after: readonly CanonicalKeychainEntry[],
): void {
  if (after.length < before.length)
    throw new Error('Keychain merge must preserve existing entries');
  if (firstKeychainRewrite(before, after) !== -1)
    throw new Error('Keychain merge must append without rewriting entries');
}

function snapshotAppendIntent(
  intent: KeychainAppendIntent,
): CanonicalAppendIntent {
  if (typeof intent !== 'object' || intent === null) {
    throw new TypeError('Keychain append intent must be an object');
  }
  return {
    previousKeyId: keyIdToCacheKey(intent.expectedPreviousKeyId),
    newKeyId: keyIdToCacheKey(intent.expectedNewKeyId),
  };
}

function stateCommitment(
  entries: readonly CanonicalKeychainEntry[],
): Promise<Uint8Array> {
  return computeKeychainStateCommitment(
    entries.map(([keyId, serialized]) => [
      cacheKeyToKeyId(keyId),
      Base64.toUint8Array(serialized),
    ]),
  );
}

/** @internal Staged merge state supplied by a CRDT adapter. */
export type CanonicalMergeClaimOptions = {
  readonly stagedEntries: readonly CanonicalKeychainEntry[];
  readonly deserializeKey: (serialized: string) => Promise<CryptoKey>;
  readonly isBaseCurrent: () => boolean;
  readonly prepareCacheSet: (
    entries: ReadonlyMap<string, CryptoKey>,
  ) => () => void;
  readonly publish: () => void;
};

/** @internal Claim state machine shared by the CRDT adapters' merges. */
export type CanonicalMergeClaim = {
  readonly hydrateKeys: () => Promise<[Uint8Array, CryptoKey][]>;
  readonly getKey: (keyID: Uint8Array) => CryptoKey | undefined;
  readonly claimCommit: () => PreparedCommitClaim;
  readonly commit: () => void;
};

function createMergeClaim({
  stagedEntries,
  deserializeKey,
  isBaseCurrent,
  prepareCacheSet,
  publish,
}: CanonicalMergeClaimOptions): CanonicalMergeClaim {
  const stagedKeyCache = new Map<string, CryptoKey>();
  let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
  let hydrationInProgress = false;
  let hydrationPromise: Promise<void> | undefined;
  const assertPrepared = () => {
    if (state !== 'prepared') {
      throw new Error(
        'Prepared keychain merge was already committed or claimed',
      );
    }
  };
  const hydrateKeys = async (): Promise<[Uint8Array, CryptoKey][]> => {
    assertPrepared();
    let pending = hydrationPromise;
    if (pending === undefined) {
      hydrationInProgress = true;
      const newHydration = (async () => {
        const hydrated = new Map<string, CryptoKey>();
        for (const [keyID, serialized] of stagedEntries) {
          hydrated.set(keyID, await deserializeKey(serialized));
        }
        for (const [keyID, key] of hydrated) {
          stagedKeyCache.set(keyID, key);
        }
      })();
      hydrationPromise = newHydration;
      void newHydration.then(
        () => {
          hydrationInProgress = false;
        },
        () => {
          hydrationInProgress = false;
          if (hydrationPromise === newHydration) {
            hydrationPromise = undefined;
          }
        },
      );
      pending = newHydration;
    }
    await pending;
    assertPrepared();
    return stagedEntries.map(([keyID]) => [
      cacheKeyToKeyId(keyID),
      stagedKeyCache.get(keyID)!,
    ]);
  };
  const claimCommit = (): PreparedCommitClaim => {
    const decision = claimPreparedCommit(
      state,
      state === 'prepared' && isBaseCurrent(),
      hydrationInProgress,
    );
    if (decision === 'notPrepared')
      throw new Error(
        'Prepared keychain merge was already committed or claimed',
      );
    if (decision === 'stale')
      throw new Error('Keychain changed while merge was staged');
    if (decision === 'hydrating')
      throw new Error(
        'Prepared keychain merge cannot be claimed while key hydration is in progress',
      );
    const finalizeCache = prepareCacheSet(stagedKeyCache);
    const claim = {
      finalize: () => {
        // PreparedCommitClaim requires the caller to reserve this revision
        // through finalization. A stale check here could throw after another
        // provider has committed, breaking the shared atomic boundary.
        if (state === 'committed') return;
        finalizeCache();
        publish();
        state = completePreparedCommit(state);
      },
    };
    state = decision;
    return claim;
  };
  return {
    hydrateKeys,
    getKey: (keyID: Uint8Array) => stagedKeyCache.get(keyIdToCacheKey(keyID)),
    claimCommit,
    commit: () => claimCommit().finalize(),
  };
}

/** Base64 of a key's raw export; ACL members and keychain entries share it. */
async function serializeKey(publicKey: CryptoKey): Promise<string> {
  const buf = await crypto.subtle.exportKey('raw', publicKey);
  return Base64.fromUint8Array(new Uint8Array(buf));
}

/** Import keys encoded by `serializeKey` with the given algorithm and usages. */
function deserializeKey(
  algorithm:
    | AlgorithmIdentifier
    | RsaHashedImportParams
    | EcKeyImportParams
    | HmacImportParams
    | AesKeyAlgorithm,
  keyUsages: KeyUsage[],
): (publicKey: string) => Promise<CryptoKey> {
  return (publicKey: string) => {
    const bytes = Base64.toUint8Array(publicKey);
    // Cast needed: Uint8Array<ArrayBufferLike> does not satisfy BufferSource (excludes SharedArrayBuffer)
    return crypto.subtle.importKey(
      'raw',
      bytes as Uint8Array<ArrayBuffer>,
      algorithm,
      true,
      keyUsages,
    );
  };
}

const deserializeAesGcmDocumentKey = deserializeKey(
  { name: 'AES-GCM', length: 256 },
  ['encrypt', 'decrypt'],
);

async function generateRandomDocumentKey(): Promise<{
  readonly keyId: Uint8Array;
  readonly key: CryptoKey;
}> {
  const keyId = crypto.getRandomValues(new Uint8Array(KEY_ID_LENGTH_BYTES));
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
  return { keyId, key };
}

function createEpochKeyClaim(options: {
  readonly isBaseCurrent: () => boolean;
  readonly finalizeCache: () => void;
  readonly publish: () => void;
}): {
  readonly claimCommit: () => PreparedCommitClaim;
  readonly commit: () => void;
} {
  let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
  const claimCommit = (): PreparedCommitClaim => {
    if (state !== 'prepared') {
      throw new Error('Prepared epoch key was already committed or claimed');
    }
    if (!options.isBaseCurrent()) {
      throw new Error('Keychain changed while epoch key was staged');
    }
    const claim: PreparedCommitClaim = {
      finalize: () => {
        if (state === 'committed') return;
        options.finalizeCache();
        options.publish();
        state = 'committed';
      },
    };
    state = 'claimed';
    return claim;
  };
  return {
    claimCommit,
    commit: () => claimCommit().finalize(),
  };
}

function assertCanonicalHistorySinceStart(
  entries: readonly CanonicalKeychainEntry[],
  keyID: Uint8Array,
  adapterName: string,
): void {
  if (entries.length === 0) {
    throw new Error("Can't get history-since from an empty keychain");
  }
  const cacheKey = keyIdToCacheKey(keyID);
  let startIdx = -1;
  for (let i = 0; i < entries.length; i++) {
    if (entries[i]![0] !== cacheKey) continue;
    if (startIdx !== -1) {
      throw new Error('Ambiguous keychain history boundary');
    }
    startIdx = i;
  }
  if (startIdx === -1) {
    throw new Error('Unknown keychain history boundary');
  }
  if (startIdx !== 0) {
    throw new Error(
      `${adapterName} cannot export this keychain suffix replay-safely`,
    );
  }
}

async function hydrateCachedKeychainEntry(
  entry: CanonicalKeychainEntry,
  keyCache: LRUCache<string, CryptoKey>,
): Promise<[Uint8Array, CryptoKey]> {
  const [keyID, serialized] = entry;
  const keyIDBytes = cacheKeyToKeyId(keyID);
  let key = keyCache.get(keyID);
  if (!key) {
    key = await deserializeAesGcmDocumentKey(serialized);
    keyCache.set(keyID, key);
  }
  return [keyIDBytes, key];
}

function hydrateCachedKeychainEntries(
  entries: readonly CanonicalKeychainEntry[],
  keyCache: LRUCache<string, CryptoKey>,
): Promise<[Uint8Array, CryptoKey][]> {
  return Promise.all(
    entries.map((entry) => hydrateCachedKeychainEntry(entry, keyCache)),
  );
}

function classifyAppendIntentMerge(options: {
  readonly baseEntries: readonly CanonicalKeychainEntry[];
  readonly incomingEntries: readonly CanonicalKeychainEntry[] | undefined;
  readonly isCanonicalProjection?: boolean;
  readonly projectionErrorMessage: string;
  readonly intent: CanonicalAppendIntent;
}):
  | { readonly mode: 'replay' }
  | { readonly mode: 'append'; readonly projected: CanonicalKeychainEntry } {
  const {
    baseEntries,
    incomingEntries,
    isCanonicalProjection = true,
    projectionErrorMessage,
    intent,
  } = options;
  if (
    !incomingEntries ||
    incomingEntries.length !== 1 ||
    !isCanonicalProjection
  ) {
    throw new Error(projectionErrorMessage);
  }
  const projected = incomingEntries[0]!;
  if (projected[0] !== intent.newKeyId) {
    throw new Error('Keychain projection does not match expected new key');
  }
  const current = baseEntries[baseEntries.length - 1];
  if (current?.[0] === intent.newKeyId) {
    const previous = baseEntries[baseEntries.length - 2];
    if (
      !sameKeychainEntry(current, projected) ||
      previous?.[0] !== intent.previousKeyId
    ) {
      throw new Error('Keychain append replay does not match live history');
    }
    return { mode: 'replay' };
  }
  if (current?.[0] !== intent.previousKeyId) {
    throw new Error('Keychain append predecessor does not match current key');
  }
  if (baseEntries.some(([keyID]) => keyID === projected[0])) {
    throw new Error('Keychain append would replay an older key');
  }
  return { mode: 'append', projected };
}

/** @internal Canonical validation shared by the CRDT adapters. */
export const canonicalKeychain = Object.freeze({
  toHex: bytesToHex,
  compareBytes,
  equalBytes,
  serializeKey,
  deserializeKey,
  keyIdToCacheKey,
  cacheKeyToKeyId,
  assertAesGcmDocumentKey,
  assertSerializedDocumentKey,
  assertCanonicalKeychainEntry,
  validateCanonicalKeychainEntries,
  sameKeychainEntry,
  assertAppendOnlyTransition,
  isKeychainPrefix,
  snapshotAppendIntent,
  stateCommitment,
  createMergeClaim,
  orderKeychainHistory,
  keychainHistoryTailClock,
  generateRandomDocumentKey,
  createEpochKeyClaim,
  assertCanonicalHistorySinceStart,
  hydrateCachedKeychainEntry,
  hydrateCachedKeychainEntries,
  classifyAppendIntentMerge,
});
