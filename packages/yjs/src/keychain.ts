import {
  CanonicalAppendIntent,
  CanonicalKeychainEntry,
  Keychain,
  KeychainAppendIntent,
  KeychainProvider,
  LRUCache,
  MAX_KEYCHAIN_EPOCHS,
  PreparedKeychainAddition,
  PreparedKeychainEpoch,
  PreparedKeychainMerge,
  canonicalKeychain,
  copyUnsharedUint8Array,
} from '@peerborne/core';
import {
  ContentAny,
  Doc,
  Item,
  applyUpdateV2,
  decodeUpdateV2,
  encodeStateAsUpdateV2,
  encodeStateVector,
} from 'yjs';

const {
  toHex,
  compareBytes,
  serializeKey,
  deserializeKey,
  keyIdToCacheKey,
  cacheKeyToKeyId,
  assertAesGcmDocumentKey,
  validateCanonicalKeychainEntries,
  sameKeychainEntry,
  assertAppendOnlyTransition,
  isKeychainPrefix,
  snapshotAppendIntent,
  stateCommitment: yjsKeychainStateCommitment,
  createMergeClaim,
  orderKeychainHistory,
  keychainHistoryTailClock,
  generateRandomDocumentKey,
  createEpochKeyClaim,
  assertCanonicalHistorySinceStart,
  hydrateCachedKeychainEntry,
  hydrateCachedKeychainEntries,
  classifyAppendIntentMerge,
}: typeof canonicalKeychain = canonicalKeychain;

export { serializeKey, deserializeKey };

const assertSerializedDocumentKey: typeof canonicalKeychain.assertSerializedDocumentKey =
  canonicalKeychain.assertSerializedDocumentKey;

const KEY_ID_LENGTH_BYTES = 32;
const KEYCHAIN_PROJECTION_CLIENT_DOMAIN =
  'peerborne:yjs-keychain-projection:v1\0';

let projectionTextEncoder: TextEncoder | undefined;

async function currentKeyProjectionClientID(
  entry: CanonicalKeychainEntry,
): Promise<number> {
  const identity = (projectionTextEncoder ??= new TextEncoder()).encode(
    `${KEYCHAIN_PROJECTION_CLIENT_DOMAIN}${JSON.stringify(entry)}`,
  );
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', identity),
  );
  let clientID = digest[0] & 0x1f;
  for (let index = 1; index < 7; index++) {
    clientID = clientID * 256 + digest[index];
  }
  return clientID;
}

function currentKeyProjection(
  entry: CanonicalKeychainEntry,
  clientID: number,
): Uint8Array {
  const projection = new Doc();
  projection.clientID = clientID;
  projection
    .getArray<[string, string]>('keys')
    .push([[entry[0], entry[1]]]);
  validateYjsKeychain(projection);
  return new Uint8Array(encodeStateAsUpdateV2(projection));
}

type YjsItemId = { readonly client: number; readonly clock: number };

function yjsHistoryId(id: YjsItemId, length = 1): string {
  if (
    !Number.isSafeInteger(id.client) ||
    id.client < 0 ||
    !Number.isSafeInteger(id.clock) ||
    id.clock < 0
  )
    throw new Error('Keychain history contains an invalid operation ID');
  const tail = keychainHistoryTailClock(id.clock, length);
  if (tail < 0)
    throw new Error('Keychain history operation clock exceeds safe bounds');
  return `${id.client}:${tail}`;
}

function validateRawYjsKeychainUpdate(update: Uint8Array): void {
  const decoded = decodeUpdateV2(update);
  if (decoded.ds.clients.size !== 0) {
    throw new Error('Keychain history must not contain deletions');
  }
  const retainedEntries: unknown[] = [];
  for (const struct of decoded.structs) {
    if (
      !(struct instanceof Item) ||
      !(struct.content instanceof ContentAny) ||
      struct.length !== struct.content.arr.length ||
      struct.content.arr.length === 0
    ) {
      throw new Error('Keychain history contains an invalid operation');
    }
    if (struct.parentSub !== null) {
      throw new Error('Keychain history contains an unrelated operation');
    }
    retainedEntries.push(...struct.content.arr);
  }
  validateCanonicalKeychainEntries(retainedEntries);
}

function validateYjsKeychain(doc: Doc): CanonicalKeychainEntry[] {
  const entries = validateCanonicalKeychainEntries(
    doc.getArray<unknown>('keys').toArray(),
  );
  if (doc.store.pendingStructs !== null || doc.store.pendingDs !== null) {
    throw new Error('Keychain history has unresolved update dependencies');
  }
  const decoded = decodeUpdateV2(encodeStateAsUpdateV2(doc));
  if (decoded.ds.clients.size !== 0) {
    throw new Error('Keychain history must not contain deletions');
  }

  const pending: Item[] = [];
  const ids: string[] = [],
    parents: string[] = [];
  let retainedCount = 0;
  if (decoded.structs.length > MAX_KEYCHAIN_EPOCHS)
    throw new Error('Keychain exceeds the supported epoch limit');
  for (const struct of decoded.structs) {
    if (!(struct instanceof Item) || !(struct.content instanceof ContentAny)) {
      throw new Error('Keychain history contains an invalid operation');
    }
    if (
      struct.length !== struct.content.arr.length ||
      struct.content.arr.length === 0 ||
      struct.content.arr.length > MAX_KEYCHAIN_EPOCHS - retainedCount
    ) {
      throw new Error('Keychain history contains an invalid operation');
    }
    if (struct.parentSub !== null) {
      throw new Error('Keychain history contains an unrelated operation');
    }
    retainedCount += struct.content.arr.length;
    const origin = struct.origin;
    if (
      struct.rightOrigin !== null ||
      (origin === null
        ? (struct.parent as unknown) !== 'keys'
        : struct.parent !== null)
    )
      throw new Error('Keychain history contains an unrelated operation');
    ids.push(yjsHistoryId(struct.id, struct.length));
    parents.push(origin === null ? '' : yjsHistoryId(origin));
    pending.push(struct);
  }
  const plan = orderKeychainHistory(ids, parents);
  if (!plan.valid) {
    throw new Error('Keychain history contains an unrelated operation');
  }
  const retained = validateCanonicalKeychainEntries(
    plan.order.flatMap((index) => (pending[index].content as ContentAny).arr),
  );
  if (
    retained.length !== entries.length ||
    entries.some((entry, index) => !sameKeychainEntry(entry, retained[index]))
  ) {
    throw new Error('Yjs keychain history does not match visible state');
  }
  return entries;
}

/** Append-only keychain with canonical 32-byte identifiers. */
export class YjsKeychain implements Keychain<Uint8Array, CryptoKey> {
  private readonly _keyCache = new LRUCache<string, CryptoKey>(
    MAX_KEYCHAIN_EPOCHS,
  );
  private _keychain = new Doc();
  private _revision = 0;

  async add(): Promise<[Uint8Array, CryptoKey, Uint8Array]> {
    const prepared = await this.prepareKey();
    prepared.commit();
    return [new Uint8Array(prepared.keyId), prepared.key, prepared.changes];
  }

  async prepareKey(): Promise<
    PreparedKeychainAddition<Uint8Array, CryptoKey>
  > {
    if (validateYjsKeychain(this._keychain).length === MAX_KEYCHAIN_EPOCHS) {
      throw new Error('Keychain exceeds the supported epoch limit');
    }
    const { keyId, key } = await generateRandomDocumentKey();
    const prepared = await this.prepareEpochKey(keyId, key);
    return {
      ...prepared,
      keyId: new Uint8Array(keyId),
      key,
    };
  }

  async addEpochKey(epochId: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
    const prepared = await this.prepareEpochKey(epochId, key);
    prepared.commit();
    return prepared.changes;
  }

  async prepareEpochKey(
    epochId: Uint8Array,
    key: CryptoKey,
  ): Promise<PreparedKeychainEpoch<Uint8Array>> {
    const stableEpochId = copyUnsharedUint8Array(
      epochId,
      KEY_ID_LENGTH_BYTES,
      KEY_ID_LENGTH_BYTES,
      'Epoch ID',
    );
    const epochIdHex = toHex(stableEpochId);
    assertAesGcmDocumentKey(key);
    const serialized = await serializeKey(key);
    assertSerializedDocumentKey(serialized);
    const entry: CanonicalKeychainEntry = [epochIdHex, serialized];
    const projectionClientID = await currentKeyProjectionClientID(entry);
    const base = this._keychain;
    const baseRevision = this._revision;
    const baseEntries = validateYjsKeychain(base);
    if (baseEntries.length === MAX_KEYCHAIN_EPOCHS) {
      throw new Error('Keychain exceeds the supported epoch limit');
    }
    if (baseEntries.some(([keyID]) => keyID === epochIdHex)) {
      throw new Error('Duplicate keychain key ID');
    }
    const finalizeCache = this._keyCache.prepareSet(epochIdHex, key);
    const staged = new Doc();
    if (baseEntries.length === 0) staged.clientID = projectionClientID;
    applyUpdateV2(staged, encodeStateAsUpdateV2(base));
    const beforeSV = encodeStateVector(staged);
    staged.getArray<[string, string]>('keys').push([[epochIdHex, serialized]]);
    const stagedEntries = validateYjsKeychain(staged);
    assertAppendOnlyTransition(baseEntries, stagedEntries);
    const commitChanges = encodeStateAsUpdateV2(staged, beforeSV);
    const history = encodeStateAsUpdateV2(staged);
    const currentKeyChange =
      stagedEntries.length === 1
        ? new Uint8Array(history)
        : currentKeyProjection(entry, projectionClientID);
    const { claimCommit, commit } = createEpochKeyClaim({
      isBaseCurrent: () =>
        this._keychain === base && this._revision === baseRevision,
      finalizeCache,
      publish: () => {
        this._keychain = staged;
        this._revision = baseRevision + 1;
      },
    });
    return {
      changes: new Uint8Array(commitChanges),
      history: new Uint8Array(history),
      currentKeyChange,
      claimCommit,
      commit,
    };
  }

  history(): Uint8Array {
    validateYjsKeychain(this._keychain);
    return encodeStateAsUpdateV2(this._keychain);
  }

  async stateCommitment(): Promise<Uint8Array> {
    return await yjsKeychainStateCommitment(
      validateYjsKeychain(this._keychain),
    );
  }

  merge(change: Uint8Array): void {
    this.prepareMerge(change).commit();
  }

  prepareMerge(
    changes: Uint8Array,
  ): PreparedKeychainMerge<Uint8Array, CryptoKey> {
    return this._prepareMerge(changes);
  }

  prepareAppend(
    changes: Uint8Array,
    intent: KeychainAppendIntent,
  ): PreparedKeychainMerge<Uint8Array, CryptoKey> {
    return this._prepareMerge(changes, snapshotAppendIntent(intent));
  }

  private _prepareMerge(
    changes: Uint8Array,
    stableAppendIntent?: CanonicalAppendIntent,
  ): PreparedKeychainMerge<Uint8Array, CryptoKey> {
    const commitChanges = copyUnsharedUint8Array(
      changes,
      1,
      10 * 1024 * 1024,
      'Yjs keychain change',
    );
    validateRawYjsKeychainUpdate(commitChanges);
    const base = this._keychain;
    const baseEntries = validateYjsKeychain(base);
    const baseRevision = this._revision;
    let staged: Doc | undefined;
    let stagedEntries: CanonicalKeychainEntry[] | undefined;

    let incoming: Doc | undefined;
    let incomingEntries: CanonicalKeychainEntry[] | undefined;
    try {
      incoming = new Doc();
      applyUpdateV2(incoming, commitChanges);
      incomingEntries = validateYjsKeychain(incoming);
    } catch {
      incoming = undefined;
      incomingEntries = undefined;
    }
    if (stableAppendIntent !== undefined) {
      const decision = classifyAppendIntentMerge({
        baseEntries,
        incomingEntries: incoming ? incomingEntries : undefined,
        projectionErrorMessage:
          'Keychain append intent requires a standalone single-key projection',
        intent: stableAppendIntent,
      });
      if (decision.mode === 'replay') {
        staged = new Doc();
        applyUpdateV2(staged, encodeStateAsUpdateV2(base));
        stagedEntries = baseEntries;
      } else {
        staged = new Doc();
        applyUpdateV2(staged, encodeStateAsUpdateV2(base));
        staged
          .getArray<[string, string]>('keys')
          .push([[decision.projected[0], decision.projected[1]]]);
        stagedEntries = validateYjsKeychain(staged);
      }
    } else if (incoming && incomingEntries) {
      const current = baseEntries[baseEntries.length - 1];
      if (
        baseEntries.length > 1 &&
        incomingEntries.length === 1 &&
        current !== undefined &&
        sameKeychainEntry(current, incomingEntries[0])
      ) {
        staged = new Doc();
        applyUpdateV2(staged, encodeStateAsUpdateV2(base));
        stagedEntries = baseEntries;
      } else if (
        baseEntries.length === incomingEntries.length &&
        isKeychainPrefix(baseEntries, incomingEntries)
      ) {
        const baseHistory = encodeStateAsUpdateV2(base);
        const incomingHistory = encodeStateAsUpdateV2(incoming);
        if (compareBytes(baseHistory, incomingHistory) <= 0) {
          staged = new Doc();
          applyUpdateV2(staged, baseHistory);
          stagedEntries = baseEntries;
        } else {
          staged = incoming;
          stagedEntries = incomingEntries;
        }
      } else if (isKeychainPrefix(baseEntries, incomingEntries)) {
        staged = incoming;
        stagedEntries = incomingEntries;
      } else if (isKeychainPrefix(incomingEntries, baseEntries)) {
        staged = new Doc();
        applyUpdateV2(staged, encodeStateAsUpdateV2(base));
        stagedEntries = baseEntries;
      } else {
        throw new Error(
          'Standalone keychain history is not an append-only view',
        );
      }
    }

    if (!staged || !stagedEntries) {
      staged = new Doc();
      applyUpdateV2(staged, encodeStateAsUpdateV2(base));
      applyUpdateV2(staged, commitChanges);
      stagedEntries = validateYjsKeychain(staged);
    }
    assertAppendOnlyTransition(baseEntries, stagedEntries);
    const committedKeyIds = stagedEntries.map(([keyID]) =>
      cacheKeyToKeyId(keyID),
    );
    const returnedKeyIds = committedKeyIds.map(
      (keyID) => new Uint8Array(keyID),
    );
    const currentKeyId =
      committedKeyIds.length === 0
        ? undefined
        : new Uint8Array(committedKeyIds[committedKeyIds.length - 1]);
    const claim = createMergeClaim({
      stagedEntries,
      deserializeKey: deserializeKey({ name: 'AES-GCM', length: 256 }, [
        'encrypt',
        'decrypt',
      ]),
      isBaseCurrent: () =>
        this._keychain === base && this._revision === baseRevision,
      prepareCacheSet: (entries) => this._keyCache.prepareSetMany(entries),
      publish: () => {
        this._keychain = staged;
        this._revision = baseRevision + 1;
      },
    });
    return {
      changes: new Uint8Array(commitChanges),
      keyIds: returnedKeyIds,
      currentKeyId,
      hydrateKeys: claim.hydrateKeys,
      getKey: claim.getKey,
      stateCommitment: async () =>
        await yjsKeychainStateCommitment(stagedEntries),
      claimCommit: claim.claimCommit,
      commit: claim.commit,
    };
  }

  async keys(): Promise<[Uint8Array, CryptoKey][]> {
    const entries = validateYjsKeychain(this._keychain);
    return hydrateCachedKeychainEntries(entries, this._keyCache);
  }

  async current(): Promise<[Uint8Array, CryptoKey]> {
    const entries = validateYjsKeychain(this._keychain);
    if (entries.length === 0) {
      throw new Error("Can't get an empty keychain's current value");
    }
    return hydrateCachedKeychainEntry(
      entries[entries.length - 1]!,
      this._keyCache,
    );
  }

  async currentKeyChange(): Promise<Uint8Array> {
    const entries = validateYjsKeychain(this._keychain);
    if (entries.length === 0) {
      throw new Error("Can't get current key change from an empty keychain");
    }

    if (entries.length === 1) {
      return encodeStateAsUpdateV2(this._keychain);
    }
    const current = entries[entries.length - 1];
    return currentKeyProjection(
      current,
      await currentKeyProjectionClientID(current),
    );
  }

  async historySince(keyID: Uint8Array): Promise<Uint8Array> {
    const entries = validateYjsKeychain(this._keychain);
    assertCanonicalHistorySinceStart(entries, keyID, 'Yjs');
    return encodeStateAsUpdateV2(this._keychain);
  }

  getKey(keyIDBytes: Uint8Array): CryptoKey | undefined {
    const cacheKey = keyIdToCacheKey(keyIDBytes);
    return this._keyCache.get(cacheKey);
  }
}

export class YjsKeychainProvider
  implements KeychainProvider<Uint8Array, CryptoKey>
{
  initialize(): YjsKeychain {
    return new YjsKeychain();
  }

  readonly keyIDLength = KEY_ID_LENGTH_BYTES;
}
