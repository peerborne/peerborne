import {
  ACL,
  ACLActorBinding,
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMergeRejectedError,
  ACLOperationInProgressError,
  ACLProvider,
  PeerborneDocumentChangeHandler,
  PreparedACLChange,
  CRDTActorBinding,
  CRDTChangeNodeWire,
  CRDTProvider,
  CRDTDocumentSession,
  DocumentCausalDependencyError,
  PreparedDocumentChange,
  PartialLocalChangeError,
  DocumentOperationTargets,
  DocumentPreparationOptions,
  preparedDocumentChange,
  CRDTSyncMessage,
  isSyncMessageSignatureContext,
  validateInitialLoadSignerAuthority,
  copyUnsharedUint8Array,
  describeValue,
  deserializeInitialLoadChallengeFromWire,
  deserializeChangeNodeFromJSON,
  deserializeLoadSecurityCommitmentsFromWire,
  JSONSerializer,
  Keychain,
  KeychainAppendIntent,
  PreparedKeychainAddition,
  PreparedKeychainEpoch,
  PreparedKeychainMerge,
  KeychainProvider,
  LRUCache,
  MAX_KEYCHAIN_EPOCHS,
  canonicalKeychain,
  CanonicalKeychainEntry,
  CanonicalAppendIntent,
  serializeChangeNodeForJSON,
  serializeInitialLoadChallengeForWire,
  serializeLoadSecurityCommitmentsForWire,
  TIPS_HASH_LENGTH,
  assertCanonicalP384PublicKeyEncoding,
  attachCRDTActorPrefix,
  detachCRDTActorPrefix,
} from '@peerborne/core';
import { recordYjsOperationTargets } from './operation-targets.js';
import {
  AbstractType,
  Map as YMap,
  Array as YArray,
  Text as YText,
  applyUpdateV2,
  ContentAny,
  ContentDeleted,
  createDeleteSetFromStructStore,
  decodeSnapshotV2,
  decodeUpdateV2,
  Doc,
  encodeSnapshotV2,
  encodeStateAsUpdateV2,
  encodeStateVector,
  encodeStateVectorFromUpdateV2,
  getState,
  snapshot,
  mergeDeleteSets,
  mergeUpdatesV2,
  tryGc,
  GC,
  ID,
  Item,
  Skip,
  ContentType,
  ContentFormat,
  type Transaction,
} from 'yjs';
import { Base64 } from 'js-base64';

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
}: typeof canonicalKeychain = canonicalKeychain;

export { serializeKey, deserializeKey };

const assertSerializedDocumentKey: typeof canonicalKeychain.assertSerializedDocumentKey = canonicalKeychain.assertSerializedDocumentKey;

const assertCanonicalKeychainEntry: typeof canonicalKeychain.assertCanonicalKeychainEntry = canonicalKeychain.assertCanonicalKeychainEntry;

// Binary data is stored as a base64 string for JSON serialization.
// Base64 has only ~33% payload expansion and is the standard encoding for
// binary data in JSON, so this is an acceptable trade-off.
type iCRDTChangeNode = CRDTChangeNodeWire<string>;

export class YjsJSONSerializer extends JSONSerializer<Uint8Array> {
  serializeChanges(changes: Uint8Array): Uint8Array {
    return changes;
  }
  deserializeChanges(changes: Uint8Array): Uint8Array {
    return changes;
  }

  serializeSyncMessage(
    message: CRDTSyncMessage<Uint8Array>,
  ): Uint8Array {
    if (message.signerAuthority !== undefined) {
      validateInitialLoadSignerAuthority(message.signerAuthority);
    }
    // Encode snapshot Uint8Array fields (state, signature) as base64 for JSON safety.
    let snapshotForWire: any;
    if (message.snapshot) {
      snapshotForWire = { ...message.snapshot };
      if (snapshotForWire.state instanceof Uint8Array) {
        snapshotForWire.state = Base64.fromUint8Array(snapshotForWire.state);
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
        // Mirror the deserializer: only `undefined` skips the
        // serialization path. Any defined value flows through
        // `serializeChangeNodeForJSON` so the wire shape matches what
        // the deserializer will validate on the receiving end.
        changes:
          message.changes === undefined
            ? undefined
            : serializeChangeNodeForJSON(
                message.changes,
                Base64.fromUint8Array,
              ),
        keychainChanges:
          message.keychainChanges &&
          Base64.fromUint8Array(message.keychainChanges),
        welcomeEpochId:
          message.welcomeEpochId &&
          Base64.fromUint8Array(message.welcomeEpochId),
        // `welcomeRecipient` is already a string (the serialized recipient
        // public key); pass through verbatim.
        welcomeRecipient: message.welcomeRecipient,
        welcomeRecipientKemPublicKey:
          message.welcomeRecipientKemPublicKey &&
          Base64.fromUint8Array(message.welcomeRecipientKemPublicKey),
        eciesSealed:
          message.eciesSealed && Base64.fromUint8Array(message.eciesSealed),
        // BeeKEM PathUpdate V2 fields. `pathUpdate` is already the
        // JSON-safe `SerializedPathUpdateV2` shape, so pass it through
        // verbatim.
        // `pathUpdateEpochId` is a `Uint8Array`; base64-encode it the
        // same way as `welcomeEpochId`.
        pathUpdate: message.pathUpdate,
        pathUpdateEpochId:
          message.pathUpdateEpochId &&
          Base64.fromUint8Array(message.pathUpdateEpochId),
        // Initial-load quorum state digest (#189 §5.4.2). Base64-encoded for
        // JSON-safe transport, same pattern as `welcomeEpochId`. Only
        // populated on security advertisements; absent on regular sync
        // traffic. The deserializer below mirrors this encoding.
        tipsHash: message.tipsHash && Base64.fromUint8Array(message.tipsHash),
        // Explicit tip-set advertisement populated on load responses to
        // bind the served state to the responder's frontier (see
        // `CRDTSyncMessage.tips`). Plain string[] of CIDs; passes through
        // JSON verbatim. Absent on traffic that does not need binding.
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
  deserializeSyncMessage(
    message: Uint8Array,
  ): CRDTSyncMessage<Uint8Array> {
    const decoded = this.deserialize(this.decode(message));
    // Wire input is untrusted: reject non-object payloads up front with a
    // descriptive error so the malformed payload can be attributed back to
    // the peer instead of throwing a bare `TypeError`. Mirrors the guard in
    // `AutomergeJSONSerializer.deserializeSyncMessage`.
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
    // `documentId` is a required field on the wire contract. A malformed peer
    // could omit it or send a non-string value, which would otherwise
    // propagate as `documentId: undefined`/non-string into downstream
    // consumers that key documents by string ID.
    if (typeof raw.documentId !== 'string') {
      throw new Error(
        `Invalid sync message: 'documentId' must be a string (got ${describeValue(
          raw.documentId,
        )})`,
      );
    }
    if (
      !isSyncMessageSignatureContext(raw.signatureContext)
    ) {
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
    // Decode snapshot base64 fields back to Uint8Array.
    // Any value other than `undefined` (including `null`, `0`, `""`, etc.)
    // must be routed through the validator -- using a truthy guard like
    // `raw.snapshot && ...` would let a malformed peer message bypass the
    // object/array shape check by sending e.g. `snapshot: null`, with the
    // falsy value flowing through and silently being dropped.
    let snapshot: any;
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
        if (typeof snapshot.state !== 'string') {
          throw new Error(
            `Invalid sync message: 'snapshot.state' must be a string when present (got ${describeValue(
              snapshot.state,
            )})`,
          );
        }
        snapshot.state = Base64.toUint8Array(snapshot.state);
      }
      if (snapshot.signature !== undefined) {
        if (typeof snapshot.signature !== 'string') {
          throw new Error(
            `Invalid sync message: 'snapshot.signature' must be a string when present (got ${describeValue(
              snapshot.signature,
            )})`,
          );
        }
        snapshot.signature = Base64.toUint8Array(snapshot.signature);
      }
    }
    let keychainChanges: Uint8Array | undefined;
    if (raw.keychainChanges !== undefined) {
      if (typeof raw.keychainChanges !== 'string') {
        throw new Error(
          `Invalid sync message: 'keychainChanges' must be a string when present (got ${describeValue(
            raw.keychainChanges,
          )})`,
        );
      }
      keychainChanges = Base64.toUint8Array(raw.keychainChanges);
    }
    let welcomeEpochId: Uint8Array | undefined;
    if (raw.welcomeEpochId !== undefined) {
      if (typeof raw.welcomeEpochId !== 'string') {
        throw new Error(
          `Invalid sync message: 'welcomeEpochId' must be a string when present (got ${describeValue(
            raw.welcomeEpochId,
          )})`,
        );
      }
      welcomeEpochId = Base64.toUint8Array(raw.welcomeEpochId);
    }
    let welcomeRecipientKemPublicKey: Uint8Array | undefined;
    if (raw.welcomeRecipientKemPublicKey !== undefined) {
      if (typeof raw.welcomeRecipientKemPublicKey !== 'string') {
        throw new Error(
          `Invalid sync message: 'welcomeRecipientKemPublicKey' must be a string when present (got ${describeValue(
            raw.welcomeRecipientKemPublicKey,
          )})`,
        );
      }
      welcomeRecipientKemPublicKey = Base64.toUint8Array(
        raw.welcomeRecipientKemPublicKey,
      );
    }
    let eciesSealed: Uint8Array | undefined;
    if (raw.eciesSealed !== undefined) {
      if (typeof raw.eciesSealed !== 'string') {
        throw new Error(
          `Invalid sync message: 'eciesSealed' must be a string when present (got ${describeValue(
            raw.eciesSealed,
          )})`,
        );
      }
      eciesSealed = Base64.toUint8Array(raw.eciesSealed);
    }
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
    // The `pathUpdate` field is a `SerializedPathUpdateV2`. Its internal
    // shape is validated by `deserializePathUpdateV2FromWire`.
    // Reject obviously malformed
    // top-level values (null / array / primitive) here so a peer who
    // sends e.g. `pathUpdate: 42` doesn't propagate that through to the
    // downstream consumer. The strict per-field decode happens later.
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
    let pathUpdateEpochId: Uint8Array | undefined;
    if (raw.pathUpdateEpochId !== undefined) {
      if (typeof raw.pathUpdateEpochId !== 'string') {
        throw new Error(
          `Invalid sync message: 'pathUpdateEpochId' must be a string when present (got ${describeValue(
            raw.pathUpdateEpochId,
          )})`,
        );
      }
      pathUpdateEpochId = Base64.toUint8Array(raw.pathUpdateEpochId);
    }
    // Initial-load quorum state digest (#189 §5.4.2). Decoded base64 on the
    // way back to Uint8Array; mirrors the encoding in `serializeSyncMessage`
    // above. Untrusted input -- reject anything that isn't a string AND
    // enforce the fixed-width SHA-256 digest length (32 bytes) at the
    // wire boundary so malformed values never reach the quorum decision
    // logic. `tipsHash` carries the V4 load-advertisement digest and is
    // used as a Map key in `decideLoadQuorum`; a wrong-length value could
    // either silently mis-bucket against legitimate votes or produce a
    // partial-hash collision under a hostile peer. Reject on the way in.
    let tipsHash: Uint8Array | undefined;
    if (raw.tipsHash !== undefined) {
      if (typeof raw.tipsHash !== 'string') {
        throw new Error(
          `Invalid sync message: 'tipsHash' must be a string when present (got ${describeValue(
            raw.tipsHash,
          )})`,
        );
      }
      tipsHash = Base64.toUint8Array(raw.tipsHash);
      if (tipsHash.length !== TIPS_HASH_LENGTH) {
        throw new Error(
          `Invalid sync message: 'tipsHash' must decode to exactly ` +
            `${TIPS_HASH_LENGTH} bytes (SHA-256 digest); got ${tipsHash.length} bytes`,
        );
      }
    }
    // Initial-load quorum frontier binding (#186 / #189 §5.4.2). Untrusted
    // input -- reject non-arrays or arrays containing non-strings up front
    // so the loader's binding check never has to defensively coerce.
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
      changes: raw.changes === undefined ? undefined : deserializeChangeNodeFromJSON(
        raw.changes as iCRDTChangeNode,
        Base64.toUint8Array,
      ),
      keychainChanges,
      welcomeEpochId,
      welcomeRecipient,
      welcomeRecipientKemPublicKey,
      eciesSealed,
      pathUpdate: pathUpdate as CRDTSyncMessage<Uint8Array>['pathUpdate'],
      pathUpdateEpochId,
      tipsHash,
      tips,
      loadSecurityState,
      loadChallenge,
      signerAuthority: raw.signerAuthority as string | undefined,
      snapshot,
    });
  }
}

export type YjsDocumentChangeHandler = PeerborneDocumentChangeHandler<
  Doc,
  CryptoKey
>;

function assertStagedYjsValues(structs: Iterable<unknown>): void {
  const mutable = (value: unknown) =>
    value !== null &&
    (typeof value === 'object' || typeof value === 'function');
  for (const struct of structs) {
    if (!(struct instanceof Item)) continue;
    const content = struct.content;
    if (content instanceof ContentType) {
      const prototype = Object.getPrototypeOf(content.type);
      if (
        prototype === YMap.prototype ||
        prototype === YArray.prototype ||
        prototype === YText.prototype
      )
        continue;
      throw new TypeError(
        'Coordinated Yjs documents support shared Y.Map, Y.Array and Y.Text values',
      );
    }
    if (
      (content instanceof ContentFormat && mutable(content.value)) ||
      content.getContent().some(mutable)
    )
      throw new TypeError(
        'Coordinated Yjs documents require shared Yjs types for structured or binary values',
      );
  }
}

function updateClients(update: Uint8Array): ReadonlySet<string> {
  const clients = new Set<string>();
  for (const struct of decodeUpdateV2(update).structs)
    if (!(struct instanceof Skip)) clients.add(String(struct.id.client));
  return clients;
}

function yjsActorFromDigest(digest: Uint8Array): string {
  let clientID = digest[0]! & 0x1f;
  for (let index = 1; index < 7; index++)
    clientID = clientID * 256 + digest[index]!;
  return String(clientID);
}

const yjsActorBinding: CRDTActorBinding<Doc, Uint8Array> = {
  actorFromDigest: yjsActorFromDigest,
  localActor: (document) => String(document.clientID),
  setLocalActor(document, actor) {
    document.clientID = Number(actor);
    return document;
  },
  changeActors: updateClients,
  stateActors: updateClients,
  attach: attachCRDTActorPrefix,
  detach: detachCRDTActorPrefix,
};

export class YjsProvider
  implements CRDTProvider<Doc, Uint8Array, (doc: Doc) => void>
{
  /** Client IDs are 53-bit values derived from the signer and an instance nonce. */
  readonly actorBinding: CRDTActorBinding<Doc, Uint8Array> = yjsActorBinding;

  /** Staging accepts scalars and shared Map/Array/Text values, not opaque mutable payloads. */
  createDocumentSession(
    document: Doc,
  ): CRDTDocumentSession<Doc, Uint8Array, (doc: Doc) => void> {
    for (const structs of document.store.clients.values())
      assertStagedYjsValues(structs);
    let preparing = false;
    let active: PreparedDocumentChange<Uint8Array> | undefined;
    let shadow: Doc | undefined;
    let shadowVersion = 0;
    let acceptedShadowVersion = 0;
    let acceptedShadowRoots = new Map<string, object | null>();
    let revision = 0;
    let closed = false;
    let invalidated = false;
    const commitOrigin = {};
    let commitTransaction: Transaction | undefined;
    const onUpdate = (
      _update: Uint8Array,
      origin: unknown,
      _document: Doc,
      transaction: Transaction,
    ) => {
      if (revision === Number.MAX_SAFE_INTEGER) invalidated = true;
      else revision++;
      if (
        commitTransaction === undefined ||
        transaction !== commitTransaction ||
        origin !== commitOrigin
      )
        invalidated = true;
    };
    document.on('updateV2', onUpdate);
    const assertHealthy = () => {
      if (document.isDestroyed) invalidated = true;
      if (closed || invalidated)
        throw new Error(
          'Document session is closed or changed outside admission',
        );
    };
    const discardShadow = () => {
      const previous = shadow;
      shadow = undefined;
      if (previous && !previous.isDestroyed) previous.destroy();
    };
    // Name the structs and deletions `value` is waiting for, so a held update
    // is retried only once the document holds all of them.
    const missingDependencies = (value: Doc) => {
      const structs = [...(value.store.pendingStructs?.missing ?? [])];
      const deletions: Array<[number, number]> = [];
      if (value.store.pendingDs)
        for (const [client, ranges] of decodeUpdateV2(value.store.pendingDs).ds
          .clients)
          for (const { clock, len } of ranges)
            deletions.push([client, clock + len]);
      return new DocumentCausalDependencyError(
        () =>
          !closed &&
          !document.isDestroyed &&
          structs.every(
            ([client, clock]) => getState(document.store, client) > clock,
          ) &&
          deletions.every(
            ([client, end]) => getState(document.store, client) >= end,
          ),
      );
    };
    const complete = (value: Doc) => {
      if (value.store.pendingStructs !== null || value.store.pendingDs !== null)
        throw missingDependencies(value);
    };
    const idle = (value: Doc) =>
      value._transaction === null && value._transactionCleanups.length === 0;
    const hasPending = (value: Doc) =>
      value.store.pendingStructs !== null || value.store.pendingDs !== null;
    const rootType = (value: AbstractType<any>) => {
      const prototype = Object.getPrototypeOf(value);
      if (prototype === AbstractType.prototype) return undefined;
      if (prototype === YMap.prototype) return YMap;
      if (prototype === YArray.prototype) return YArray;
      if (prototype === YText.prototype) return YText;
      throw new TypeError(
        'Coordinated Yjs documents support shared Y.Map, Y.Array and Y.Text values',
      );
    };
    const captureRoots = (value: Doc) =>
      new Map(
        [...value.share].map(([name, type]) => [
          name,
          Object.getPrototypeOf(type) as object | null,
        ]),
      );
    const sameRoots = (value: Doc, roots: ReadonlyMap<string, object | null>) =>
      value.share.size === roots.size &&
      [...value.share].every(
        ([name, type]) =>
          roots.has(name) && roots.get(name) === Object.getPrototypeOf(type),
      );
    const compatibleRoots = (source: Doc, target: Doc) => {
      for (const [name, value] of source.share) {
        const expected = rootType(value);
        const existing = target.share.get(name);
        const actual = existing && rootType(existing);
        if (expected && actual && expected !== actual) return false;
      }
      return true;
    };
    const copyRootTypes = (source: Doc, target: Doc) => {
      for (const [name, value] of source.share) {
        const constructor = rootType(value);
        if (constructor) target.get(name, constructor);
      }
    };
    // The mirror collects with the default policy, but the document can keep
    // deleted items through a gcFilter, undo-manager kept items or a later gc
    // change. An item the mirror collected could then integrate live there, so
    // inspect the update again against an uncollected copy of the document.
    const inspectAgainstDocument = (
      mirror: Doc,
      structs: readonly unknown[],
      update: Uint8Array,
    ) => {
      if (structs.some((struct) => struct instanceof GC))
        throw new Error('Yjs document operation inspection failed');
      const exact = new Doc({ gc: false });
      try {
        copyRootTypes(mirror, exact);
        applyUpdateV2(exact, this.getSnapshot(document));
        const targets = new DocumentOperationTargets();
        let failed = false;
        const inspect = (transaction: Transaction) => {
          try {
            recordYjsOperationTargets(transaction, targets);
          } catch {
            failed = true;
          }
        };
        exact.on('beforeObserverCalls', inspect);
        try {
          applyUpdateV2(exact, update);
        } finally {
          exact.off('beforeObserverCalls', inspect);
        }
        if (failed) throw new Error('Yjs document operation inspection failed');
        complete(exact);
        return targets;
      } finally {
        exact.destroy();
      }
    };
    const stage = (
      prepare: (value: Doc) => Uint8Array,
      options?: DocumentPreparationOptions,
      preserveEncoding = false,
    ) => {
      assertHealthy();
      if (active || preparing) throw new Error('Document session is busy');
      preparing = true;
      try {
        if (!idle(document))
          throw new Error('Document transaction is still active');
        complete(document);
        if (
          shadow &&
          (shadow.isDestroyed ||
            !sameRoots(shadow, acceptedShadowRoots) ||
            shadowVersion !== acceptedShadowVersion ||
            !idle(shadow) ||
            hasPending(shadow))
        )
          discardShadow();
        if (!shadow) {
          shadow = new Doc({ gc: document.gc });
          copyRootTypes(document, shadow);
          applyUpdateV2(shadow, this.getSnapshot(document));
          shadowVersion = 0;
          acceptedShadowVersion = 0;
          acceptedShadowRoots = captureRoots(shadow);
          shadow.on('updateV2', () => {
            if (shadowVersion === Number.MAX_SAFE_INTEGER) invalidated = true;
            else shadowVersion++;
          });
        }
        const baseRevision = revision;
        let stable: Uint8Array;
        const recording = options?.inspectOperations === 'record';
        let targets =
          options?.inspectOperations === true || recording
            ? new DocumentOperationTargets()
            : undefined;
        const preparingDocument = shadow;
        const preparedVersion = shadowVersion;
        const collectGarbage = preparingDocument.gc;
        const deletions: Transaction['deleteSet'][] = [];
        let inspectionFailed = false;
        let collected = false;
        const inspect = (transaction: Transaction) => {
          if (preserveEncoding && transaction.deleteSet.clients.size > 0)
            deletions.push(transaction.deleteSet);
          try {
            if (recordYjsOperationTargets(transaction, targets!))
              collected = true;
          } catch {
            inspectionFailed = true;
          }
        };
        try {
          copyRootTypes(document, shadow);
          if (targets) preparingDocument.on('beforeObserverCalls', inspect);
          try {
            if (preserveEncoding) preparingDocument.gc = false;
            stable = new Uint8Array(prepare(preparingDocument));
          } finally {
            if (preserveEncoding) preparingDocument.gc = collectGarbage;
            if (targets) preparingDocument.off('beforeObserverCalls', inspect);
          }
          if (inspectionFailed && !recording)
            throw new Error('Yjs document operation inspection failed');
          assertHealthy();
          if (shadow.isDestroyed)
            throw new Error('Document mirror was destroyed during preparation');
          const encodedVersion = shadowVersion;
          if (preserveEncoding && collectGarbage && deletions.length > 0)
            tryGc(
              mergeDeleteSets(deletions),
              preparingDocument.store,
              preparingDocument.gcFilter,
            );
          deletions.length = 0;
          assertHealthy();
          if (shadowVersion !== encodedVersion || preparingDocument.isDestroyed)
            throw new Error('Document changed while collecting staged garbage');
          if (!idle(document) || !idle(shadow))
            throw new Error('Document transaction is still active');
          if (
            !compatibleRoots(document, shadow) ||
            !compatibleRoots(shadow, document)
          )
            throw new Error('Document root type changed during preparation');
          const { structs } = decodeUpdateV2(stable);
          if (targets && collected && !inspectionFailed) {
            try {
              targets = inspectAgainstDocument(
                preparingDocument,
                structs,
                stable,
              );
            } catch (error) {
              if (!recording) throw error;
              inspectionFailed = true;
            }
          }
          assertStagedYjsValues(structs);
          complete(shadow);
        } catch (error) {
          // An update that integrated nothing left the mirror unchanged apart
          // from its pending queue, so a dependency miss keeps the mirror
          // instead of rebuilding it from a full snapshot.
          if (
            error instanceof DocumentCausalDependencyError &&
            shadow === preparingDocument &&
            !preparingDocument.isDestroyed &&
            shadowVersion === preparedVersion &&
            idle(preparingDocument)
          ) {
            preparingDocument.store.pendingStructs = null;
            preparingDocument.store.pendingDs = null;
          } else discardShadow();
          throw error;
        }
        const operationTargets = targets;
        const wholeDocument = inspectionFailed;
        const stagedVersion = shadowVersion;
        const stagedRoots = captureRoots(shadow);
        const plan: PreparedDocumentChange<Uint8Array> = preparedDocumentChange(
          new Uint8Array(stable),
          () =>
            !closed &&
            !invalidated &&
            !document.isDestroyed &&
            !shadow!.isDestroyed &&
            sameRoots(shadow!, stagedRoots) &&
            active === plan &&
            revision === baseRevision &&
            shadowVersion === stagedVersion &&
            idle(document) &&
            idle(shadow!) &&
            !hasPending(document) &&
            !hasPending(shadow!) &&
            compatibleRoots(document, shadow!) &&
            compatibleRoots(shadow!, document),
          () => {
            try {
              document.transact((transaction) => {
                commitTransaction = transaction;
                if (
                  document.isDestroyed ||
                  shadow!.isDestroyed ||
                  !sameRoots(shadow!, stagedRoots) ||
                  hasPending(document) ||
                  hasPending(shadow!) ||
                  !compatibleRoots(document, shadow!) ||
                  !compatibleRoots(shadow!, document) ||
                  transaction.deleteSet.clients.size !== 0 ||
                  transaction.beforeState.size !==
                    document.store.clients.size ||
                  [...transaction.beforeState].some(
                    ([client, clock]) =>
                      getState(document.store, client) !== clock,
                  )
                ) {
                  invalidated = true;
                  throw new Error(
                    'Document changed before admitted transaction application',
                  );
                }
                copyRootTypes(shadow!, document);
                applyUpdateV2(document, stable, commitOrigin);
              }, commitOrigin);
              complete(document);
              if (
                closed ||
                invalidated ||
                document.isDestroyed ||
                shadow!.isDestroyed ||
                !sameRoots(shadow!, stagedRoots)
              )
                throw new Error(
                  'Document changed outside admission while committing',
                );
              acceptedShadowVersion = stagedVersion;
              acceptedShadowRoots = stagedRoots;
              active = undefined;
            } catch (error) {
              invalidated = true;
              throw error;
            } finally {
              commitTransaction = undefined;
            }
          },
          () => {
            discardShadow();
            active = undefined;
          },
          () => this.getSnapshot(shadow!),
          operationTargets
            ? () => (wholeDocument ? [[]] : operationTargets.snapshot())
            : undefined,
        );
        active = plan;
        return plan;
      } finally {
        preparing = false;
      }
    };
    const prepareSnapshot = (changes: Uint8Array) => {
      const owned = new Uint8Array(changes);
      return stage((value) => {
        applyUpdateV2(value, owned);
        return owned;
      });
    };
    return {
      get document() {
        assertHealthy();
        return document;
      },
      prepareLocal: (_message, change, options) =>
        stage(
          (value) => {
            const before = encodeStateVector(value);
            change(value);
            return encodeStateAsUpdateV2(value, before);
          },
          options,
          options?.inspectOperations === true ||
            options?.inspectOperations === 'record',
        ),
      prepareRemote: (changes, options) => {
        const owned = new Uint8Array(changes);
        return stage((value) => {
          applyUpdateV2(value, owned);
          return owned;
        }, options);
      },
      prepareSnapshot,
      prepareMergeSnapshot: prepareSnapshot,
      close: () => {
        closed = true;
        active?.discard();
        document.off('updateV2', onUpdate);
        discardShadow();
      },
    };
  }

  newDocument(): Doc {
    return new Doc();
  }
  /**
   * The change holds only the transactions `changeFn` ran. Yjs folds pending
   * remote structs into a state-vector diff, which would make a local change
   * carry other actors' operations.
   */
  localChange(
    document: Doc,
    message: string,
    changeFn: (doc: Doc) => void,
  ): [Doc, Uint8Array] {
    const updates: Uint8Array[] = [];
    const onUpdate = (update: Uint8Array) => {
      updates.push(update);
    };
    const changes = () =>
      updates.length === 1 ? updates[0]! : mergeUpdatesV2(updates);
    document.on('updateV2', onUpdate);
    try {
      changeFn(document);
    } catch (error) {
      if (updates.length === 0) throw error;
      throw new PartialLocalChangeError(error, document, changes());
    } finally {
      document.off('updateV2', onUpdate);
    }

    // Y.Doc is always mutated in-place -- returning the same reference is
    // correct Yjs behavior. Callers must not rely on reference equality to
    // detect changes.
    return [document, changes()];
  }
  remoteChange(document: Doc, changes: Uint8Array): Doc {
    applyUpdateV2(document, changes);

    // Y.Doc is always mutated in-place -- returning the same reference is
    // correct Yjs behavior. Callers must not rely on reference equality to
    // detect changes.
    return document;
  }
  hasIntegrated(document: Doc, changes: Uint8Array): boolean {
    const summary = summarizeYjsChange(changes);
    if (summary === null) return false;
    for (const [client, end] of summary.structs)
      if (!(getState(document.store, client) >= end)) return false;
    if (summary.deletions.length > 0) {
      for (const [client, ranges] of summary.deletions) {
        const state = getState(document.store, client);
        for (const { clock, len } of ranges)
          if (!(state >= clock + len)) return false;
      }
      const deleted = createDeleteSetFromStructStore(document.store).clients;
      for (const [client, ranges] of summary.deletions) {
        const held = deleted.get(client) ?? [];
        for (const { clock, len } of ranges)
          if (!deletedRangeHeld(held, clock, len)) return false;
      }
    }
    return true;
  }
  getHistory(document: Doc): Uint8Array {
    // This intentionally encodes the full document state. getHistory() is
    // used for initial sync with new peers, so the complete state is needed.
    // Incremental deltas are handled by localChange() which captures only
    // the changes made during a single mutation via
    // Y.encodeStateAsUpdate(doc, lastSyncState).
    return encodeIntegratedStateAsUpdateV2(document);
  }
  getSnapshot(document: Doc): Uint8Array {
    return encodeIntegratedStateAsUpdateV2(document);
  }
  getChangesSinceSnapshot(
    document: Doc,
    snapshot: Uint8Array,
  ): Uint8Array | undefined {
    if (!this.hasIntegrated(document, snapshot)) return undefined;
    const vector = encodeStateVectorFromUpdateV2(snapshot);
    // Integrating edits into an existing document costs many times what
    // applying them within a full state does, so restore from the full state
    // unless few changes follow.
    const changes = encodeIntegratedStateAsUpdateV2(document, vector);
    return changes.length <= snapshot.length / 32 ? changes : undefined;
  }
  hasPendingChanges(document: Doc): boolean {
    return (
      document.store.pendingStructs !== null ||
      document.store.pendingDs !== null
    );
  }
  encodeVersion(document: Doc): Uint8Array {
    return encodeSnapshotV2(snapshot(document));
  }
  coversVersion(document: Doc, version: Uint8Array): boolean {
    try {
      const described = decodeSnapshotV2(version);
      for (const [client, clock] of described.sv)
        if (!(getState(document.store, client) >= clock)) return false;
      const deleted = createDeleteSetFromStructStore(document.store).clients;
      for (const [client, ranges] of described.ds.clients) {
        const held = deleted.get(client) ?? [];
        for (const { clock, len } of ranges)
          if (!deletedRangeHeld(held, clock, len)) return false;
      }
      return true;
    } catch {
      return false;
    }
  }
}

interface YjsChangeSummary {
  readonly structs: ReadonlyArray<readonly [client: number, end: number]>;
  readonly deletions: ReadonlyArray<
    readonly [
      client: number,
      ranges: ReadonlyArray<{ readonly clock: number; readonly len: number }>,
    ]
  >;
}

const yjsChangeSummaries = new WeakMap<Uint8Array, YjsChangeSummary | null>();

function summarizeYjsChange(changes: Uint8Array): YjsChangeSummary | null {
  const cached = yjsChangeSummaries.get(changes);
  if (cached !== undefined) return cached;
  try {
    const { structs, ds } = decodeUpdateV2(changes);
    const ends = new Map<number, number>();
    for (const struct of structs) {
      if (struct instanceof Skip) continue;
      const end = struct.id.clock + struct.length;
      const previous = ends.get(struct.id.client);
      if (previous === undefined || end > previous)
        ends.set(struct.id.client, end);
    }
    const summary: YjsChangeSummary = {
      structs: [...ends],
      deletions: [...ds.clients],
    };
    yjsChangeSummaries.set(changes, summary);
    return summary;
  } catch {
    yjsChangeSummaries.set(changes, null);
    return null;
  }
}

function encodeIntegratedStateAsUpdateV2(
  document: Doc,
  targetStateVector?: Uint8Array,
): Uint8Array {
  const { pendingStructs, pendingDs } = document.store;
  if (pendingStructs === null && pendingDs === null)
    return encodeStateAsUpdateV2(document, targetStateVector);
  document.store.pendingStructs = null;
  document.store.pendingDs = null;
  try {
    return encodeStateAsUpdateV2(document, targetStateVector);
  } finally {
    document.store.pendingStructs = pendingStructs;
    document.store.pendingDs = pendingDs;
  }
}

/**
 * Whether `[clock, clock + len)` lies within one of `held`, the sorted and
 * merged deletions of one client.
 */
function deletedRangeHeld(
  held: readonly { clock: number; len: number }[],
  clock: number,
  len: number,
): boolean {
  let low = 0;
  let high = held.length - 1;
  while (low <= high) {
    const middle = (low + high) >>> 1;
    const range = held[middle]!;
    if (clock < range.clock) high = middle - 1;
    else if (clock >= range.clock + range.len) low = middle + 1;
    else return clock + len <= range.clock + range.len;
  }
  return false;
}

export class YjsACLProvider implements ACLProvider<Uint8Array, CryptoKey> {
  initialize(): ACL<Uint8Array, CryptoKey> {
    return new YjsACL();
  }
}

// Yjs carries an ACL merge as one update, so this is both the per-change and
// aggregate bound. It leaves headroom under the shared 10 MiB transport cap.
export const MAX_YJS_ACL_UPDATE_BYTES = 4 * 1024 * 1024;
export const MAX_YJS_ACL_STRUCTURES = 8192;
export const MAX_YJS_ACL_MEMBERS = 4096;

function existingYjsACLMap(doc: Doc, name: 'users' | 'revocations') {
  const map = doc.share.get(name);
  // Remote updates begin with an untyped AbstractType until an owner requests it.
  if (
    map !== undefined &&
    map.constructor !== AbstractType &&
    !(map instanceof YMap)
  ) {
    throw new TypeError(`Yjs ACL ${name} must be a map`);
  }
  return map;
}

type YjsACLIdentifierReservation = {
  readonly clientID: number;
  release(): void;
};

function snapshotBoundedYjsACLState(doc: Doc, operation: string) {
  // Yjs folds pendingStructs and pendingDs into this update before returning
  // it. Reapplying the bounded snapshot therefore preserves unresolved
  // dependencies, while decodeUpdateV2 below counts their structs/delete
  // ranges toward the same retained-state limits.
  const state = encodeStateAsUpdateV2(doc);
  if (state.byteLength > MAX_YJS_ACL_UPDATE_BYTES) {
    throw new RangeError(
      `Cannot ${operation}: Yjs ACL retained state exceeds the ${MAX_YJS_ACL_UPDATE_BYTES}-byte limit`,
    );
  }
  const decoded = decodeUpdateV2(state);
  let structureCount = 0;
  for (const struct of decoded.structs) {
    if (
      !Number.isSafeInteger(struct.length) ||
      struct.length < 1 ||
      struct.length > MAX_YJS_ACL_STRUCTURES - structureCount
    ) {
      throw new RangeError(
        `Cannot ${operation}: Yjs ACL retained state exceeds the ${MAX_YJS_ACL_STRUCTURES}-structure limit`,
      );
    }
    structureCount += struct.length;
  }
  for (const ranges of decoded.ds.clients.values()) {
    for (const range of ranges) {
      if (
        !Number.isSafeInteger(range.len) ||
        range.len < 1 ||
        range.len > MAX_YJS_ACL_STRUCTURES - structureCount
      ) {
        throw new RangeError(
          `Cannot ${operation}: Yjs ACL retained state exceeds the ${MAX_YJS_ACL_STRUCTURES}-structure limit`,
        );
      }
      structureCount += range.len;
    }
  }
  const pending = readPendingYjsACLMembership(doc, decoded.structs, operation);
  return { bytes: state, ...readYjsACLHistory(doc, pending, operation) };
}

interface YjsACLReceiptReference {
  readonly client: number;
  readonly clock: number;
}

interface YjsACLPendingHistory {
  grants: Array<{ member?: string; bases: readonly (readonly string[])[] }>;
  receipts: Map<string, string>;
}

function yjsACLReceiptReference(value: unknown): YjsACLReceiptReference {
  if (typeof value !== 'string' || value.length > 54)
    throw new TypeError('Invalid Yjs ACL revocation receipt ID');
  const match = /^(0|[1-9][0-9]*):(0|[1-9][0-9]*):[0-9a-f]{32}$/.exec(value);
  if (!match) throw new TypeError('Invalid Yjs ACL revocation receipt ID');
  const client = Number(match[1]);
  const clock = Number(match[2]);
  if (!Number.isSafeInteger(client) || clock >= MAX_YJS_ACL_STRUCTURES)
    throw new TypeError('Invalid Yjs ACL revocation receipt ID');
  return { client, clock };
}

function newYjsACLReceiptId(client: number, clock: number): string {
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
  return `${client}:${clock}:${nonce}`;
}

function assertValidYjsACLMembershipItem(
  item: Item,
  key: string | null,
  operation: string,
): readonly (readonly string[])[] {
  assertCanonicalP384PublicKeyEncoding(key);
  return readYjsACLGrantBases(item, operation);
}

function readYjsACLGrantBases(
  item: Item,
  operation: string,
): readonly (readonly string[])[] {
  if (item.content instanceof ContentDeleted) {
    throw new Error(
      `Cannot ${operation}: Yjs ACL history contains an erased membership value that cannot be authenticated`,
    );
  }
  if (
    !(item.content instanceof ContentAny) ||
    item.length !== item.content.arr.length ||
    item.content.arr.length === 0
  ) {
    throw new Error(
      `Cannot ${operation}: Yjs ACL membership values must be true`,
    );
  }
  return item.content.arr.map((value: unknown) => {
    if (value === true) return [];
    if (
      !Array.isArray(value) ||
      value.length === 0 ||
      value.length > MAX_YJS_ACL_STRUCTURES
    ) {
      throw new Error(
        `Cannot ${operation}: Yjs ACL membership values must be true or a revocation basis`,
      );
    }
    let last = '';
    for (const id of value) {
      yjsACLReceiptReference(id);
      if (id <= last)
        throw new Error(
          `Cannot ${operation}: Yjs ACL revocation basis must be sorted and unique`,
        );
      last = id;
    }
    return value;
  });
}

function readYjsACLRevocation(
  item: Item,
  id: string | null,
  operation: string,
): { id: string; member: string } {
  const { client, clock } = yjsACLReceiptReference(id);
  if (
    client !== item.id.client ||
    clock !== item.id.clock ||
    item.origin !== null ||
    item.rightOrigin !== null ||
    item.deleted ||
    item.length !== 1 ||
    !(item.content instanceof ContentAny) ||
    item.content.arr.length !== 1
  ) {
    throw new Error(
      `Cannot ${operation}: Yjs ACL revocation receipt is not immutable`,
    );
  }
  const member: unknown = item.content.arr[0];
  assertCanonicalP384PublicKeyEncoding(member);
  return { id: id!, member };
}

// Encoded state also carries structs Yjs keeps pending until their causal
// dependencies arrive. Their parent is implicit when they have an origin, so
// resolve it through the encoded origins the way Item.getMissing() will. An
// origin that is still missing may lead to the users map, the only type an ACL
// holds, so such an item must carry a membership value; its key is inherited
// from that origin and is validated once the origin arrives. Pending items are
// not yet in the users map, so each one that could add a member counts toward
// the member limit.
function readPendingYjsACLMembership(
  doc: Doc,
  structs: readonly unknown[],
  operation: string,
): YjsACLPendingHistory {
  const itemsByClient = new Map<number, Item[]>();
  for (const struct of structs) {
    if (!(struct instanceof Item)) continue;
    const items = itemsByClient.get(struct.id.client) ?? [];
    items.push(struct);
    itemsByClient.set(struct.id.client, items);
  }
  for (const items of itemsByClient.values()) {
    items.sort((left, right) => left.id.clock - right.id.clock);
  }
  const findItem = (id: ID): Item | undefined => {
    const items = itemsByClient.get(id.client);
    if (items === undefined) return undefined;
    let low = 0;
    let high = items.length - 1;
    while (low <= high) {
      const middle = (low + high) >>> 1;
      const item = items[middle];
      if (id.clock < item.id.clock) {
        high = middle - 1;
      } else if (id.clock >= item.id.clock + item.length) {
        low = middle + 1;
      } else {
        return item;
      }
    }
    return undefined;
  };

  type ResolvedParent = { parent: unknown; parentSub: string | null } | null;
  const resolved = new Map<Item, ResolvedParent>();
  const resolveParent = (item: Item): ResolvedParent => {
    const chain: Item[] = [];
    const visiting = new Set<Item>();
    let current: Item | undefined = item;
    let result: ResolvedParent = null;
    while (current !== undefined) {
      if (resolved.has(current)) {
        result = resolved.get(current) ?? null;
        break;
      }
      if (visiting.has(current)) break;
      visiting.add(current);
      chain.push(current);
      if (current.parent !== null) {
        result = { parent: current.parent, parentSub: current.parentSub };
        break;
      }
      const neighbor: ID | null = current.origin ?? current.rightOrigin;
      current = neighbor === null ? undefined : findItem(neighbor);
    }
    for (const visited of chain) resolved.set(visited, result);
    return result;
  };

  const members = new Set<string>();
  const deferred: YjsACLPendingHistory = { grants: [], receipts: new Map() };
  const users = existingYjsACLMap(doc, 'users');
  if (users !== undefined) {
    for (const [key, item] of users._map) {
      if (!item.deleted) members.add(key);
    }
  }
  let unkeyedPendingItems = 0;
  for (const [client, items] of itemsByClient) {
    const integratedClock = getState(doc.store, client);
    for (const item of items) {
      const pending = item.id.clock >= integratedClock;
      const resolvedParent = resolveParent(item);
      if (resolvedParent === null) {
        const bases = readYjsACLGrantBases(item, operation);
        if (pending) {
          unkeyedPendingItems++;
          deferred.grants.push({ bases });
        }
      } else if (resolvedParent.parent === 'users') {
        const bases = assertValidYjsACLMembershipItem(
          item,
          resolvedParent.parentSub,
          operation,
        );
        if (pending) {
          const member = resolvedParent.parentSub!;
          members.add(member);
          deferred.grants.push({ member, bases });
        }
      } else if (resolvedParent.parent === 'revocations') {
        const { id, member } = readYjsACLRevocation(
          item,
          resolvedParent.parentSub,
          operation,
        );
        members.add(member);
        if (pending) deferred.receipts.set(id, member);
      }
    }
  }
  if (members.size + unkeyedPendingItems > MAX_YJS_ACL_MEMBERS) {
    throw new RangeError(
      `Cannot ${operation}: Yjs ACL exceeds the ${MAX_YJS_ACL_MEMBERS}-member limit`,
    );
  }
  return deferred;
}

function readYjsACLHistory(
  doc: Doc,
  pending: YjsACLPendingHistory,
  operation: string,
) {
  const users = existingYjsACLMap(doc, 'users');
  const revocations = existingYjsACLMap(doc, 'revocations');
  const grants = new Map<string, Array<readonly string[]>>();
  const receipts = new Map<string, string>();
  const revocationsByMember = new Map<string, Set<string>>();
  for (const structs of doc.store.clients.values()) {
    for (const struct of structs) {
      if (!(struct instanceof Item)) continue;
      if (struct.parent === users) {
        const bases = assertValidYjsACLMembershipItem(
          struct,
          struct.parentSub,
          operation,
        );
        const member = struct.parentSub!;
        const known = grants.get(member) ?? [];
        known.push(...bases);
        grants.set(member, known);
      } else if (struct.parent === revocations) {
        const { id, member } = readYjsACLRevocation(
          struct,
          struct.parentSub,
          operation,
        );
        receipts.set(id, member);
        const known = revocationsByMember.get(member) ?? new Set<string>();
        known.add(id);
        revocationsByMember.set(member, known);
      }
    }
  }
  if (
    new Set([...grants.keys(), ...revocationsByMember.keys()]).size >
    MAX_YJS_ACL_MEMBERS
  ) {
    throw new RangeError(
      `Cannot ${operation}: Yjs ACL exceeds the ${MAX_YJS_ACL_MEMBERS}-member limit`,
    );
  }

  // A grant covers every retained receipt for its member exactly when its
  // distinct, validated basis has the same size as that member's receipt set.
  // Inspect losing native Y.Map writes too, since native ordering cannot
  // decide which of two concurrent grants saw more revocations.
  const members = new Set<string>();
  const missingReceipts = new Map<string, YjsACLReceiptReference>();
  const checkBasis = (member: string | undefined, basis: readonly string[]) => {
    let complete = true;
    for (const id of basis) {
      const receiptMember = receipts.get(id);
      const known = receiptMember ?? pending.receipts.get(id);
      if (known !== undefined) {
        if (member !== undefined && known !== member)
          throw new Error(
            `Cannot ${operation}: Yjs ACL grant names an invalid revocation receipt`,
          );
        if (receiptMember === undefined) complete = false;
        continue;
      }
      const reference = yjsACLReceiptReference(id);
      if (getState(doc.store, reference.client) > reference.clock)
        throw new Error(
          `Cannot ${operation}: Yjs ACL grant names an invalid revocation receipt`,
        );
      missingReceipts.set(id, reference);
      complete = false;
    }
    return complete;
  };
  for (const [member, bases] of grants) {
    const count = revocationsByMember.get(member)?.size ?? 0;
    for (const basis of bases) {
      if (checkBasis(member, basis) && basis.length === count)
        members.add(member);
    }
  }
  for (const { member, bases } of pending.grants)
    for (const basis of bases) checkBasis(member, basis);
  return { members, revocationsByMember, missingReceipts };
}

export class YjsACL implements ACL<Uint8Array, CryptoKey> {
  private _acl = new Doc({ gc: false });
  private _revision = 0;
  private readonly _keyCache = new LRUCache<string, CryptoKey>(1000);
  private _mutationTail: Promise<void> = Promise.resolve();
  private _pendingMutations = 0;
  private readonly _queuedCommits = new WeakSet<
    PreparedACLChange<Uint8Array>
  >();
  private _members: ReadonlySet<string> = new Set();
  // A stale preparation may already have been published. Retain its exact
  // client/clock tuple for this ACL's bounded lifetime so a later live-base
  // replacement cannot expose a different struct under the same identifier.
  // Exposed prepared updates may already exist on another replica, so their
  // operation/client identifiers remain burned even when abandoned locally.
  // The bounded reservation budget is per ACL instance.
  private readonly _stagedOperations = new Set<string>();
  private readonly _stagedClientIDs = new Set<number>();
  // Set once a document binds this ACL's changes to its signer. A bound ACL
  // never falls back to an unbound client ID.
  private _boundClientID?: number;

  /** Client IDs are 53-bit values derived from the signer and an instance nonce. */
  readonly actorBinding: ACLActorBinding<Uint8Array> = {
    actorFromDigest: yjsActorFromDigest,
    setLocalActor: (actor) => {
      const clientID = Number(actor);
      if (
        !Number.isSafeInteger(clientID) ||
        clientID < 0 ||
        String(clientID) !== actor
      ) {
        throw new TypeError('Yjs ACL actor must be a canonical client ID');
      }
      this._boundClientID = clientID;
      this._acl.clientID = clientID;
    },
    changeActors: updateClients,
    attach: attachCRDTActorPrefix,
    detach: detachCRDTActorPrefix,
  };

  private _runMutation<T>(operation: () => Promise<T>): Promise<T> {
    const previous = this._mutationTail;
    let release!: () => void;
    const turn = new Promise<void>((resolve) => {
      release = resolve;
    });
    this._mutationTail = turn;
    this._pendingMutations++;
    return (async () => {
      await previous;
      try {
        return await operation();
      } finally {
        this._pendingMutations--;
        release();
      }
    })();
  }

  private _assertComplete(operation: string): void {
    if (
      this._acl.store.pendingStructs !== null ||
      this._acl.store.pendingDs !== null
    ) {
      throw new Error(
        `Cannot ${operation}: Yjs ACL has unresolved update dependencies`,
      );
    }
  }

  // Name exactly what a refused update needs from the live ACL, so it is
  // merged again only once the live ACL holds all of it: for each client the
  // update writes, every clock before its last run; every origin and parent
  // outside the update; and every deleted struct the update does not carry.
  // Yjs records only a lower bound for a missing origin, which any later
  // struct of that client would satisfy.
  private _missingDependencies(
    change: Uint8Array,
    receipts: Iterable<YjsACLReceiptReference>,
  ): ACLMergeDependencyError {
    const { structs, ds } = decodeUpdateV2(change);
    const runs = new Map<number, Array<[number, number]>>();
    for (const struct of structs) {
      if (struct instanceof Skip) continue;
      const list = runs.get(struct.id.client) ?? [];
      list.push([struct.id.clock, struct.id.clock + struct.length]);
      runs.set(struct.id.client, list);
    }
    for (const list of runs.values()) {
      list.sort((left, right) => left[0] - right[0]);
      for (let index = list.length - 1; index > 0; index--) {
        if (list[index - 1]![1] >= list[index]![0]) {
          list[index - 1]![1] = Math.max(list[index - 1]![1], list[index]![1]);
          list.splice(index, 1);
        }
      }
    }
    const required = new Map<number, number>();
    const require = (client: number, state: number) => {
      if (state > (required.get(client) ?? 0)) required.set(client, state);
    };
    for (const [client, list] of runs) require(client, list.at(-1)![0]);
    const carried = (client: number, clock: number) =>
      runs
        .get(client)
        ?.some(([first, end]) => clock >= first && clock < end) === true;
    const external = (id: ID | null) => {
      if (id !== null && !carried(id.client, id.clock))
        require(id.client, id.clock + 1);
    };
    for (const struct of structs) {
      if (!(struct instanceof Item)) continue;
      external(struct.origin);
      external(struct.rightOrigin);
      if (struct.parent instanceof ID) external(struct.parent);
    }
    for (const [client, ranges] of ds.clients) {
      for (const { clock, len } of ranges) {
        let from = clock;
        const to = clock + len;
        for (const [first, end] of runs.get(client) ?? []) {
          if (first >= to) break;
          if (end <= from) continue;
          if (first > from) require(client, first);
          from = Math.max(from, end);
        }
        if (from < to) require(client, to);
      }
    }
    for (const { client, clock } of receipts) require(client, clock + 1);
    return new ACLMergeDependencyError(() => {
      const store = this._acl.store;
      for (const [client, state] of required)
        if (getState(store, client) < state) return false;
      return true;
    });
  }

  private _reserveStagedClientID(
    base: Doc,
    fallbackClientID: number,
  ): YjsACLIdentifierReservation {
    if (this._stagedOperations.size >= MAX_YJS_ACL_STRUCTURES) {
      throw new RangeError(
        `Cannot stage an ACL change: Yjs ACL exceeds the ${MAX_YJS_ACL_STRUCTURES}-identifier reservation limit`,
      );
    }

    let clientID = base.clientID;
    let clock = getState(base.store, clientID);
    let operationID = `${clientID}:${clock}`;
    if (this._stagedOperations.has(operationID)) {
      if (this._boundClientID !== undefined)
        throw new ACLActorUnavailableError();
      clientID = fallbackClientID;
      let attempts = 0;
      while (
        this._stagedClientIDs.has(clientID) ||
        base.store.clients.has(clientID)
      ) {
        if (attempts++ >= 32) {
          throw new Error(
            'Could not reserve a distinct Yjs ACL operation client ID',
          );
        }
        clientID = new Doc().clientID;
      }
      clock = 0;
      operationID = `${clientID}:${clock}`;
    }
    const clientIDWasReserved = this._stagedClientIDs.has(clientID);
    this._stagedOperations.add(operationID);
    this._stagedClientIDs.add(clientID);
    let active = true;
    return {
      clientID,
      release: () => {
        if (!active) return;
        active = false;
        this._stagedOperations.delete(operationID);
        if (!clientIDWasReserved) {
          this._stagedClientIDs.delete(clientID);
        }
      },
    };
  }

  async add(publicKey: CryptoKey): Promise<Uint8Array> {
    return this._commitMembershipChange(() => this.prepareAdd(publicKey));
  }

  prepareAdd(publicKey: CryptoKey): Promise<PreparedACLChange<Uint8Array>> {
    return this._prepareMembershipChange(publicKey, 'addition');
  }

  async remove(publicKey: CryptoKey): Promise<Uint8Array> {
    return this._commitMembershipChange(() => this.prepareRemove(publicKey));
  }

  prepareRemove(publicKey: CryptoKey): Promise<PreparedACLChange<Uint8Array>> {
    return this._prepareMembershipChange(publicKey, 'removal');
  }

  private _commitMembershipChange(
    stage: () => Promise<PreparedACLChange<Uint8Array>>,
  ): Promise<Uint8Array> {
    return this._runMutation(async () => {
      const prepared = await stage();
      this._queuedCommits.add(prepared);
      try {
        prepared.commit();
      } finally {
        this._queuedCommits.delete(prepared);
      }
      return prepared.changes;
    });
  }

  private async _prepareMembershipChange(
    publicKey: CryptoKey,
    kind: 'addition' | 'removal',
  ): Promise<PreparedACLChange<Uint8Array>> {
    const operation = `stage an ACL ${kind}`;
    this._assertComplete(operation);
    const hash = await serializeKey(publicKey);
    assertCanonicalP384PublicKeyEncoding(hash);
    this._assertComplete(operation);
    const baseRevision = this._revision;
    const base = this._acl;
    const baseState = snapshotBoundedYjsACLState(base, operation);
    const staged = new Doc({ gc: false });
    applyUpdateV2(staged, baseState.bytes);
    const adding = kind === 'addition';
    const changed = baseState.members.has(hash) !== adding;
    let reservation: YjsACLIdentifierReservation | undefined;
    try {
      if (changed)
        reservation = this._reserveStagedClientID(base, staged.clientID);
      staged.clientID = reservation?.clientID ?? base.clientID;
      const beforeSV = encodeStateVector(staged);
      if (changed) {
        if (adding) {
          const basis = [
            ...(baseState.revocationsByMember.get(hash) ?? []),
          ].sort();
          staged.getMap('users').set(hash, basis.length === 0 ? true : basis);
        } else {
          const receipt = newYjsACLReceiptId(
            staged.clientID,
            getState(staged.store, staged.clientID),
          );
          staged.getMap('revocations').set(receipt, hash);
        }
      }
      const changes = new Uint8Array(encodeStateAsUpdateV2(staged, beforeSV));
      const stagedState = snapshotBoundedYjsACLState(staged, operation);
      let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
      let prepared!: PreparedACLChange<Uint8Array>;
      const claimCommit = () => {
        if (state !== 'prepared') {
          throw new Error(
            `Prepared ACL ${kind} was already committed or claimed`,
          );
        }
        if (
          this._pendingMutations !== 0 &&
          !this._queuedCommits.has(prepared)
        ) {
          throw new Error(
            `Prepared ACL ${kind} cannot commit during a local ACL mutation`,
          );
        }
        if (this._revision !== baseRevision || this._acl !== base)
          throw new Error(`ACL changed while ${kind} was staged`);
        const claim = {
          finalize: () => {
            if (state === 'committed') return;
            if (changed) {
              this._acl = staged;
              this._members = stagedState.members;
              this._revision = baseRevision + 1;
            }
            state = 'committed';
          },
        };
        state = 'claimed';
        return claim;
      };
      prepared = {
        changes,
        claimCommit,
        commit: () => claimCommit().finalize(),
      };
      return prepared;
    } catch (error) {
      reservation?.release();
      throw error;
    }
  }

  current(): Uint8Array {
    this._assertComplete('read the current ACL state');
    return encodeStateAsUpdateV2(this._acl);
  }
  merge(change: Uint8Array): boolean {
    const base = this._acl;
    try {
      return this._mergeStaged(change);
    } catch (error) {
      if (
        error instanceof ACLOperationInProgressError ||
        error instanceof ACLMergeDependencyError ||
        this._acl !== base
      ) {
        throw error;
      }
      throw new ACLMergeRejectedError(error);
    }
  }
  private _mergeStaged(change: Uint8Array): boolean {
    if (this._pendingMutations !== 0) {
      throw new ACLOperationInProgressError('ACL merge', this._mutationTail);
    }
    // Capture first and reject reentrant changes during detachment; no update
    // may publish against a baseline different from the one this call admitted.
    const baseRevision = this._revision;
    const base = this._acl;
    // A valid V2 no-op still carries its binary framing; zero bytes are malformed.
    const detachedChange = copyUnsharedUint8Array(
      change,
      1,
      MAX_YJS_ACL_UPDATE_BYTES,
      'Yjs ACL update',
    );
    if (
      this._pendingMutations !== 0 ||
      this._revision !== baseRevision ||
      this._acl !== base
    ) {
      throw new Error('ACL changed while remote changes were being detached');
    }
    const staged = new Doc({ gc: false });
    const baseState = snapshotBoundedYjsACLState(base, 'merge ACL changes');
    applyUpdateV2(staged, baseState.bytes);
    staged.clientID = base.clientID;
    applyUpdateV2(staged, detachedChange);
    const stagedState = snapshotBoundedYjsACLState(staged, 'merge ACL changes');
    if (
      this._pendingMutations !== 0 ||
      this._revision !== baseRevision ||
      this._acl !== base
    ) {
      throw new Error('ACL changed while remote changes were being merged');
    }
    if (
      staged.store.pendingStructs !== null ||
      staged.store.pendingDs !== null ||
      stagedState.missingReceipts.size > 0
    ) {
      throw this._missingDependencies(
        detachedChange,
        stagedState.missingReceipts.values(),
      );
    }
    if (compareBytes(baseState.bytes, stagedState.bytes) === 0) return false;
    this._acl = staged;
    this._members = stagedState.members;
    this._revision++;
    return true;
  }
  async check(publicKey: CryptoKey): Promise<boolean> {
    this._assertComplete('check ACL membership');
    const hash = await serializeKey(publicKey);
    this._assertComplete('check ACL membership');
    return this._members.has(hash);
  }
  async users(): Promise<CryptoKey[]> {
    this._assertComplete('list ACL members');
    const baseRevision = this._revision;
    const base = this._acl;
    // Parallel deserialization for cold cache performance.
    // Create importer once to avoid per-miss closure allocation.
    const importKey = deserializeKey({ name: 'ECDSA', namedCurve: 'P-384' }, [
      'verify',
    ]);
    const entries = [...this._members].sort();
    const users = await Promise.all(
      entries.map(async (serializedKey) => {
        let key = this._keyCache.get(serializedKey);
        if (!key) {
          key = await importKey(serializedKey);
          this._keyCache.set(serializedKey, key);
        }
        return key;
      }),
    );
    this._assertComplete('list ACL members');
    if (this._revision !== baseRevision || this._acl !== base) {
      throw new ACLOperationInProgressError(
        'ACL membership listing',
        Promise.resolve(),
      );
    }
    return users;
  }
}

const KEY_ID_LENGTH_BYTES = 32;
const KEYCHAIN_PROJECTION_CLIENT_DOMAIN =
  'peerborne:yjs-keychain-projection:v1\0';

// This independently rooted current-key view is reconciled by prepareMerge:
// a matching current tuple preserves the receiver's existing linear history
// without applying the projection's unrelated CRDT root operations.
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
  // Five high bits plus six bytes yield a deterministic 53-bit safe integer.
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

/**
 * Validate both the visible keychain and its retained Yjs operations. Looking
 * only at the array would miss tombstoned keys, concurrent/non-append
 * branches, and unrelated hidden structs that a later full-history export
 * would disclose.
 */
// Y.Doc is mutable independently of the adapter's publication revision. Reads
// deliberately revalidate its bounded state; a revision-only cache would miss
// in-place edits and could authorize a keychain that was never validated.
function validateYjsKeychain(doc: Doc): CanonicalKeychainEntry[] {
  const entries = validateCanonicalKeychainEntries(
    doc.getArray<unknown>('keys').toArray(),
  );
  // Yjs 13.6 represents complete integration with null in both fields.
  // An absent/changed internal field is unsupported, not evidence of safety.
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
    // 32 random bytes match the width used by BeeKEM-derived epoch IDs
    // (`deriveEpochIdFromRootSecret`), so the wire-format key-ID prefix
    // is a single fixed width regardless of how the key was provisioned,
    // and BeeKEM epoch IDs are installed without truncation.
    const keyIDBytes = crypto.getRandomValues(
      new Uint8Array(KEY_ID_LENGTH_BYTES),
    );

    const key = await crypto.subtle.generateKey(
      {
        name: 'AES-GCM',
        length: 256,
      },
      true,
      ['encrypt', 'decrypt'],
    );

    const prepared = await this.prepareEpochKey(keyIDBytes, key);
    return {
      ...prepared,
      keyId: new Uint8Array(keyIDBytes),
      key,
    };
  }

  /**
   * Add an epoch-based encryption key to the keychain.
   *
   * Epoch keys are used for key rotation: each epoch has a unique 32-byte ID
   * and an associated AES-GCM symmetric key. The key is cached locally and
   * appended to the CRDT keychain for synchronization with peers.
   *
   * @param epochId - The 32-byte epoch identifier.
   * @param key - The AES-GCM CryptoKey for this epoch.
   * @returns The serialized keychain state as a Yjs update for broadcasting.
   */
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
    // A first key is authored under its projection identity so the live
    // one-key history and every current-only export of it share one lineage.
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
    let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
    const claimCommit = () => {
      if (state !== 'prepared') {
        throw new Error(
          'Prepared epoch key was already committed or claimed',
        );
      }
      if (this._keychain !== base || this._revision !== baseRevision) {
        throw new Error('Keychain changed while epoch key was staged');
      }
      const claim = {
        finalize: () => {
          if (state === 'committed') return;
          finalizeCache();
          this._keychain = staged;
          this._revision = baseRevision + 1;
          state = 'committed';
        },
      };
      state = 'claimed';
      return claim;
    };
    return {
      changes: new Uint8Array(commitChanges),
      history: new Uint8Array(history),
      currentKeyChange,
      claimCommit,
      commit: () => claimCommit().finalize(),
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

    // A peer may independently author the same logical epoch entries under
    // different Yjs client IDs. Prefer one complete canonical lineage when
    // its logical history is an exact prefix/superset, avoiding duplicate
    // retained structs while preserving every existing tuple verbatim.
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
      if (!incoming || !incomingEntries || incomingEntries.length !== 1) {
        throw new Error(
          'Keychain append intent requires a standalone single-key projection',
        );
      }
      const projected = incomingEntries[0];
      if (projected[0] !== stableAppendIntent.newKeyId) {
        throw new Error('Keychain projection does not match expected new key');
      }
      const current = baseEntries[baseEntries.length - 1];
      if (current?.[0] === stableAppendIntent.newKeyId) {
        const previous = baseEntries[baseEntries.length - 2];
        if (
          !sameKeychainEntry(current, projected) ||
          previous?.[0] !== stableAppendIntent.previousKeyId
        ) {
          throw new Error('Keychain append replay does not match live history');
        }
        staged = new Doc();
        applyUpdateV2(staged, encodeStateAsUpdateV2(base));
        stagedEntries = baseEntries;
      } else {
        if (current?.[0] !== stableAppendIntent.previousKeyId) {
          throw new Error(
            'Keychain append predecessor does not match current key',
          );
        }
        if (baseEntries.some(([keyID]) => keyID === projected[0])) {
          throw new Error('Keychain append would replay an older key');
        }
        staged = new Doc();
        applyUpdateV2(staged, encodeStateAsUpdateV2(base));
        staged
          .getArray<[string, string]>('keys')
          .push([[projected[0], projected[1]]]);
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
    const returnedKeyIds = committedKeyIds.map((keyID) =>
      new Uint8Array(keyID),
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
    validateYjsKeychain(this._keychain);
    const yarr = this._keychain.getArray<[string, string]>('keys');
    const promises: Promise<[Uint8Array, CryptoKey]>[] = [];
    for (let i = 0; i < yarr.length; i++) {
      const [keyID, serialized] = yarr.get(i);
      const keyIDBytes = cacheKeyToKeyId(keyID);
      promises.push(
        (async () => {
          let key = this._keyCache.get(keyID);
          if (!key) {
            key = await deserializeKey({ name: 'AES-GCM', length: 256 }, [
              'encrypt',
              'decrypt',
            ])(serialized);
            this._keyCache.set(keyID, key);
          }
          return [keyIDBytes, key] as [Uint8Array, CryptoKey];
        })(),
      );
    }

    return await Promise.all(promises);
  }
  async current(): Promise<[Uint8Array, CryptoKey]> {
    validateYjsKeychain(this._keychain);
    const yarr = this._keychain.getArray<string>('keys');
    if (yarr.length === 0) {
      throw new Error("Can't get an empty keychain's current value");
    }

    const [keyID, serialized] = yarr.get(yarr.length - 1);
    const keyIDBytes = cacheKeyToKeyId(keyID);

    let key = this._keyCache.get(keyID);
    if (!key) {
      key = await deserializeKey({ name: 'AES-GCM', length: 256 }, [
        'encrypt',
        'decrypt',
      ])(serialized);
      this._keyCache.set(keyID, key);
    }
    return [keyIDBytes, key];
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

  /**
   * Return stable existing keychain operations when the requested boundary is
   * the first retained key.
   *
   * A later Yjs array suffix depends on preceding client clocks/structs. A
   * fresh minimal Doc would merge once, but independently regenerated updates
   * use new client IDs and duplicate entries. Reject boundaries that cannot be
   * served from existing operation history without either that replay ambiguity
   * or disclosure of pre-boundary keys.
   */
  async historySince(keyID: Uint8Array): Promise<Uint8Array> {
    validateYjsKeychain(this._keychain);
    const yarr = this._keychain.getArray<[string, string]>('keys');
    if (yarr.length === 0) {
      throw new Error("Can't get history-since from an empty keychain");
    }
    const cacheKey = keyIdToCacheKey(keyID);
    let startIdx = -1;
    for (let i = 0; i < yarr.length; i++) {
      if (yarr.get(i)[0] === cacheKey) {
        if (startIdx !== -1) {
          throw new Error('Ambiguous keychain history boundary');
        }
        startIdx = i;
      }
    }
    if (startIdx === -1) {
      throw new Error('Unknown keychain history boundary');
    }
    if (startIdx !== 0) {
      throw new Error('Yjs cannot export this keychain suffix replay-safely');
    }
    return encodeStateAsUpdateV2(this._keychain);
  }
  /**
   * Synchronous cache lookup for a key by its ID bytes.
   *
   * This is intentionally a pure cache lookup. Use keys() or current() to
   * ensure keys are imported and cached before calling getKey.
   */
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

  // 32 bytes: matches both `add()`'s random key-ID output and the
  // BeeKEM-derived epoch ID width from `deriveEpochIdFromRootSecret`.
  // Using one fixed width across the keychain's two key-provisioning
  // paths means the on-wire key-ID prefix never needs to be truncated;
  // truncation would break post-rotation decryption.
  readonly keyIDLength = KEY_ID_LENGTH_BYTES;
}
