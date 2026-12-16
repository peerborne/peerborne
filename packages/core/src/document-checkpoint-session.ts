import type { ACL } from './acl.js';
import type { ACLProvider } from './acl-provider.js';
import {
  requireSerializePublicKey,
  type AuthProvider,
} from './auth-provider.js';
import { BeeKEM } from './beekem/beekem.js';
import type { BeeKEMWelcomeV2 } from './beekem/types.js';
import {
  deserializeBeeKEMLocalRecovery,
  deserializeBeeKEMWelcomeV2FromWire,
  serializeBeeKEMLocalRecovery,
  serializeBeeKEMWelcomeV2ForWire,
} from './beekem-welcome-wire.js';
import type { ChangesSerializer } from './changes-serializer.js';
import {
  CRDTActorBindingError,
  CRDTActorBindings,
  decodeCRDTActorManifest,
  encodeCRDTActorManifest,
  type CRDTActorBinding,
  type CRDTSignedActorRegistration,
} from './crdt-actor-binding.js';
import {
  crdtReaderChangeNode,
  crdtWriterChangeNode,
  type CRDTChangeNode,
  type CRDTChangeNodeKind,
} from './crdt-change-node.js';
import type { CRDTProvider } from './crdt-provider.js';
import type { CRDTSnapshotNode } from './snapshot-node.js';
import type { CRDTSyncMessage } from './crdt-sync-message.js';
import { snapshotSyncMessageForContext } from './sync-message-context.js';
import {
  assertCheckpointChangeHistory,
  assertCheckpointStorageKey,
  captureDocumentCheckpoint,
  captureEncryptedDocumentCheckpoint,
  checkpointChanges,
  checkpointChangesByteLength,
  decodeCheckpointState,
  digestDocumentCheckpointPayload,
  encodeCheckpointState,
  openSealedDocumentCheckpoint,
  restoreCheckpointChanges,
  sealDocumentCheckpoint,
  type CheckpointChanges,
  type CheckpointDocumentForm,
  type DocumentCheckpoint,
} from './document-checkpoint.js';
import type { HeldACLChanges, HeldACLKind } from './held-acl-changes.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import type { HistoryVisibility } from './invitation-policy.js';
import type { Keychain } from './keychain.js';
import type { KeychainProvider } from './keychain-provider.js';
import type { RecentTip } from './merkle-cross-links.js';
import { checkpointCommitmentPermitsRestore } from './policy/beekem-transition.js';
import { MAX_CHANGE_FRAME_BYTES } from './gossip-frame.js';
import type { SyncMessageSerializer } from './sync-message-serializer.js';

export interface DocumentCheckpointHost<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly documentPath: string;
  readonly _coordinated?: unknown;
  readonly _userKey: PrivateKey;
  readonly _userPublicKey: PublicKey;
  readonly _crdtProvider: CRDTProvider<DocType, ChangesType, ChangeFnType>;
  readonly _authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly _aclProvider: ACLProvider<ChangesType, PublicKey>;
  readonly _keychainProvider: KeychainProvider<ChangesType, DocumentKey>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _document: DocType;
  _readers: ACL<ChangesType, PublicKey>;
  _writers: ACL<ChangesType, PublicKey>;
  _keychain: Keychain<ChangesType, DocumentKey>;
  _actorBindings: CRDTActorBindings;
  _localActor?: unknown;
  _aclActorBindings?: Record<HeldACLKind, CRDTActorBindings>;
  _aclActors?: unknown;
  _heldACL?: HeldACLChanges<ChangesType>;
  _mergedHeldACL?: string[];
  _waiting?: unknown;
  _missingChanges?: Set<string>;
  _tipNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  _waitingNodes?: unknown;
  _heldFrames?: unknown;
  _snapshotCovered?: Set<string>;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _hashes: Set<string>;
  _referencedAncestors: Set<string>;
  _recentTips: RecentTip[];
  _ownBlocks: Set<string>;
  _gcCandidates: Set<string>;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _includedSnapshots?: string[];
  _snapshotMergePending: boolean;
  _documentChangeCount: number;
  _changesSinceSnapshot: number;
  _historyVisibility: HistoryVisibility;
  _invitationEpoch: Uint8Array | undefined;
  _beekem: BeeKEM | null;
  _beekemInitialized: boolean;
  _kemKeyPair: CryptoKeyPair | undefined;
  _readerLeafIndices: Map<string, number>;
  _readerKemPublicKeys: Map<string, Uint8Array>;
  _beekemWelcomeByLeaf: Map<number, BeeKEMWelcomeV2>;
  _inTransaction: boolean;
  _gcClosed: boolean;
  _activationInProgress: boolean;
  _subscribed: boolean;
  _createdLocally: boolean;
  _localCheckpointReady: boolean;
  _checkpointOutput: Promise<unknown>;
  _runStateMutation<T>(operation: () => Promise<T> | T): Promise<T>;
  _exportCheckpoint<T>(
    finish: (checkpoint: DocumentCheckpoint) => Promise<T>,
  ): Promise<T>;
  _checkpointDocument(
    snapshot: CRDTSnapshotNode<ChangesType> | undefined,
  ): [CheckpointDocumentForm, CheckpointChanges];
  _uncarriedACLTips(): {
    aclTips: Array<[string, HeldACLKind]>;
    aclTipChanges: Uint8Array[];
  };
  _bareSnapshotState(state: ChangesType): ChangesType;
  _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined;
  _deriveActorBindings(
    binding: CRDTActorBinding<DocType, ChangesType>,
    registrations: readonly CRDTSignedActorRegistration[],
  ): Promise<readonly (readonly [string, CRDTSignedActorRegistration])[]>;
  _restoreACLActorBindings(
    kind: HeldACLKind,
    acl: ACL<ChangesType, PublicKey>,
    encoded: Uint8Array,
  ): Promise<CRDTActorBindings>;
  _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string>;
  _nodeFrameBytes(node: CRDTChangeNode<ChangesType>): number;
  _invalidateWriterKeyCache(): void;
  restorePlaintextCheckpoint(
    checkpoint: DocumentCheckpoint,
    expectedCommitment?: Uint8Array,
  ): Promise<void>;
}

export async function exportEncryptedDocumentCheckpoint<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentCheckpointHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  storageKey: CryptoKey,
): Promise<Uint8Array> {
  assertCheckpointStorageKey(storageKey, 'encrypt');
  return doc._exportCheckpoint(async (checkpoint) => {
    try {
      return await sealDocumentCheckpoint(
        checkpoint,
        doc.documentPath,
        storageKey,
      );
    } finally {
      checkpoint.payload.fill(0);
    }
  });
}

export async function exportPlaintextDocumentCheckpoint<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentCheckpointHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): Promise<DocumentCheckpoint> {
  return doc._exportCheckpoint(async (checkpoint) => checkpoint);
}

export async function exportDocumentCheckpoint<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  T,
>(
  doc: DocumentCheckpointHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  finish: (checkpoint: DocumentCheckpoint) => Promise<T>,
): Promise<T> {
  const exported = await doc._runStateMutation(async () => {
    if (doc._inTransaction || doc._hashes.size === 0)
      throw new Error('No committed document state to checkpoint');
    const message: CRDTSyncMessage<ChangesType> = {
      documentId: doc.documentPath,
      signatureContext: 'ordinary-sync-v1',
      ...(doc._lastSyncMessage?.changeId === undefined
        ? {}
        : {
            changeId: doc._lastSyncMessage.changeId,
            changes: doc._lastSyncMessage.changes,
          }),
    };
    assertCheckpointChangeHistory(doc.documentPath, message, doc._hashes);
    if (doc._beekemInitialized && !doc._kemKeyPair)
      throw new Error('Checkpoint requires the persistent KEM identity');
    const beekem =
      doc._beekemInitialized && doc._beekem
        ? await doc._beekem.exportLocalState(doc._kemKeyPair!.publicKey)
        : null;
    const changes = (value: ChangesType) =>
      checkpointChanges(value, doc._changesSerializer);
    const snapshot = doc._latestSnapshot;
    const snapshotState =
      snapshot === undefined ? undefined : changes(snapshot.state);
    const [documentForm, document] = doc._checkpointDocument(snapshot);
    const payload = encodeCheckpointState({
      documentPath: doc.documentPath,
      owner: await requireSerializePublicKey(
        doc._authProvider,
        'Local checkpoint',
      )(doc._userPublicKey),
      documentForm,
      document,
      readers: changes(doc._readers.current()),
      writers: changes(doc._writers.current()),
      keychain: changes(doc._keychain.history()),
      actors: encodeCRDTActorManifest(doc._actorBindings.registrations()),
      writerActors: encodeCRDTActorManifest(
        doc._aclActorBindings?.[crdtWriterChangeNode].registrations() ?? [],
      ),
      readerActors: encodeCRDTActorManifest(
        doc._aclActorBindings?.[crdtReaderChangeNode].registrations() ?? [],
      ),
      message: doc._syncMessageSerializer.serializeSyncMessage(message),
      snapshot:
        snapshot === undefined
          ? null
          : {
              state: snapshotState!,
              lastChangeNodeCID: snapshot.lastChangeNodeCID,
              compactedCount: snapshot.compactedCount,
              includes: [...(snapshot.includes ?? [])],
              signature: snapshot.signature,
              timestamp: snapshot.timestamp,
            },
      hashes: [...doc._hashes],
      ancestors: [...doc._referencedAncestors],
      recentTips: doc._recentTips.map(({ cid, kind }) => [cid, kind]),
      ...doc._uncarriedACLTips(),
      ownBlocks: [...doc._ownBlocks],
      gcCandidates: [...doc._gcCandidates],
      snapshotCovered:
        snapshot === undefined
          ? []
          : [...(doc._snapshotCovered ?? [])].filter((cid) =>
              doc._hashes.has(cid),
            ),
      documentChangeCount: doc._documentChangeCount,
      changesSinceSnapshot: doc._changesSinceSnapshot,
      historyVisibility: doc._historyVisibility,
      invitationEpoch: doc._invitationEpoch ?? null,
      beekem:
        beekem === null
          ? null
          : {
              generation: beekem.generation,
              leafPublicKey: beekem.leafPublicKey,
              sealedLeafPrivateKey: beekem.sealedLeafPrivateKey,
              welcome:
                beekem.welcome === null
                  ? null
                  : serializeBeeKEMLocalRecovery(beekem.welcome),
              digest: beekem.lastAppliedUpdateDigest,
              parentTreeHash: beekem.lastAppliedParentTreeHash,
            },
      readerLeaves: [...doc._readerLeafIndices],
      readerKemKeys: [...doc._readerKemPublicKeys],
      welcomes: [...doc._beekemWelcomeByLeaf].map(([leaf, welcome]) => [
        leaf,
        serializeBeeKEMWelcomeV2ForWire(welcome),
      ]),
    });
    const result = doc._checkpointOutput.then(async () => {
      try {
        const signature = copyUnsharedUint8Array(
          await doc._authProvider.sign(new Uint8Array(payload), doc._userKey),
          1,
          8192,
          'Checkpoint signature',
        );
        return await finish({ payload, signature });
      } catch (error) {
        payload.fill(0);
        throw error;
      }
    });
    doc._checkpointOutput = result.catch(() => undefined);
    return { result };
  });
  return exported.result;
}

export function buildCheckpointDocument<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentCheckpointHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  snapshot: CRDTSnapshotNode<ChangesType> | undefined,
): [CheckpointDocumentForm, CheckpointChanges] {
  const provider = doc._crdtProvider;
  const changes = (value: ChangesType) =>
    checkpointChanges(value, doc._changesSerializer);
  const full = (): [CheckpointDocumentForm, CheckpointChanges] =>
    provider.compactSnapshots &&
    provider.getSnapshot &&
    provider.applySnapshot
      ? ['snapshot', changes(provider.getSnapshot(doc._document))]
      : ['history', changes(provider.getHistory(doc._document))];
  if (snapshot === undefined || !provider.getChangesSinceSnapshot)
    return full();
  const base = doc._bareSnapshotState(snapshot.state);
  let since: ChangesType | undefined;
  try {
    since = provider.getChangesSinceSnapshot(doc._document, base);
  } catch {
    return full();
  }
  if (since === undefined) return full();
  const sinceSnapshot = changes(since);
  if (
    checkpointChangesByteLength(sinceSnapshot) <=
    checkpointChangesByteLength(changes(base))
  )
    return ['since-snapshot', sinceSnapshot];
  const fallback = full();
  return checkpointChangesByteLength(fallback[1]) <
    checkpointChangesByteLength(sinceSnapshot)
    ? fallback
    : ['since-snapshot', sinceSnapshot];
}

export async function restoreEncryptedDocumentCheckpoint<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentCheckpointHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  sealed: Uint8Array,
  storageKey: CryptoKey,
  expectedCommitment?: Uint8Array,
): Promise<void> {
  if (doc._coordinated)
    throw new Error(
      'Legacy document operations are unavailable in coordinated mode',
    );
  assertCheckpointStorageKey(storageKey, 'decrypt');
  const bytes = captureEncryptedDocumentCheckpoint(sealed);
  const commitment =
    expectedCommitment === undefined
      ? undefined
      : copyUnsharedUint8Array(
          expectedCommitment,
          32,
          32,
          'Checkpoint commitment',
        );
  if (
    !checkpointCommitmentPermitsRestore(
      commitment !== undefined,
      commitment !== undefined &&
        equalBytes(commitment, await digestDocumentCheckpointPayload(bytes)),
    )
  )
    throw new Error('Local checkpoint commitment mismatch');
  const checkpoint = await openSealedDocumentCheckpoint(
    bytes,
    doc.documentPath,
    storageKey,
  );
  try {
    await doc.restorePlaintextCheckpoint(checkpoint);
  } finally {
    checkpoint.payload.fill(0);
  }
}

export async function restorePlaintextDocumentCheckpoint<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentCheckpointHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  checkpoint: DocumentCheckpoint,
  expectedCommitment?: Uint8Array,
): Promise<void> {
  if (doc._coordinated)
    throw new Error(
      'Legacy document operations are unavailable in coordinated mode',
    );
  const { payload, signature } = captureDocumentCheckpoint(checkpoint);
  try {
    const commitment =
      expectedCommitment === undefined
        ? undefined
        : copyUnsharedUint8Array(
            expectedCommitment,
            32,
            32,
            'Checkpoint commitment',
          );
    return await doc._runStateMutation(async () => {
    if (doc._gcClosed) {
      throw new Error('Document is closed');
    }
    if (
      doc._activationInProgress ||
      doc._subscribed ||
      doc._createdLocally ||
      doc._localCheckpointReady ||
      doc._hashes.size > 0 ||
      doc._lastSyncMessage !== undefined ||
      doc._latestSnapshot !== undefined ||
      (await doc._readers.users()).length > 0 ||
      (await doc._writers.users()).length > 0 ||
      (await doc._keychain.keys()).length > 0
    )
      throw new Error('Checkpoint restoration requires a fresh document');
    if (
      !checkpointCommitmentPermitsRestore(
        commitment !== undefined,
        commitment !== undefined &&
          equalBytes(
            commitment,
            await digestDocumentCheckpointPayload(payload),
          ),
      )
    ) {
      throw new Error('Local checkpoint commitment mismatch');
    }
    if (
      (await doc._authProvider.verify(
        new Uint8Array(payload),
        doc._userPublicKey,
        new Uint8Array(signature),
      )) !== true
    ) {
      throw new Error('Local checkpoint authentication failed');
    }
    const state = decodeCheckpointState(payload);
    if (
      state.documentPath !== doc.documentPath ||
      state.owner !==
        (await requireSerializePublicKey(
          doc._authProvider,
          'Local checkpoint',
        )(doc._userPublicKey))
    ) {
      throw new Error(
        'Local checkpoint belongs to another document or identity',
      );
    }
    const decodeChanges = (changes: CheckpointChanges) =>
      restoreCheckpointChanges(changes, doc._changesSerializer);
    const readers = doc._aclProvider.initialize();
    const writers = doc._aclProvider.initialize();
    readers.merge(decodeChanges(state.readers));
    writers.merge(decodeChanges(state.writers));
    if (
      !(await writers.check(doc._userPublicKey)) &&
      !(await readers.check(doc._userPublicKey))
    )
      throw new Error('Checkpoint identity has no document access');
    const keychain = doc._keychainProvider.initialize();
    const preparedKeychain = keychain.prepareMerge(
      decodeChanges(state.keychain),
    );
    await preparedKeychain.hydrateKeys();
    preparedKeychain.commit();
    if ((await keychain.keys()).length === 0)
      throw new Error('Checkpoint has no document keys');
    const actorBindings = new CRDTActorBindings();
    const binding = doc._actorBinding();
    const registrations = decodeCRDTActorManifest(
      new Uint8Array(state.actors),
    );
    if (binding !== undefined) {
      actorBindings.record(
        await doc._deriveActorBindings(binding, registrations),
      );
    } else if (registrations.length > 0) {
      throw new CRDTActorBindingError(
        'Checkpoint carries actor bindings this provider cannot check',
      );
    }
    const aclActorBindings = {
      [crdtWriterChangeNode]: await doc._restoreACLActorBindings(
        crdtWriterChangeNode,
        writers,
        state.writerActors,
      ),
      [crdtReaderChangeNode]: await doc._restoreACLActorBindings(
        crdtReaderChangeNode,
        readers,
        state.readerActors,
      ),
    };
    const message = snapshotSyncMessageForContext<ChangesType>(
      doc._syncMessageSerializer.deserializeSyncMessage(
        new Uint8Array(state.message),
      ),
      'ordinary-sync-v1',
    );
    if (message.snapshot !== undefined)
      throw new Error('Invalid checkpoint change root');
    const hashes = new Set(state.hashes);
    assertCheckpointChangeHistory(doc.documentPath, message, hashes);
    const snapshot: CRDTSnapshotNode<ChangesType> | undefined =
      state.snapshot === null
        ? undefined
        : {
            state: decodeChanges(state.snapshot.state),
            lastChangeNodeCID: state.snapshot.lastChangeNodeCID,
            compactedCount: state.snapshot.compactedCount,
            ...(state.snapshot.includes.length > 0
              ? { includes: state.snapshot.includes }
              : {}),
            signature: state.snapshot.signature,
            timestamp: state.snapshot.timestamp,
          };
    if (snapshot !== undefined) await doc._snapshotId(snapshot);
    const provider = doc._crdtProvider;
    const fromState = (value: ChangesType) =>
      provider.applySnapshot
        ? provider.applySnapshot(provider.newDocument(), value)
        : provider.remoteChange(provider.newDocument(), value);
    const stored = decodeChanges(state.document);
    if (state.documentForm === 'snapshot' && !provider.applySnapshot)
      throw new Error(
        'Checkpoint state needs a provider that applies snapshots',
      );
    const document =
      state.documentForm === 'history'
        ? provider.remoteChange(provider.newDocument(), stored)
        : state.documentForm === 'snapshot'
          ? provider.applySnapshot!(provider.newDocument(), stored)
          : provider.remoteChange(
              fromState(doc._bareSnapshotState(snapshot!.state)),
              stored,
            );
    const beekem = state.beekem === null ? null : new BeeKEM();
    if (beekem !== null && state.beekem !== null) {
      if (!doc._kemKeyPair)
        throw new Error(
          'Restore the persistent KEM identity before the checkpoint',
        );
      await beekem.restoreLocalState(
        {
          generation: state.beekem.generation,
          leafPublicKey: state.beekem.leafPublicKey,
          sealedLeafPrivateKey: state.beekem.sealedLeafPrivateKey,
          welcome:
            state.beekem.welcome === null
              ? null
              : deserializeBeeKEMLocalRecovery(state.beekem.welcome),
          lastAppliedUpdateDigest: state.beekem.digest,
          lastAppliedParentTreeHash: state.beekem.parentTreeHash,
        },
        doc._kemKeyPair,
      );
    }
    const readerKemKeys = new Map(state.readerKemKeys);
    const welcomes = new Map(
      state.welcomes.map(([leaf, welcome]) => [
        leaf,
        deserializeBeeKEMWelcomeV2FromWire(welcome),
      ]),
    );
    const ancestors = new Set(state.ancestors);
    const recentTips = state.recentTips.map(([cid, kind]) => ({
      cid,
      kind: kind as CRDTChangeNodeKind,
    }));
    const tipNodes = new Map<
      string,
      { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
    >();
    let tipBytes = 0;
    state.aclTips.forEach(([cid, kind], index) => {
      const node: CRDTChangeNode<ChangesType> = {
        kind,
        change: doc._changesSerializer.deserializeChanges(
          new Uint8Array(state.aclTipChanges[index]!),
        ),
      };
      const bytes = doc._nodeFrameBytes(node);
      tipBytes += bytes;
      if (tipBytes > MAX_CHANGE_FRAME_BYTES)
        throw new Error('Checkpoint ACL tips exceed one change frame');
      tipNodes.set(cid, { node, bytes });
    });
    const readerLeaves = new Map(state.readerLeaves);
    const invitationEpoch = state.invitationEpoch ?? undefined;
    const restoredFounder =
      state.invitationEpoch === null &&
      (await writers.check(doc._userPublicKey)) === true &&
      (beekem === null
        ? (await writers.users()).length === 1 &&
          (await readers.users()).length === 0
        : beekem.myLeafIndex === 0);
    doc._document = document;
    doc._actorBindings = actorBindings;
    doc._localActor = undefined;
    doc._aclActorBindings = aclActorBindings;
    doc._aclActors = undefined;
    doc._readers = readers;
    doc._writers = writers;
    doc._heldACL = undefined;
    doc._mergedHeldACL = undefined;
    doc._waiting = undefined;
    doc._missingChanges = undefined;
    doc._tipNodes = tipNodes.size === 0 ? undefined : tipNodes;
    doc._waitingNodes = undefined;
    doc._heldFrames = undefined;
    doc._snapshotCovered =
      snapshot === undefined || state.snapshotCovered.length === 0
        ? undefined
        : new Set(state.snapshotCovered);
    doc._keychain = keychain;
    doc._lastSyncMessage = message;
    doc._hashes = hashes;
    doc._referencedAncestors = ancestors;
    doc._recentTips = recentTips;
    doc._ownBlocks = new Set(state.ownBlocks);
    doc._gcCandidates = new Set(state.gcCandidates);
    doc._latestSnapshot = snapshot;
    doc._includedSnapshots = [...(snapshot?.includes ?? [])];
    doc._snapshotMergePending = false;
    doc._documentChangeCount = state.documentChangeCount;
    doc._changesSinceSnapshot = state.changesSinceSnapshot;
    doc._historyVisibility = state.historyVisibility;
    doc._invitationEpoch = invitationEpoch;
    doc._beekem = beekem;
    doc._beekemInitialized = beekem !== null;
    doc._readerLeafIndices = readerLeaves;
    doc._readerKemPublicKeys = readerKemKeys;
    doc._beekemWelcomeByLeaf = welcomes;
    doc._createdLocally = restoredFounder;
    doc._invalidateWriterKeyCache();
    doc._localCheckpointReady = true;
    });
  } finally {
    payload.fill(0);
    signature.fill(0);
  }
}
