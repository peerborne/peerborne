import { CoordinatedDocument } from './coordinated-document.js';
import type { InitialLoadSession } from './internal/initial-load-session.js';
import { awaitLoadWork, throwIfLoadAborted, type LoadResponseState } from './document-prepared-commit.js';
import { captureTrustedLoadSecurityCommitments, loadSecurityCommitmentsEqual, type LoadSecurityCommitments } from './load-security-state.js';
import { validateInitialLoadSignerAuthority } from './initial-load-trust.js';
import { MAX_INITIAL_LOAD_AUTHENTICATION_PAYLOAD_BYTES, MAX_INITIAL_LOAD_AUTHENTICATION_SIGNATURE_BYTES } from './initial-load-auth.js';
import { cloneInitialLoadChallenge, initialLoadRequestSignaturePayload } from './initial-load-challenge.js';
import { loadAdvertisementHash } from './load-advertisement-hash.js';
import { AdvertisedLoadResponses, advertisedLoadResponseBudget, estimateLoadResponseBytes, loadResponseValueBytes, type AdvertisedLoadResponse } from './advertised-load-responses.js';
import { MAX_LOAD_RESPONSE_MANIFEST_PAYLOAD_BYTES, loadResponseManifestHash } from './load-response-manifest.js';
import { Libp2p } from 'libp2p';
import type { Peerborne } from './peerborne.js';
import { bytesToHex } from './internal/hex.js';
import { assertSharedProtocolRequestSize } from './shared-protocol-request.js';
import { concatBytes, copyUnsharedUint8Array } from './internal/bytes.js';
import { type Connection, PeerId } from '@libp2p/interface';
import type { Identify } from '@libp2p/identify';
import { writeStream, type ProtocolWriteStream } from './stream-write.js';
import type { CRDTActorBinding, CRDTSignedActorRegistration } from './crdt-actor-binding.js';
import { AuthProvider, requireSerializePublicKey } from './auth-provider.js';
import type { DocumentPayloadKind } from './document-payload-aad.js';
import { collectBoundedChangeTree } from './change-tree-walk.js';
import { computeServedFrontier } from './merkle-cross-links.js';
import { CRDTSyncMessage } from './crdt-sync-message.js';
import { ChangesSerializer } from './changes-serializer.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { snapshotSyncMessageForContext, type SyncMessageContext } from './sync-message-context.js';
import { documentLoadV4 } from './wire-protocols.js';
import { LOAD_QUORUM_TIMEOUT_MS_MAX } from './load-quorum.js';
import { CRDTSnapshotNode } from './snapshot-node.js';
import { ACLOperationInProgressError, retryACLConflict, type ACL } from './acl.js';
import type { Keychain } from './keychain.js';
import { CRDTLoadRequest } from './crdt-load-request.js';
import { isSharedProtocolHandlerActive, type SharedProtocolHandlerAdmission } from './shared-protocol-admission.js';
import { LOAD_PROTOCOL_REFRESH_TIMEOUT_MS } from './document-load-client.js';

export interface DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined;
  _advertisedLoadResponse(request: CRDTLoadRequest): Promise<AdvertisedLoadResponse | undefined>;
  _advertisedLoadResponseCache?: AdvertisedLoadResponses;
  _advertisedLoadResponses(): AdvertisedLoadResponses;
  _assertBootstrapResponseRevision(revision: number): void;
  readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
  _bareSnapshotState(state: ChangesType): ChangesType;
  _bootstrapLoadApplicationRevision: number;
  _buildSnapshotSignPayload(stateBytes: Uint8Array, lastChangeNodeCID: string, timestamp: number, compactedCount: number, includes?: readonly string[]): Uint8Array;
  _captureBootstrapResponseRevision(): number;
  _captureLoadResponseState(): LoadResponseState<ChangesType>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  readonly _coordinated?: CoordinatedDocument<
    DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey
  >;
  _coverLoadResponsesUnlocked(): Promise<void>;
  _coversLoadInline(startedAt: number): boolean;
  _createLoadResponsePlan(request: CRDTLoadRequest, context: 'load-response-v4' | 'invitation-catch-up-v1', startedAt?: unknown, onCapture?: (
      footprint: { cids: string[]; estimate: number },
      revision: string | undefined,
    ) => void): Promise<CRDTSyncMessage<ChangesType> | undefined>;
  _deserializeSignature(signature: string): Uint8Array;
  _getWriterKeys(): Promise<ReadonlyArray<PublicKey>>;
  _handleLoadRequestData(message: CRDTLoadRequest, stream: ProtocolWriteStream, context: 'load-response-v4' | 'invitation-catch-up-v1', admission?: SharedProtocolHandlerAdmission, beforeResponse?: () => Promise<void>): Promise<void>;
  _isLoadRequestAddressedHere(message: CRDTLoadRequest): boolean;
  _isLoadRequesterAuthorized(message: CRDTLoadRequest, retryConflicts?: boolean): Promise<boolean>;
  _isSigningEnabled(): boolean;
  _isStateApplicationBlocked(): boolean;
  _keychain: Keychain<ChangesType, DocumentKey>;
  _keychainChangesForVisibility(): Promise<ChangesType>;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _loadCoverageNotBefore: number;
  _loadRequester(message: CRDTLoadRequest, retryConflicts?: boolean): Promise<PublicKey | undefined>;
  _loadResponseFits(byteLength: number, measured?: string): boolean;
  _loadResponseFootprint(state: LoadResponseState<ChangesType>): {
    cids: string[];
    bytes: number;
    estimate: number;
  };
  _loadResponseKeysVersion: number;
  _loadResponseManifestHash(message: CRDTSyncMessage<ChangesType>, snapshotBytes?: Uint8Array): Promise<Uint8Array>;
  _loadResponseRevision(): string | undefined;
  _loadResponseSnapshotBytes(message: CRDTSyncMessage<ChangesType>): Uint8Array | undefined;
  _loadResponseSnapshotFits(snapshotBytes: Uint8Array | undefined): boolean;
  _loadResponsesInFlight: number;
  _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind): any;
  _readerACLVersion: number;
  _readerMutationsInFlight: number;
  _readerPublicationsInFlight: number;
  _readers: ACL<ChangesType, PublicKey>;
  _requestLoadCoverageUnlocked(unservable: number): Promise<void>;
  _runStateMutation<T>(operation: () => Promise<T>, next?: boolean): Promise<T>;
  _sendAuthorizedLoadResponse(message: CRDTLoadRequest, stream: ProtocolWriteStream, data: Iterable<Uint8Array>, bootstrapRevision: number, admission?: SharedProtocolHandlerAdmission, capturedRevision?: string): Promise<void>;
  _servedSnapshotVerifies(snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>, signal?: AbortSignal): Promise<boolean>;
  _signAsWriterUnconditional(message: CRDTSyncMessage<ChangesType>): Promise<string>;
  _snapshotServable?: {
    snapshot: object;
    writers: ReadonlyArray<PublicKey>;
    verifies: boolean;
  };
  _startLoadCoverage(): void;
  _syncMessageFrom(context: SyncMessageContext, lastSyncMessage: CRDTSyncMessage<ChangesType> | undefined): CRDTSyncMessage<ChangesType>;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _unservableChanges(complete?: boolean, state?: unknown): Promise<number>;
  readonly _userPublicKey: PublicKey;
  _verifySnapshotActors(state: ChangesType): Promise<{
    readonly state: ChangesType;
    readonly bindings: readonly (readonly [
      string,
      CRDTSignedActorRegistration,
    ])[];
  }>;
  _verifySnapshotSignature(payload: Uint8Array, signature: Uint8Array): Promise<any>;
  _writerKeysVersion: number;
  _writerMutationsInFlight: number;
  _writerPublicationsInFlight: number;
  _writers: ACL<ChangesType, PublicKey>;
  _writersEstablishedByLoadResponse(message: CRDTSyncMessage<ChangesType>, prefetchedBlocks: ReadonlyMap<string, Uint8Array>, signal?: AbortSignal, options?: { seedExistingWriters?: boolean; knownBeforeSync?: ReadonlySet<string> }): Promise<PublicKey[]>;
  readonly documentPath: string;
  readonly libp2p: Libp2p;
  readonly swarm: Peerborne<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
}

export const MAX_SECURITY_ADVERTISE_RESPONSE_SIZE = 64 * 1024;

export const MAX_DOCUMENT_LOAD_RESPONSE_SIZE = 10 * 1024 * 1024;

export const DEFAULT_DOCUMENT_LOAD_RESPONSE_TIMEOUT_MS = 5000;

export function documentLoadResponseTimeoutMs(configured: unknown): number {
  return typeof configured === 'number' &&
    Number.isSafeInteger(configured) &&
    configured >= 1 &&
    configured <= LOAD_QUORUM_TIMEOUT_MS_MAX
    ? configured
    : DEFAULT_DOCUMENT_LOAD_RESPONSE_TIMEOUT_MS;
}

export async function documentLoadResponderMayServeDocumentLoad<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  connection: Pick<Connection, 'remotePeer'>,
  signal?: AbortSignal,
): Promise<boolean> {
    if (signal?.aborted) return false;
    const libp2p = doc.swarm.heliaNode.libp2p;
    const peerStore = libp2p.peerStore;
    const remotePeer = connection.remotePeer as PeerId | undefined;
    if (peerStore === undefined || remotePeer === undefined) return true;
    let peer: Awaited<ReturnType<typeof peerStore.get>>;
    try {
      peer = await peerStore.get(remotePeer);
    } catch {
      return true;
    }
    const identified =
      peer.metadata.has('AgentVersion') || peer.metadata.has('ProtocolVersion');
    if (!identified || peer.protocols.includes(documentLoadV4)) return true;
    const identify = libp2p.services?.identify as
      Pick<Identify, 'identify'> | undefined;
    if (typeof identify?.identify !== 'function') return false;
    try {
      const refreshTimeout = AbortSignal.timeout(LOAD_PROTOCOL_REFRESH_TIMEOUT_MS);
      const identifySignal =
        signal !== undefined
          ? AbortSignal.any([signal, refreshTimeout])
          : refreshTimeout;
      const refreshed = await identify.identify(connection as Connection, {
        signal: identifySignal,
        runOnLimitedConnection: true,
      });
      return refreshed.protocols.includes(documentLoadV4);
    } catch {
      return false;
    }
  }

export function documentLoadResponderLoadResponseRevision<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): string | undefined {
    if (
      (doc._writerMutationsInFlight ?? 0) !== 0 ||
      (doc._writerPublicationsInFlight ?? 0) !== 0 ||
      (doc._readerMutationsInFlight ?? 0) !== 0 ||
      (doc._readerPublicationsInFlight ?? 0) !== 0 ||
      doc._isStateApplicationBlocked()
    )
      return undefined;
    return [
      doc._writerKeysVersion ?? 0,
      doc._readerACLVersion ?? 0,
      doc._loadResponseKeysVersion ?? 0,
      doc._bootstrapLoadApplicationRevision ?? 0,
    ].join(':');
  }

export function documentLoadResponderLoadResponseFootprint<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  state: LoadResponseState<ChangesType>,
): {
    cids: string[];
    bytes: number;
    estimate: number;
  } {
    const entries =
      state.message?.changes === undefined
        ? []
        : collectBoundedChangeTree(state.message.changeId, state.message.changes);
    const cids = entries.flatMap(({ nodeId }) =>
      nodeId === undefined ? [] : [nodeId],
    );
    const boundary = state.snapshot?.lastChangeNodeCID;
    if (boundary !== undefined) cids.push(boundary);
    const bytes = loadResponseValueBytes([
      state.snapshot?.state,
      ...entries.map(({ change }) => change),
    ]);
    return { cids, bytes, estimate: estimateLoadResponseBytes(bytes) };
  }

export function documentLoadResponderAdvertisedLoadResponses<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): AdvertisedLoadResponses {
    return (doc._advertisedLoadResponseCache ??= new AdvertisedLoadResponses(
      advertisedLoadResponseBudget(doc.swarm),
    ));
  }

export async function documentLoadResponderAdvertisedLoadResponse<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: CRDTLoadRequest,
): Promise<AdvertisedLoadResponse | undefined> {
    const responses = doc._advertisedLoadResponseCache;
    if (responses === undefined) return undefined;
    const challenge = bytesToHex(cloneInitialLoadChallenge(request.loadChallenge));
    if (!responses.has(challenge, request.signature)) return undefined;
    if (doc._loadResponseRevision() === undefined)
      await doc._runStateMutation(async () => undefined, true);
    const advertised = responses.get(
      challenge,
      request.signature,
      doc._loadResponseRevision(),
    );
    if (advertised === undefined) return undefined;
    const securityState = await captureTrustedLoadSecurityCommitments(
      doc.documentPath,
      doc.swarm.resolveLoadSecurityCommitments,
    );
    if (
      !loadSecurityCommitmentsEqual(
        securityState,
        advertised.securityState as LoadSecurityCommitments,
      )
    ) {
      responses.delete(challenge, request.signature);
      return undefined;
    }
    return advertised;
  }

export async function documentLoadResponderCreateLoadResponsePlan<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: CRDTLoadRequest,
  context: 'load-response-v4' | 'invitation-catch-up-v1',
  startedAt = Date.now(),
  onCapture?: (
      footprint: { cids: string[]; estimate: number },
      revision: string | undefined,
    ) => void,
): Promise<CRDTSyncMessage<ChangesType> | undefined> {
    const challenge = cloneInitialLoadChallenge(request.loadChallenge!);
    const complete = context === 'invitation-catch-up-v1';
    const { state, keychainChanges, unservable, bytes } =
      await doc._runStateMutation(async () => {
        let captured = doc._captureLoadResponseState();
        let unservable = await doc._unservableChanges(true, captured);
        if (
          unservable > 0 &&
          !complete &&
          !doc._coversLoadInline(startedAt) &&
          (await doc._unservableChanges(false, captured)) === 0
        ) {
          await doc._requestLoadCoverageUnlocked(unservable);
          unservable = 0;
        }
        if (
          unservable > 0 &&
          (complete || Date.now() >= doc._loadCoverageNotBefore)
        ) {
          await doc._coverLoadResponsesUnlocked();
          captured = doc._captureLoadResponseState();
          unservable = await doc._unservableChanges(true, captured);
        }
        if (unservable > 0 && !complete) {
          await doc._requestLoadCoverageUnlocked(unservable);
          unservable = await doc._unservableChanges(false, captured);
        }
        if (unservable > 0)
          return { state: captured, keychainChanges: undefined, unservable, bytes: 0 };
        const footprint = doc._loadResponseFootprint(captured);
        if (footprint.bytes > MAX_DOCUMENT_LOAD_RESPONSE_SIZE)
          return { state: captured, keychainChanges: undefined, unservable, bytes: footprint.bytes };
        const keychainChanges = await doc._keychainChangesForVisibility();
        onCapture?.(footprint, doc._loadResponseRevision());
        return { state: captured, keychainChanges, unservable, bytes: footprint.bytes };
      }, true);
    if (unservable > 0) {
      console.warn(
        `[${doc.documentPath}] Declining a load: this replica cannot serve ${unservable} of the changes its tree names`,
      );
      throw new Error('Load response names changes it cannot serve');
    }
    if (!doc._loadResponseFits(bytes, ' in document state alone')) return undefined;
    const message = doc._syncMessageFrom(context, state.message);
    delete message.signature;
    message.loadChallenge = challenge;
    message.keychainChanges = keychainChanges;
    if (message.keychainChanges === undefined) throw new Error('Load response requires keychain changes');
    if (state.snapshot) message.snapshot = state.snapshot;
    message.tips = computeServedFrontier(
      message.changeId, message.changes, message.snapshot?.lastChangeNodeCID,
    );
    if (context === 'load-response-v4') {
      const signerAuthority = await requireSerializePublicKey(
        doc._authProvider, 'Initial-load signer',
      )(doc._userPublicKey);
      validateInitialLoadSignerAuthority(signerAuthority);
      message.signerAuthority = signerAuthority;
      message.loadSecurityState = await captureTrustedLoadSecurityCommitments(
        doc.documentPath, doc.swarm.resolveLoadSecurityCommitments,
      );
    }
    return snapshotSyncMessageForContext<ChangesType>(message, context);
  }

export async function documentLoadResponderLoadResponseManifestHash<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  snapshotBytes?: Uint8Array,
): Promise<Uint8Array> {
    message = snapshotSyncMessageForContext<ChangesType>(message, 'load-response-v4');
    return loadResponseManifestHash({
      changeId: message.changeId,
      changes: message.changes,
      snapshot: message.snapshot === undefined ? undefined : {
        stateBytes: snapshotBytes ?? doc._loadResponseSnapshotBytes(message)!,
        lastChangeNodeCID: message.snapshot.lastChangeNodeCID,
      },
      keychainChangesBytes: message.keychainChanges === undefined ? undefined :
        doc._changesSerializer.serializeChanges(message.keychainChanges),
    });
  }

export async function documentLoadResponderHandleLoadRequestData<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  stream: ProtocolWriteStream,
  admission?: SharedProtocolHandlerAdmission,
): Promise<void> {
    if (doc._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    return doc._handleLoadRequestData(message, stream, 'load-response-v4', admission);
  }

export async function documentLoadResponderHandleInvitationCatchUpRequestData<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  stream: ProtocolWriteStream,
  admission?: SharedProtocolHandlerAdmission,
  beforeResponse?: () => Promise<void>,
): Promise<void> {
    if (doc._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    return doc._handleLoadRequestData(
      message,
      stream,
      'invitation-catch-up-v1',
      admission,
      beforeResponse,
    );
  }

export function documentLoadResponderIsLoadRequestAddressedHere<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
): boolean {
    let localPeer: unknown;
    try {
      localPeer = doc.libp2p.peerId?.toString();
    } catch {
      return false;
    }
    return typeof localPeer === 'string' && localPeer.length > 0 &&
      message.responder === localPeer;
  }

export async function documentLoadResponderIsLoadRequesterAuthorized<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  retryConflicts = true,
): Promise<boolean> {
    return (await doc._loadRequester(message, retryConflicts)) !== undefined;
  }

export async function documentLoadResponderLoadRequester<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  retryConflicts = true,
): Promise<PublicKey | undefined> {
    if (!message.signature || !doc._isLoadRequestAddressedHere(message)) return undefined;

    let signature: Uint8Array;
    let requestBytes: Uint8Array;
    try {
      signature = doc._deserializeSignature(message.signature);
      requestBytes = initialLoadRequestSignaturePayload(
        message.documentId, message.loadChallenge!, message.responder,
      );
    } catch {
      return undefined;
    }
    const authorizedKeys = (
      await Promise.all(
        retryConflicts
          ? [
              retryACLConflict(() => doc._readers.users()),
              retryACLConflict(() => doc._writers.users()),
            ]
          : [doc._readers.users(), doc._writers.users()],
      )
    ).flat();
    for (const key of authorizedKeys) {
      if (
        (await doc._authProvider.verify(new Uint8Array(requestBytes), key, new Uint8Array(signature))) === true
      ) {
        return key;
      }
    }
    return undefined;
  }

export async function documentLoadResponderSendAuthorizedLoadResponse<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  stream: ProtocolWriteStream,
  data: Iterable<Uint8Array>,
  bootstrapRevision: number,
  admission?: SharedProtocolHandlerAdmission,
  capturedRevision?: string,
): Promise<void> {
    const dispatch = (authorized: boolean, revision: string | undefined) => {
      if (
        !authorized ||
        (capturedRevision !== undefined && revision !== capturedRevision)
      ) {
        return writeStream(stream, [] as Iterable<Uint8Array>);
      }
      doc._assertBootstrapResponseRevision(bootstrapRevision);
      return writeStream(stream, data);
    };
    for (;;) {
      if (!isSharedProtocolHandlerActive(admission)) return;
      const revision = doc._loadResponseRevision();
      if (revision === undefined) break;
      let authorized: boolean;
      try {
        authorized = await doc._isLoadRequesterAuthorized(message, false);
      } catch (error) {
        if (!(error instanceof ACLOperationInProgressError)) throw error;
        await error.waitForSettlement();
        continue;
      }
      if (!isSharedProtocolHandlerActive(admission)) return;
      if (revision !== doc._loadResponseRevision()) break;
      await dispatch(authorized, revision);
      return;
    }
    for (;;) {
      let conflict: ACLOperationInProgressError | undefined;
      const queued = await doc._runStateMutation(async () => {
        if (!isSharedProtocolHandlerActive(admission)) return;
        // A provider-reported conflict cannot be awaited while this operation
        // owns the document FIFO. Release the queue, wait for settlement, and
        // re-authorize in a fresh queue slot.
        let authorized: boolean;
        try {
          authorized = await doc._isLoadRequesterAuthorized(message, false);
        } catch (error) {
          if (!(error instanceof ACLOperationInProgressError)) throw error;
          conflict = error;
          return;
        }
        if (!isSharedProtocolHandlerActive(admission)) return;
        return { completion: dispatch(authorized, doc._loadResponseRevision()) };
      });
      if (conflict === undefined) {
        await queued?.completion;
        return;
      }
      await (conflict as ACLOperationInProgressError).waitForSettlement();
      if (!isSharedProtocolHandlerActive(admission)) return;
    }
  }

export async function documentLoadResponderHandleLoadRequestDataInternal<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  stream: ProtocolWriteStream,
  context: 'load-response-v4' | 'invitation-catch-up-v1',
  admission?: SharedProtocolHandlerAdmission,
  beforeResponse?: () => Promise<void>,
): Promise<void> {
    const startedAt = Date.now();
    let admitted = false;
    try {
      const bootstrapRevision = doc._captureBootstrapResponseRevision();
      if (!isSharedProtocolHandlerActive(admission)) return;
      if (message.documentId !== doc.documentPath) {
        console.warn('Shared doc-load request targeted the wrong document');
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      if (!(await doc._isLoadRequesterAuthorized(message))) {
        console.warn('Shared doc-load request was unauthorized');
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
        return;
      }
      admitted = true;
      doc._loadResponsesInFlight++;
      if (!isSharedProtocolHandlerActive(admission)) return;

      const advertised =
        context === 'load-response-v4'
          ? await doc._advertisedLoadResponse(message)
          : undefined;
      let serializedLoad: Uint8Array;
      let capturedRevision = advertised?.revision;
      if (advertised !== undefined) {
        serializedLoad = advertised.plaintext;
      } else {
        let capturedFromPlan = false;
        const loadMessage = await doc._createLoadResponsePlan(
          message,
          context,
          startedAt,
          (_footprint, revision) => {
            capturedFromPlan = true;
            capturedRevision = revision;
          },
        );
        if (
          loadMessage === undefined ||
          (capturedFromPlan && capturedRevision === undefined)
        ) {
          if (isSharedProtocolHandlerActive(admission))
            await writeStream(stream, [] as Iterable<Uint8Array>);
          return;
        }
        await beforeResponse?.();
        if (!isSharedProtocolHandlerActive(admission)) return;

        loadMessage.signature =
          await doc._signAsWriterUnconditional(loadMessage);
        serializedLoad =
          doc._syncMessageSerializer.serializeSyncMessage(loadMessage);
      }

      // Encrypt the load response so keychain is not sent in plaintext.
      // NOTE: This uses the current key, which works for existing peers requesting
      // a reload (they already have the key). For NEW members being onboarded for
      // the first time, the key must be delivered out-of-band via BeeKEM Welcome
      // message -- they cannot decrypt this load response without the key.
      const [documentKeyID, documentKey] = await doc._keychain.current();
      if (!documentKey) {
        throw new Error(`Document ${doc.documentPath} has an empty keychain!`);
      }
      const { nonce, data } = await doc._authProvider.encrypt(
        serializedLoad,
        documentKey,
        doc._payloadAAD(documentKeyID, 'response'),
      );
      if (!nonce) {
        throw new Error(`Failed to encrypt sync message! Nonce cannot be empty`);
      }
      const assembled = concatBytes([documentKeyID, nonce, data]);
      if (!doc._loadResponseFits(assembled.byteLength)) {
        if (isSharedProtocolHandlerActive(admission))
          await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }
      assertSharedProtocolRequestSize(
        assembled.byteLength,
        'Encrypted document-load response',
      );
      console.log('Sending encrypted shared doc-load response');

      await doc._sendAuthorizedLoadResponse(
        message,
        stream,
        [assembled] as Iterable<Uint8Array>,
        bootstrapRevision,
        admission,
        capturedRevision,
      );
    } catch {
      console.error('Shared doc-load request handling failed');
      // Ensure the stream is closed so the requester doesn't hang.
      try {
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
      } catch {
        // The shared handler owns final stream teardown.
      }
    } finally {
      if (admitted) {
        doc._loadResponsesInFlight--;
        doc._startLoadCoverage();
      }
    }
  }

export async function documentLoadResponderHandleSnapshotLoadRequestData<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  stream: ProtocolWriteStream,
  admission?: SharedProtocolHandlerAdmission,
): Promise<void> {
    if (doc._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    const startedAt = Date.now();
    let admitted = false;
    try {
      const bootstrapRevision = doc._captureBootstrapResponseRevision();
      if (!isSharedProtocolHandlerActive(admission)) return;
      if (message.documentId !== doc.documentPath) {
        console.warn(
          'Shared snapshot-load request targeted the wrong document',
        );
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      if (!(await doc._isLoadRequesterAuthorized(message))) {
        console.warn('Shared snapshot-load request was unauthorized');
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
        return;
      }
      admitted = true;
      doc._loadResponsesInFlight++;
      if (!isSharedProtocolHandlerActive(admission)) return;

      const advertised = await doc._advertisedLoadResponse(message);
      if (advertised ? !advertised.hasSnapshot : !doc._latestSnapshot) {
        // No snapshot available -- respond with empty payload so the peer
        // can fall back to the normal doc-load protocol.
        console.log('No snapshot available; sending an empty response');
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      let serialized: Uint8Array;
      let capturedRevision = advertised?.revision;
      if (advertised !== undefined) {
        serialized = advertised.plaintext;
      } else {
        let capturedFromPlan = false;
        const snapshotMessage = await doc._createLoadResponsePlan(
          message,
          'load-response-v4',
          startedAt,
          (_footprint, revision) => {
            capturedFromPlan = true;
            capturedRevision = revision;
          },
        );
        if (
          snapshotMessage === undefined ||
          (capturedFromPlan && capturedRevision === undefined)
        ) {
          if (isSharedProtocolHandlerActive(admission))
            await writeStream(stream, [] as Iterable<Uint8Array>);
          return;
        }
        snapshotMessage.signature =
          await doc._signAsWriterUnconditional(snapshotMessage);
        serialized =
          doc._syncMessageSerializer.serializeSyncMessage(snapshotMessage);
      }

      // Encrypt the response.
      const [documentKeyID, documentKey] = await doc._keychain.current();
      if (!documentKey) {
        throw new Error(`Document ${doc.documentPath} has an empty keychain!`);
      }
      const { nonce, data } = await doc._authProvider.encrypt(
        serialized,
        documentKey,
        doc._payloadAAD(documentKeyID, 'response'),
      );
      if (!nonce) {
        throw new Error(`Failed to encrypt snapshot response! Nonce cannot be empty`);
      }
      const assembled = concatBytes([documentKeyID, nonce, data]);
      if (!doc._loadResponseFits(assembled.byteLength)) {
        if (isSharedProtocolHandlerActive(admission))
          await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }
      assertSharedProtocolRequestSize(
        assembled.byteLength,
        'Encrypted snapshot-load response',
      );
      console.log('Sending encrypted shared snapshot-load response');

      await doc._sendAuthorizedLoadResponse(
        message,
        stream,
        [assembled] as Iterable<Uint8Array>,
        bootstrapRevision,
        admission,
        capturedRevision,
      );
    } catch {
      console.error('Shared snapshot-load request handling failed');
      // Ensure the stream is closed so the requester doesn't hang.
      try {
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
      } catch {
        // The shared handler owns final stream teardown.
      }
    } finally {
      if (admitted) {
        doc._loadResponsesInFlight--;
        doc._startLoadCoverage();
      }
    }
  }

export async function documentLoadResponderHandleSecurityAdvertiseRequestData<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTLoadRequest,
  stream: ProtocolWriteStream,
  admission?: SharedProtocolHandlerAdmission,
): Promise<void> {
    if (doc._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    const startedAt = Date.now();
    let admitted = false;
    try {
      const bootstrapRevision = doc._captureBootstrapResponseRevision();
      if (!isSharedProtocolHandlerActive(admission)) return;
      // Security advertisement runs on every `open()` from every peer that opens
      // this document, so a per-request log line scales with mesh size.
      // Drop the unconditional log entirely; the only field the handler
      // would have logged is attacker-controlled (`message`), and the
      // mismatch/unauthorized branches below already emit targeted
      // warnings when they fail.

      if (message.documentId !== doc.documentPath) {
        console.warn(
          'Shared security-advertise request targeted the wrong document',
        );
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      // Signing-disabled deployments retain the same trust posture across
      // all shared load protocols through the common authorization helper.
      const requester = await doc._loadRequester(message);
      if (requester === undefined) {
        console.warn('Shared security-advertise request was unauthorized');
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
        return;
      }
      admitted = true;
      doc._loadResponsesInFlight++;
      const signer = await requireSerializePublicKey(
        doc._authProvider,
        'Load requester',
      )(requester);
      if (!isSharedProtocolHandlerActive(admission)) return;

      // The doc-load or snapshot-load that follows this advertisement serves
      // the plan captured here, if no ACL changed while it was captured.
      const preparation = doc._advertisedLoadResponses().prepare(signer);
      let revision: string | undefined;
      let assembled: Uint8Array;
      try {
        const responsePlan = await doc._createLoadResponsePlan(
          message,
          'load-response-v4',
          startedAt,
          ({ cids, estimate }, captured) => {
            if (preparation?.capture(cids, estimate) === true)
              revision = captured;
          },
        );
        const snapshotBytes =
          responsePlan && doc._loadResponseSnapshotBytes(responsePlan);
        if (
          responsePlan === undefined ||
          !doc._loadResponseSnapshotFits(snapshotBytes)
        ) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
          return;
        }
        const hash = await loadAdvertisementHash(
          doc.documentPath, responsePlan.tips!, responsePlan.loadSecurityState!,
          await doc._loadResponseManifestHash(responsePlan, snapshotBytes),
        );

        const advertisement: CRDTSyncMessage<ChangesType> = {
          documentId: doc.documentPath,
          signatureContext: 'security-advertisement-v1',
          signerAuthority: responsePlan.signerAuthority,
          tipsHash: hash,
          loadChallenge: responsePlan.loadChallenge,
          loadSecurityState: responsePlan.loadSecurityState,
        };

        advertisement.signature =
          await doc._signAsWriterUnconditional(advertisement);

        const serialized =
          doc._syncMessageSerializer.serializeSyncMessage(advertisement);

        // Encrypt the response with the document's current key so that an
        // unauthorized peer that managed to connect to us but does not have
        // the key cannot read (or use as an oracle) the tip hash.
        const [documentKeyID, documentKey] = await doc._keychain.current();
        if (!documentKey) {
          throw new Error(`Document ${doc.documentPath} has an empty keychain!`);
        }
        const { nonce, data } = await doc._authProvider.encrypt(
          serialized,
          documentKey,
          doc._payloadAAD(documentKeyID, 'response'),
        );
        if (!nonce) {
          throw new Error(`Failed to encrypt security-advertise response! Nonce cannot be empty`);
        }
        assembled = concatBytes([documentKeyID, nonce, data]);

        if (revision !== undefined && revision === doc._loadResponseRevision()) {
          responsePlan.signature =
            await doc._signAsWriterUnconditional(responsePlan);
          const plaintext =
            doc._syncMessageSerializer.serializeSyncMessage(responsePlan);
          if (
            plaintext.byteLength <= MAX_DOCUMENT_LOAD_RESPONSE_SIZE &&
            isSharedProtocolHandlerActive(admission)
          ) {
            preparation?.retain(
              bytesToHex(responsePlan.loadChallenge!),
              message.signature,
              {
                plaintext,
                hasSnapshot: responsePlan.snapshot !== undefined,
                revision,
                securityState: responsePlan.loadSecurityState,
              },
            );
          }
        }
      } finally {
        preparation?.release();
      }
      console.log('Sending encrypted shared security-advertise response');

      await doc._sendAuthorizedLoadResponse(
        message,
        stream,
        [assembled] as Iterable<Uint8Array>,
        bootstrapRevision,
        admission,
      );
    } catch {
      console.error('Shared security-advertise request handling failed');
      // Ensure the stream is closed so the requester doesn't hang.
      try {
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
      } catch {
        // The shared handler owns final stream teardown.
      }
    } finally {
      if (admitted) {
        doc._loadResponsesInFlight--;
        doc._startLoadCoverage();
      }
    }
  }

export function documentLoadResponderLoadResponseSnapshotBytes<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
): Uint8Array | undefined {
    return message.snapshot === undefined
      ? undefined
      : doc._changesSerializer.serializeChanges(
          doc._bareSnapshotState(message.snapshot.state),
        );
  }

export function documentLoadResponderLoadResponseSnapshotFits<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  snapshotBytes: Uint8Array | undefined,
): boolean {
    if (
      snapshotBytes === undefined ||
      snapshotBytes.byteLength <= MAX_LOAD_RESPONSE_MANIFEST_PAYLOAD_BYTES
    )
      return true;
    console.warn(
      `Load response for ${doc.documentPath} carries a ${snapshotBytes.byteLength}-byte snapshot, over the ${MAX_DOCUMENT_LOAD_RESPONSE_SIZE}-byte load limit; peers cannot load the document from this replica`,
    );
    return false;
  }

export function documentLoadResponderLoadResponseFits<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  byteLength: number,
  measured = '',
): boolean {
    if (byteLength <= MAX_DOCUMENT_LOAD_RESPONSE_SIZE) return true;
    console.warn(
      `Load response for ${doc.documentPath} is ${byteLength} bytes, over the ${MAX_DOCUMENT_LOAD_RESPONSE_SIZE}-byte load limit${measured}; peers cannot load the document from this replica`,
    );
    return false;
  }

export async function documentLoadResponderServedSnapshotVerifies<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
  signal?: AbortSignal,
): Promise<boolean> {
    try {
      const payload = doc._buildSnapshotSignPayload(
        doc._changesSerializer.serializeChanges(snapshot.state),
        snapshot.lastChangeNodeCID,
        snapshot.timestamp,
        snapshot.compactedCount,
        snapshot.includes,
      );
      if (
        !(await awaitLoadWork(
          doc._verifySnapshotSignature(payload, snapshot.signature),
          signal,
        ))
      )
        return false;
      if (doc._actorBinding() !== undefined)
        await awaitLoadWork(doc._verifySnapshotActors(snapshot.state), signal);
      return true;
    } catch {
      throwIfLoadAborted(signal);
      return false;
    }
  }

export async function documentLoadResponderIsSnapshotServable<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
): Promise<boolean> {
    const writers = await doc._getWriterKeys();
    const checked = doc._snapshotServable;
    if (checked?.snapshot === snapshot && checked.writers === writers)
      return checked.verifies;
    const verifies = await doc._servedSnapshotVerifies(snapshot);
    doc._snapshotServable = { snapshot, writers, verifies };
    return verifies;
  }

export async function documentLoadResponderIsServedSnapshotSignedByServedWriter<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  session: InitialLoadSession<PublicKey>,
  message: CRDTSyncMessage<ChangesType>,
  prefetchedBlocks: ReadonlyMap<string, Uint8Array>,
  signal?: AbortSignal,
  options?: { seedExistingWriters?: boolean; knownBeforeSync?: ReadonlySet<string> },
): Promise<boolean> {
    if (!doc._isSigningEnabled()) return true;
    const snapshot = message.snapshot;
    if (snapshot === undefined) return false;
    let payload: Uint8Array;
    let signature: Uint8Array;
    try {
      payload = doc._buildSnapshotSignPayload(
        doc._changesSerializer.serializeChanges(snapshot.state),
        snapshot.lastChangeNodeCID,
        snapshot.timestamp,
        snapshot.compactedCount,
        snapshot.includes,
      );
      signature = copyUnsharedUint8Array(
        snapshot.signature,
        1,
        MAX_INITIAL_LOAD_AUTHENTICATION_SIGNATURE_BYTES,
        'Load snapshot signature',
      );
    } catch {
      return false;
    }
    if (
      payload.byteLength > MAX_INITIAL_LOAD_AUTHENTICATION_PAYLOAD_BYTES ||
      !session.authenticationBudget.reserve(payload.byteLength)
    ) {
      return false;
    }
    try {
      const writers = await doc._writersEstablishedByLoadResponse(
        message,
        prefetchedBlocks,
        signal,
        options,
      );
      const serialize = requireSerializePublicKey(
        doc._authProvider,
        'Load snapshot signer',
      );
      const seen = new Set<string>();
      const candidates: PublicKey[] = [];
      for (const writer of writers) {
        const authority = await serialize(writer);
        if (seen.has(authority)) continue;
        seen.add(authority);
        if (authority === message.signerAuthority) candidates.unshift(writer);
        else candidates.push(writer);
      }
      for (const writer of candidates) {
        throwIfLoadAborted(signal);
        if (
          (await doc._authProvider.verify(
            new Uint8Array(payload),
            writer,
            new Uint8Array(signature),
          )) === true
        ) {
          if (doc._actorBinding() !== undefined)
            await awaitLoadWork(
              doc._verifySnapshotActors(snapshot.state),
              signal,
            );
          return true;
        }
      }
    } catch {
      throwIfLoadAborted(signal);
    }
    return false;
  }
