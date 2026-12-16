import { CoordinatedDocument } from './coordinated-document.js';
import type { SoleWriterAdvertisement } from './anti-entropy.js';
import { DocumentBlockReadLimitError, type DocumentBlockReadOptions } from './document-block-reader.js';
import { readWithin } from './remote-block-fetch.js';
import type { InitialLoadSession, InitialLoadSessionBase } from './internal/initial-load-session.js';
import { awaitLoadWork, consumeDocumentChangeFetchBytes, retryLoadACLConflict, throwIfLoadAborted, type DocumentChangeFetchBudget } from './document-prepared-commit.js';
import { captureTrustedLoadSecurityCommitments, loadSecurityCommitmentsEqual } from './load-security-state.js';
import { captureInitialLoadSignerAuthorities, createInitialLoadSignerLookup } from './initial-load-trust.js';
import { identifyInitialLoadSigner, verifyInitialLoadAuthentication, InitialLoadAuthenticationBudget } from './initial-load-auth.js';
import { createInitialLoadChallenge, initialLoadChallengeEquals, initialLoadRequestSignaturePayload, validateInitialLoadResponder } from './initial-load-challenge.js';
import { loadAdvertisementHash } from './load-advertisement-hash.js';
import { type SignerAttributedLoadQuorumVote, runLoadQuorum } from './load-quorum-orchestrator.js';
import { assertPositiveSafeByteLimit } from './internal/byte-limits.js';
import { loadPeerTransferBudgetMs, TransferDeadline } from './internal/transfer-deadline.js';
import { pipe } from 'it-pipe';
import { Libp2p } from 'libp2p';
import type { Peerborne } from './peerborne.js';
import { shuffleArray } from './internal/random.js';
import { bytesToHex } from './internal/hex.js';
import { readUint8Iterable } from './internal/stream-read.js';
import { MAX_SHARED_PROTOCOL_REQUEST_BYTES } from './shared-protocol-request.js';
import { copyUnsharedUint8Array } from './internal/bytes.js';
import { type Connection, type Stream, PeerId } from '@libp2p/interface';
import { writeStream } from './stream-write.js';
import { CRDTActorBindingError, type CRDTSignedActorRegistration } from './crdt-actor-binding.js';
import { AuthProvider, requireSerializePublicKey } from './auth-provider.js';
import type { DocumentPayloadKind } from './document-payload-aad.js';
import { CRDTChangeNode, crdtReaderChangeNode, crdtWriterChangeNode } from './crdt-change-node.js';
import { collectBoundedChangeTree } from './change-tree-walk.js';
import { citedWithoutChanges, computeServedFrontier, inlineCitedChanges, stripInlineChanges } from './merkle-cross-links.js';
import { CRDTSyncMessage } from './crdt-sync-message.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { snapshotSyncMessageForContext, type SyncMessageContext } from './sync-message-context.js';
import { documentLoadV4, snapshotLoadV4, invitationCatchUpV1, securityAdvertiseV1 } from './wire-protocols.js';
import { BeeKEMForkQuarantine } from './beekem-fork-quarantine.js';
import { TIPS_HASH_LENGTH } from './tips-hash.js';
import { constantTimeHexEquals, DEFAULT_LOAD_QUORUM_K, dedupePeersByPeerId, LoadQuorumFailedError } from './load-quorum.js';
import { CRDTSnapshotNode } from './snapshot-node.js';
import type { CompactionConfig } from './compaction-config.js';
import { ACLProvider } from './acl-provider.js';
import { mergeACLChanges, type ACL, type ACLActorBinding } from './acl.js';
import type { HeldACLKind } from './held-acl-changes.js';
import { KeychainProvider } from './keychain-provider.js';
import type { Keychain } from './keychain.js';
import { LoadMessageSerializer } from './load-request-serializer.js';
import { CRDTLoadRequest } from './crdt-load-request.js';
import { Uint8ArrayList } from 'uint8arraylist';
import { CID } from 'multiformats';
import { multiaddr } from '@multiformats/multiaddr';
import { collectInvitationCidsToInstall, syncInvitationMessageCompletely, withIssuerPinnedInvitationStream } from './invitation-catch-up.js';
import { MAX_INVITATION_MESSAGE_BYTES } from './invitation-wire.js';
import { INVITATION_STREAM_TIMEOUT_MS } from './invitation-policy.js';
import { InvitationMembershipQueue } from './invitation-membership.js';
import { MAX_SECURITY_ADVERTISE_RESPONSE_SIZE, MAX_DOCUMENT_LOAD_RESPONSE_SIZE, documentLoadResponseTimeoutMs } from './document-load-responder.js';
import type { DocumentChangeFetchOptions } from './document-dag-sync.js';
import type { InvitationBootstrapContinuation } from './peerborne-document.js';

export interface DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  _aclActorBinding(acl: ACL<ChangesType, PublicKey> | undefined): ACLActorBinding<ChangesType> | undefined;
  readonly _aclProvider: ACLProvider<ChangesType, PublicKey>;
  _activeInvitationBootstrapContinuation: | InvitationBootstrapContinuation
    | undefined;
  _addressLoadSession(session: InitialLoadSessionBase<PublicKey>, responder: string): InitialLoadSession<PublicKey>;
  _assertAcceptedInvitationMembership(issuerPublicKey: PublicKey, role: 'reader' | 'editor', signal?: AbortSignal): Promise<void>;
  _assertLoadWriterVersion(writerVersion: number): void;
  _assertNoIncompleteBootstrapLoad(allowSetup?: boolean): void;
  readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
  readonly _beekemForkGuard?: BeeKEMForkQuarantine;
  _bootstrapLoadApplicationState: | 'pristine'
    | 'pending'
    | 'complete'
    | 'poisoned';
  _canLoadFromSoleWriter(writer: SoleWriterAdvertisement): boolean;
  _captureLoadSession(issuer?: PublicKey): Promise<InitialLoadSessionBase<PublicKey>>;
  _citedACLNodes(rootId: string | undefined, root: CRDTChangeNode<ChangesType>): string[];
  _compactionConfig: CompactionConfig;
  _completeBootstrapStateApplicationUnlocked(beforeComplete?: () => Promise<void>, signal?: AbortSignal): Promise<void>;
  readonly _coordinated?: CoordinatedDocument<
    DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey
  >;
  _createdLocally: boolean;
  _decodeBlock(hash: CID, block: Uint8Array, signal?: AbortSignal, getKey?: (keyID: Uint8Array) => DocumentKey | undefined): Promise<ChangesType>;
  _deserializeSignature(signature: string): Uint8Array;
  _getWriterKeys(): Promise<ReadonlyArray<PublicKey>>;
  _hashes: Set<string>;
  _holdsSnapshotFrom(message: CRDTSyncMessage<ChangesType>): boolean;
  _isActiveInvitationBootstrapContinuation(continuation?: InvitationBootstrapContinuation): boolean;
  _isDelivered(cid: string): boolean;
  _isServedSnapshotSignedByServedWriter(session: InitialLoadSession<PublicKey>, message: CRDTSyncMessage<ChangesType>, prefetchedBlocks: ReadonlyMap<string, Uint8Array>, signal?: AbortSignal, options?: { seedExistingWriters?: boolean; knownBeforeSync?: ReadonlySet<string> }): Promise<boolean>;
  _isStateApplicationBlocked(): boolean;
  _keychain: Keychain<ChangesType, DocumentKey>;
  readonly _keychainProvider: KeychainProvider<
      ChangesType,
      DocumentKey
    >;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _loadAuthenticated(preferredPeer?: PeerId | string, signal?: AbortSignal, soleWriter?: SoleWriterAdvertisement, catchUp?: boolean): Promise<boolean>;
  readonly _loadMessageSerializer: LoadMessageSerializer;
  _loadResponseManifestHash(message: CRDTSyncMessage<ChangesType>, snapshotBytes?: Uint8Array): Promise<Uint8Array>;
  _markBootstrapStateApplicationPending(): void;
  _mayServeDocumentLoad(connection: Pick<Connection, 'remotePeer'>, signal?: AbortSignal): Promise<boolean>;
  _mutationQueue: InvitationMembershipQueue;
  _orderACLAncestorsFirst<Entry>(entries: Entry[], select: (entry: Entry) => string | undefined, rootId: string | undefined, root: CRDTChangeNode<ChangesType>): Entry[];
  _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind): any;
  _peerIdOf(peer: import('@multiformats/multiaddr').Multiaddr): string;
  _probeSecurityAdvertise(session: InitialLoadSession<PublicKey>, peer: import('@multiformats/multiaddr').Multiaddr, serializedRequest: Uint8Array, signal?: AbortSignal): Promise<SignerAttributedLoadQuorumVote | null>;
  _raceSecurityAdvertiseProbe(session: InitialLoadSession<PublicKey>, peer: import('@multiformats/multiaddr').Multiaddr, serializedRequest: Uint8Array, timeoutMs: number, signal?: AbortSignal): Promise<SignerAttributedLoadQuorumVote | null>;
  _readBlock(hash: CID, options?: DocumentBlockReadOptions): Promise<Uint8Array>;
  _remoteUpdateNotificationTail?: Promise<void>;
  _sendLoadRequestAndSync(session: InitialLoadSession<PublicKey>, stream: Pick<Stream, 'send' | 'onDrain' | 'close' | 'abort' | typeof Symbol.asyncIterator>, serializedRequest: Uint8Array, expectedTipsHashHex?: string | null, maxResponseBytes?: number, requireCompleteCids?: boolean, configuredResponseTimeoutMs?: number, beforeBootstrapComplete?: () => Promise<void>, signal?: AbortSignal, bootstrapContinuation?: InvitationBootstrapContinuation, transferCapAt?: number): Promise<boolean>;
  _serializeInitialLoadRequest(session: InitialLoadSession<PublicKey>): Promise<Uint8Array>;
  _serializeSignature(signature: Uint8Array): string;
  _serializeUnsignedForVerification(message: CRDTSyncMessage<ChangesType>, context: SyncMessageContext, maxBytes: number): { raw: Uint8Array; unchanged: () => boolean } | undefined;
  _servedSnapshotVerifies(snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>, signal?: AbortSignal): Promise<boolean>;
  _shuffledPeers(onlyPeer?: string, signal?: AbortSignal): Promise<any>;
  _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string>;
  _snapshotsHeld(): Promise<string[]>;
  _startMembershipPublicKeySnapshot(publicKey: PublicKey, featureName: string): Promise<{ publicKey: PublicKey; serialized: string }>;
  _subscribed: boolean;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _syncUnlocked(message: CRDTSyncMessage<ChangesType>, verifySignature: boolean, context: Extract<SyncMessageContext, 'ordinary-sync-v1' | 'load-response-v4' | 'invitation-bootstrap-v1' | 'invitation-catch-up-v1'>, onStateApplicationStart?: () => void, continuePendingBootstrapApplication?: boolean, changeFetchOptions?: DocumentChangeFetchOptions<DocumentKey>, verified?: { signer?: PublicKey }): Promise<boolean>;
  readonly _userKey: PrivateKey;
  readonly _userPublicKey: PublicKey;
  _verifyACLChange(kind: HeldACLKind, acl: ACL<ChangesType, PublicKey>, changes: ChangesType): Promise<{
    readonly changes: ChangesType;
    readonly signer: string;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }>;
  _writerKeysVersion: number;
  _writerMutationsInFlight: number;
  _writers: ACL<ChangesType, PublicKey>;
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

export const loadCandidateResponders = new WeakMap<object, string>();

export const LOAD_PREFETCH_MAX_CONCURRENCY = 8;

export const LOAD_PROTOCOL_REFRESH_TIMEOUT_MS = 5_000;

export class _QuorumBindCheckFailedError extends Error {
  public readonly advertisedHex: string;
  constructor(advertisedHex: string, message: string) {
    super(message);
    this.name = '_QuorumBindCheckFailedError';
    this.advertisedHex = advertisedHex;
  }
}

export class _LoadWriterVersionConflictError extends Error {
  constructor() {
    super('Writer authorization changed before load application');
    this.name = '_LoadWriterVersionConflictError';
  }
}

export async function documentLoadClientShuffledPeers<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  onlyPeer?: string,
  signal?: AbortSignal,
) {
    throwIfLoadAborted(signal);
    const openConnections = doc.swarm.heliaNode.libp2p.getConnections() ?? [];
    const connections =
      onlyPeer === undefined
        ? openConnections
        : openConnections.filter(
            (connection) =>
              connection.status === 'open' &&
              connection.remotePeer.toString() === onlyPeer,
          );
    const loadable = await Promise.all(
      connections.map((connection) =>
        doc._mayServeDocumentLoad(connection, signal),
      ),
    );
    throwIfLoadAborted(signal);
    const peers = connections
      .filter((_connection, index) => loadable[index])
      .map((connection) => {
        const responder = connection.remotePeer?.toString();
        if (typeof responder === 'string') {
          loadCandidateResponders.set(connection.remoteAddr, responder);
        }
        return connection.remoteAddr;
      });
    if (peers.length === 0) {
      return peers;
    }

    // Shuffle peer array.
    const shuffledPeers = [...peers];
    shuffleArray(shuffledPeers);
    return shuffledPeers;
  }

export async function documentLoadClientCaptureLoadSession<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  issuer?: PublicKey,
): Promise<InitialLoadSessionBase<PublicKey>> {
    const writerVersion = doc._writerKeysVersion ?? 0;
    doc._assertLoadWriterVersion(writerVersion);
    const commitments = issuer === undefined
      ? await captureTrustedLoadSecurityCommitments(
          doc.documentPath, doc.swarm.resolveLoadSecurityCommitments,
        )
      : undefined;
    const existingWriterKeys = issuer === undefined
      ? await doc._getWriterKeys()
      : [issuer];
    const stableKeys = new Map<string, PublicKey>();
    const authorities = await captureInitialLoadSignerAuthorities({
      documentPath: doc.documentPath,
      existingWriterKeys,
      resolveTrustedDocumentWriters: doc.swarm.resolveTrustedDocumentWriters as
        ((path: string) => readonly PublicKey[] | Promise<readonly PublicKey[]>) | undefined,
      serializePublicKey: async (key) => {
        const snapshot = await doc._startMembershipPublicKeySnapshot(
          key,
          'Initial load',
        );
        stableKeys.set(snapshot.serialized, snapshot.publicKey);
        return snapshot.serialized;
      },
    });
    doc._assertLoadWriterVersion(writerVersion);
    const stableAuthorities = Object.freeze(authorities.map(({ authorityId }) => Object.freeze({
      authorityId, publicKey: stableKeys.get(authorityId)!,
    })));
    const captured = {
      authorities: stableAuthorities,
      trustedSigners: createInitialLoadSignerLookup(stableAuthorities),
      authenticationBudget: new InitialLoadAuthenticationBudget(),
      writerVersion,
      bootstrap: existingWriterKeys.length === 0,
    };
    return issuer === undefined
      ? Object.freeze({ ...captured, context: 'load-response-v4', commitments: commitments! })
      : Object.freeze({ ...captured, context: 'invitation-catch-up-v1' });
  }

export function documentLoadClientAddressLoadSession<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  session: InitialLoadSessionBase<PublicKey>,
  responder: string,
): InitialLoadSession<PublicKey> {
    validateInitialLoadResponder(responder);
    return Object.freeze({
      ...session,
      responder,
      challenge: createInitialLoadChallenge(),
    });
  }

export async function documentLoadClientSerializeInitialLoadRequest<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  session: InitialLoadSession<PublicKey>,
): Promise<Uint8Array> {
    const signature = doc._serializeSignature(await doc._authProvider.sign(
      initialLoadRequestSignaturePayload(doc.documentPath, session.challenge, session.responder),
      doc._userKey,
    ));
    const request: CRDTLoadRequest = {
      documentId: doc.documentPath, signature,
      loadChallenge: new Uint8Array(session.challenge),
      responder: session.responder,
    };
    const encoded = copyUnsharedUint8Array(
      doc._loadMessageSerializer.serializeLoadRequest(request), 1,
      MAX_SHARED_PROTOCOL_REQUEST_BYTES, 'Initial load request',
    );
    if (request.documentId !== doc.documentPath || request.signature !== signature ||
        request.responder !== session.responder ||
        !initialLoadChallengeEquals(session.challenge, request.loadChallenge)) {
      throw new Error('Initial load request changed during serialization');
    }
    doc._assertLoadWriterVersion(session.writerVersion);
    return encoded;
  }

export function documentLoadClientAssertLoadWriterVersion<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  writerVersion: number,
): void {
    if ((doc._writerMutationsInFlight ?? 0) !== 0 ||
        (doc._writerKeysVersion ?? 0) !== writerVersion) {
      throw new _LoadWriterVersionConflictError();
    }
  }

export async function documentLoadClientWritersEstablishedByLoadResponse<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  prefetchedBlocks: ReadonlyMap<string, Uint8Array>,
  signal?: AbortSignal,
  options?: { seedExistingWriters?: boolean; knownBeforeSync?: ReadonlySet<string> },
): Promise<PublicKey[]> {
    const staged =
      message.keychainChanges === undefined
        ? undefined
        : doc._keychain.prepareMerge(message.keychainChanges);
    if (staged !== undefined) {
      await awaitLoadWork(staged.hydrateKeys(), signal);
    }
    const getKey = (keyID: Uint8Array): DocumentKey | undefined =>
      staged?.getKey(keyID) ?? doc._keychain.getKey(keyID);
    const writers = doc._aclProvider.initialize();
    if (options?.seedExistingWriters === true) {
      const currentWriters = await retryLoadACLConflict(
        async () => doc._writers.current(),
        signal,
      );
      writers.merge(currentWriters);
    }
    if (message.changes !== undefined) {
      const entries = collectBoundedChangeTree(
        message.changeId,
        message.changes,
      );
      const decoded = new Set<string>();
      const changes: ChangesType[] = [];
      for (const { nodeId, kind } of doc._orderACLAncestorsFirst(
        entries,
        ({ nodeId, kind }) =>
          kind === crdtWriterChangeNode ? nodeId : undefined,
        message.changeId,
        message.changes,
      )) {
        if (kind !== crdtWriterChangeNode || nodeId === undefined) continue;
        if (options?.knownBeforeSync?.has(nodeId) === true) continue;
        const block = prefetchedBlocks.get(nodeId);
        if (block === undefined) {
          if (options?.seedExistingWriters === true) return [];
          continue;
        }
        if (decoded.has(nodeId)) continue;
        decoded.add(nodeId);
        const change = await doc._decodeBlock(
          CID.parse(nodeId),
          block,
          signal,
          getKey,
        );
        if (doc._aclActorBinding(writers) === undefined) {
          changes.push(change);
          continue;
        }
        try {
          changes.push(
            (await doc._verifyACLChange(crdtWriterChangeNode, writers, change))
              .changes,
          );
        } catch (error) {
          if (!(error instanceof CRDTActorBindingError)) throw error;
        }
      }
      // A writer change still waiting for history would leave the set
      // partial, so no writer is established.
      if (mergeACLChanges(writers, changes).length > 0) return [];
    }
    return writers.users();
  }

export function documentLoadClientCitedACLNodes<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
): string[] {
    const acl = new Set<string>();
    for (const { nodeId, kind } of collectBoundedChangeTree(rootId, root))
      if (
        nodeId !== undefined &&
        (kind === crdtWriterChangeNode || kind === crdtReaderChangeNode)
      )
        acl.add(nodeId);
    return citedWithoutChanges(rootId, root).filter((cid) => acl.has(cid));
  }

export async function documentLoadClientSendLoadRequestAndSync<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  session: InitialLoadSession<PublicKey>,
  stream: Pick<Stream, 'send' | 'onDrain' | 'close' | 'abort' | typeof Symbol.asyncIterator>,
  serializedRequest: Uint8Array,
  expectedTipsHashHex: string | null = null,
  maxResponseBytes?: number,
  requireCompleteCids = false,
  configuredResponseTimeoutMs?: number,
  beforeBootstrapComplete?: () => Promise<void>,
  signal?: AbortSignal,
  bootstrapContinuation?: InvitationBootstrapContinuation,
  transferCapAt?: number,
): Promise<boolean> {
    const requiredResponseSigner = session.context === 'invitation-catch-up-v1'
      ? session.authorities[0]?.publicKey : undefined;
    try {
      doc._assertLoadWriterVersion(session.writerVersion);
      if (session.authorities.length === 0) {
        throw new Error('Initial loads require a trusted signing authority');
      }
      if (session.context === 'invitation-catch-up-v1' && expectedTipsHashHex !== null) {
        throw new Error('Invitation catch-up uses its pinned issuer, not a load quorum');
      }
    } catch (error) {
      try { stream.abort(new Error('Load session admission rejected')); } catch { /* already closed */ }
      throw error;
    }
    const continuingInvitationBootstrap =
      doc._isActiveInvitationBootstrapContinuation(bootstrapContinuation);
    if (continuingInvitationBootstrap && requiredResponseSigner === undefined) {
      throw new Error(
        'Invitation bootstrap continuation requires a pinned response signer',
      );
    }
    const canUseCurrentBootstrapState = (): boolean =>
      (!doc._beekemForkGuard || doc._beekemForkGuard.acceptsWork) &&
      (continuingInvitationBootstrap
        ? doc._bootstrapLoadApplicationState === 'pending' &&
          doc._isActiveInvitationBootstrapContinuation(
            bootstrapContinuation,
          )
        : !doc._isStateApplicationBlocked() &&
          doc._activeInvitationBootstrapContinuation === undefined);
    const responseLimit = Math.min(
      assertPositiveSafeByteLimit(
        maxResponseBytes ?? MAX_DOCUMENT_LOAD_RESPONSE_SIZE,
        'Document load response byte limit',
      ),
      MAX_SHARED_PROTOCOL_REQUEST_BYTES,
    );
    const aggregateBudget: DocumentChangeFetchBudget = {
      maxBytes: responseLimit,
      consumedBytes: 0,
    };
    const prefetchedBlocks = new Map<string, Uint8Array>();
    let changeFetchOptions: DocumentChangeFetchOptions<DocumentKey> = {
      signal,
      prefetchedBlocks,
      assertStillActive: continuingInvitationBootstrap
        ? () => {
            if (!canUseCurrentBootstrapState()) {
              throw new Error(
                `Invitation bootstrap continuation for ${doc.documentPath} is no longer active`,
              );
            }
          }
        : undefined,
    };
    const responseTimeoutMs = documentLoadResponseTimeoutMs(
      configuredResponseTimeoutMs ?? doc.swarm.config?.loadQuorumTimeoutMs,
    );
    let responseAborted = false;
    const abortResponse = (error: Error): void => {
      if (responseAborted) return;
      responseAborted = true;
      try {
        stream.abort(error);
      } catch {
        // The stream may already have been reset by the transport.
      }
    };
    // Reject a poisoned instance before sending or consuming any more load
    // protocol traffic. Abort the already-dialed stream so this overlap does
    // not leak transport resources. The second check after response parsing
    // closes the race where another bootstrap becomes pending in flight.
    try {
      throwIfLoadAborted(signal);
    } catch (error) {
      abortResponse(error as Error);
      throw error;
    }
    if (!canUseCurrentBootstrapState()) {
      abortResponse(new Error('Document load rejected on poisoned instance'));
      return false;
    }
    let responseDeadline!: TransferDeadline;
    let onAbort: (() => void) | undefined;
    const deadline = new Promise<never>((_resolve, reject) => {
      const fail = (error: Error): void => {
        abortResponse(error);
        reject(error);
      };
      responseDeadline = new TransferDeadline(
        responseTimeoutMs,
        () => fail(new Error('Document load response deadline exceeded')),
        transferCapAt,
      );
      if (signal === undefined) return;
      onAbort = () => {
        try {
          throwIfLoadAborted(signal);
        } catch (error) {
          fail(error as Error);
        }
      };
      signal.addEventListener('abort', onAbort, { once: true });
    });
    const endResponseDeadline = (): void => {
      responseDeadline.clear();
      if (onAbort !== undefined) signal?.removeEventListener('abort', onAbort);
    };
    try {
      await Promise.race([writeStream(stream, [serializedRequest]), deadline]);
    } catch (error) {
      endResponseDeadline();
      throw error;
    }
    return await pipe(
      stream,
      async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
        let assembled: Uint8Array;
        const readResponse = readUint8Iterable(
          (async function* () {
            for await (const chunk of source) {
              if (chunk) {
                const chunkBytes =
                  typeof (chunk as { byteLength?: number }).byteLength ===
                  'number'
                    ? (chunk as { byteLength: number }).byteLength
                    : chunk.length;
                responseDeadline.read(chunkBytes);
              }
              yield chunk;
            }
          })(),
          responseLimit,
        ).catch((error) => {
          abortResponse(new Error('Document load response rejected'));
          throw error;
        });
        try {
          assembled = await Promise.race([readResponse, deadline]);
        } finally {
          endResponseDeadline();
        }
        throwIfLoadAborted(signal);
        if (!canUseCurrentBootstrapState()) return false;

        // Empty response means the peer couldn't serve this request.
        if (assembled.length === 0) {
          if (expectedTipsHashHex !== null)
            console.warn(
              `Load response for ${doc.documentPath} was empty although its responder advertised the document; the responder declined to serve it, as it does, with a warning that names the size, when the response would exceed the ${MAX_DOCUMENT_LOAD_RESPONSE_SIZE}-byte load limit`,
            );
          return false;
        }

        // Decrypt the response. Extract the keyID from the header and
        // look it up in the keychain. Responses shorter than the encryption
        // header are treated as malformed and rejected.
        const keyIDLength = doc._keychainProvider.keyIDLength;
        const nonceLength = doc._authProvider.nonceBytes;
        if (
          !Number.isSafeInteger(keyIDLength) ||
          keyIDLength <= 0 ||
          !Number.isSafeInteger(nonceLength) ||
          nonceLength <= 0 ||
          !Number.isSafeInteger(keyIDLength + nonceLength + 1)
        ) {
          console.warn(
            `Load response for ${doc.documentPath}: invalid provider framing widths`,
          );
          return false;
        }
        const headerLength = keyIDLength + nonceLength;
        if (responseLimit <= headerLength) {
          console.warn(
            `Load response for ${doc.documentPath}: configured byte limit is below the minimum encrypted framing size`,
          );
          return false;
        }
        let rawContent: Uint8Array;
        if (assembled.length <= headerLength) {
          // Too short to contain a valid encrypted payload -- reject.
          console.warn(
            `Load response for ${doc.documentPath}: payload too short (${assembled.length} <= ${headerLength}), skipping peer`,
          );
          return false;
        }

        const blockKeyID = assembled.slice(0, keyIDLength);
        const key = doc._keychain.getKey(blockKeyID);
        if (key) {
          const blockNonce = assembled.slice(keyIDLength, headerLength);
          const blockData = assembled.slice(headerLength);
          const decrypted = await awaitLoadWork(
            doc._authProvider.decrypt(
              blockData,
              key,
              blockNonce,
              doc._payloadAAD(blockKeyID, 'response'),
            ),
            signal,
          );
          if (!decrypted) {
            throw new Error(
              `Failed to decrypt load response for ${doc.documentPath}`,
            );
          }
          try {
            rawContent = copyUnsharedUint8Array(
              decrypted,
              1,
              responseLimit,
              'Load response plaintext',
            );
          } catch {
            console.warn(
              `Load response for ${doc.documentPath}: malformed plaintext, skipping peer`,
            );
            return false;
          }
        } else {
          // KeyID not recognized -- peer sent encrypted data with a key we
          // don't have. Fail and let the caller try the next peer.
          console.warn(
            `Load response for ${doc.documentPath}: unrecognized keyID, skipping peer`,
          );
          return false;
        }

        let message: CRDTSyncMessage<ChangesType>;
        try {
          message = snapshotSyncMessageForContext<ChangesType>(
            doc._syncMessageSerializer.deserializeSyncMessage(rawContent),
            session.context,
          );
        } catch {
          console.warn(
            `Load response for ${doc.documentPath}: malformed or cross-context message, skipping peer`,
          );
          return false;
        }
        throwIfLoadAborted(signal);
        if (!initialLoadChallengeEquals(session.challenge, message.loadChallenge)) return false;
        if (session.context === 'load-response-v4' &&
            !loadSecurityCommitmentsEqual(session.commitments, message.loadSecurityState!)) return false;
        if (message.documentId !== doc.documentPath) {
          console.warn(
            `Load response documentId mismatch: expected ${doc.documentPath}, got ${message.documentId}`,
          );
          return false;
        }
        // A partially-applied bootstrap cannot be repaired in place because
        // later trusted state would merge atop the prior live poison. Reject
        // every response, including an explicitly signer-pinned one, before
        // consulting the potentially attacker-shaped writer ACL.
        if (!canUseCurrentBootstrapState()) {
          return false;
        }
        if (
          !Array.isArray(message.tips) ||
          message.tips.some((tip) => typeof tip !== 'string')
        ) {
          console.warn(
            `Load response for ${doc.documentPath}: missing required load tips, skipping peer`,
          );
          if (expectedTipsHashHex !== null) {
            throw new _QuorumBindCheckFailedError(
              '(missing tips)',
              'Quorum frontier binding: responder omitted required valid `tips` ' +
                'attestation on a current load response.',
            );
          }
          return false;
        }
        const loadWriterKeysVersion = session.writerVersion;
        const loadWriterAdmission: 'pinned' | 'bootstrap' | 'current-writer' =
          requiredResponseSigner !== undefined
            ? 'pinned'
            : session.bootstrap
              ? 'bootstrap'
              : 'current-writer';
        const originalSignature = message.signature;
        let originalUnsigned:
          | { raw: Uint8Array; unchanged: () => boolean }
          | undefined;
        if (
          originalSignature
        ) {
          originalUnsigned = doc._serializeUnsignedForVerification(
            message,
            session.context,
            responseLimit,
          );
        }
        const originalSignedRaw = originalUnsigned?.raw;
        let originalSignatureBytes: Uint8Array | undefined;
        const getOriginalSignatureBytes = (): Uint8Array | undefined => {
          if (originalSignatureBytes) return originalSignatureBytes;
          if (!originalSignature) return undefined;
          try {
            originalSignatureBytes = doc._deserializeSignature(
              originalSignature,
            );
            return originalSignatureBytes;
          } catch {
            return undefined;
          }
        };
        const selectedSigner = session.context === 'load-response-v4'
          ? session.trustedSigners(message.signerAuthority ?? '')
          : undefined;
        const verifyOriginalLoadSignature = async (): Promise<boolean> => {
          const signatureBytes = getOriginalSignatureBytes();
          if (!originalSignedRaw || !signatureBytes) return false;
          return await verifyInitialLoadAuthentication({
            payload: originalSignedRaw,
            signature: signatureBytes,
            signerAuthority: message.signerAuthority,
            trustedSigners: session.trustedSigners,
            budget: session.authenticationBudget,
            signal,
            verify: (payload, key, signature) => doc._authProvider.verify(payload, key, signature),
          }) && originalUnsigned!.unchanged();
        };
        const reverifyCurrentLoadSigner = async (): Promise<boolean> => {
          if (!selectedSigner) return false;
          const allowed = await doc._writers.check(selectedSigner.publicKey);
          doc._assertLoadWriterVersion(loadWriterKeysVersion);
          if (allowed !== true) return false;
          const verified = await verifyOriginalLoadSignature();
          doc._assertLoadWriterVersion(loadWriterKeysVersion);
          return verified;
        };
        {
          {
            if (!originalSignature) {
              console.warn(
                `Load response for ${doc.documentPath}: missing signature, skipping peer`,
              );
              return false;
            }
            if (originalUnsigned === undefined) {
              console.warn(
                `Load response for ${doc.documentPath}: unstable unsigned serialization, skipping peer`,
              );
              return false;
            }
            // Mirror `_verifyWriterSignature`: a malformed/non-string signature
            // can cause `js-base64` to throw. Treat decode failure as a
            // verification failure for this peer (skip and let the caller try
            // the next one) rather than letting the exception escape -- the
            // outer snapshot-load attempt swallows errors via a blanket
            // catch{}, which would hide the malformed input entirely.
            const signatureBytes = getOriginalSignatureBytes();
            if (!signatureBytes) {
              console.warn(
                `Load response for ${doc.documentPath}: malformed signature, skipping peer`,
              );
              return false;
            }
            const verified =
              requiredResponseSigner === undefined
                ? await awaitLoadWork(
                    verifyOriginalLoadSignature(),
                    signal,
                  )
                : await awaitLoadWork(
                    doc._authProvider.verify(
                      new Uint8Array(originalUnsigned.raw),
                      requiredResponseSigner,
                      new Uint8Array(signatureBytes),
                    ),
                    signal,
                  );
            if (verified !== true) {
              console.warn(
                `Load response for ${doc.documentPath} failed writer signature verification, skipping peer`,
              );
              return false;
            }
            if (!originalUnsigned.unchanged()) {
              console.warn(
                `Load response for ${doc.documentPath}: unstable unsigned serialization, skipping peer`,
              );
              return false;
            }
          }
        }
        const hasReplicatedState = (): boolean =>
          doc._hashes.size > 0 ||
          doc._lastSyncMessage !== undefined ||
          doc._latestSnapshot !== undefined;
        const trackedBootstrapLoad =
          loadWriterAdmission === 'bootstrap' ||
          loadWriterAdmission === 'pinned';
        if (trackedBootstrapLoad) {
          changeFetchOptions = {
            ...changeFetchOptions,
            maxBlockBytes: responseLimit,
            maxAggregateBlockBytes: responseLimit,
            aggregateBudget,
          };
        }
        let beganBootstrapStateApplication = false;
        let trackedLoadHadEstablishedState = false;
        let trackedLoadMadeReplicatedProgress = false;
        const assertBootstrapCanComplete = async (): Promise<void> => {
          throwIfLoadAborted(signal);
          if (
            continuingInvitationBootstrap &&
            !canUseCurrentBootstrapState()
          ) {
            throw new Error(
              `Invitation bootstrap continuation for ${doc.documentPath} is no longer active`,
            );
          }
          await awaitLoadWork(beforeBootstrapComplete?.(), signal);
          throwIfLoadAborted(signal);
          if (
            continuingInvitationBootstrap &&
            !canUseCurrentBootstrapState()
          ) {
            throw new Error(
              `Invitation bootstrap continuation for ${doc.documentPath} is no longer active`,
            );
          }
        };
        const completeBootstrapStateApplication = async (): Promise<void> => {
          if (beganBootstrapStateApplication) {
            await doc._mutationQueue.run(() => {
              throwIfLoadAborted(signal);
              return doc._completeBootstrapStateApplicationUnlocked(
                assertBootstrapCanComplete,
                signal,
              );
            });
          }
        };
        const beginBootstrapStateApplication = (): void => {
          throwIfLoadAborted(signal);
          doc._markBootstrapStateApplicationPending();
          beganBootstrapStateApplication = true;
        };
        const syncTrackedLoadMessageUnlocked = async (): Promise<boolean> => {
          // Established issuer-pinned catch-up can temporarily return a
          // complete document to the pending bootstrap state. Do not begin
          // that transition while an older observer notification is waiting:
          // finalization cannot await the observer without retaining this
          // queue slot, and dispatching first would overtake it.
          if (doc._remoteUpdateNotificationTail) {
            return false;
          }
          const hashesBefore = doc._hashes.size;
          const lastSyncMessageBefore = doc._lastSyncMessage;
          const latestSnapshotBefore = doc._latestSnapshot;
          trackedLoadHadEstablishedState =
            doc._bootstrapLoadApplicationState === 'complete' ||
            hasReplicatedState();

          throwIfLoadAborted(signal);
          if (!canUseCurrentBootstrapState()) return false;
          const synced = await doc._syncUnlocked(
            message,
            false,
            session.context,
            continuingInvitationBootstrap
              ? undefined
              : beginBootstrapStateApplication,
            continuingInvitationBootstrap,
            changeFetchOptions,
          );
          throwIfLoadAborted(signal);
          if (
            continuingInvitationBootstrap &&
            !canUseCurrentBootstrapState()
          ) {
            return false;
          }
          trackedLoadMadeReplicatedProgress =
            doc._hashes.size > hashesBefore ||
            doc._lastSyncMessage !== lastSyncMessageBefore ||
            doc._latestSnapshot !== latestSnapshotBefore;

          if (
            synced === true &&
            loadWriterAdmission === 'pinned' &&
            !beganBootstrapStateApplication &&
            trackedLoadHadEstablishedState
          ) {
            await assertBootstrapCanComplete();
          }
          return synced;
        };
        const trackedLoadIsVacuous = (): boolean =>
          trackedBootstrapLoad &&
          !trackedLoadHadEstablishedState &&
          (!beganBootstrapStateApplication ||
            !trackedLoadMadeReplicatedProgress);
        // Writer authorization that changed after admission is a conflict,
        // not a peer miss; `load()` must not treat it as an unserved document.
        const assertLoadWriterVersionUnchanged = (): void =>
          doc._assertLoadWriterVersion(loadWriterKeysVersion);
        const syncLoadMessage = async (): Promise<boolean> => {
          if (loadWriterAdmission === 'current-writer') {
            // Reverify while holding the membership queue. The writer set may
            // have changed after the early load-response admission check.
            return doc._mutationQueue.run(async () => {
              if (!canUseCurrentBootstrapState()) {
                return false;
              }
              assertLoadWriterVersionUnchanged();
              if (
                (await awaitLoadWork(
                  reverifyCurrentLoadSigner(),
                  signal,
                )) !== true
              ) {
                return false;
              }
              return doc._syncUnlocked(
                message,
                false,
                session.context,
                undefined,
                false,
                changeFetchOptions,
              );
            });
          }
          if (loadWriterAdmission === 'bootstrap') {
            // A pinned first-load authority is valid only while the
            // writer ACL and local DAG are still pristine at the queued
            // application boundary. An existing document whose ACL
            // reached zero writers must not regain bootstrap authority merely
            // because a peer still holds an old document key.
            return doc._mutationQueue.run(async () => {
              if (!canUseCurrentBootstrapState()) {
                return false;
              }
              assertLoadWriterVersionUnchanged();
              const currentWriters = await awaitLoadWork(
                doc._getWriterKeys(),
                signal,
              );
              if (currentWriters.length > 0) {
                if (
                  (await awaitLoadWork(
                  reverifyCurrentLoadSigner(),
                  signal,
                )) !== true
                ) {
                  return false;
                }
                return syncTrackedLoadMessageUnlocked();
              }
              if (
                doc._bootstrapLoadApplicationState !== 'pristine' ||
                doc._hashes.size > 0 ||
                doc._lastSyncMessage !== undefined ||
                doc._latestSnapshot !== undefined ||
                doc._subscribed ||
                doc._createdLocally
              ) {
                return false;
              }
              return syncTrackedLoadMessageUnlocked();
            });
          }
          // Pinned invitation catch-up uses
          // the same fail-closed application marker. A pinned signer cannot
          // recover an instance after a partial bootstrap because that would
          // merge trusted data atop unknown live state.
          if (continuingInvitationBootstrap) {
            // Invitation acceptance already owns the mutation FIFO across
            // open and catch-up. Re-entering it here would deadlock; the
            // unforgeable continuation capability confines this unlocked
            // path to that one in-progress transaction.
            if (!canUseCurrentBootstrapState()) return false;
            assertLoadWriterVersionUnchanged();
            return syncTrackedLoadMessageUnlocked();
          }
          return doc._mutationQueue.run(async () => {
            if (!canUseCurrentBootstrapState()) return false;
            assertLoadWriterVersionUnchanged();
            return syncTrackedLoadMessageUnlocked();
          });
        };
        // CIDs the sync will skip, with everything beneath them.
        const knownLoadCids = async (): Promise<Set<string> | undefined> => {
          if (message.changeId === undefined && message.changes === undefined)
            return new Set();
          // Snapshot only committed-known hashes while serialized with state
          // mutation. Reading the live Set outside the queue could observe a
          // hash installed by a mutation that later rolls back, skip its
          // prefetch, and let sync partially mutate before discovering the
          // block is unavailable. Invitation catch-up already owns this
          // queue slot, so its direct snapshot is equally stable.
          return continuingInvitationBootstrap
            ? canUseCurrentBootstrapState()
              ? new Set(doc._hashes)
              : undefined
            : await doc._mutationQueue.run(async () =>
                canUseCurrentBootstrapState()
                  ? new Set(doc._hashes)
                  : undefined,
              );
        };
        const prefetchLoadBlocks = async (
          cidsToPrefetch: readonly string[],
        ): Promise<{ missingCids: string[]; limitExceeded: boolean }> => {
          const missingCids: string[] = [];
          let nextIndex = 0;
          let prefetchLimitExceeded = false;
          const consumePrefetchedBytes = (byteLength: number): void =>
            consumeDocumentChangeFetchBytes(aggregateBudget, byteLength);
          const prefetchController = new AbortController();
          const forwardPrefetchAbort = (): void => {
            if (!prefetchController.signal.aborted) {
              prefetchController.abort(signal?.reason);
            }
          };
          if (signal?.aborted) {
            forwardPrefetchAbort();
          } else {
            signal?.addEventListener('abort', forwardPrefetchAbort, {
              once: true,
            });
          }
          const prefetchSignal = prefetchController.signal;
          const workerCount = Math.min(
            LOAD_PREFETCH_MAX_CONCURRENCY,
            cidsToPrefetch.length,
          );
          // Bitswap waits for a block no reachable peer holds until the read
          // is aborted. A block whose bytes stop arriving for the deadline is
          // unavailable, and the first one ends the prefetch, since the load
          // needs them all.
          let unavailable = false;
          const worker = async (): Promise<void> => {
            while (!prefetchLimitExceeded && !unavailable) {
              throwIfLoadAborted(signal);
              const i = nextIndex++;
              if (i >= cidsToPrefetch.length) return;
              const cidStr = cidsToPrefetch[i]!;
              try {
                const cid = CID.parse(cidStr);
                // Fetch once before state application. Helia validates
                // content vs CID on `get`; caching the bounded raw block lets
                // `_syncDocumentChanges` decrypt and deserialize that exact
                // value without a second blockstore read or byte budget.
                const block = await readWithin(
                  (readSignal, progress) =>
                    doc._readBlock(cid, {
                      signal: readSignal,
                      maxBlockBytes: trackedBootstrapLoad
                        ? responseLimit
                        : undefined,
                      consumeBytes: (byteLength) => {
                        progress();
                        if (trackedBootstrapLoad)
                          consumePrefetchedBytes(byteLength);
                      },
                    }),
                  prefetchSignal,
                );
                throwIfLoadAborted(prefetchSignal);
                prefetchedBlocks.set(cidStr, block);
              } catch (error) {
                if (signal?.aborted) throwIfLoadAborted(signal);
                if (
                  (prefetchLimitExceeded || unavailable) &&
                  prefetchController.signal.aborted
                ) {
                  return;
                }
                if (error instanceof DocumentBlockReadLimitError) {
                  prefetchLimitExceeded = true;
                  prefetchController.abort(
                    new DocumentBlockReadLimitError(
                      'Load pre-fetch limits exceeded',
                    ),
                  );
                  return;
                }
                missingCids.push(cidStr);
                unavailable = true;
                prefetchController.abort(
                  new Error('Load pre-fetch found an unavailable block'),
                );
                return;
              }
            }
          };
          let prefetchResults: PromiseSettledResult<void>[];
          try {
            prefetchResults = await Promise.allSettled(
              Array.from({ length: workerCount }, () => worker()),
            );
          } finally {
            signal?.removeEventListener('abort', forwardPrefetchAbort);
          }
          throwIfLoadAborted(signal);
          const prefetchFailure = prefetchResults.find(
            (result): result is PromiseRejectedResult =>
              result.status === 'rejected',
          );
          if (prefetchFailure) throw prefetchFailure.reason;
          return { missingCids, limitExceeded: prefetchLimitExceeded };
        };
        let responseDigest: string | undefined;
        if (session.context === 'load-response-v4') {
          const manifestHash = await awaitLoadWork(doc._loadResponseManifestHash(message), signal);
          const servedFrontier = computeServedFrontier(
            message.changeId, message.changes, message.snapshot?.lastChangeNodeCID,
          );
          responseDigest = bytesToHex(await awaitLoadWork(loadAdvertisementHash(
            doc.documentPath, servedFrontier, session.commitments, manifestHash,
          ), signal));
          const advertisedDigest = bytesToHex(await awaitLoadWork(loadAdvertisementHash(
            doc.documentPath, message.tips, session.commitments, manifestHash,
          ), signal));
          if (!constantTimeHexEquals(responseDigest, advertisedDigest)) {
            throw new _QuorumBindCheckFailedError(advertisedDigest, 'Load frontier attestation contradicts the served state');
          }
        }
        // Quorum frontier binding (#186 / #189 §5.4.2). When the loader
        // ran a quorum probe round, the served full-load payload must
        // structurally describe the same tip set the responder voted
        // for. Done BEFORE `this.sync(...)` so a Byzantine peer that
        // voted hash X but serves a load with a different frontier
        // never gets to mutate the in-memory document.
        //
        // CRITICAL: the bind decision is derived from the ACTUAL served
        // payload, NOT from the responder-supplied `message.tips`.
        // Trusting `message.tips` creates a hole: a Byzantine peer could
        // vote hash X, put the matching
        // tip CIDs in `message.tips`, and then serve a `changes` /
        // `snapshot` payload describing a completely different state.
        // The advertised-vs-claimed check would pass even though the
        // application would receive divergent content. Frontier
        // computation therefore delegates to `computeServedFrontier`, which
        // walks the served `changes` tree (plus the snapshot boundary
        // CID) and returns the set of payload CIDs that no other node
        // in the same payload references as a parent -- i.e. the heads
        // of what was actually served. We then hash that frontier and
        // compare to `winningHashHex`.
        //
        // We additionally REQUIRE `message.tips` on every load response.
        // The load-response contract mandates the responder commit
        // to an explicit frontier attestation; a responder that omits
        // `tips` is recorded as a per-peer bind failure so the loader
        // retries the next agreeing peer. The structural check is the
        // primary defense; the explicit `tips` requirement ensures
        // protocol compliance AND that the defense-in-depth check above
        // (verifying `tips` matches the structurally-derived served
        // frontier inside the response digest) actually runs. Catches the
        // responder-equivocation mode where `tips` and `changes` were
        // assembled inconsistently — e.g. a peer that claims extra
        // heads in `tips` that are not present in the served tree.
        //
        // Throws the module-private `_QuorumBindCheckFailedError` on
        // mismatch so the surrounding `load()` loop can record this
        // peer as a bind-failure and proceed to the NEXT peer in the
        // agreeing cohort. Previously this site threw
        // `LoadQuorumFailedError` directly, which `load()` re-raised --
        // letting a single malicious peer in the agreeing cohort vote
        // for the majority hash, serve a mismatched full load, and
        // unilaterally DoS the entire load by aborting before the
        // honest agreeing peers could be tried. `load()` only escalates to
        // a structured `LoadQuorumFailedError` with reason
        // `bind-check-failed-all-agreeing-peers`
        // when EVERY narrowed peer fails the bind step.
        if (expectedTipsHashHex !== null) {
          // The response digest above binds the STRUCTURALLY derived
          // served frontier, not the responder's own `tips` attestation.
          const servedHex = responseDigest!;
          if (!constantTimeHexEquals(expectedTipsHashHex, servedHex)) {
            console.warn(
              `[${doc.documentPath}] Quorum frontier binding FAILED: ` +
                `expected tipsHash=${expectedTipsHashHex.slice(0, 12)}... but ` +
                `served payload's frontier hashes to ${servedHex.slice(0, 12)}.... ` +
                `An agreeing peer voted for one tip set and served a ` +
                `different one; treating as Byzantine equivocation.`,
            );
            throw new _QuorumBindCheckFailedError(
              servedHex,
              `Quorum frontier binding mismatch (served payload): expected ` +
                `${expectedTipsHashHex.slice(0, 12)}... got ${servedHex.slice(0, 12)}...`,
            );
          }
          // Content-address verification.
          //
          // The structural bind above proves Q peers agree on the
          // FRONTIER CIDs and that those CIDs appear as keys in the
          // served tree. It does NOT prove the inline `change` content
          // for each CID actually hashes back to that CID -- a Byzantine
          // peer could vote for the agreed frontier and then serve a
          // tree whose `children` map uses the agreed CIDs as keys but
          // whose inline `change` values are forged.
          //
          // On a FIRST load (`_writers` empty), per-change signature
          // verification inside the CRDT merge cannot fire -- there are
          // no writer keys to verify against -- so forged inline content
          // would otherwise reach `_crdtProvider.remoteChange`/
          // `_mergeWriters`/`_mergeReaders` unchecked.
          //
          // Defense: strip inline `change` content from every node in
          // the served tree before applying. `sync()` then routes each
          // CID through `missingDocumentHashes -> _getBlock(cid) ->
          // helia.blockstore.get(cid)`, which content-validates the
          // fetched bytes against the CID intrinsically (a Byzantine
          // peer cannot serve bytes that hash to a CID they did not
          // produce, and bitswap will retrieve from an honest peer in
          // the agreeing cohort that does hold the legitimate block).
          //
          // Cost: N bitswap roundtrips instead of one inline load. Paid

          // null` path is untouched.
          //
          // Snapshots: `CRDTSnapshotNode.state` is NOT CID-addressed --
          // the snapshot's `lastChangeNodeCID` only identifies the
          // boundary, not the snapshot bytes. Defense is the writer
          // signature (`_verifySnapshotSignature`). On a first load the
          // writer set exists only in the CID-validated ACL blocks, so the
          // snapshot is verified and applied after those blocks merge; the
          // stripped inline ACL is never trusted. Pruning keeps history only
          // in the snapshot, so a first load that does not apply the agreed
          // snapshot is a bind failure rather than a partial success.
          // Capture every CID that appears in the served tree BEFORE
          // stripping. `_syncDocumentChanges` swallows per-block fetch
          // failures (logs + returns); without a post-sync verification
          // step a transient bitswap/blockstore miss would let this
          // method return `true` with only a partially-applied document
          // and `load()` report success. After `sync()` we re-check that
          // every captured CID is now in `_hashes`; any missing CID is
          // surfaced as a per-peer bind failure so the loader can retry
          // the next peer in the agreeing cohort. A CID known before the
          // sync is not captured, nor is anything beneath it: the merge
          // stops there, and its older ancestors may have been forgotten.
          const provenSnapshotBoundariesBeforeSync =
            doc._latestSnapshot?.lastChangeNodeCID === undefined
              ? new Set<string>()
              : new Set([doc._latestSnapshot.lastChangeNodeCID]);
          const knownBeforeSync = await knownLoadCids();
          if (knownBeforeSync === undefined) return false;
          const preLoadWriterCount = (
            await retryLoadACLConflict(() => doc._writers.users(), signal)
          ).length;
          const requiresServedSnapshot =
            preLoadWriterCount === 0 && message.snapshot !== undefined;
          // Once a writer set exists, the agreed snapshot covers its boundary
          // and everything beneath it, which the merge then skips, so only
          // the changes above it are fetched and installed.
          const servedBoundary =
            preLoadWriterCount > 0
              ? message.snapshot?.lastChangeNodeCID
              : undefined;
          const cidsToInstall = (stopBelow: ReadonlySet<string>) =>
            collectInvitationCidsToInstall(
              message.changeId,
              message.changes,
              stopBelow,
              knownBeforeSync,
            );
          const unknownACLEntries =
            servedBoundary === undefined || message.changes === undefined
              ? []
              : collectBoundedChangeTree(message.changeId, message.changes).filter(
                  ({ nodeId, kind }) =>
                    nodeId !== undefined &&
                    (kind === crdtWriterChangeNode ||
                      kind === crdtReaderChangeNode) &&
                    !knownBeforeSync.has(nodeId),
                );
          const unknownACLCids = [
            ...new Set(unknownACLEntries.map(({ nodeId }) => nodeId!)),
          ];
          const unknownWriterACLCids = [
            ...new Set(
              unknownACLEntries
                .filter(({ kind }) => kind === crdtWriterChangeNode)
                .map(({ nodeId }) => nodeId!),
            ),
          ];
          const aboveBoundaryExpectedCids =
            servedBoundary === undefined
              ? cidsToInstall(provenSnapshotBoundariesBeforeSync)
              : cidsToInstall(
                  new Set([
                    ...provenSnapshotBoundariesBeforeSync,
                    servedBoundary,
                  ]),
                ).filter((cid) => cid !== servedBoundary);
          const expectedCids = [
            ...new Set([...aboveBoundaryExpectedCids, ...unknownACLCids]),
          ];
          const servedSnapshotHeld =
            message.snapshot !== undefined &&
            (await doc._snapshotsHeld()).includes(
              await doc._snapshotId(message.snapshot),
            );
          const reliesOnServedSnapshot =
            servedBoundary !== undefined &&
            !knownBeforeSync.has(servedBoundary) &&
            !servedSnapshotHeld;
          if (
            servedBoundary !== undefined &&
            !servedSnapshotHeld &&
            unknownWriterACLCids.length === 0 &&
            !(await doc._servedSnapshotVerifies(message.snapshot!, signal))
          ) {
            throw new _QuorumBindCheckFailedError(
              '(untrusted-snapshot-signature)',
              'Quorum-bound load snapshot is not signed by a current writer or does not bind its actors',
            );
          }

          stripInlineChanges(message.changes);
          if (requiresServedSnapshot) {
            changeFetchOptions = {
              ...changeFetchOptions,
              applySnapshotAfterChanges: true,
            };
          }

          // A response without a changes tree serves nothing usable when it
          // also lacks a snapshot, and on a first load it has no
          // CID-validated ACL that could authenticate one. Without this guard
          // the path falls through to the validated load-response sync
          // boundary (which returns `true` for a vacuously-empty message)
          // and `load()` reports success with no state applied. Treat it as
          // a per-peer bind failure so the agreeing-cohort load loop tries
          // the next peer (which may serve a real changes tree).
          if (
            message.changes === undefined &&
            (message.snapshot === undefined || preLoadWriterCount === 0)
          ) {
            console.warn(
              `[${doc.documentPath}] Quorum-bound first-load response ` +
                `carries no changes tree that can establish its writer ` +
                `set. Treating as bind failure so the loader tries the next ` +
                `agreeing peer.`,
            );
            throw new _QuorumBindCheckFailedError(
              '(snapshot-only first-load)',
              `Quorum-bound first-load response had no changes tree; no ` +
                `authenticated state can be applied.`,
            );
          }

          // PRE-FETCH gate.
          //
          // A POST-sync `_hashes`-coverage check alone is insufficient because
          // `sync()` mutates the document as each fetched block lands
          // -- so a missing CID would still leave the document
          // partially mutated by the time the post-check threw a bind
          // failure. To keep a failed quorum-bound load from altering
          // local state at all, pull every required block from Helia
          // here (BEFORE `sync()` is allowed to mutate). Helia's
          // blockstore content-validates each fetch against its CID
          // intrinsically; bitswap retrieves from any peer in the swarm
          // that holds the legitimate block. If ANY fetch fails (CID
          // not retrievable from any peer, content/CID mismatch, or
          // timeout inside Helia), throw a per-peer bind failure with
          // ZERO state mutation -- the load loop can cleanly retry the
          // next peer in the agreeing cohort, or escalate to
          // `bind-check-failed-all-agreeing-peers` if every peer
          // exhausts.
          //
          // Run via a bounded worker pool so a single slow peer cannot
          // pessimize the load AND a large load response (many CIDs)
          // cannot trigger a burst of parallel `blockstore.get()` fetches
          // that exhaust libp2p/Helia per-connection stream quotas or
          // pressure memory by buffering N inline payloads at once. The
          // previous implementation used `Promise.allSettled` over the
          // full `expectedCids` list with no concurrency cap, which
          // worked fine for typical loads but scaled linearly with the
          // worst-case adversary-shaped response. `LOAD_PREFETCH_MAX_CONCURRENCY`
          // (8) is a balance: large enough to overlap WAN-latency-bound
          // bitswap fetches, small enough to bound peak resource use on
          // the loader. Block bytes are cached locally on success; the
          // subsequent `sync()` call only does local lookups for those
          // CIDs and applies them.
          const cidsToPrefetch = expectedCids;
          if (cidsToPrefetch.length > 0) {
            const { missingCids, limitExceeded } =
              await prefetchLoadBlocks(cidsToPrefetch);
            if (limitExceeded) {
              throw new _QuorumBindCheckFailedError(
                '(prefetch-limits-exceeded)',
                'Quorum-bound load pre-fetch exceeded block retrieval limits',
              );
            }
            if (missingCids.length > 0) {
              console.warn(
                `[${doc.documentPath}] Quorum-bound load pre-fetch ` +
                  `failed: ${missingCids.length} of ${cidsToPrefetch.length} ` +
                  `expected CIDs were not retrievable from Helia (e.g. ` +
                  `${missingCids
                    .slice(0, 3)
                    .map((c) => c.slice(0, 12) + '...')
                    .join(', ')}). Recording peer as bind-failed BEFORE ` +
                  `any state mutation; the loader will try the next ` +
                  `agreeing peer with a clean document.`,
              );
              throw new _QuorumBindCheckFailedError(
                '(prefetch-missing-blocks)',
                `Quorum-bound load pre-fetch could not retrieve ` +
                  `${missingCids.length} of ${cidsToPrefetch.length} expected ` +
                  `CIDs from Helia; aborting before sync() so document ` +
                  `state is unchanged.`,
              );
            }
          }

          // The agreed digest binds the snapshot's state and boundary but not
          // who signed it. A first load verifies the snapshot only after its
          // writer blocks merge, when the instance can no longer try another
          // peer, so check the same rule here before any state application.
          if (
            requiresServedSnapshot &&
            !(await awaitLoadWork(
              doc._isServedSnapshotSignedByServedWriter(
                session,
                message,
                prefetchedBlocks,
                signal,
              ),
              signal,
            ))
          ) {
            throw new _QuorumBindCheckFailedError(
              '(untrusted-snapshot-signature)',
              'Quorum-bound first-load snapshot is not signed by a writer its ACL establishes',
            );
          }
          if (
            servedBoundary !== undefined &&
            !servedSnapshotHeld &&
            unknownWriterACLCids.length > 0 &&
            !(await awaitLoadWork(
              doc._isServedSnapshotSignedByServedWriter(
                session,
                message,
                prefetchedBlocks,
                signal,
                { seedExistingWriters: true, knownBeforeSync },
              ),
              signal,
            ))
          ) {
            throw new _QuorumBindCheckFailedError(
              '(untrusted-snapshot-signature)',
              'Quorum-bound load snapshot is not signed by a current writer or does not bind its actors',
            );
          }
          if (unknownACLCids.length > 0 && message.changes !== undefined) {
            const prefetchedACLChanges = new Map<string, ChangesType>();
            try {
              const staged =
                message.keychainChanges === undefined
                  ? undefined
                  : doc._keychain.prepareMerge(message.keychainChanges);
              if (staged !== undefined) {
                await awaitLoadWork(staged.hydrateKeys(), signal);
              }
              const getKey = (keyID: Uint8Array): DocumentKey | undefined =>
                staged?.getKey(keyID) ?? doc._keychain.getKey(keyID);
              for (const cid of unknownACLCids) {
                prefetchedACLChanges.set(
                  cid,
                  await doc._decodeBlock(
                    CID.parse(cid),
                    prefetchedBlocks.get(cid)!,
                    signal,
                    getKey,
                  ),
                );
              }
            } catch {
              throwIfLoadAborted(signal);
              throw new _QuorumBindCheckFailedError(
                '(invalid-acl-block)',
                'Quorum-bound load ACL block could not be decoded before state application',
              );
            }
            changeFetchOptions = {
              ...changeFetchOptions,
              prefetchedACLChanges,
            };
          }

          const syncResult = await syncLoadMessage();
          throwIfLoadAborted(signal);
          if (syncResult !== true) {
            console.warn(
              `sync rejected message during load for ${doc.documentPath}`,
            );
            // Return false so the caller tries the next peer.
            return false;
          }
          // Post-sync verification: every
          // CID we expected from the (stripped) served tree must have
          // been delivered via either inline application (for the
          // non-stripped path this branch never reaches) or via the
          // `_getBlock(cid)` Helia fetch path inside
          // `_syncDocumentChanges`. A missing CID means bitswap could
          // not retrieve that block; without surfacing this the load
          // would silently report success with a partial document.
          const missingCids: string[] = [];
          for (const cid of expectedCids) {
            if (!doc._isDelivered(cid)) missingCids.push(cid);
          }
          if (missingCids.length > 0) {
            console.warn(
              `[${doc.documentPath}] Quorum-bound load did not complete: ` +
                `${missingCids.length} of ${expectedCids.length} expected ` +
                `CIDs were not fetched from Helia (e.g. ${missingCids
                  .slice(0, 3)
                  .map((c) => c.slice(0, 12) + '...')
                  .join(', ')}). Recording peer as bind-failed so the ` +
                `loader tries the next agreeing peer.`,
            );
            throw new _QuorumBindCheckFailedError(
              '(missing-blocks)',
              `Quorum-bound load completed sync() but ${missingCids.length} ` +
                `of ${expectedCids.length} expected CIDs were not retrievable; ` +
                `served tree had stripped inline content and bitswap could ` +
                `not retrieve the missing blocks.`,
            );
          }
          if (
            (requiresServedSnapshot || reliesOnServedSnapshot) &&
            !doc._holdsSnapshotFrom(message)
          ) {
            console.warn(
              `[${doc.documentPath}] Quorum-bound load did not apply ` +
                `its agreed snapshot. Recording peer as bind-failed so the ` +
                `loader does not report a partial document.`,
            );
            throw new _QuorumBindCheckFailedError(
              '(snapshot-not-applied)',
              `Quorum-bound load did not apply its agreed snapshot; ` +
                `the served change tail alone can omit pruned history.`,
            );
          }

          if (trackedLoadIsVacuous()) {
            console.warn(
              `Bootstrap load for ${doc.documentPath} applied no state; skipping peer`,
            );
            return false;
          }

          await completeBootstrapStateApplication();
          throwIfLoadAborted(signal);
          return true;
        }

        const snapshotBoundaryBeforeSync =
          doc._latestSnapshot?.lastChangeNodeCID;
        const knownBeforeSync =
          requireCompleteCids ||
          trackedBootstrapLoad ||
          message.snapshot !== undefined
            ? await knownLoadCids()
            : new Set<string>();
        if (knownBeforeSync === undefined) return false;
        if (trackedBootstrapLoad || message.snapshot !== undefined) {
          // Tracked loads cannot recover from a partial application, so fetch
          // every hash-only node before state application, except those the
          // tree also carries inline, which the merge applies from there. A
          // peer whose advertised blocks are unavailable is skipped with
          // state unchanged.
          const servedSnapshotBoundary = message.snapshot?.lastChangeNodeCID;
          const stopBelowNodeIds = new Set<string>();
          if (snapshotBoundaryBeforeSync !== undefined) {
            stopBelowNodeIds.add(snapshotBoundaryBeforeSync);
          }
          if (servedSnapshotBoundary !== undefined) {
            stopBelowNodeIds.add(servedSnapshotBoundary);
          }
          let hashOnlyCids: string[] = [];
          // Snapshot-bearing loads apply ACL nodes in the pre-pass before
          // snapshot verification and boundary skip, so cited ACL nodes
          // beneath the snapshot boundary must also be fetched and inlined.
          let citedACL: string[] = [];
          try {
            if (trackedBootstrapLoad) {
              hashOnlyCids =
                message.changes === undefined
                  ? message.changeId === undefined
                    ? []
                    : [message.changeId]
                  : citedWithoutChanges(
                      message.changeId,
                      message.changes,
                      stopBelowNodeIds,
                    );
            }
            if (message.snapshot !== undefined && message.changes !== undefined)
              citedACL = doc
                ._citedACLNodes(message.changeId, message.changes)
                .filter((cid) => !knownBeforeSync.has(cid));
          } catch {
            console.warn(
              `Load response for ${doc.documentPath}: malformed change tree, skipping peer`,
            );
            return false;
          }
          hashOnlyCids = hashOnlyCids.filter(
            (cid) => cid !== servedSnapshotBoundary,
          );
          // The merge stops at known CIDs, so nothing at or beneath one is needed.
          const needed = trackedBootstrapLoad
            ? new Set(
                collectInvitationCidsToInstall(
                  message.changeId,
                  message.changes,
                  stopBelowNodeIds,
                  knownBeforeSync,
                ),
              )
            : new Set<string>();
          const cidsToPrefetch = [
            ...new Set([
              ...hashOnlyCids.filter((cid) => needed.has(cid)),
              ...citedACL,
            ]),
          ];
          if (cidsToPrefetch.length > 0) {
            const { missingCids, limitExceeded } =
              await prefetchLoadBlocks(cidsToPrefetch);
            if (limitExceeded || missingCids.length > 0) {
              console.warn(
                `Load response for ${doc.documentPath}: ` +
                  `${limitExceeded ? 'block retrieval limits exceeded' : `${missingCids.length} of ${cidsToPrefetch.length} blocks unavailable`}` +
                  ` before state application, skipping peer`,
              );
              return false;
            }
          }
          if (citedACL.length > 0) {
            const changes = new Map<string, ChangesType>();
            try {
              const staged =
                message.keychainChanges === undefined
                  ? undefined
                  : doc._keychain.prepareMerge(message.keychainChanges);
              if (staged !== undefined) {
                await awaitLoadWork(staged.hydrateKeys(), signal);
              }
              const getKey = (keyID: Uint8Array): DocumentKey | undefined =>
                staged?.getKey(keyID) ?? doc._keychain.getKey(keyID);
              for (const cid of citedACL)
                changes.set(
                  cid,
                  await doc._decodeBlock(
                    CID.parse(cid),
                    prefetchedBlocks.get(cid)!,
                    signal,
                    getKey,
                  ),
                );
            } catch {
              throwIfLoadAborted(signal);
              console.warn(
                `Load response for ${doc.documentPath}: a cited ACL block could not be decoded before state application, skipping peer`,
              );
              return false;
            }
            inlineCitedChanges(message.changeId, message.changes!, changes);
          }
        }
        const syncResult = requireCompleteCids || trackedBootstrapLoad
          ? await syncInvitationMessageCompletely(
              message,
              { has: (cid) => doc._isDelivered(cid) },
              syncLoadMessage,
              loadWriterAdmission === 'pinned' ? 'catch-up' : 'bootstrap',
              {
                provenSnapshotBoundariesBeforeSync:
                  snapshotBoundaryBeforeSync === undefined
                    ? undefined
                    : new Set([snapshotBoundaryBeforeSync]),
                knownBeforeSync,
                isSnapshotApplied: () =>
                  doc._holdsSnapshotFrom(message),
              },
            )
          : await syncLoadMessage();
        throwIfLoadAborted(signal);
        if (syncResult !== true) {
          console.warn(
            `sync rejected message during load for ${doc.documentPath}`,
          );
          // Return false so the caller tries the next peer.
          return false;
        }
        if (trackedLoadIsVacuous()) {
          console.warn(
            `Bootstrap load for ${doc.documentPath} applied no state; skipping peer`,
          );
          return false;
        }
        await completeBootstrapStateApplication();
        throwIfLoadAborted(signal);
        return true;
      },
    );
  }

export async function documentLoadClientProbeSecurityAdvertise<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  session: InitialLoadSession<PublicKey>,
  peer: import('@multiformats/multiaddr').Multiaddr,
  serializedRequest: Uint8Array,
  signal?: AbortSignal,
): Promise<SignerAttributedLoadQuorumVote | null> {
    let rawStream: import('@libp2p/interface').Stream;
    let stream: Stream;
    try {
      doc._beekemForkGuard?.assertAcceptsWork();
      rawStream = await doc.libp2p.dialProtocol(peer, [securityAdvertiseV1], {
        runOnLimitedConnection: true,
        signal,
      });
      stream = rawStream;
    } catch {
      return null;
    }
    let streamAborted = false;
    const abortStream = (message: string): void => {
      if (streamAborted) return;
      streamAborted = true;
      try {
        rawStream.abort(new Error(message));
      } catch {
        void Promise.resolve()
          .then(() => rawStream.close())
          .catch(() => undefined);
        void Promise.resolve()
          .then(() => rawStream.closeRead())
          .catch(() => undefined);
      }
    };
    const onAbort = () => abortStream('security-advertise probe aborted');
    if (signal) {
      if (signal.aborted) {
        abortStream('security-advertise probe aborted');
        return null;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    try {
      doc._beekemForkGuard?.assertAcceptsWork();
      await writeStream(stream, [serializedRequest]);
      const assembled = await readUint8Iterable(
        stream,
        MAX_SECURITY_ADVERTISE_RESPONSE_SIZE,
      );
      doc._beekemForkGuard?.assertAcceptsWork();
      if (assembled.length === 0) {
        return null;
      }
      const keyIDLength = doc._keychainProvider.keyIDLength;
      const nonceLength = doc._authProvider.nonceBytes;
      if (
        !Number.isSafeInteger(keyIDLength) ||
        keyIDLength <= 0 ||
        !Number.isSafeInteger(nonceLength) ||
        nonceLength <= 0 ||
        !Number.isSafeInteger(keyIDLength + nonceLength + 1) ||
        keyIDLength + nonceLength + 1 > MAX_SECURITY_ADVERTISE_RESPONSE_SIZE
      ) {
        return null;
      }
      const headerLength = keyIDLength + nonceLength;
      if (assembled.length <= headerLength) {
        return null;
      }
      const blockKeyID = assembled.slice(0, keyIDLength);
      const key = doc._keychain.getKey(blockKeyID);
      if (!key) {
        return null;
      }
      const blockNonce = assembled.slice(keyIDLength, headerLength);
      const blockData = assembled.slice(headerLength);
      const decrypted = await doc._authProvider.decrypt(
        blockData,
        key,
        blockNonce,
        doc._payloadAAD(blockKeyID, 'response'),
      );
      if (!decrypted) {
        return null;
      }
      let stablePlaintext: Uint8Array;
      try {
        stablePlaintext = copyUnsharedUint8Array(
          decrypted,
          1,
          MAX_SECURITY_ADVERTISE_RESPONSE_SIZE,
          'Security advertisement plaintext',
        );
      } catch {
        return null;
      }
      let message: CRDTSyncMessage<ChangesType>;
      try {
        message = snapshotSyncMessageForContext<ChangesType>(
          doc._syncMessageSerializer.deserializeSyncMessage(stablePlaintext),
          'security-advertisement-v1',
        );
      } catch {
        return null;
      }
      if (message.documentId !== doc.documentPath) {
        return null;
      }
      let stableTipsHash: Uint8Array;
      try {
        stableTipsHash = copyUnsharedUint8Array(
          message.tipsHash,
          TIPS_HASH_LENGTH,
          TIPS_HASH_LENGTH,
          'Security advertisement digest',
        );
      } catch {
        return null;
      }
      if (session.context !== 'load-response-v4' ||
          !initialLoadChallengeEquals(session.challenge, message.loadChallenge) ||
          !loadSecurityCommitmentsEqual(session.commitments, message.loadSecurityState!)) return null;
      doc._assertLoadWriterVersion(session.writerVersion);
      if (!message.signature) return null;
      const unsigned = doc._serializeUnsignedForVerification(
        message,
        'security-advertisement-v1',
        MAX_SECURITY_ADVERTISE_RESPONSE_SIZE,
      );
      if (unsigned === undefined) return null;
      const signer = await identifyInitialLoadSigner({
        payload: unsigned.raw,
        signature: doc._deserializeSignature(message.signature),
        signerAuthority: message.signerAuthority,
        trustedSigners: session.trustedSigners,
        budget: session.authenticationBudget,
        signal,
        verify: (payload, key, sig) => doc._authProvider.verify(payload, key, sig),
      });
      doc._assertLoadWriterVersion(session.writerVersion);
      doc._beekemForkGuard?.assertAcceptsWork();
      if (!signer || !unsigned.unchanged()) return null;
      return {
        hash: stableTipsHash,
        signerAuthority: session.authorities[signer.keyIndex].authorityId,
      };
    } catch {
      return null;
    } finally {
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      abortStream('security-advertise probe completed');
    }
  }

export async function documentLoadClientRaceSecurityAdvertiseProbe<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  session: InitialLoadSession<PublicKey>,
  peer: import('@multiformats/multiaddr').Multiaddr,
  serializedRequest: Uint8Array,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<SignerAttributedLoadQuorumVote | null> {
    if (signal?.aborted) return null;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
      (timer as { unref?: () => void }).unref?.();
      if (signal) {
        onAbort = () => {
          controller.abort(signal.reason);
          resolve(null);
        };
        signal.addEventListener('abort', onAbort, { once: true });
      }
    });
    try {
      return await Promise.race([
        doc._probeSecurityAdvertise(session, peer, serializedRequest, controller.signal),
        timeout,
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
      // Whether the probe won or the timeout won, abort the controller so
      // any in-flight probe (loser of the race, still pending on the event
      // loop) tears down its stream. Aborting AFTER the probe has already
      // resolved is a no-op: the probe's finally block will have already
      // detached the listener and closed the stream itself.
      controller.abort();
    }
  }

export function documentLoadClientPeerIdOf<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  peer: import('@multiformats/multiaddr').Multiaddr,
): string {
    const str = peer.toString();
    const matches = [...str.matchAll(/\/p2p\/([^/]+)/g)];
    return matches.length > 0 ? matches[matches.length - 1][1] : str;
  }

export async function documentLoadClientLoadInvitationCatchUp<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  founderAddress: string,
  issuerPublicKey: PublicKey,
  role: 'reader' | 'editor',
  bootstrapContinuation?: InvitationBootstrapContinuation,
): Promise<boolean> {
    if (
      !doc._isActiveInvitationBootstrapContinuation(bootstrapContinuation) ||
      doc._bootstrapLoadApplicationState !== 'pending'
    ) {
      doc._assertNoIncompleteBootstrapLoad();
      throw new Error(
        `Invitation catch-up for ${doc.documentPath} requires an active bootstrap transaction`,
      );
    }
    const deadline = Date.now() + INVITATION_STREAM_TIMEOUT_MS;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) throw new Error('Invitation catch-up deadline exceeded');
        const responders = new WeakMap<object, string>();
        return await withIssuerPinnedInvitationStream(
          founderAddress,
          async (address, signal, forceNewConnection) => {
            const options = {
              runOnLimitedConnection: true,
              force: forceNewConnection,
              signal,
            };
            const connection = await doc.libp2p.dial(multiaddr(address) as any, options);
            const stream = await connection.newStream([invitationCatchUpV1], options);
            responders.set(stream, connection.remotePeer.toString());
            return stream;
          },
          async (rawStream, signal) => {
            // Capture and sign inside each stream deadline so a provider that
            // never settles cannot hold the invitation transaction's
            // `_mutationQueue` slot.
            const session = doc._addressLoadSession(
              await awaitLoadWork(doc._captureLoadSession(issuerPublicKey), signal),
              responders.get(rawStream) as string,
            );
            const serializedRequest = await awaitLoadWork(
              doc._serializeInitialLoadRequest(session),
              signal,
            );
            throwIfLoadAborted(signal);
            return doc._sendLoadRequestAndSync(
              session,
              rawStream,
              serializedRequest,
              null,
              MAX_INVITATION_MESSAGE_BYTES,
              true,
              remainingMs,
              () =>
                doc._assertAcceptedInvitationMembership(
                  issuerPublicKey,
                  role,
                  signal,
                ),
              signal,
              bootstrapContinuation,
            );
          },
          remainingMs,
        );
      } catch (error) {
        if (!(error instanceof _LoadWriterVersionConflictError) || attempt === 2) {
          throw error;
        }
      }
    }
    throw new Error('Invitation catch-up exhausted its retry limit');
  }

export async function documentLoadClientLoad<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  preferredPeer?: PeerId | string,
  signal?: AbortSignal,
): Promise<boolean> {
    return doc._loadAuthenticated(preferredPeer, signal);
  }

export async function documentLoadClientLoadAuthenticated<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  preferredPeer?: PeerId | string,
  signal?: AbortSignal,
  soleWriter?: SoleWriterAdvertisement,
  catchUp = false,
): Promise<boolean> {
    if (doc._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    if (doc._beekemForkGuard) await doc._beekemForkGuard.acquire();
    doc._assertNoIncompleteBootstrapLoad();

    if (soleWriter && !doc._canLoadFromSoleWriter(soleWriter)) return false;
    const shuffledPeers = await doc._shuffledPeers(soleWriter?.peer, signal);
    if (shuffledPeers.length === 0) {
      doc._assertNoIncompleteBootstrapLoad();
      return false;
    }

    doc._beekemForkGuard?.assertAcceptsWork();
    const session = await doc._captureLoadSession();
    throwIfLoadAborted(signal);
    let trustedAuthorities = session.authorities.map(
      ({ authorityId }) => authorityId,
    );
    if (soleWriter) {
      const local = await requireSerializePublicKey(
        doc._authProvider,
        'Initial load',
      )(doc._userPublicKey);
      throwIfLoadAborted(signal);
      // A witness of this replica's own key, from another of its devices,
      // trusts only that key, so other writers cannot vote against it.
      if (
        session.bootstrap ||
        !session.authorities.some(
          ({ authorityId }) => authorityId === soleWriter.member,
        ) ||
        (soleWriter.ownKey === true
          ? soleWriter.member !== local
          : session.authorities.some(
              ({ authorityId }) =>
                authorityId !== soleWriter.member && authorityId !== local,
            )) ||
        !doc._canLoadFromSoleWriter(soleWriter)
      )
        return false;
      trustedAuthorities = [soleWriter.member];
    } else if (catchUp && !session.bootstrap) {
      // No quorum this replica could reach excludes its only other writer,
      // since its own devices are the remaining voters.
      const local = await requireSerializePublicKey(
        doc._authProvider,
        'Initial load',
      )(doc._userPublicKey);
      throwIfLoadAborted(signal);
      const others = trustedAuthorities.filter((id) => id !== local);
      if (others.length === 1 && others.length < trustedAuthorities.length)
        trustedAuthorities = others;
    }

    const orderedPeers = [...shuffledPeers];

    if (preferredPeer) {
      const preferredId = preferredPeer.toString();
      const preferredIdx = orderedPeers.findIndex(p => {
        const matches = [...p.toString().matchAll(/\/p2p\/([^/]+)/g)];
        const peerId = matches.length > 0 ? matches[matches.length - 1][1] : null;
        return peerId != null && peerId === preferredId;
      });
      if (preferredIdx > 0) {
        const [preferred] = orderedPeers.splice(preferredIdx, 1);
        orderedPeers.unshift(preferred);
      }
    }

    // Each responder receives its own signed request and challenge, so a peer
    // cannot relay another responder's request or answer as its own vote.
    const addressedRequests = new Map<string, Promise<{
      session: InitialLoadSession<PublicKey>;
      serializedRequest: Uint8Array;
    }>>();
    const addressedRequest = (peer: import('@multiformats/multiaddr').Multiaddr) => {
      const responder = loadCandidateResponders.get(peer) ?? doc._peerIdOf(peer);
      let request = addressedRequests.get(responder);
      if (request === undefined) {
        request = (async () => {
          const addressed = doc._addressLoadSession(session, responder);
          return {
            session: addressed,
            serializedRequest: await doc._serializeInitialLoadRequest(addressed),
          };
        })();
        addressedRequests.set(responder, request);
      }
      return request;
    };

    const quorumPeers = dedupePeersByPeerId(
      orderedPeers,
      (p) => doc._peerIdOf(p),
    );

    const timeoutMs = doc.swarm.config?.loadQuorumTimeoutMs ?? 5000;
    let writerVersionConflict: _LoadWriterVersionConflictError | undefined;
    let quorumResult: Awaited<ReturnType<typeof runLoadQuorum<import('@multiformats/multiaddr').Multiaddr>>>;
    try {
      quorumResult = await runLoadQuorum({
        peers: quorumPeers,
        peerIdOf: (p) => doc._peerIdOf(p),
        probeFn: async (peer) => {
          throwIfLoadAborted(signal);
          let request: {
            session: InitialLoadSession<PublicKey>;
            serializedRequest: Uint8Array;
          };
          try {
            request = await addressedRequest(peer);
          } catch (error) {
            if (error instanceof _LoadWriterVersionConflictError) {
              writerVersionConflict ??= error;
            }
            throw error;
          }
          return doc._raceSecurityAdvertiseProbe(
            request.session, peer, request.serializedRequest, timeoutMs, signal,
          );
        },
        documentPath: doc.documentPath,
        trustedAuthorities,
        config: {
          enabled: doc.swarm.config?.loadQuorumEnabled ?? true,
          k: doc.swarm.config?.loadQuorumK ?? DEFAULT_LOAD_QUORUM_K,
          q: doc.swarm.config?.loadQuorumQ,
          timeoutMs,
          allowSinglePeer:
            doc.swarm.config?.loadQuorumAllowSinglePeer ?? false,
        },
      });
    } catch (error) {
      throwIfLoadAborted(signal);
      if (writerVersionConflict !== undefined) {
        throw writerVersionConflict;
      }
      throw error;
    }
    throwIfLoadAborted(signal);
    if (writerVersionConflict !== undefined) {
      throw writerVersionConflict;
    }

    let winningHashHex: string | null = null;
    const boundHashHexes = new Map<
      import('@multiformats/multiaddr').Multiaddr,
      string
    >();
    if ('skipped' in quorumResult) {

      const quorumWasEnabled = doc.swarm.config?.loadQuorumEnabled ?? true;
      if (quorumWasEnabled && quorumPeers.length === 0) {
        doc._assertNoIncompleteBootstrapLoad();
        return false;
      }

    } else {
      winningHashHex = quorumResult.winningHashHex;
      orderedPeers.length = 0;
      orderedPeers.push(...quorumResult.narrowedPeers);
      quorumResult.narrowedPeers.forEach((peer, index) =>
        boundHashHexes.set(peer, quorumResult.boundHashHexes[index]),
      );
    }

    const narrowedCohortSize = orderedPeers.length;

    const agreeingPeerBindFailures = new Map<string, string>();
    let writerConflict: _LoadWriterVersionConflictError | undefined;
    const peerTransferBudgetMs = loadPeerTransferBudgetMs(
      documentLoadResponseTimeoutMs(doc.swarm.config?.loadQuorumTimeoutMs),
      MAX_DOCUMENT_LOAD_RESPONSE_SIZE,
    );
    for (const peer of orderedPeers) {
      throwIfLoadAborted(signal);
      // One budget covers the peer's snapshot-load and doc-load, so a peer
      // that trickles both cannot hold the load for twice its share.
      const transferCapAt = Date.now() + peerTransferBudgetMs;
      let peerBindFailed = false;
      if (doc._compactionConfig.enabled) {
        try {
          doc._beekemForkGuard?.assertAcceptsWork();
          console.log('Trying snapshot-load from peer:', peer.toString());
          const request = await addressedRequest(peer);
          const snapshotStream = await doc.libp2p.dialProtocol(peer, [
            snapshotLoadV4,
          ], { runOnLimitedConnection: true, signal });
          const loaded = await doc._sendLoadRequestAndSync(
            request.session,
            snapshotStream,
            request.serializedRequest,
            boundHashHexes.get(peer) ?? winningHashHex,
            undefined,
            false,
            undefined,
            undefined,
            signal,
            undefined,
            transferCapAt,
          );
          if (loaded) {
            doc._assertNoIncompleteBootstrapLoad();
            return true;
          }
        } catch (err) {
          doc._assertNoIncompleteBootstrapLoad();
          throwIfLoadAborted(signal);
          if (err instanceof _QuorumBindCheckFailedError) {
            console.warn(
              `[${doc.documentPath}] Agreeing peer ${peer.toString()} failed ` +
                `quorum frontier bind on snapshot-load (offending hash ${err.advertisedHex}); ` +
                `marking peer as Byzantine for this load and trying next peer in agreeing cohort.`,
            );
            agreeingPeerBindFailures.set(doc._peerIdOf(peer), err.advertisedHex);
            peerBindFailed = true;
          } else if (err instanceof _LoadWriterVersionConflictError) {
            writerConflict = err;
          }
        }
      }

      if (peerBindFailed || Date.now() >= transferCapAt) {
        continue;
      }

      try {
        doc._beekemForkGuard?.assertAcceptsWork();
        console.log('Trying doc-load from peer:', peer.toString());
        const request = await addressedRequest(peer);
        const docStream = await doc.libp2p.dialProtocol(peer, [
          documentLoadV4,
        ], { runOnLimitedConnection: true, signal });
        const loaded = await doc._sendLoadRequestAndSync(
          request.session,
          docStream,
          request.serializedRequest,
          boundHashHexes.get(peer) ?? winningHashHex,
          undefined,
          false,
          undefined,
          undefined,
          signal,
          undefined,
          transferCapAt,
        );
        if (loaded) {
          doc._assertNoIncompleteBootstrapLoad();
          return true;
        }
      } catch (err) {
        doc._assertNoIncompleteBootstrapLoad();
        throwIfLoadAborted(signal);
        if (err instanceof _QuorumBindCheckFailedError) {
          console.warn(
            `[${doc.documentPath}] Agreeing peer ${peer.toString()} failed ` +
              `quorum frontier bind on doc-load (offending hash ${err.advertisedHex}); ` +
              `marking peer as Byzantine for this load and trying next peer in agreeing cohort.`,
          );
          agreeingPeerBindFailures.set(doc._peerIdOf(peer), err.advertisedHex);
          continue;
        }
        if (err instanceof _LoadWriterVersionConflictError) {
          writerConflict = err;
        }
        console.warn(
          `Failed to load document via ${documentLoadV4}:`,
          peer.toString(),
        );
      }
    }

    throwIfLoadAborted(signal);

    // A response discarded because writer authorization changed mid-apply
    // is not a peer miss; report the conflict so the caller can retry.
    if (writerConflict !== undefined) {
      throw writerConflict;
    }

    if (winningHashHex !== null) {
      if (
        narrowedCohortSize > 0 &&
        agreeingPeerBindFailures.size === narrowedCohortSize
      ) {
        throw new LoadQuorumFailedError({
          documentPath: doc.documentPath,
          reason: 'bind-check-failed-all-agreeing-peers',
          respondingCount: 0,
          requiredQ: 0,
          agreement: new Map([[winningHashHex, 0]]),
          agreeingPeerBindFailures,
        });
      }
      throw new LoadQuorumFailedError({
        documentPath: doc.documentPath,
        reason: 'agreeing-peers-unreachable',
        respondingCount: 0,
        requiredQ: 0,
        agreement: new Map([[winningHashHex, 0]]),
        agreeingPeerBindFailures,
      });
    }

    doc._assertNoIncompleteBootstrapLoad();
    console.log(`No connected peer served ${doc.documentPath}`);
    return false;
  }
