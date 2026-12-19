import type { CoordinatedDocumentOptions } from './coordinated-document.js';
/**
 * A Swarm is for opening documents
 * and it allows you to store your configuration in a single line when you use it as a library
 *
 * Conceptually a "swarm" is a connected group of nodes
 * Not all peerborne nodes will be connected to each other
 *
 * basic config
 *   what the swarm name is
 *   at least one address to join
 */

import { AuthProvider } from './auth-provider.js';
import { CRDTProvider } from './crdt-provider.js';
import {
  PeerborneConfig,
  defaultConfig,
  defaultBootstrapConfig,
} from './peerborne-config.js';
import { documentTopic } from './document-topic.js';
import { PeerborneDocument } from './peerborne-document.js';
import { NetworkStats } from './network-stats.js';
import {
  captureConnectOptions,
  connectWithRetry,
  type ConnectOptions,
} from './connection.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { ChangesSerializer } from './changes-serializer.js';
import { ACLProvider } from './acl-provider.js';
import { KeychainProvider } from './keychain-provider.js';
import { LoadMessageSerializer } from './load-request-serializer.js';
import { validateLoadQuorumConfig } from './load-quorum.js';
import { resolveAntiEntropyConfig } from './anti-entropy.js';
import { closeHeliaStores } from './store-lifecycle.js';
import type { OpenableStore } from './store-lifecycle.js';
import { createAndStartHeliaNode } from './helia-node.js';
import type { PeerborneHeliaNode } from './helia-node.js';
import type { HeliaWithLibp2p } from '@helia/libp2p';
import { Libp2p } from 'libp2p';
import { PeerId } from '@libp2p/interface';
import type { ServiceMap } from '@libp2p/interface';
import type { GossipSub } from '@libp2p/gossipsub';
import { peerIdFromString } from '@libp2p/peer-id';
import { multiaddr } from '@multiformats/multiaddr';
import type {
  InvitationAcceptanceV1,
  InvitationJoinRequestV1,
  InvitationOfferV1,
} from './invitation-wire.js';
import {
  DEFAULT_INVITATION_TTL_MS,
  InvitationSessionManager,
  type CreateInvitationOptions,
} from './invitation-session-manager.js';
import { registerSharedProtocolHandlers } from './shared-protocol-router.js';

export { MAX_DOCUMENT_PATH_LENGTH } from './shared-protocol-request.js';
export {
  DEFAULT_INVITATION_TTL_MS,
  type CreateInvitationOptions,
} from './invitation-session-manager.js';

function captureConfig(config: PeerborneConfig): Readonly<PeerborneConfig> {
  const { compaction, antiEntropy } = config;
  return Object.freeze({
    ...config,
    ...(compaction && { compaction: Object.freeze({ ...compaction }) }),
    ...(antiEntropy && { antiEntropy: Object.freeze({ ...antiEntropy }) }),
  });
}

/**
 * Handler type for peer-connect and peer-disconnect events.
 *
 * Subscribe functions that match this type signature to track peer-connection/peer-disconnection events.
 */
export type PeerbornePeersHandler = (
  peerId: string,
  connection: CustomEvent<PeerId>,
) => void;

/**
 * The peerborne object is the main entry point for the peerborne library.
 *
 * @example
 * import {
 *   Peerborne,
 *   SubtleCrypto,
 *   defaultBootstrapConfig,
 *   defaultConfig,
 * } from '@peerborne/core';
 * import {
 *   AutomergeACLProvider,
 *   AutomergeJSONSerializer,
 *   AutomergeKeychainProvider,
 *   AutomergeProvider,
 * } from '@peerborne/automerge';
 *
 * // Create the necessary providers and pass them to the peerborne constructor.
 * // The private key is not extractable; the public key always is.
 * const userKeyPair = await crypto.subtle.generateKey(
 *   { name: 'ECDSA', namedCurve: 'P-384' },
 *   false,
 *   ['sign', 'verify'],
 * ) as CryptoKeyPair;
 * const crdt = new AutomergeProvider();
 * const serializer = new AutomergeJSONSerializer();
 * const peerborne = new Peerborne(
 *   userKeyPair.privateKey,
 *   userKeyPair.publicKey,
 *   crdt,
 *   serializer,
 *   serializer,
 *   serializer,
 *   new SubtleCrypto(),
 *   new AutomergeACLProvider(),
 *   new AutomergeKeychainProvider(),
 * );
 *
 * // Set the config for your peerborne object and startup a Helia node.
 * await peerborne.initialize(defaultConfig(defaultBootstrapConfig([])));
 *
 * // Optionally connect to a known peer.
 * // await peerborne.connect(['/dns4/relay.example.com/tcp/443/wss/p2p/12D3...']);
 *
 * // Open a document.
 * const doc = peerborne.doc('/my-doc-path');
 * await doc.open();
 *
 * // Close open documents and stop the node.
 * await peerborne.stop();
 * @typeParam DocType The CRDT document type
 * @typeParam ChangesType A block of CRDT change(s)
 * @typeParam ChangeFnType A function for applying changes to a document
 */
export class Peerborne<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  private readonly _invitations: InvitationSessionManager<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;

  constructor(
    private readonly _userKey: PrivateKey,
    private readonly _userPublicKey: PublicKey,
    private readonly _crdtProvider: CRDTProvider<
      DocType,
      ChangesType,
      ChangeFnType
    >,
    private readonly _changesSerializer: ChangesSerializer<ChangesType>,
    private readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>,
    private readonly _loadMessageSerializer: LoadMessageSerializer,
    private readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
    private readonly _aclProvider: ACLProvider<ChangesType, PublicKey>,
    private readonly _keychainProvider: KeychainProvider<
      ChangesType,
      DocumentKey
    >,
  ) {
    this._invitations = new InvitationSessionManager({
      getUserKey: () => this._userKey,
      getUserPublicKey: () => this._userPublicKey,
      getAuthProvider: () => this._authProvider,
      getDocumentRegistry: () => this._documentRegistry,
      getConfig: () => this.config,
      isInitializationInFlight: () => this._initializationInFlight,
      hasBeeKEMForkStore: () => Boolean(this.beekemForkStore),
      getLibp2p: () => this.libp2p,
      createDocument: (documentId) => this.doc(documentId),
      getSignatureProvider: () => this._invitationSignatureProvider(),
      acceptInvitationOffer: (offer, kemKeyPair, document) =>
        this._acceptInvitationOffer(offer, kemKeyPair, document),
    });
  }

  private _invitationSignatureProvider() {
    return this._invitations.defaultSignatureProvider();
  }

  private _acceptInvitationOffer(
    offer: InvitationOfferV1,
    kemKeyPair: CryptoKeyPair,
    document: PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ) {
    return this._invitations.acceptInvitationOffer(offer, kemKeyPair, document);
  }

  // configs for the swarm, thus passing its config to all documents opened in a swarm
  protected _config: Readonly<PeerborneConfig> | null = null;
  private _loadTrustPolicy: Pick<
    PeerborneConfig,
    | 'resolveTrustedDocumentWriters'
    | 'resolveLoadSecurityCommitments'
    | 'validateDocumentPath'
    | 'beekemForkStore'
  > = {};

  get resolveTrustedDocumentWriters() {
    return this._loadTrustPolicy.resolveTrustedDocumentWriters;
  }
  get resolveLoadSecurityCommitments() {
    return this._loadTrustPolicy.resolveLoadSecurityCommitments;
  }
  get validateDocumentPath() {
    return this._loadTrustPolicy.validateDocumentPath;
  }
  /** @internal */
  get beekemForkStore() {
    return this._loadTrustPolicy.beekemForkStore;
  }

  private _heliaNode: PeerborneHeliaNode | undefined;
  private _peerId: PeerId | undefined;
  private _peerIds: string[] = [];
  private _peerConnectHandlers: Map<string, PeerbornePeersHandler> = new Map<
    string,
    PeerbornePeersHandler
  >();
  private _peerDisconnectHandlers: Map<string, PeerbornePeersHandler> = new Map<
    string,
    PeerbornePeersHandler
  >();
  private _networkStats?: NetworkStats;

  private _sharedHandlersRegistration: Promise<void> | undefined;
  private _openedStores: OpenableStore[] = [];
  private _initializationInFlight = false;
  private _stopping: Promise<void> | undefined;

  // Registry of open documents keyed by document path. Shared protocol
  // handlers use this to route incoming stream requests to the correct
  // PeerborneDocument instance.
  private _documentRegistry = new Map<
    string,
    PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >
  >();

  private readonly _foundedDocumentPaths = new Set<string>();

  private get _invitationRegistry() {
    return this._invitations.invitationRegistry;
  }

  private get _recipientInvitationReplayGuard() {
    return this._invitations.recipientInvitationReplayGuard;
  }

  private get _producedInvitationAcceptances() {
    return this._invitations.producedInvitationAcceptances;
  }

  private get _outboundInvitationRequests() {
    return this._invitations.outboundInvitationRequests;
  }

  private get _pendingInvitationDocuments() {
    return this._invitations.pendingInvitationDocuments;
  }

  private set _pendingInvitationDocuments(
    value: Map<
      string,
      PeerborneDocument<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >
    >,
  ) {
    this._invitations.pendingInvitationDocuments = value;
  }

  /**
   * Network statistics tracker. Only available when `enableNetworkStats`
   * is set to `true` in the config passed to `initialize()`.
   */
  public get networkStats(): NetworkStats | undefined {
    return this._networkStats;
  }

  /**
   * Gets the current libp2p node instance.
   *
   * Only works after `.initialize()` has been called.
   */
  public get libp2p(): Libp2p {
    return this.heliaNode.libp2p;
  }

  /**
   * Gets the current Helia node instance.
   *
   * Only works after `.initialize()` has been called.
   */
  public get heliaNode(): HeliaWithLibp2p<
    ServiceMap & { pubsub: GossipSub }
  > {
    if (this._heliaNode) {
      return this._heliaNode;
    }

    throw new Error('Helia node not initialized yet!');
  }

  /**
   * Gets the current peer ID.
   *
   * Only works after `.initialize()` has been called.
   */
  public get peerId(): PeerId {
    if (this._peerId) {
      return this._peerId;
    }

    throw new Error('Helia node not initialized yet!');
  }

  /**
   * Gets the current list of peer IDs that this peerborne node is connected to.
   */
  public get peerIds(): string[] {
    return [...this._peerIds];
  }

  /**
   * Gets the configuration captured by the last `initialize()`. It is a
   * frozen copy: changing the object passed to `initialize()` afterwards has
   * no effect, and assigning to this one throws in strict mode. `helia` is
   * the caller's object, used only to start the node.
   */
  public get config(): Readonly<PeerborneConfig> | null {
    return this._config;
  }

  /**
   * Sets up the peerborne node and starts its underlying Helia/libp2p node.
   *
   * @param config General settings for peerborne.
   */
  public async initialize(config?: PeerborneConfig) {
    if (this._initializationInFlight) {
      throw new Error(
        'Cannot initialize while initialization is already active',
      );
    }
    if (this._stopping) {
      throw new Error('Cannot initialize while stop() is active');
    }
    if (
      this._documentRegistry.size > 0 ||
      this._invitations.pendingInvitationDocuments.size > 0
    ) {
      throw new Error(
        'Cannot reinitialize while documents are open or invitation ' +
          'acceptance is active. Close all documents and wait for invitation ' +
          'acceptance to finish before calling initialize() again.',
      );
    }

    this._initializationInFlight = true;
    try {
      await this._initializeUnlocked(config);
    } finally {
      this._initializationInFlight = false;
    }
  }

  /**
   * Closes every open document, then stops the Helia/libp2p node and closes
   * the stores it opened. Outstanding invitation offers stop working.
   *
   * Calling it before `initialize()`, or again after it resolves, does
   * nothing; concurrent calls share one shutdown. It rejects while
   * `initialize()` or an invitation acceptance is active. If a document fails
   * to close, the node still stops and the returned promise rejects with an
   * `AggregateError` of the close failures. `initialize()` can start a new
   * node afterwards.
   */
  public async stop(): Promise<void> {
    if (this._initializationInFlight) {
      throw new Error('Cannot stop while initialization is active');
    }
    if (this._invitations.pendingInvitationDocuments.size > 0) {
      throw new Error('Cannot stop while invitation acceptance is active');
    }
    this._stopping ??= this._stopUnlocked().finally(() => {
      this._stopping = undefined;
    });
    return this._stopping;
  }

  private async _stopUnlocked(): Promise<void> {
    const closes = await Promise.allSettled(
      [...this._documentRegistry.values()].map((document) => document.close()),
    );
    await this._stopNode();
    this._documentRegistry.clear();
    const failures = closes.flatMap((result) =>
      result.status === 'rejected' ? [result.reason] : [],
    );
    if (failures.length > 0) {
      throw new AggregateError(failures, 'Some documents failed to close');
    }
  }

  private async _stopNode(): Promise<void> {
    this._invitations.clear();
    this._foundedDocumentPaths.clear();
    this._sharedHandlersRegistration = undefined;

    if (!this._heliaNode) return;
    try {
      await this._heliaNode.stop();
    } catch {
      /* best-effort */
    }
    await closeHeliaStores(this._openedStores);
    this._openedStores = [];
    this._heliaNode = undefined;
    this._peerId = undefined;
    this._peerIds = [];
  }

  private async _initializeUnlocked(config?: PeerborneConfig) {
    await this._stopNode();

    config = captureConfig(config ?? defaultConfig(defaultBootstrapConfig([])));

    validateLoadQuorumConfig(config);
    resolveAntiEntropyConfig(config.antiEntropy);

    this._loadTrustPolicy = Object.freeze({
      resolveTrustedDocumentWriters: config.resolveTrustedDocumentWriters,
      resolveLoadSecurityCommitments: config.resolveLoadSecurityCommitments,
      validateDocumentPath: config.validateDocumentPath,
      beekemForkStore: config.beekemForkStore,
    });
    this._config = config;
    if (config.enableSigning === false) {
      console.warn(
        'Peerborne: enableSigning is false, so ordinary sync and snapshot ' +
          'signatures are not checked and any peer that can decrypt document ' +
          'traffic can forge changes. Topic validators are not installed.',
      );
    }
    if (config.loadQuorumEnabled === false) {
      console.warn(
        'Peerborne: loadQuorumEnabled is false, so a network load accepts one ' +
          'trusted signed response without independent corroboration.',
      );
    }

    this._networkStats = config.enableNetworkStats
      ? new NetworkStats()
      : undefined;

    const { heliaNode, openedStores } = await createAndStartHeliaNode(
      config.helia,
      {
        allowLocalNetworkUpgrades: config.allowLocalNetworkDials === true,
      },
    );
    this._heliaNode = heliaNode;
    this._openedStores = openedStores;

    try {
      this.libp2p.addEventListener('peer:connect', (event) => {
        const peerId = event.detail.toString();
        if (!this._peerIds.includes(peerId)) {
          this._peerIds.push(peerId);
        }
        for (const [, handler] of this._peerConnectHandlers) {
          handler(peerId, event);
        }
      });
      this.libp2p.addEventListener('peer:disconnect', (event) => {
        const peerId = event.detail.toString();
        const peerIndex = this._peerIds.indexOf(peerId);
        if (peerIndex >= 0) {
          this._peerIds.splice(peerIndex, 1);
        }
        for (const [, handler] of this._peerDisconnectHandlers) {
          handler(peerId, event);
        }
      });
      const existingPeers =
        typeof this.libp2p.getPeers === 'function' ? this.libp2p.getPeers() : [];
      this._peerIds = [
        ...new Set(existingPeers.map((peer) => peer.toString())),
      ];
      this._peerId = this._heliaNode?.libp2p?.peerId;

      await this._registerSharedProtocolHandlers();
    } catch (error) {
      await this._stopNode().catch(() => {});
      throw error;
    }

    console.log('Helia node initialized:', this._peerId);
  }

  private _documentTopicForPath(documentPath: string): string {
    return documentTopic(documentPath, this._config?.pubsubDocumentPrefix);
  }

  private _findTopicCollisionPath(
    documentPath: string,
    candidate?: unknown,
  ): string | undefined {
    const targetTopic = this._documentTopicForPath(documentPath);
    for (const [existingPath, existingDoc] of this._documentRegistry) {
      if (
        existingPath !== documentPath &&
        existingDoc !== candidate &&
        this._documentTopicForPath(existingPath) === targetTopic
      ) {
        return existingPath;
      }
    }
    for (const [
      existingPath,
      existingDoc,
    ] of this._invitations.pendingInvitationDocuments) {
      if (
        existingPath !== documentPath &&
        existingDoc !== candidate &&
        this._documentTopicForPath(existingPath) === targetTopic
      ) {
        return existingPath;
      }
    }
    return undefined;
  }

  /**
   * Registers a document in the shared handler registry so incoming
   * protocol requests can be routed to it.
   *
   * Called by PeerborneDocument.open().
   *
   * @internal
   */
  registerDocument(
    documentPath: string,
    document: PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ): void {
    if (this._initializationInFlight) {
      throw new Error('Cannot access documents while initialization is active');
    }
    if (this._stopping) {
      throw new Error('Cannot open a document while stop() is active');
    }
    const pendingInvitation =
      this._invitations.pendingInvitationDocuments.get(documentPath);
    if (pendingInvitation && pendingInvitation !== document) {
      throw new Error(
        `Document "${documentPath}" is reserved by an invitation acceptance`,
      );
    }
    if (this._documentRegistry.has(documentPath)) {
      throw new Error(
        `A document is already registered for "${documentPath}". ` +
          'Multiple instances per path are not supported. Close the existing document first.',
      );
    }
    const collidingPath = this._findTopicCollisionPath(documentPath, document);
    if (collidingPath !== undefined) {
      throw new Error(
        `Document "${documentPath}" collides on pubsub topic with active document "${collidingPath}". ` +
          'Close the existing document first.',
      );
    }
    this._documentRegistry.set(documentPath, document);
  }

  /**
   * Whether this node founded `documentPath` or holds an open or reserved
   * instance of it. `create()` rejects such a path.
   *
   * @internal
   */
  hasLocalDocument(documentPath: string): boolean {
    if (this._initializationInFlight) {
      throw new Error('Cannot access documents while initialization is active');
    }
    if (
      this._foundedDocumentPaths.has(documentPath) ||
      this._documentRegistry.has(documentPath) ||
      this._invitations.pendingInvitationDocuments.has(documentPath) ||
      this._findTopicCollisionPath(documentPath) !== undefined
    ) {
      return true;
    }
    const targetTopic = this._documentTopicForPath(documentPath);
    for (const foundedPath of this._foundedDocumentPaths) {
      if (this._documentTopicForPath(foundedPath) === targetTopic) {
        return true;
      }
    }
    return false;
  }

  /**
   * Records a path that `create()` founded on this node.
   *
   * @internal
   */
  recordFoundedDocument(documentPath: string): void {
    this._foundedDocumentPaths.add(documentPath);
  }

  /**
   * Removes a document from the shared handler registry.
   *
   * Instance-safe: only removes the entry if the registered document
   * matches the provided reference. This prevents a stale close()
   * from removing a live document that was re-opened at the same path.
   *
   * Called by PeerborneDocument.close().
   *
   * @internal
   */
  unregisterDocument(
    documentPath: string,
    document: PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ): void {
    if (this._documentRegistry.get(documentPath) === document) {
      this._documentRegistry.delete(documentPath);
      this._invitations.unregisterDocumentOffers(document);
    }
  }

  /** @internal Restrict bootstrap mutation to an unexposed reserved candidate. */
  isPendingInvitationDocument(
    documentPath: string,
    document: unknown,
  ): boolean {
    return (
      this._invitations.pendingInvitationDocuments.get(documentPath) ===
      document
    );
  }

  private async _processInvitationJoin(
    request: InvitationJoinRequestV1,
    signal?: AbortSignal,
  ): Promise<InvitationAcceptanceV1> {
    return this._invitations.processInvitationJoin(request, signal);
  }

  private _scheduleUnsentAcceptanceRollback(
    registration: NonNullable<ReturnType<typeof this._invitationRegistry.get>>,
    recipientId: string,
    recipient: PublicKey,
  ): void {
    this._invitations.scheduleUnsentAcceptanceRollback(
      registration,
      recipientId,
      recipient,
    );
  }

  private async _registerSharedProtocolHandlers(): Promise<void> {
    if (this._sharedHandlersRegistration) {
      return this._sharedHandlersRegistration;
    }
    const registration = registerSharedProtocolHandlers({
      libp2p: this.libp2p,
      loadMessageSerializer: this._loadMessageSerializer,
      documentRegistry: this._documentRegistry,
      loadQuorumTimeoutMs: this._config?.loadQuorumTimeoutMs,
      checkpointInvitationCatchUp: (doc) =>
        this._invitations.checkpointInvitationCatchUp(doc),
      processInvitationJoin: (request, signal) =>
        this._processInvitationJoin(request, signal),
      assertInvitationOfferAvailable: (offerKey) =>
        this._invitations.assertOfferAvailable(offerKey),
    });
    this._sharedHandlersRegistration = registration;

    try {
      await registration;
    } catch (error) {
      if (this._sharedHandlersRegistration === registration) {
        this._sharedHandlersRegistration = undefined;
      }
      throw error;
    }
  }

  /**
   * Connects to a peerborne swarm.
   *
   * An address of any peer of the desired swarm will work. Multiple addresses are
   * connected independently in parallel.
   *
   * @param addresses Peers that should be connected to identified by their address.
   * @param options Cancellation, bounded transport retry, and safe progress metadata.
   */
  public async connect(addresses: string[], options: ConnectOptions = {}) {
    const captured = captureConnectOptions(options);
    const targets = [...addresses];
    const connectionPromises: Promise<unknown>[] = [];
    for (const [index, address] of targets.entries()) {
      connectionPromises.push(
        connectWithRetry(
          (attempt, onProgress) => {
            const dialTarget = address.startsWith('/')
              ? (multiaddr(address) as any)
              : peerIdFromString(address);
            return this.heliaNode.libp2p.dial(dialTarget, {
              signal: captured.signal,
              force: attempt > 1,
              onProgress,
            });
          },
          captured,
          index,
          targets.length,
        ),
      );
    }
    await Promise.all(connectionPromises);
  }

  /**
   * Create and register a signed, expiring invitation for an open document.
   * The returned offer is public and may be placed in a link fragment or QR
   * code; it contains no document key or private identity material.
   *
   * @internal Prefer `PeerborneDocument.createInvitation()`.
   */
  public async createInvitationForDocument(
    document: PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
    options: CreateInvitationOptions,
  ): Promise<InvitationOfferV1> {
    return this._invitations.createInvitationForDocument(document, options);
  }

  /**
   * Join an existing document from a signed public invitation. This path never
   * falls back to document creation: any verification, transport, bootstrap,
   * or ACL failure rejects and leaves the returned document unavailable.
   * Each of at most eight signed rendezvous attempts and the final founder
   * catch-up stream has a 30-second deadline with stream teardown. The initial
   * release does not expose caller-driven cancellation, so attempts are tried
   * sequentially until one succeeds or all reject. Application-level signing
   * must be enabled on both founder and recipient.
   */
  public async acceptInvitation(
    encodedOrDecodedOffer: Uint8Array | InvitationOfferV1,
    kemKeyPair: CryptoKeyPair,
  ): Promise<
    PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >
  > {
    return this._invitations.acceptInvitation(
      encodedOrDecodedOffer,
      kemKeyPair,
    );
  }

  /**
   * Opens a peerborne document instance.
   *
   * @param documentPath Path identifying the document to open.
   * @returns The requested peerborne document.
   */
  doc(
    documentPath: string,
    options?: { readonly security: CoordinatedDocumentOptions },
  ): PeerborneDocument<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  > {
    if (this._initializationInFlight) {
      throw new Error('Cannot access documents while initialization is active');
    }
    return new PeerborneDocument(
      this,
      documentPath,
      this._userKey,
      this._userPublicKey,
      this._crdtProvider,
      this._authProvider,
      this._aclProvider,
      this._keychainProvider,
      this._changesSerializer,
      this._syncMessageSerializer,
      this._loadMessageSerializer,
      options,
    );
  }

  /**
   * Adds a handler that is run every time that a peer connects.
   *
   * @param handlerId An identifier used to unsubscribe the provided handler later.
   * @param handler A function that is run every time a peer connects.
   */
  subscribeToPeerConnect(handlerId: string, handler: PeerbornePeersHandler) {
    this._peerConnectHandlers.set(handlerId, handler);
  }

  /**
   * Removes a peer-connect handler.
   *
   * @param handlerId The identifier of the handler to remove.
   */
  unsubscribeFromPeerConnect(handlerId: string) {
    this._peerConnectHandlers.delete(handlerId);
  }

  /**
   * Adds a handler that is run every time that a peer disconnects.
   *
   * @param handlerId An identifier used to unsubscribe the provided handler later.
   * @param handler A function that is run every time a peer disconnects.
   */
  subscribeToPeerDisconnect(
    handlerId: string,
    handler: PeerbornePeersHandler,
  ) {
    this._peerDisconnectHandlers.set(handlerId, handler);
  }

  /**
   * Removes a peer-disconnect handler.
   *
   * @param handlerId The identifier of the handler to remove.
   */
  unsubscribeFromPeerDisconnect(handlerId: string) {
    this._peerDisconnectHandlers.delete(handlerId);
  }
}
