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

import { pipe } from 'it-pipe';
import {
  AuthProvider,
  requireDeserializePublicKey,
  requireSerializePublicKey,
} from './auth-provider.js';
import { CRDTProvider } from './crdt-provider.js';
import {
  PeerborneConfig,
  defaultConfig,
  defaultBootstrapConfig,
} from './peerborne-config.js';
import { PeerborneDocument } from './peerborne-document.js';
import {
  assertInvitationOfferLifetime,
  assertInitialInvitationHistoryVisibility,
  firstSuccessfulInvitationRendezvous,
  InMemoryInvitationAcceptanceCoordinator,
  invitationAcceptanceExpiresAt,
  assertInvitationProcessingWindow,
  INVITATION_BEFORE_ACCEPTANCE_TIMEOUT_MS,
  invitationCatchUpEndsAt,
  runInvitationBeforeAcceptance,
} from './invitation-policy.js';
import { withInvitationProtocolStream } from './invitation-catch-up.js';
import {
  encodeInvitationProtocolFrame,
  readInvitationProtocolMessage,
} from './invitation-framing.js';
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
import {
  LOAD_QUORUM_TIMEOUT_MS_MAX,
  validateLoadQuorumConfig,
} from './load-quorum.js';
import { resolveAntiEntropyConfig } from './anti-entropy.js';
import {
  beekemPathUpdateV2,
  beekemWelcomeV2,
  documentLoadV4,
  invitationJoinV1,
  invitationCatchUpV1,
  snapshotLoadV4,
  securityAdvertiseV1,
} from './wire-protocols.js';
import { readFirstDeserializable } from './internal/stream-read.js';
import {
  MAX_DOCUMENT_PATH_LENGTH,
  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
  readPathPrefixedProtocolHeader,
} from './shared-protocol-request.js';

export { MAX_DOCUMENT_PATH_LENGTH } from './shared-protocol-request.js';
import { writeStream, type ProtocolWriteStream } from './stream-write.js';
import { TransferDeadline } from './internal/transfer-deadline.js';
import { closeHeliaStores } from './store-lifecycle.js';
import type { OpenableStore } from './store-lifecycle.js';
import { createAndStartHeliaNode } from './helia-node.js';
import type { PeerborneHeliaNode } from './helia-node.js';
import type { HeliaWithLibp2p } from '@helia/libp2p';
import { Libp2p } from 'libp2p';
import { PeerId } from '@libp2p/interface';
import type { ServiceMap, Stream } from '@libp2p/interface';
import type { GossipSub } from '@libp2p/gossipsub';
import { peerIdFromString } from '@libp2p/peer-id';
import { multiaddr } from '@multiformats/multiaddr';
import type { Uint8ArrayList } from 'uint8arraylist';
import { importEciesPublicKey } from './ecies.js';
import { snapshotKemKeyPair } from './kem-key-pair.js';
import {
  INVITATION_ID_LENGTH,
  MAX_INVITATION_JOIN_REQUEST_BYTES,
  MAX_INVITATION_MESSAGE_BYTES,
  InvitationAcceptanceV1,
  InvitationJoinRequestV1,
  InvitationOfferV1,
  InvitationRole,
  InvitationSignatureProvider,
  UnsignedInvitationAcceptanceV1,
  UnsignedInvitationJoinRequestV1,
  UnsignedInvitationOfferV1,
  assertInvitationAcceptanceMatches,
  assertInvitationAcceptanceUsable,
  assertInvitationJoinMatchesOffer,
  assertInvitationOfferUsable,
  decodeInvitationAcceptance,
  decodeInvitationJoinRequest,
  decodeInvitationOffer,
  digestInvitationJoinRequest,
  digestInvitationOffer,
  encodeInvitationAcceptance,
  encodeInvitationJoinRequest,
  encodeInvitationOffer,
  signInvitationAcceptance,
  signInvitationJoinRequest,
  signInvitationOffer,
  verifyInvitationAcceptance,
  verifyInvitationJoinRequest,
  verifyInvitationOffer,
} from './invitation-wire.js';
import {
  InMemoryInvitationReplayGuard,
} from './invitation-replay-guard.js';
import type {
  SharedProtocolHandlerAdmission,
  SharedProtocolMutationResult,
} from './shared-protocol-admission.js';
import { bytesToHex } from './internal/hex.js';

/** Match the default per-peer load-quorum probe budget. */
const DEFAULT_SHARED_PROTOCOL_REQUEST_TIMEOUT_MS = 5000;

/** Default lifetime for a user-facing invitation offer. */
export const DEFAULT_INVITATION_TTL_MS = 15 * 60 * 1000;

/** Bound in-memory offer and retry state instead of accepting unbounded links. */
const MAX_ACTIVE_INVITATION_OFFERS = 128;

export interface CreateInvitationOptions {
  /** Least-privilege role granted to the first valid claimant. */
  role: InvitationRole;
  /** One to eight observed addresses that end at the founder peer. */
  rendezvous: readonly string[];
  /** Offer lifetime: 60 seconds to seven days; defaults to 15 minutes. */
  expiresInMs?: number;
  /**
   * Runs after the claimant's membership is committed locally and before the
   * acceptance that delivers the document key is signed and returned. Store a
   * local checkpoint here: if the founder stops after the claimant has the
   * key but before its membership is stored, a restored founder has no record
   * of that collaborator and cannot revoke it. Peerborne cannot store the
   * checkpoint itself, so every offer must supply this.
   *
   * It runs again before the founder answers the claimant's catch-up when the
   * document changed after its last run, so every change the claimant
   * receives outside a published frame is in a stored checkpoint. The
   * catch-up waits up to 10 seconds for it; a rejection or timeout declines
   * that catch-up, and the claimant's exact retry runs it again.
   *
   * It must settle within 10 seconds and before the offer expires. A rejection
   * or timeout withholds the acceptance; the claimant's exact retry runs it
   * again while the offer is unexpired. If no acceptance has been produced
   * when the offer expires, the founder revokes the claimant's membership.
   */
  beforeAcceptance: () => Promise<void>;
}

/** Let a retry that raced the offer's expiry settle before rolling back. */
const UNSENT_ACCEPTANCE_ROLLBACK_GRACE_MS = 1_000;

/** Minimal stream shape used by shared protocol handlers. */
type ProtocolStream = Pick<
  Stream,
  'send' | 'onDrain' | 'close' | 'closeRead' | 'abort' | typeof Symbol.asyncIterator
>;

class SharedProtocolRequestTimeoutError extends Error {}
class SharedProtocolHandlerTimeoutError extends Error {}

/**
 * Stop admitting commits at the deadline. Cooperative callers must await all
 * mutation work from the callback they pass to `runMutation`; the shared
 * handler gives admitted work one bounded grace period before stream reset.
 */
class SharedProtocolHandlerAdmissionController
  implements SharedProtocolHandlerAdmission
{
  private _active = true;
  private _mutationCount = 0;
  private _quiescentWaiters: Array<() => void> = [];

  public isActive(): boolean {
    return this._active;
  }

  public expire(): void {
    this._active = false;
  }

  public async runMutation<T>(
    operation: () => T | Promise<T>,
  ): Promise<SharedProtocolMutationResult<T>> {
    if (!this._active) return { admitted: false };
    this._mutationCount++;
    try {
      return { admitted: true, value: await operation() };
    } finally {
      this._mutationCount--;
      if (this._mutationCount === 0) {
        const waiters = this._quiescentWaiters;
        this._quiescentWaiters = [];
        for (const resolve of waiters) resolve();
      }
    }
  }

  public whenMutationsQuiesceOrTimeout(timeoutMs: number): Promise<void> {
    if (this._mutationCount === 0) return Promise.resolve();
    return new Promise<void>((resolve) => {
      let settled = false;
      let timeout: ReturnType<typeof setTimeout> | undefined;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        if (timeout !== undefined) clearTimeout(timeout);
        const waiterIndex = this._quiescentWaiters.indexOf(finish);
        if (waiterIndex !== -1) this._quiescentWaiters.splice(waiterIndex, 1);
        resolve();
      };
      this._quiescentWaiters.push(finish);
      timeout = setTimeout(finish, timeoutMs);
    });
  }
}

const SHARED_PROTOCOL_REQUEST_REJECTED =
  'Shared protocol request rejected';
const SHARED_PROTOCOL_HANDLER_TIMED_OUT =
  'Shared protocol handler timed out';
const SHARED_PROTOCOL_REQUEST_COMPLETED =
  'Shared protocol request completed';
const SHARED_PROTOCOL_HANDLER_FAILED = 'Shared protocol handler failed';

type SharedProtocolAbortClassification =
  | typeof SHARED_PROTOCOL_REQUEST_REJECTED
  | typeof SHARED_PROTOCOL_HANDLER_TIMED_OUT
  | typeof SHARED_PROTOCOL_REQUEST_COMPLETED
  | typeof SHARED_PROTOCOL_HANDLER_FAILED;

type SharedProtocolName =
  | 'doc-load'
  | 'snapshot-load'
  | 'beekem-welcome'
  | 'beekem-pathupdate'
  | 'security-advertise';

function captureConfig(config: PeerborneConfig): Readonly<PeerborneConfig> {
  const { compaction, antiEntropy } = config;
  return Object.freeze({
    ...config,
    ...(compaction && { compaction: Object.freeze({ ...compaction }) }),
    ...(antiEntropy && { antiEntropy: Object.freeze({ ...antiEntropy }) }),
  });
}

function sharedProtocolRequestTimeoutMs(configured: unknown): number {
  return typeof configured === 'number' &&
    Number.isSafeInteger(configured) &&
    configured >= 1 &&
    configured <= LOAD_QUORUM_TIMEOUT_MS_MAX
    ? configured
    : DEFAULT_SHARED_PROTOCOL_REQUEST_TIMEOUT_MS;
}

async function withSharedProtocolRequestDeadline<T>(
  operation: () => Promise<T>,
  timeoutMs: number,
): Promise<T> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timeout = setTimeout(
      () => reject(new SharedProtocolRequestTimeoutError()),
      timeoutMs,
    );
  });
  try {
    return await Promise.race([operation(), deadline]);
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
  }
}

async function withSharedProtocolHandlerDeadline<T>(
  operation: (deadline: TransferDeadline) => Promise<T>,
  timeoutMs: number,
  admission: SharedProtocolHandlerAdmissionController,
): Promise<T> {
  let timedOut = false;
  let handlerDeadline!: TransferDeadline;
  const deadline = new Promise<never>((_resolve, reject) => {
    handlerDeadline = new TransferDeadline(timeoutMs, () => {
      timedOut = true;
      admission.expire();
      reject(new SharedProtocolHandlerTimeoutError());
    });
  });
  try {
    try {
      const result = await Promise.race([operation(handlerDeadline), deadline]);
      if (timedOut) throw new SharedProtocolHandlerTimeoutError();
      return result;
    } catch (error) {
      if (timedOut && !(error instanceof SharedProtocolHandlerTimeoutError)) {
        throw new SharedProtocolHandlerTimeoutError();
      }
      throw error;
    }
  } finally {
    handlerDeadline.clear();
  }
}

/** Give each response byte written its share of the handler deadline. */
function sharedProtocolResponseStream(
  stream: ProtocolStream,
  deadline: TransferDeadline,
): ProtocolWriteStream {
  return {
    send: (data) => {
      deadline.written(data.byteLength);
      return stream.send(data);
    },
    onDrain: (options) => stream.onDrain(options),
    close: (options) => stream.close(options),
  };
}

async function boundedSharedProtocolCleanup(
  operation: () => Promise<void>,
  timeoutMs: number,
): Promise<boolean> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const completed = Promise.resolve()
    .then(operation)
    .then(
      () => true,
      () => false,
    );
  const deadline = new Promise<false>((resolve) => {
    timeout = setTimeout(() => resolve(false), timeoutMs);
  });
  try {
    return await Promise.race([completed, deadline]);
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
  }
}

async function closeSharedProtocolStream(
  stream: ProtocolStream,
  timeoutMs: number,
): Promise<void> {
  await boundedSharedProtocolCleanup(
    () => stream.close(),
    timeoutMs,
  );
  await boundedSharedProtocolCleanup(
    () => stream.closeRead(),
    timeoutMs,
  );
}

async function abortSharedProtocolStream(
  stream: ProtocolStream,
  timeoutMs: number,
  classification: SharedProtocolAbortClassification,
): Promise<void> {
  try {
    stream.abort(new Error(classification));
  } catch {
    await closeSharedProtocolStream(stream, timeoutMs);
  }
}

async function abortRejectedSharedProtocolStream(
  stream: ProtocolStream,
  timeoutMs: number,
): Promise<void> {
  await abortSharedProtocolStream(
    stream,
    timeoutMs,
    SHARED_PROTOCOL_REQUEST_REJECTED,
  );
}

/**
 * Apply a deadline to all work after request framing, including provider
 * calls, backpressure, and the write-side close that flushes a response.
 * Work before the first response byte has `timeoutMs`. Bytes written through
 * the operation's response stream extend the deadline to `timeoutMs` after
 * the first of them plus the time they take at
 * `MIN_LOAD_TRANSFER_BYTES_PER_SECOND`. At the deadline, new state commits
 * are denied; a commit already admitted is given one bounded grace period to
 * settle before the stream is reset, so a hung provider or a requester that
 * stops reading cannot retain an inbound stream slot indefinitely. A
 * completed response is reset only after its close resolves; every other
 * outcome gets its own fixed reset classification. Full reset, rather than
 * read half-close, releases the inbound stream slot when the remote withholds
 * its FIN.
 */
async function runSharedProtocolHandlerPhase(
  stream: ProtocolStream,
  timeoutMs: number,
  protocolName: SharedProtocolName,
  operation: (
    admission: SharedProtocolHandlerAdmission,
    response: ProtocolWriteStream,
  ) => Promise<void>,
): Promise<void> {
  const admission = new SharedProtocolHandlerAdmissionController();
  let classification: SharedProtocolAbortClassification =
    SHARED_PROTOCOL_HANDLER_FAILED;
  try {
    await withSharedProtocolHandlerDeadline(
      (deadline) =>
        operation(admission, sharedProtocolResponseStream(stream, deadline)),
      timeoutMs,
      admission,
    );
    classification = SHARED_PROTOCOL_REQUEST_COMPLETED;
  } catch (err) {
    if (err instanceof SharedProtocolHandlerTimeoutError) {
      classification = SHARED_PROTOCOL_HANDLER_TIMED_OUT;
      console.warn(
        `Shared ${protocolName} handler: post-read processing timed out, dropping`,
      );
      return;
    }
    throw err;
  } finally {
    admission.expire();
    await admission.whenMutationsQuiesceOrTimeout(timeoutMs);
    await abortSharedProtocolStream(stream, timeoutMs, classification);
  }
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
  ) {}

  private _invitationSignatureProvider(): InvitationSignatureProvider<
    PrivateKey,
    PublicKey
  > {
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'Public invitations',
    );
    return {
      sign: (data, privateKey) =>
        this._authProvider.sign(data, privateKey),
      verify: (data, publicKey, signature) =>
        this._authProvider.verify(data, publicKey, signature),
      serializePublicKey,
    };
  }

  // configs for the swarm, thus passing its config to all documents opened in a swarm
  protected _config: Readonly<PeerborneConfig> | null = null;
  private _loadTrustPolicy: Pick<PeerborneConfig,
    'resolveTrustedDocumentWriters' | 'resolveLoadSecurityCommitments' | 'validateDocumentPath' | 'beekemForkStore'> = {};

  get resolveTrustedDocumentWriters() { return this._loadTrustPolicy.resolveTrustedDocumentWriters; }
  get resolveLoadSecurityCommitments() { return this._loadTrustPolicy.resolveLoadSecurityCommitments; }
  get validateDocumentPath() { return this._loadTrustPolicy.validateDocumentPath; }
  /** @internal */
  get beekemForkStore() { return this._loadTrustPolicy.beekemForkStore; }

  private _heliaNode: PeerborneHeliaNode | undefined;
  private _peerId: PeerId | undefined;
  private _peerIds: string[] = [];
  private _peerConnectHandlers: Map<string, PeerbornePeersHandler> = new Map<
    string,
    PeerbornePeersHandler
  >();
  private _peerDisconnectHandlers: Map<string, PeerbornePeersHandler> =
    new Map<string, PeerbornePeersHandler>();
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
    PeerborneDocument<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>
  >();

  private readonly _foundedDocumentPaths = new Set<string>();

  // Online invitation offers are intentionally in-memory for the initial
  // founder-plus-one flow. A durable store is required before invitations can
  // survive an inviter restart; until then, restart invalidates outstanding
  // links instead of risking replay after replay memory was lost.
  private _invitationRegistry = new Map<
    string,
    {
      offer: InvitationOfferV1;
      document: PeerborneDocument<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >;
      readerRevocationCount: number;
      beforeAcceptance: () => Promise<void>;
      rollbackTimer?: ReturnType<typeof setTimeout>;
      replayGuard: InMemoryInvitationReplayGuard;
      acceptanceCoordinator:
        InMemoryInvitationAcceptanceCoordinator<InvitationAcceptanceV1>;
    }
  >();
  private _unsentAcceptanceRollbacks = new Set<ReturnType<typeof setTimeout>>();
  // Document -> claimant identity -> reader-revocation count when an
  // acceptance for that claimant was produced.
  private _producedInvitationAcceptances = new WeakMap<
    object,
    Map<string, number>
  >();
  // Document -> the checkpoint callback of its latest produced acceptance,
  // the document state its last run covered, and when catch-up ends.
  private _invitationCheckpoints = new WeakMap<
    object,
    {
      readonly beforeAcceptance: () => Promise<void>;
      readonly catchUpUntilMs: number;
      covered: string;
      settled: Promise<void>;
    }
  >();
  private _recipientInvitationReplayGuard =
    new InMemoryInvitationReplayGuard();
  // Keep the exact signed request for an offer so an application retry after
  // a lost response presents the same request digest and can receive the
  // inviter's cached acceptance. This state is intentionally process-local.
  private _outboundInvitationRequests = new Map<
    string,
    { request: InvitationJoinRequestV1; expiresAtMs: number }
  >();
  // Reserve a document path from offer decode through post-subscribe catch-up.
  // The exact instance is allowed to register; any competing open is rejected.
  private _pendingInvitationDocuments = new Map<
    string,
    PeerborneDocument<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>
  >();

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
      throw new Error('Cannot initialize while initialization is already active');
    }
    if (this._stopping) {
      throw new Error('Cannot initialize while stop() is active');
    }
    if (
      this._documentRegistry.size > 0 ||
      this._pendingInvitationDocuments.size > 0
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
    if (this._pendingInvitationDocuments.size > 0) {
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
    // Outstanding online invitations are bound to the current libp2p
    // endpoint and in-memory replay state, so they end with the node.
    this._invitationRegistry.clear();
    for (const timer of this._unsentAcceptanceRollbacks) clearTimeout(timer);
    this._unsentAcceptanceRollbacks.clear();
    this._recipientInvitationReplayGuard =
      new InMemoryInvitationReplayGuard();
    this._outboundInvitationRequests.clear();
    this._pendingInvitationDocuments.clear();
    this._foundedDocumentPaths.clear();
    this._sharedHandlersRegistration = undefined;

    if (!this._heliaNode) return;
    try { await this._heliaNode.stop(); } catch { /* best-effort */ }
    await closeHeliaStores(this._openedStores);
    this._openedStores = [];
    this._heliaNode = undefined;
    this._peerId = undefined;
    this._peerIds = [];
  }

  private async _initializeUnlocked(config?: PeerborneConfig) {
    await this._stopNode();

    config = captureConfig(config ?? defaultConfig(defaultBootstrapConfig([])));

    // Validate the load-quorum tuning knobs at startup so an operator
    // misconfiguration (e.g. `loadQuorumK: 1.5`, `loadQuorumQ: NaN`)
    // surfaces immediately as a structured `LoadQuorumFailedError(
    // invalid-config)` rather than silently degrading every subsequent
    // `load()` to a single-peer probe. Fractional K let
    // `peers.slice(0, 1.5)` slip through to a 1-peer probe, and
    // NaN Q made `bestPeers.length < NaN` evaluate as false and the gate
    // passed with a single responder.
    //
    // Validate even when the feature is disabled: the validator ignores
    // dormant K/Q in that case but still checks the booleans and timeout,
    // exactly as `runLoadQuorum` does on every load, so a config accepted
    // here cannot fail later at load time.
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

    this._networkStats = config.enableNetworkStats ? new NetworkStats() : undefined;

    // Setup Helia node.
    const { heliaNode, openedStores } =
      await createAndStartHeliaNode(config.helia, {
        allowLocalNetworkUpgrades: config.allowLocalNetworkDials === true,
      });
    this._heliaNode = heliaNode;
    this._openedStores = openedStores;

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

    // Register shared protocol handlers that route incoming requests to
    // the appropriate document via the document registry. This replaces
    // per-document protocol handler registration, reducing protocol
    // handler overhead for multi-document applications.
    await this._registerSharedProtocolHandlers();

    console.log('Helia node initialized:', this._peerId);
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
    document: PeerborneDocument<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  ): void {
    if (this._initializationInFlight) {
      throw new Error('Cannot access documents while initialization is active');
    }
    if (this._stopping) {
      throw new Error('Cannot open a document while stop() is active');
    }
    const pendingInvitation =
      this._pendingInvitationDocuments.get(documentPath);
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
    return (
      this._foundedDocumentPaths.has(documentPath) ||
      this._documentRegistry.has(documentPath) ||
      this._pendingInvitationDocuments.has(documentPath)
    );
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
    document: PeerborneDocument<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  ): void {
    if (this._documentRegistry.get(documentPath) === document) {
      this._documentRegistry.delete(documentPath);
      for (const [offerKey, registration] of this._invitationRegistry) {
        if (registration.document === document) {
          this._invitationRegistry.delete(offerKey);
        }
      }
    }
  }

  /** @internal Restrict bootstrap mutation to an unexposed reserved candidate. */
  isPendingInvitationDocument(
    documentPath: string,
    document: unknown,
  ): boolean {
    return this._pendingInvitationDocuments.get(documentPath) === document;
  }

  private _pruneExpiredInvitationState(now = Date.now()): void {
    for (const [offerKey, registration] of this._invitationRegistry) {
      if (
        registration.offer.expiresAtMs <= now ||
        this._documentRegistry.get(registration.document.documentPath) !==
          registration.document
      ) {
        this._invitationRegistry.delete(offerKey);
      }
    }
    for (const [offerKey, cached] of this._outboundInvitationRequests) {
      if (cached.expiresAtMs <= now) {
        this._outboundInvitationRequests.delete(offerKey);
      }
    }
  }

  private async _processInvitationJoin(
    request: InvitationJoinRequestV1,
    signal?: AbortSignal,
  ): Promise<InvitationAcceptanceV1> {
    const offerKey = bytesToHex(request.offerDigest);
    const registration = this._invitationRegistry.get(offerKey);
    if (!registration) {
      throw new Error('Invitation offer is unavailable');
    }

    const { offer } = registration;
    const assertRegistrationAvailable = (): void =>
      this._assertInvitationOfferAvailable(offerKey, registration);
    assertRegistrationAvailable();
    assertInvitationOfferUsable(offer);
    await assertInvitationJoinMatchesOffer(request, offer);

    const deserializePublicKey = requireDeserializePublicKey(
      this._authProvider,
      'Public invitations',
    );
    const signatureProvider = this._invitationSignatureProvider();
    const recipientPublicKey = await deserializePublicKey(request.recipient);
    if (
      (await verifyInvitationJoinRequest(
        request,
        recipientPublicKey,
        signatureProvider,
      )) !== true
    ) {
      throw new Error('Invitation join signature is invalid');
    }
    if (request.recipient === offer.issuer) {
      throw new Error('Invitation recipient must use a distinct identity');
    }

    const requestDigest = await digestInvitationJoinRequest(request);
    const requestKey = bytesToHex(requestDigest);

    // Validate the SEC1 point before recording the one-time offer claim. A
    // malformed-but-correctly-signed KEM key must not burn a bearer link.
    await importEciesPublicKey(request.recipientKemPublicKey);
    return registration.acceptanceCoordinator.run(
      requestKey,
      offer.expiresAtMs,
      signal,
      async () => {
        assertRegistrationAvailable();
        assertInvitationOfferUsable(offer);
        await registration.replayGuard.observeJoin(offer, request);
      },
      () => {
        // The claim awaits cryptographic checks, so close()/stop() can run in
        // between. Re-check synchronously at the mutation boundary.
        assertRegistrationAvailable();
        assertInvitationOfferUsable(offer);
      },
      async () => {
        try {
          const acceptance = await this._buildInvitationAcceptance(
            registration,
            request,
            requestDigest,
            recipientPublicKey,
            signatureProvider,
            assertRegistrationAvailable,
            signal,
          );
          const produced =
            this._producedInvitationAcceptances.get(registration.document) ??
            new Map<string, number>();
          produced.set(request.recipient, registration.readerRevocationCount);
          this._producedInvitationAcceptances.set(
            registration.document,
            produced,
          );
          return acceptance;
        } catch (error) {
          this._scheduleUnsentAcceptanceRollback(
            registration,
            request.recipient,
            recipientPublicKey,
          );
          throw error;
        }
      },
    );
  }

  private async _buildInvitationAcceptance(
    registration: NonNullable<ReturnType<typeof this._invitationRegistry.get>>,
    request: InvitationJoinRequestV1,
    requestDigest: Uint8Array,
    recipientPublicKey: PublicKey,
    signatureProvider: ReturnType<typeof this._invitationSignatureProvider>,
    assertRegistrationAvailable: () => void,
    signal?: AbortSignal,
  ): Promise<InvitationAcceptanceV1> {
    const { offer } = registration;
    const assertCanContinue = (): void => {
      assertRegistrationAvailable();
      assertInvitationOfferUsable(offer);
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error('Invitation stream closed before onboarding started');
      }
    };
    const assertCanMutate = (): void => {
      assertCanContinue();
      assertInvitationProcessingWindow(offer.expiresAtMs);
    };
    const bootstrap = await registration.document.buildInvitationBootstrap(
      recipientPublicKey,
      request.recipientKemPublicKey,
      offer.role,
      assertCanMutate,
      assertCanContinue,
      {
        request: bytesToHex(requestDigest),
        untilMs: invitationCatchUpEndsAt(offer.expiresAtMs),
      },
    );
    const covered = registration.document.invitationCheckpointMark();
    await runInvitationBeforeAcceptance(
      registration.beforeAcceptance,
      offer.expiresAtMs,
    );
    assertRegistrationAvailable();
    const now = Date.now();
    const expiresAtMs = invitationAcceptanceExpiresAt(offer.expiresAtMs, now);
    const unsignedAcceptance: UnsignedInvitationAcceptanceV1 = {
      version: 1,
      acceptanceId: crypto.getRandomValues(
        new Uint8Array(INVITATION_ID_LENGTH),
      ),
      offerDigest: request.offerDigest,
      requestDigest,
      documentId: offer.documentId,
      issuer: offer.issuer,
      recipient: request.recipient,
      recipientKemPublicKey: new Uint8Array(request.recipientKemPublicKey),
      role: offer.role,
      welcomeEpochId: bootstrap.welcomeEpochId,
      sealedWelcome: bootstrap.sealedWelcome,
      encryptedBootstrap: bootstrap.encryptedBootstrap,
      issuedAtMs: now,
      expiresAtMs,
    };
    const acceptance = await signInvitationAcceptance(
      unsignedAcceptance,
      this._userKey,
      this._userPublicKey,
      signatureProvider,
    );
    await registration.replayGuard.observeAcceptance(
      offer,
      request,
      acceptance,
    );
    assertRegistrationAvailable();
    this._invitationCheckpoints.set(registration.document, {
      beforeAcceptance: registration.beforeAcceptance,
      catchUpUntilMs: invitationCatchUpEndsAt(expiresAtMs),
      covered,
      settled: Promise.resolve(),
    });
    return acceptance;
  }

  /**
   * Run the founder checkpoint callback again before an invitation catch-up
   * answers with changes the last run's checkpoint may lack. The response
   * state is already captured, so the new checkpoint holds all of it, and the
   * claimant never receives a change outside a published frame that a
   * restored founder could lose.
   */
  private async _checkpointInvitationCatchUp(
    document: Pick<
      PeerborneDocument<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      'invitationCheckpointMark'
    >,
  ): Promise<void> {
    const checkpoint = this._invitationCheckpoints.get(document);
    if (checkpoint === undefined || Date.now() >= checkpoint.catchUpUntilMs)
      throw new Error('Invitation catch-up has no acceptance checkpoint');
    const run = checkpoint.settled.then(async () => {
      const mark = document.invitationCheckpointMark();
      if (mark === checkpoint.covered) return;
      await runInvitationBeforeAcceptance(
        checkpoint.beforeAcceptance,
        Date.now() + INVITATION_BEFORE_ACCEPTANCE_TIMEOUT_MS,
      );
      checkpoint.covered = mark;
    });
    checkpoint.settled = run.catch(() => {});
    await run;
  }

  private _assertInvitationOfferAvailable(
    offerKey: string,
    expected = this._invitationRegistry.get(offerKey),
  ): void {
    const registration = this._invitationRegistry.get(offerKey);
    if (
      registration === undefined ||
      registration !== expected ||
      this._documentRegistry.get(registration.document.documentPath) !==
        registration.document ||
      registration.document.readerRevocationCount !==
        registration.readerRevocationCount
    ) {
      if (registration !== undefined && registration === expected) {
        this._invitationRegistry.delete(offerKey);
      }
      throw new Error('Invitation offer is unavailable');
    }
    if (this.beekemForkStore) registration.document.assertBeeKEMForkAdmission();
  }

  /**
   * A failed attempt can leave the claimant's membership committed without an
   * acceptance. Its exact retry can still complete it, so wait until the offer
   * expires; if no acceptance was produced by then, revoke that membership.
   * The timer re-arms if it fires before the wall clock reaches the expiry,
   * and a failure after it fired schedules another check.
   */
  private _scheduleUnsentAcceptanceRollback(
    registration: NonNullable<ReturnType<typeof this._invitationRegistry.get>>,
    recipientId: string,
    recipient: PublicKey,
  ): void {
    if (registration.rollbackTimer !== undefined) return;
    const { document, offer } = registration;
    const timer = setTimeout(
      () => {
        this._unsentAcceptanceRollbacks.delete(timer);
        if (registration.rollbackTimer === timer) {
          registration.rollbackTimer = undefined;
        }
        if (Date.now() < offer.expiresAtMs) {
          this._scheduleUnsentAcceptanceRollback(
            registration,
            recipientId,
            recipient,
          );
          return;
        }
        if (
          this._documentRegistry.get(document.documentPath) !== document ||
          this._producedInvitationAcceptances
            .get(document)
            ?.get(recipientId) === document.readerRevocationCount
        ) {
          return;
        }
        void document
          .revokeUnacceptedInvitationMember(recipient)
          .then(() => registration.beforeAcceptance())
          .catch(() => {
            console.warn(
              'Unable to revoke an invitation member whose acceptance was never sent',
            );
          });
      },
      Math.max(0, offer.expiresAtMs - Date.now()) +
        UNSENT_ACCEPTANCE_ROLLBACK_GRACE_MS,
    );
    (timer as { unref?: () => void }).unref?.();
    registration.rollbackTimer = timer;
    this._unsentAcceptanceRollbacks.add(timer);
  }

  /**
   * Registers the shared document-protocol and invitation-join handlers on
   * libp2p. Each document handler reads the incoming stream, extracts the
   * document path, and routes to the matching PeerborneDocument instance in
   * the registry.
   *
   * For doc-load, invitation catch-up, snapshot-load, and security-advertise,
   * the path is extracted by deserializing the CRDTLoadRequest. The BeeKEM
   * Welcome and PathUpdate protocols use a 4-byte length-prefixed document
   * path before their payload.
   */
  private async _registerSharedProtocolHandlers(): Promise<void> {
    if (this._sharedHandlersRegistration) {
      return this._sharedHandlersRegistration;
    }
    const requestTimeoutMs = sharedProtocolRequestTimeoutMs(
      this._config?.loadQuorumTimeoutMs,
    );

    const docLoadHandler = (invitationCatchUp = false) => (rawStream: Stream) => {
      const stream: ProtocolStream = rawStream;
      return pipe(
        stream,
        async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
          let request;
          try {
            request = await withSharedProtocolRequestDeadline(
              () =>
                readFirstDeserializable(
                  source,
                  (data) =>
                    this._loadMessageSerializer.deserializeLoadRequest(data),
                  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  this._loadMessageSerializer.createLoadRequestCompletionDetector(),
                ),
              requestTimeoutMs,
            );
          } catch (err) {
            const reason =
              err instanceof SharedProtocolRequestTimeoutError
                ? 'request timed out'
                : err instanceof RangeError
                  ? 'request too large'
                  : 'failed to read request';
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            console.warn(`Shared doc-load handler: ${reason}, dropping`);
            return [];
          }
          // A catch-up can also wait for the founder checkpoint callback.
          await runSharedProtocolHandlerPhase(
            stream,
            invitationCatchUp
              ? requestTimeoutMs + INVITATION_BEFORE_ACCEPTANCE_TIMEOUT_MS
              : requestTimeoutMs,
            'doc-load',
            async (admission, response) => {
              const doc = this._documentRegistry.get(request.documentId);
              if (!doc) {
                console.warn(
                  'Shared doc-load handler: no document registered, dropping',
                );
                await writeStream(stream, [] as Iterable<Uint8Array>);
                return;
              }
              if (invitationCatchUp) {
                await doc.handleInvitationCatchUpRequestData(
                  request,
                  response,
                  admission,
                  () => this._checkpointInvitationCatchUp(doc),
                );
              } else {
                await doc.handleLoadRequestData(request, response, admission);
              }
            },
          );
          return [];
        },
      ).then(() => undefined).catch(() => {
        console.error('Shared doc-load handler failed');
      });
    };

    // Handler implementation for snapshot-load requests.
    const snapshotLoadHandler = (rawStream: Stream) => {
      const stream: ProtocolStream = rawStream;
      return pipe(
        stream,
        async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
          let request;
          try {
            request = await withSharedProtocolRequestDeadline(
              () =>
                readFirstDeserializable(
                  source,
                  (data) =>
                    this._loadMessageSerializer.deserializeLoadRequest(data),
                  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  this._loadMessageSerializer.createLoadRequestCompletionDetector(),
                ),
              requestTimeoutMs,
            );
          } catch (err) {
            const reason =
              err instanceof SharedProtocolRequestTimeoutError
                ? 'request timed out'
                : err instanceof RangeError
                  ? 'request too large'
                  : 'failed to read request';
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            console.warn(`Shared snapshot-load handler: ${reason}, dropping`);
            return [];
          }
          await runSharedProtocolHandlerPhase(
            stream,
            requestTimeoutMs,
            'snapshot-load',
            async (admission, response) => {
              const doc = this._documentRegistry.get(request.documentId);
              if (!doc) {
                console.warn(
                  'Shared snapshot-load handler: no document registered, dropping',
                );
                await writeStream(stream, [] as Iterable<Uint8Array>);
                return;
              }
              await doc.handleSnapshotLoadRequestData(
                request,
                response,
                admission,
              );
            },
          );
          return [];
        },
      ).then(() => undefined).catch(() => {
        console.error('Shared snapshot-load handler failed');
      });
    };

    // Handler for BeeKEM Welcome V2. Wire format:
    // 4-byte big-endian path length, then UTF-8 path, then the serialized
    // welcome sync-message body. After routing by path, the per-document
    // handler verifies the writer signature, merges the keychain delta,
    // and records the invitation epoch.
    const beekemWelcomeHandler = (rawStream: Stream) => {
      const stream: ProtocolStream = rawStream;
      return pipe(
        stream,
        async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
          let header;
          try {
            header = await withSharedProtocolRequestDeadline(
              () =>
                readPathPrefixedProtocolHeader(
                  source,
                  this._documentRegistry,
                  'beekem-welcome',
                  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  MAX_DOCUMENT_PATH_LENGTH,
                ),
              requestTimeoutMs,
            );
          } catch (err) {
            const reason =
              err instanceof SharedProtocolRequestTimeoutError
                ? 'request timed out'
                : 'failed to read request';
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            console.warn(`Shared beekem-welcome handler: ${reason}, dropping`);
            return [];
          }
          if (header.kind !== 'ok') {
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            return [];
          }
          await runSharedProtocolHandlerPhase(
            stream,
            requestTimeoutMs,
            'beekem-welcome',
            (admission) =>
              header.doc.handleBeeKEMWelcomeRequestData(
                header.payload,
                admission,
              ),
          );
          return [];
        },
      ).then(() => undefined).catch(() => {
        console.error('Shared beekem-welcome handler failed');
      });
    };

    // Handler for BeeKEM PathUpdate V2 (reader-revocation rotations).
    // Wire format mirrors BeeKEM Welcome V2: 4-byte
    // big-endian path length, then UTF-8 path, then the serialized
    // sync-message body carrying the `pathUpdate` /
    // `pathUpdateEpochId` / `signature` fields. After routing by path
    // the per-document handler verifies the writer signature, applies
    // the PathUpdateV2 via `BeeKEM.processPathUpdate`, and installs the
    // freshly-derived document key in the keychain.
    //
    // Header parse shared with the Welcome handler via
    // `readPathPrefixedProtocolHeader`.
    const beekemPathUpdateHandler = (rawStream: Stream) => {
      const stream: ProtocolStream = rawStream;
      return pipe(
        stream,
        async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
          let header;
          try {
            header = await withSharedProtocolRequestDeadline(
              () =>
                readPathPrefixedProtocolHeader(
                  source,
                  this._documentRegistry,
                  'beekem-pathupdate',
                  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  MAX_DOCUMENT_PATH_LENGTH,
                ),
              requestTimeoutMs,
            );
          } catch (err) {
            const reason =
              err instanceof SharedProtocolRequestTimeoutError
                ? 'request timed out'
                : 'failed to read request';
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            console.warn(
              `Shared beekem-pathupdate handler: ${reason}, dropping`,
            );
            return [];
          }
          if (header.kind !== 'ok') {
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            return [];
          }
          await runSharedProtocolHandlerPhase(
            stream,
            requestTimeoutMs,
            'beekem-pathupdate',
            (admission) =>
              header.doc.handleBeeKEMPathUpdateRequestData(
                header.payload,
                admission,
              ),
          );
          return [];
        },
      ).then(() => undefined).catch(() => {
        console.error('Shared beekem-pathupdate handler failed');
      });
    };

    // Handler implementation for security-advertise requests (initial-load
    // quorum probe; see `wire-protocols.ts::securityAdvertiseV1`). Wire format
    // mirrors documentLoadV4: a single serialized CRDTLoadRequest in,
    // a single (small) encrypted/serialized CRDTSyncMessage out (whose
    // only populated payload field is `tipsHash`), or an empty response
    // on decline.
    const securityAdvertiseHandler = (rawStream: Stream) => {
      const stream: ProtocolStream = rawStream;
      return pipe(
        stream,
        async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
          let request;
          try {
            request = await withSharedProtocolRequestDeadline(
              () =>
                readFirstDeserializable(
                  source,
                  (data) =>
                    this._loadMessageSerializer.deserializeLoadRequest(data),
                  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  this._loadMessageSerializer.createLoadRequestCompletionDetector(),
                ),
              requestTimeoutMs,
            );
          } catch (err) {
            const reason =
              err instanceof SharedProtocolRequestTimeoutError
                ? 'request timed out'
                : err instanceof RangeError
                  ? 'request too large'
                  : 'failed to read request';
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            console.warn(`Shared security-advertise handler: ${reason}, dropping`);
            return [];
          }
          await runSharedProtocolHandlerPhase(
            stream,
            requestTimeoutMs,
            'security-advertise',
            async (admission) => {
              const doc = this._documentRegistry.get(request.documentId);
              if (!doc) {
                await writeStream(stream, [] as Iterable<Uint8Array>);
                return;
              }
              await doc.handleSecurityAdvertiseRequestData(
                request,
                stream,
                admission,
              );
            },
          );
          return [];
        },
      ).then(() => undefined).catch(() => {
        console.error('Shared security-advertise handler failed');
      });
    };

    // Public invitation join handler. Unlike document protocols, routing is
    // by the signed offer digest, so a recipient can join before it has a
    // local document instance or document key. One bounded canonical request
    // receives one bounded, recipient-encrypted acceptance.
    const invitationJoinHandler = async (rawStream: Stream) => {
      try {
        await withInvitationProtocolStream(
          async () => rawStream,
          async (openedStream, signal) => {
            const stream: ProtocolStream = openedStream;
            const request = await readInvitationProtocolMessage(
              stream,
              decodeInvitationJoinRequest,
              MAX_INVITATION_JOIN_REQUEST_BYTES,
            );
            const acceptance = await this._processInvitationJoin(
              request,
              signal,
            );
            this._assertInvitationOfferAvailable(
              bytesToHex(request.offerDigest),
            );
            await writeStream(stream, [
              encodeInvitationProtocolFrame(
                encodeInvitationAcceptance(acceptance),
                MAX_INVITATION_MESSAGE_BYTES,
              ),
            ] as Iterable<Uint8Array>);
          },
        );
      } catch {
        // Unknown, expired, malformed, unauthorized, replayed, failed, and
        // timed-out requests all receive the same connection-level decline.
      }
    };

    // Register shared protocol handlers. Each protocol ID uses a single
    // handler for all documents; the document path is extracted from the
    // stream payload for routing.
    const relayProtocolOptions = { runOnLimitedConnection: true };
    const registration = Promise.all([
      this.libp2p.handle(documentLoadV4, docLoadHandler(), relayProtocolOptions),
      this.libp2p.handle(invitationCatchUpV1, docLoadHandler(true), relayProtocolOptions),
      this.libp2p.handle(snapshotLoadV4, snapshotLoadHandler, relayProtocolOptions),
      this.libp2p.handle(beekemWelcomeV2, beekemWelcomeHandler, relayProtocolOptions),
      this.libp2p.handle(beekemPathUpdateV2, beekemPathUpdateHandler, relayProtocolOptions),
      this.libp2p.handle(securityAdvertiseV1, securityAdvertiseHandler, relayProtocolOptions),
      this.libp2p.handle(invitationJoinV1, invitationJoinHandler, relayProtocolOptions),
    ]).then(() => undefined);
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
    // Connect to bootstrapping node(s).
    const connectionPromises: Promise<unknown>[] = [];
    for (const [index, address] of targets.entries()) {
      // Multiaddr strings start with '/'; bare peer IDs need conversion.
      // multiaddr() validates the address format and fails fast on invalid input.
      // Cast required: @multiformats/multiaddr types are structurally incompatible
      // with the version bundled in @libp2p/interface due to sub-dependency version
      // mismatches in the dependency tree.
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
    if (this._documentRegistry.get(document.documentPath) !== document) {
      throw new Error('Invitations can only be created for an open document');
    }
    const readerRevocationCount = document.readerRevocationCount;
    const beforeAcceptance = options.beforeAcceptance;
    if (typeof beforeAcceptance !== 'function') {
      throw new TypeError(
        'Invitation creation requires a beforeAcceptance function that stores the founder checkpoint',
      );
    }
    if (this.config?.enableSigning === false) {
      throw new Error(
        'Initial-release invitations require application-level signing',
      );
    }
    assertInitialInvitationHistoryVisibility(document.historyVisibility);
    await document.assertCanCreateInitialInvitation();
    this._pruneExpiredInvitationState();
    if (this._invitationRegistry.size >= MAX_ACTIVE_INVITATION_OFFERS) {
      throw new Error(
        `Cannot create more than ${MAX_ACTIVE_INVITATION_OFFERS} active invitations`,
      );
    }
    if (!document.getKemPublicKeyRaw()) {
      throw new Error(
        'Invitation creation requires a founder KEM key pair installed via setKemKeyPair',
      );
    }
    if (!Array.isArray(options.rendezvous) || options.rendezvous.length === 0) {
      throw new Error('Invitation creation requires at least one rendezvous address');
    }
    const expiresInMs = options.expiresInMs ?? DEFAULT_INVITATION_TTL_MS;
    assertInvitationOfferLifetime(expiresInMs);
    if (options.role !== 'reader' && options.role !== 'editor') {
      throw new Error('Invitation role must be "reader" or "editor"');
    }

    const signatureProvider = this._invitationSignatureProvider();
    const serializePublicKey = signatureProvider.serializePublicKey;
    const now = Date.now();
    const unsigned: UnsignedInvitationOfferV1 = {
      version: 1,
      invitationId: crypto.getRandomValues(
        new Uint8Array(INVITATION_ID_LENGTH),
      ),
      documentId: document.documentPath,
      issuer: await serializePublicKey(this._userPublicKey),
      role: options.role,
      issuedAtMs: now,
      expiresAtMs: now + expiresInMs,
      rendezvous: Array.from(options.rendezvous),
    };
    const offer = await signInvitationOffer(
      unsigned,
      this._userKey,
      this._userPublicKey,
      signatureProvider,
    );
    const encodedOffer = encodeInvitationOffer(offer);
    const registeredOffer = decodeInvitationOffer(encodedOffer);
    const offerKey = bytesToHex(await digestInvitationOffer(registeredOffer));
    this._pruneExpiredInvitationState();
    if (this._documentRegistry.get(document.documentPath) !== document) {
      throw new Error('Invitation document closed before offer registration');
    }
    if (this.beekemForkStore) document.assertBeeKEMForkAdmission();
    if (this._invitationRegistry.size >= MAX_ACTIVE_INVITATION_OFFERS) {
      throw new Error(
        `Cannot create more than ${MAX_ACTIVE_INVITATION_OFFERS} active invitations`,
      );
    }
    this._invitationRegistry.set(offerKey, {
      offer: registeredOffer,
      document,
      readerRevocationCount,
      beforeAcceptance,
      replayGuard: new InMemoryInvitationReplayGuard(),
      acceptanceCoordinator:
        new InMemoryInvitationAcceptanceCoordinator(),
    });
    return decodeInvitationOffer(encodedOffer);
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
    if (this._initializationInFlight) {
      throw new Error(
        'Cannot accept an invitation while initialization is active',
      );
    }
    if (this.config?.enableSigning === false) {
      throw new Error(
        'Initial-release invitations require application-level signing',
      );
    }
    const frozenKemKeyPair = snapshotKemKeyPair(kemKeyPair);
    const offer = decodeInvitationOffer(
      encodedOrDecodedOffer instanceof Uint8Array
        ? encodedOrDecodedOffer
        : encodeInvitationOffer(encodedOrDecodedOffer),
    );
    const documentId = offer.documentId;
    assertInvitationOfferUsable(offer);
    if (
      this._documentRegistry.has(documentId) ||
      this._pendingInvitationDocuments.has(documentId)
    ) {
      throw new Error(
        `Cannot accept an invitation for active document "${documentId}"`,
      );
    }

    // Reserve synchronously before the first await. This makes request
    // creation single-flight for a document and prevents a competing open()
    // from taking the path between preflight and bootstrap activation.
    const document = this.doc(documentId);
    this._pendingInvitationDocuments.set(documentId, document);
    try {
      return await this._acceptInvitationOffer(
        offer,
        frozenKemKeyPair,
        document,
      );
    } catch (error) {
      if (this.beekemForkStore) await document.close().catch(() => {});
      throw error;
    } finally {
      if (
        this._pendingInvitationDocuments.get(documentId) === document
      ) {
        this._pendingInvitationDocuments.delete(documentId);
      }
    }
  }

  private async _acceptInvitationOffer(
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
    const deserializePublicKey = requireDeserializePublicKey(
      this._authProvider,
      'Public invitations',
    );
    const signatureProvider = this._invitationSignatureProvider();
    const issuerPublicKey = await deserializePublicKey(offer.issuer);
    if (
      (await verifyInvitationOffer(
        offer,
        issuerPublicKey,
        signatureProvider,
      )) !== true
    ) {
      throw new Error('Invitation offer signature is invalid');
    }
    if (offer.rendezvous.length === 0) {
      throw new Error('Invitation offer has no rendezvous address');
    }

    // Validate and snapshot the recipient KEM binding before any network I/O.
    await document.setKemKeyPair(kemKeyPair);
    const recipientKemPublicKey = document.getKemPublicKeyRaw();
    if (!recipientKemPublicKey) {
      throw new Error('Invitation recipient KEM public key is unavailable');
    }
    const serializePublicKey = signatureProvider.serializePublicKey;
    const offerDigest = await digestInvitationOffer(offer);
    const offerKey = bytesToHex(offerDigest);
    const recipient = await serializePublicKey(this._userPublicKey);
    if (recipient === offer.issuer) {
      throw new Error('Invitation recipient must use a distinct identity');
    }
    this._pruneExpiredInvitationState();
    const cachedRequest = this._outboundInvitationRequests.get(offerKey);
    let request: InvitationJoinRequestV1;
    if (cachedRequest) {
      if (
        cachedRequest.request.documentId !== offer.documentId ||
        cachedRequest.request.role !== offer.role ||
        cachedRequest.request.recipient !== recipient ||
        bytesToHex(cachedRequest.request.recipientKemPublicKey) !==
          bytesToHex(recipientKemPublicKey)
      ) {
        throw new Error(
          'Invitation retry must use the same recipient identity and KEM key pair',
        );
      }
      request = cachedRequest.request;
    } else {
      if (
        this._outboundInvitationRequests.size >=
        MAX_ACTIVE_INVITATION_OFFERS
      ) {
        throw new Error(
          `Cannot track more than ${MAX_ACTIVE_INVITATION_OFFERS} invitation retries`,
        );
      }
      const unsignedRequest: UnsignedInvitationJoinRequestV1 = {
        version: 1,
        offerDigest,
        requestId: crypto.getRandomValues(
          new Uint8Array(INVITATION_ID_LENGTH),
        ),
        documentId: offer.documentId,
        role: offer.role,
        recipient,
        recipientKemPublicKey,
      };
      request = await signInvitationJoinRequest(
        unsignedRequest,
        this._userKey,
        this._userPublicKey,
        signatureProvider,
      );
      this._pruneExpiredInvitationState();
      if (
        this._outboundInvitationRequests.size >=
        MAX_ACTIVE_INVITATION_OFFERS
      ) {
        throw new Error(
          `Cannot track more than ${MAX_ACTIVE_INVITATION_OFFERS} invitation retries`,
        );
      }
      this._outboundInvitationRequests.set(offerKey, {
        request,
        expiresAtMs: offer.expiresAtMs,
      });
    }
    const encodedRequest = encodeInvitationProtocolFrame(
      encodeInvitationJoinRequest(request),
      MAX_INVITATION_JOIN_REQUEST_BYTES,
    );

    const { address: acceptedRendezvous, value: accepted } =
      await firstSuccessfulInvitationRendezvous(
        offer.rendezvous,
        (address) =>
          withInvitationProtocolStream(
            (signal) =>
              this.libp2p.dialProtocol(
                multiaddr(address) as any,
                [invitationJoinV1],
                {
                  runOnLimitedConnection: true,
                  signal,
                },
              ),
            async (rawStream) => {
              const stream = rawStream;
              await writeStream(stream, [encodedRequest]);
              const acceptance = await readInvitationProtocolMessage(
                stream,
                decodeInvitationAcceptance,
                MAX_INVITATION_MESSAGE_BYTES,
              );
              assertInvitationAcceptanceUsable(acceptance);
              await assertInvitationAcceptanceMatches(
                acceptance,
                offer,
                request,
              );
              if (
                (await verifyInvitationAcceptance(
                  acceptance,
                  issuerPublicKey,
                  signatureProvider,
                )) !== true
              ) {
                throw new Error(
                  'invitation acceptance signature is invalid',
                );
              }
              await this._recipientInvitationReplayGuard.observeAcceptance(
                offer,
                request,
                acceptance,
              );
              return acceptance;
            },
          ),
      );
    await document.acceptInvitationBootstrap(
      {
        welcomeEpochId: accepted.welcomeEpochId,
        sealedWelcome: accepted.sealedWelcome,
        encryptedBootstrap: accepted.encryptedBootstrap,
      },
      issuerPublicKey,
      offer.role,
      acceptedRendezvous,
    );
    return document;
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
    // Return new document reference.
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
