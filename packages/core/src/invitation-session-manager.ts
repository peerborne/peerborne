import { multiaddr } from '@multiformats/multiaddr';
import type { Libp2p } from 'libp2p';
import {
  AuthProvider,
  requireDeserializePublicKey,
  requireSerializePublicKey,
} from './auth-provider.js';
import type { PeerborneConfig } from './peerborne-config.js';
import type { PeerborneDocument } from './peerborne-document.js';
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
import { invitationJoinV1 } from './wire-protocols.js';
import { writeStream } from './stream-write.js';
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
  decodeInvitationOffer,
  digestInvitationJoinRequest,
  digestInvitationOffer,
  encodeInvitationJoinRequest,
  encodeInvitationOffer,
  signInvitationAcceptance,
  signInvitationJoinRequest,
  signInvitationOffer,
  verifyInvitationAcceptance,
  verifyInvitationJoinRequest,
  verifyInvitationOffer,
} from './invitation-wire.js';
import { InMemoryInvitationReplayGuard } from './invitation-replay-guard.js';
import { bytesToHex } from './internal/hex.js';
import { documentTopic } from './document-topic.js';

/** Default lifetime for a user-facing invitation offer. */
export const DEFAULT_INVITATION_TTL_MS = 15 * 60 * 1000;

/** Bound in-memory offer and retry state instead of accepting unbounded links. */
export const MAX_ACTIVE_INVITATION_OFFERS = 128;

/** Let a retry that raced the offer's expiry settle before rolling back. */
const UNSENT_ACCEPTANCE_ROLLBACK_GRACE_MS = 1_000;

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

export interface InvitationRegistration<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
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
  rollbackTimers?: Map<string, ReturnType<typeof setTimeout>>;
  replayGuard: InMemoryInvitationReplayGuard;
  acceptanceCoordinator: InMemoryInvitationAcceptanceCoordinator<InvitationAcceptanceV1>;
}

export interface InvitationSessionHost<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  getUserKey(): PrivateKey;
  getUserPublicKey(): PublicKey;
  getAuthProvider(): AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  getDocumentRegistry(): ReadonlyMap<
    string,
    PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >
  >;
  getConfig(): Readonly<PeerborneConfig> | null;
  isInitializationInFlight(): boolean;
  hasBeeKEMForkStore(): boolean;
  getLibp2p(): Libp2p;
  createDocument(
    documentId: string,
  ): PeerborneDocument<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  getSignatureProvider(): InvitationSignatureProvider<PrivateKey, PublicKey>;
  acceptInvitationOffer(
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
  >;
}

export class InvitationSessionManager<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly invitationRegistry = new Map<
    string,
    InvitationRegistration<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >
  >();
  private readonly unsentAcceptanceRollbacks = new Set<
    ReturnType<typeof setTimeout>
  >();
  readonly producedInvitationAcceptances = new WeakMap<
    object,
    Map<string, number>
  >();
  private readonly invitationCheckpoints = new WeakMap<
    object,
    {
      readonly beforeAcceptance: () => Promise<void>;
      readonly catchUpUntilMs: number;
      covered: string;
      settled: Promise<void>;
    }
  >();
  recipientInvitationReplayGuard = new InMemoryInvitationReplayGuard();
  readonly outboundInvitationRequests = new Map<
    string,
    { request: InvitationJoinRequestV1; expiresAtMs: number }
  >();
  pendingInvitationDocuments = new Map<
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

  constructor(
    private readonly host: InvitationSessionHost<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ) {}

  defaultSignatureProvider(): InvitationSignatureProvider<
    PrivateKey,
    PublicKey
  > {
    const authProvider = this.host.getAuthProvider();
    const serializePublicKey = requireSerializePublicKey(
      authProvider,
      'Public invitations',
    );
    return {
      sign: (data, privateKey) => authProvider.sign(data, privateKey),
      verify: (data, publicKey, signature) =>
        authProvider.verify(data, publicKey, signature),
      serializePublicKey,
    };
  }

  private signatureProvider(): InvitationSignatureProvider<
    PrivateKey,
    PublicKey
  > {
    return this.host.getSignatureProvider();
  }

  clear(): void {
    this.invitationRegistry.clear();
    for (const timer of this.unsentAcceptanceRollbacks) clearTimeout(timer);
    this.unsentAcceptanceRollbacks.clear();
    this.recipientInvitationReplayGuard = new InMemoryInvitationReplayGuard();
    this.outboundInvitationRequests.clear();
    this.pendingInvitationDocuments.clear();
  }

  private clearRegistrationRollbackTimers(
    registration: InvitationRegistration<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ): void {
    if (!registration.rollbackTimers) return;
    for (const timer of registration.rollbackTimers.values()) {
      clearTimeout(timer);
      this.unsentAcceptanceRollbacks.delete(timer);
    }
    registration.rollbackTimers.clear();
  }

  unregisterDocumentOffers(document: object): void {
    for (const [offerKey, registration] of this.invitationRegistry) {
      if (registration.document === document) {
        this.clearRegistrationRollbackTimers(registration);
        this.invitationRegistry.delete(offerKey);
      }
    }
  }

  pruneExpired(now = Date.now()): void {
    const documentRegistry = this.host.getDocumentRegistry();
    for (const [offerKey, registration] of this.invitationRegistry) {
      const unregistered =
        documentRegistry.get(registration.document.documentPath) !==
        registration.document;
      const superseded =
        registration.readerRevocationCount !== undefined &&
        registration.document.readerRevocationCount !==
          registration.readerRevocationCount;
      if (
        registration.offer.expiresAtMs <= now ||
        unregistered ||
        superseded
      ) {
        if (unregistered) {
          this.clearRegistrationRollbackTimers(registration);
        }
        this.invitationRegistry.delete(offerKey);
      }
    }
    for (const [offerKey, cached] of this.outboundInvitationRequests) {
      if (cached.expiresAtMs <= now) {
        this.outboundInvitationRequests.delete(offerKey);
      }
    }
  }

  async processInvitationJoin(
    request: InvitationJoinRequestV1,
    signal?: AbortSignal,
  ): Promise<InvitationAcceptanceV1> {
    const offerKey = bytesToHex(request.offerDigest);
    const registration = this.invitationRegistry.get(offerKey);
    if (!registration) {
      throw new Error('Invitation offer is unavailable');
    }

    const { offer } = registration;
    const assertRegistrationAvailable = (): void =>
      this.assertOfferAvailable(offerKey, registration);
    assertRegistrationAvailable();
    assertInvitationOfferUsable(offer);
    await assertInvitationJoinMatchesOffer(request, offer);

    const deserializePublicKey = requireDeserializePublicKey(
      this.host.getAuthProvider(),
      'Public invitations',
    );
    const signatureProvider = this.signatureProvider();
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
        assertRegistrationAvailable();
        assertInvitationOfferUsable(offer);
      },
      async () => {
        try {
          const acceptance = await this.buildInvitationAcceptance(
            registration,
            request,
            requestDigest,
            recipientPublicKey,
            signatureProvider,
            assertRegistrationAvailable,
            signal,
          );
          const existingTimer = registration.rollbackTimers?.get(
            request.recipient,
          );
          if (existingTimer !== undefined) {
            clearTimeout(existingTimer);
            this.unsentAcceptanceRollbacks.delete(existingTimer);
            registration.rollbackTimers?.delete(request.recipient);
          }
          const produced =
            this.producedInvitationAcceptances.get(registration.document) ??
            new Map<string, number>();
          produced.set(request.recipient, registration.readerRevocationCount);
          this.producedInvitationAcceptances.set(
            registration.document,
            produced,
          );
          return acceptance;
        } catch (error) {
          this.scheduleUnsentAcceptanceRollback(
            registration,
            request.recipient,
            recipientPublicKey,
          );
          throw error;
        }
      },
    );
  }

  private async buildInvitationAcceptance(
    registration: InvitationRegistration<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
    request: InvitationJoinRequestV1,
    requestDigest: Uint8Array,
    recipientPublicKey: PublicKey,
    signatureProvider: InvitationSignatureProvider<PrivateKey, PublicKey>,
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
      this.host.getUserKey(),
      this.host.getUserPublicKey(),
      signatureProvider,
    );
    await registration.replayGuard.observeAcceptance(
      offer,
      request,
      acceptance,
    );
    assertRegistrationAvailable();
    this.invitationCheckpoints.set(registration.document, {
      beforeAcceptance: registration.beforeAcceptance,
      catchUpUntilMs: invitationCatchUpEndsAt(expiresAtMs),
      covered,
      settled: Promise.resolve(),
    });
    return acceptance;
  }

  async checkpointInvitationCatchUp(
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
    const checkpoint = this.invitationCheckpoints.get(document);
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

  assertOfferAvailable(
    offerKey: string,
    expected = this.invitationRegistry.get(offerKey),
  ): void {
    const registration = this.invitationRegistry.get(offerKey);
    const unregistered =
      registration !== undefined &&
      this.host
        .getDocumentRegistry()
        .get(registration.document.documentPath) !== registration.document;
    if (
      registration === undefined ||
      registration !== expected ||
      unregistered ||
      registration.document.readerRevocationCount !==
        registration.readerRevocationCount
    ) {
      if (registration !== undefined && registration === expected) {
        if (unregistered) {
          this.clearRegistrationRollbackTimers(registration);
        }
        this.invitationRegistry.delete(offerKey);
      }
      throw new Error('Invitation offer is unavailable');
    }
    if (this.host.hasBeeKEMForkStore())
      registration.document.assertBeeKEMForkAdmission();
  }

  scheduleUnsentAcceptanceRollback(
    registration: InvitationRegistration<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
    recipientId: string,
    recipient: PublicKey,
  ): void {
    const timers = (registration.rollbackTimers ??= new Map());
    if (timers.has(recipientId)) return;
    const { document, offer } = registration;
    const timer = setTimeout(
      () => {
        this.unsentAcceptanceRollbacks.delete(timer);
        if (timers.get(recipientId) === timer) {
          timers.delete(recipientId);
        }
        if (Date.now() < offer.expiresAtMs) {
          this.scheduleUnsentAcceptanceRollback(
            registration,
            recipientId,
            recipient,
          );
          return;
        }
        if (
          this.host.getDocumentRegistry().get(document.documentPath) !==
            document ||
          this.producedInvitationAcceptances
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
    timers.set(recipientId, timer);
    this.unsentAcceptanceRollbacks.add(timer);
  }

  async createInvitationForDocument(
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
    if (
      this.host.getDocumentRegistry().get(document.documentPath) !== document
    ) {
      throw new Error('Invitations can only be created for an open document');
    }
    const readerRevocationCount = document.readerRevocationCount;
    const beforeAcceptance = options.beforeAcceptance;
    if (typeof beforeAcceptance !== 'function') {
      throw new TypeError(
        'Invitation creation requires a beforeAcceptance function that stores the founder checkpoint',
      );
    }
    if (this.host.getConfig()?.enableSigning === false) {
      throw new Error(
        'Initial-release invitations require application-level signing',
      );
    }
    assertInitialInvitationHistoryVisibility(document.historyVisibility);
    await document.assertCanCreateInitialInvitation();
    this.pruneExpired();
    if (this.invitationRegistry.size >= MAX_ACTIVE_INVITATION_OFFERS) {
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
      throw new Error(
        'Invitation creation requires at least one rendezvous address',
      );
    }
    const expiresInMs = options.expiresInMs ?? DEFAULT_INVITATION_TTL_MS;
    assertInvitationOfferLifetime(expiresInMs);
    if (options.role !== 'reader' && options.role !== 'editor') {
      throw new Error('Invitation role must be "reader" or "editor"');
    }

    const signatureProvider = this.signatureProvider();
    const serializePublicKey = signatureProvider.serializePublicKey;
    const now = Date.now();
    const unsigned: UnsignedInvitationOfferV1 = {
      version: 1,
      invitationId: crypto.getRandomValues(
        new Uint8Array(INVITATION_ID_LENGTH),
      ),
      documentId: document.documentPath,
      issuer: await serializePublicKey(this.host.getUserPublicKey()),
      role: options.role,
      issuedAtMs: now,
      expiresAtMs: now + expiresInMs,
      rendezvous: Array.from(options.rendezvous),
    };
    const offer = await signInvitationOffer(
      unsigned,
      this.host.getUserKey(),
      this.host.getUserPublicKey(),
      signatureProvider,
    );
    const encodedOffer = encodeInvitationOffer(offer);
    const registeredOffer = decodeInvitationOffer(encodedOffer);
    const offerKey = bytesToHex(await digestInvitationOffer(registeredOffer));
    this.pruneExpired();
    if (
      this.host.getDocumentRegistry().get(document.documentPath) !== document
    ) {
      throw new Error('Invitation document closed before offer registration');
    }
    if (this.host.hasBeeKEMForkStore()) document.assertBeeKEMForkAdmission();
    if (this.invitationRegistry.size >= MAX_ACTIVE_INVITATION_OFFERS) {
      throw new Error(
        `Cannot create more than ${MAX_ACTIVE_INVITATION_OFFERS} active invitations`,
      );
    }
    this.invitationRegistry.set(offerKey, {
      offer: registeredOffer,
      document,
      readerRevocationCount,
      beforeAcceptance,
      rollbackTimers: new Map(),
      replayGuard: new InMemoryInvitationReplayGuard(),
      acceptanceCoordinator: new InMemoryInvitationAcceptanceCoordinator(),
    });
    return decodeInvitationOffer(encodedOffer);
  }

  async acceptInvitation(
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
    if (this.host.isInitializationInFlight()) {
      throw new Error(
        'Cannot accept an invitation while initialization is active',
      );
    }
    if (this.host.getConfig()?.enableSigning === false) {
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
    const targetTopic = documentTopic(
      documentId,
      this.host.getConfig()?.pubsubDocumentPrefix,
    );
    const hasTopicCollision = (
      registry: ReadonlyMap<string, unknown>,
    ): boolean => {
      for (const existingPath of registry.keys()) {
        if (
          documentTopic(
            existingPath,
            this.host.getConfig()?.pubsubDocumentPrefix,
          ) === targetTopic
        ) {
          return true;
        }
      }
      return false;
    };
    if (
      this.host.getDocumentRegistry().has(documentId) ||
      this.pendingInvitationDocuments.has(documentId) ||
      hasTopicCollision(this.host.getDocumentRegistry()) ||
      hasTopicCollision(this.pendingInvitationDocuments)
    ) {
      throw new Error(
        `Cannot accept an invitation for active document "${documentId}"`,
      );
    }

    const document = this.host.createDocument(documentId);
    this.pendingInvitationDocuments.set(documentId, document);
    try {
      return await this.host.acceptInvitationOffer(
        offer,
        frozenKemKeyPair,
        document,
      );
    } catch (error) {
      if (this.host.hasBeeKEMForkStore()) await document.close().catch(() => {});
      throw error;
    } finally {
      if (this.pendingInvitationDocuments.get(documentId) === document) {
        this.pendingInvitationDocuments.delete(documentId);
      }
    }
  }

  async acceptInvitationOffer(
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
      this.host.getAuthProvider(),
      'Public invitations',
    );
    const signatureProvider = this.signatureProvider();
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

    await document.setKemKeyPair(kemKeyPair);
    const recipientKemPublicKey = document.getKemPublicKeyRaw();
    if (!recipientKemPublicKey) {
      throw new Error('Invitation recipient KEM public key is unavailable');
    }
    const serializePublicKey = signatureProvider.serializePublicKey;
    const offerDigest = await digestInvitationOffer(offer);
    const offerKey = bytesToHex(offerDigest);
    const recipient = await serializePublicKey(this.host.getUserPublicKey());
    if (recipient === offer.issuer) {
      throw new Error('Invitation recipient must use a distinct identity');
    }
    this.pruneExpired();
    const cachedRequest = this.outboundInvitationRequests.get(offerKey);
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
        this.outboundInvitationRequests.size >= MAX_ACTIVE_INVITATION_OFFERS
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
        this.host.getUserKey(),
        this.host.getUserPublicKey(),
        signatureProvider,
      );
      this.pruneExpired();
      if (
        this.outboundInvitationRequests.size >= MAX_ACTIVE_INVITATION_OFFERS
      ) {
        throw new Error(
          `Cannot track more than ${MAX_ACTIVE_INVITATION_OFFERS} invitation retries`,
        );
      }
      this.outboundInvitationRequests.set(offerKey, {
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
              this.host.getLibp2p().dialProtocol(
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
              await this.recipientInvitationReplayGuard.observeAcceptance(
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
}
