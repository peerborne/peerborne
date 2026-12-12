import type {
  GossipSub,
  Message,
  SubscriptionChangeData,
} from '@libp2p/gossipsub';
import type { EventHandler } from '@libp2p/interface';
import {
  CoordinatedDocument,
  type CoordinatedAuthorityUpdateResult,
} from './coordinated-document.js';
import { MAX_DOCUMENT_SECURITY_FRAME_BYTES } from './document-security-wire.js';
import { isDocumentRedeliveryFrame } from './document-redelivery-wire.js';
import {
  isDocumentCatchUpCheckpointFrame,
  isDocumentCatchUpRefusalFrame,
  isDocumentCatchUpRequestFrame,
} from './document-catch-up-wire.js';
import { publicationRecipients } from './delivery-evidence.js';
import { copyUnsharedUint8Array } from './internal/bytes.js';

/** Above the 2 s a responder waits between answers to one member. */
export const REDELIVERY_MIN_SPACING_MS = 2_500;
/** One subscribing peer triggers at most one request in this interval. */
const REDELIVERY_PEER_DEBOUNCE_MS = 30_000;
const REDELIVERY_SETTLE_MS = [200, 800] as const;
/** A request soon after a frame applies shows its author the new heads. */
const REDELIVERY_ACKNOWLEDGE_MS = [1_000, 2_000] as const;
/**
 * An automatic request waits up to this long for received frames to be
 * processed, so answers do not repeat frames already on their way.
 */
const REDELIVERY_BACKLOG_WAIT_MS = 5_000;
const REDELIVERY_BACKLOG_POLL_MS = 250;
const REDELIVERY_PERIOD_MS = [30_000, 60_000] as const;
/** Non-authors answer in roster order, one step apart, so the first answer suppresses the rest. */
const REDELIVERY_RESPONSE_STEP_MS = 200;
const REDELIVERY_RESPONSE_MAX_RANK = 8;
const REDELIVERY_RESPONSE_JITTER_MS = [100, 200] as const;
/** A joining member asks for a checkpoint shortly after its first redelivery request. */
const CATCH_UP_SETTLE_MS = [1_000, 1_500] as const;
/** Answers to a redelivery request arrive within this, or it made no progress. */
const CATCH_UP_REDELIVERY_WAIT_MS = 3_000;
/** While no checkpoint arrives, requests back off from 5 s to 2 min. */
export const CATCH_UP_MIN_RETRY_MS = 5_000;
const CATCH_UP_MAX_RETRY_MS = 120_000;
/** Subscribing peers bring a joining member's next request forward at most this often. */
const CATCH_UP_PULL_INTERVAL_MS = 30_000;

function jitter([low, high]: readonly [number, number]): number {
  return low + Math.random() * (high - low);
}

export function unrefTimer(timer: ReturnType<typeof setTimeout>): void {
  (timer as { unref?: () => void }).unref?.();
}

/** GossipSub publisher of a message, for per-sender receive admission. */
export function gossipSender(message: Message): string {
  return message.type === 'signed' ? message.from.toString() : '';
}

/** Outcome of one coordinated publication pass. */
export interface SecurityPublicationReport {
  /** Publications handed to at least one topic peer in this pass. */
  readonly sent: number;
  /**
   * Whether publications stay queued: until a peer that proved it serves a
   * member receives them, or a member's signed request shows it holds them,
   * or until their frames are re-signed into the current group context.
   */
  readonly pending: boolean;
  /** Frames removed because they were sealed for an earlier context or authority. */
  readonly dropped: number;
}

/** A publish allowed with zero topic peers reports an empty recipient list. */
function securityPublicationReachedPeers(result: unknown): boolean {
  if (typeof result !== 'object' || result === null) return true;
  const recipients: unknown = Reflect.get(result, 'recipients');
  return !Array.isArray(recipients) || recipients.length > 0;
}

export interface CoordinatedTransportHost<DocType> {
  readonly documentPath: string;
  getTopic(): string;
  isSubscribed(): boolean;
  setSubscribed(value: boolean): void;
  isClosed(): boolean;
  isPreOpenAuthorityPathReserved(): boolean;
  setPreOpenAuthorityPathReserved(value: boolean): void;
  isActivationInProgress(): boolean;
  setActivationInProgress(value: boolean): void;
  validateDocumentPath(): Promise<boolean>;
  registerDocument(): void;
  getPubsub(): GossipSub;
  getLibp2p(): {
    peerId?: { toString(): string };
    addEventListener?: (type: string, listener: EventListener) => void;
    removeEventListener?: (type: string, listener: EventListener) => void;
  };
  getLocalPeerId(): string | undefined;
  closeDocument(): Promise<void>;
  fireStrictRemoteHandlers(rosterIsCurrent: () => boolean): Promise<void>;
  fireNonStrictRemoteHandlers(document: DocType): Promise<void>;
  fireStrictLocalHandlers(rosterIsCurrent: () => boolean): void;
  fireNonStrictLocalHandlers(document: DocType): void;
}

export class CoordinatedTransportSession<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  redeliveryTimer?: ReturnType<typeof setTimeout>;
  redeliveryDue = 0;
  redeliverySentAt = -Infinity;
  catchUpBackoff = CATCH_UP_MIN_RETRY_MS;

  private pubsubHandler: EventHandler<CustomEvent<Message>> | undefined;
  private securitySubscriptionHandler:
    | EventHandler<CustomEvent<SubscriptionChangeData>>
    | undefined;
  private securityDisconnectHandler?: EventHandler<CustomEvent<unknown>>;
  private redeliveryBackoff = REDELIVERY_MIN_SPACING_MS;
  private redeliveryHeldSeen = 0;
  private redeliveryDeferredUntil?: number;
  private readonly redeliveryPeers = new Map<string, number>();
  private redeliveryProgressTimer?: ReturnType<typeof setTimeout>;
  private redeliveryProgressMark = 0;
  private catchUpTimer?: ReturnType<typeof setTimeout>;
  private catchUpDue = 0;
  private catchUpSentAt = -Infinity;
  private catchUpRetryAt = -Infinity;
  private catchUpPulledAt = -Infinity;
  private catchUpForHeld = false;
  private securityPublicationTask?: Promise<SecurityPublicationReport>;
  private securityPublicationQueued?: Promise<SecurityPublicationReport>;

  constructor(
    private readonly engine: CoordinatedDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
    private readonly host: CoordinatedTransportHost<DocType>,
  ) {}

  async open(): Promise<boolean> {
    if (this.host.isSubscribed()) throw new Error('Document is already open');
    const engine = this.engine;
    const topic = this.host.getTopic();
    let registered = this.host.isPreOpenAuthorityPathReserved();
    let registering = false;
    try {
      if ((await this.host.validateDocumentPath()) !== true)
        throw new Error('Document path is not authorized');
      if (this.host.isClosed()) throw new Error('Coordinated document is closed');
      const pubsub = this.host.getPubsub();
      if (!registered) {
        registering = true;
        this.host.registerDocument();
        registered = true;
      }
      await engine.activate();
      if (this.host.isClosed()) throw new Error('Coordinated document is closed');
      this.pubsubHandler = (event) => {
        if (event.detail.topic !== topic) return;
        const data = event.detail.data;
        const from =
          event.detail.type === 'signed'
            ? event.detail.from.toString()
            : undefined;
        if (isDocumentRedeliveryFrame(data)) {
          void this.answerSecurityRedelivery(data, from).catch(() => {});
          return;
        }
        if (isDocumentCatchUpRequestFrame(data)) {
          void this.answerSecurityCatchUp(data, from).catch(() => {});
          return;
        }
        if (
          isDocumentCatchUpCheckpointFrame(data) ||
          isDocumentCatchUpRefusalFrame(data)
        ) {
          void this.receiveSecurityCatchUp(data, from).catch(() => {});
          return;
        }
        void this.receiveSecurityFrame(
          event.detail.data,
          gossipSender(event.detail),
        ).catch(() => {});
      };
      this.securitySubscriptionHandler = (event) => {
        if (
          !this.host.isSubscribed() ||
          !event.detail?.subscriptions?.some(
            (subscription) =>
              subscription.subscribe && subscription.topic === topic,
          )
        )
          return;
        void this.retrySecurityPublications().catch(() => {});
        const peer = String(event.detail.peerId);
        const now = Date.now();
        if (
          engine.needsJoinCatchUp() &&
          now - this.catchUpPulledAt >= CATCH_UP_PULL_INTERVAL_MS
        ) {
          this.catchUpPulledAt = now;
          this.scheduleSecurityCatchUp(jitter(CATCH_UP_SETTLE_MS), true);
        }
        if (
          now - (this.redeliveryPeers.get(peer) ?? -Infinity) <
          REDELIVERY_PEER_DEBOUNCE_MS
        )
          return;
        this.redeliveryPeers.delete(peer);
        this.redeliveryPeers.set(peer, now);
        if (this.redeliveryPeers.size > 256)
          this.redeliveryPeers.delete(
            this.redeliveryPeers.keys().next().value!,
          );
        this.scheduleSecurityRedelivery(jitter(REDELIVERY_SETTLE_MS));
      };
      this.securityDisconnectHandler = (event) => {
        this.redeliveryPeers.delete(String(event.detail));
      };
      this.host
        .getLibp2p()
        .addEventListener?.(
          'peer:disconnect',
          this.securityDisconnectHandler as EventListener,
        );
      pubsub.addEventListener('message', this.pubsubHandler as EventListener);
      pubsub.addEventListener(
        'subscription-change',
        this.securitySubscriptionHandler as EventListener,
      );
      pubsub.subscribe(topic);
      this.host.setSubscribed(true);
      void this.retrySecurityPublications().catch(() => {});
      this.scheduleSecurityRedelivery(jitter(REDELIVERY_SETTLE_MS));
      if (engine.needsJoinCatchUp())
        this.scheduleSecurityCatchUp(jitter(CATCH_UP_SETTLE_MS));
      return true;
    } catch (error) {
      if (registered) await this.host.closeDocument();
      else if (registering) await engine.close();
      throw error;
    }
  }

  closeTimers(): void {
    if (this.redeliveryTimer !== undefined) clearTimeout(this.redeliveryTimer);
    this.redeliveryTimer = undefined;
    if (this.redeliveryProgressTimer !== undefined)
      clearTimeout(this.redeliveryProgressTimer);
    this.redeliveryProgressTimer = undefined;
    if (this.catchUpTimer !== undefined) clearTimeout(this.catchUpTimer);
    this.catchUpTimer = undefined;
  }

  detachListeners(pubsub: GossipSub, topic: string): void {
    if (!this.pubsubHandler) return;
    if (this.host.isSubscribed()) {
      pubsub.unsubscribe(topic);
      this.host.setSubscribed(false);
    }
    pubsub.removeEventListener('message', this.pubsubHandler as EventListener);
    this.pubsubHandler = undefined;
    if (this.securitySubscriptionHandler)
      pubsub.removeEventListener(
        'subscription-change',
        this.securitySubscriptionHandler as EventListener,
      );
    this.securitySubscriptionHandler = undefined;
    if (this.securityDisconnectHandler)
      this.host
        .getLibp2p()
        .removeEventListener?.(
          'peer:disconnect',
          this.securityDisconnectHandler as EventListener,
        );
    this.securityDisconnectHandler = undefined;
  }

  async receiveSecurityFrame(
    frame: Uint8Array,
    sender?: string,
  ): Promise<boolean> {
    if (!this.host.isSubscribed())
      throw new Error('Coordinated document is not open');
    const engine = this.engine;
    let applied: boolean;
    try {
      applied = await engine.receive(frame, sender);
    } finally {
      if (engine.heldGeneration !== this.redeliveryHeldSeen) {
        this.redeliveryHeldSeen = engine.heldGeneration;
        this.redeliveryBackoff = REDELIVERY_MIN_SPACING_MS;
        this.scheduleSecurityRedelivery(jitter(REDELIVERY_SETTLE_MS));
      }
    }
    if (applied) {
      this.scheduleSecurityRedelivery(jitter(REDELIVERY_ACKNOWLEDGE_MS));
      const rosterIsCurrent = engine.captureStrictNotificationGuard();
      if (rosterIsCurrent) {
        await this.host.fireStrictRemoteHandlers(rosterIsCurrent);
        return true;
      }
      await this.host.fireNonStrictRemoteHandlers(engine.document);
    }
    return applied;
  }

  async requestSecurityCatchUp(): Promise<void> {
    const engine = this.catchUpEngine();
    if (!engine.topicCatchUpEnabled)
      throw new Error('Authenticated document catch-up is disabled');
    engine.resumeCatchUp();
    await this.sendSecurityCatchUp();
  }

  get securityCatchUpStaleRequests(): number {
    return this.engine.staleCatchUpRequests;
  }

  async createSecurityCatchUpRequest(): Promise<Uint8Array> {
    return this.catchUpEngine().createCatchUpRequest();
  }

  async createSecurityCatchUpCheckpoint(
    request: Uint8Array,
  ): Promise<Uint8Array> {
    return this.catchUpEngine().createCatchUpCheckpoint(request);
  }

  async applySecurityCatchUpCheckpoint(checkpoint: Uint8Array): Promise<void> {
    const engine = this.catchUpEngine();
    await engine.applyCatchUpCheckpoint(checkpoint);
    const rosterIsCurrent = engine.captureStrictNotificationGuard()!;
    void this.host.fireStrictRemoteHandlers(rosterIsCurrent).catch(() =>
      console.error(
        `Remote update handler failed for ${this.host.documentPath}`,
      ),
    );
  }

  async applySecurityAuthorityUpdate(
    encoded: Uint8Array,
  ): Promise<CoordinatedAuthorityUpdateResult> {
    if (!this.host.isSubscribed())
      throw new Error('Coordinated document is not open');
    const result = await this.engine.applyAuthorityUpdate(encoded);
    if (result.resent > 0 || result.waiting > 0)
      void this.retrySecurityPublications().catch(() => {});
    if (this.engine.needsJoinCatchUp())
      this.scheduleSecurityCatchUp(jitter(CATCH_UP_SETTLE_MS));
    return result;
  }

  async applySecurityAuthorityUpdateBeforeOpen(
    encoded: Uint8Array,
  ): Promise<void> {
    if (
      this.host.isActivationInProgress() ||
      this.host.isSubscribed() ||
      this.host.isClosed()
    )
      throw new Error('Authority recovery requires a fresh unopened document');
    const owned = copyUnsharedUint8Array(
      encoded,
      1,
      MAX_DOCUMENT_SECURITY_FRAME_BYTES,
      'authority update',
    );
    this.host.setActivationInProgress(true);
    try {
      if ((await this.host.validateDocumentPath()) !== true)
        throw new Error('Document path is not authorized');
      if (this.host.isClosed())
        throw new Error(
          'Authority recovery requires a fresh unopened document',
        );
      if (!this.host.isPreOpenAuthorityPathReserved()) {
        this.host.registerDocument();
        this.host.setPreOpenAuthorityPathReserved(true);
      }
      try {
        await this.engine.applyAuthorityUpdateBeforeOpen(owned);
        if (this.host.isClosed())
          throw new Error('Coordinated document is closed');
      } catch (error) {
        await this.host.closeDocument().catch(() => {});
        throw error;
      }
    } finally {
      this.host.setActivationInProgress(false);
    }
  }

  get securityRedeliveryStaleRequests(): number {
    return this.engine.staleRedeliveryRequests;
  }

  async requestSecurityRedelivery(): Promise<void> {
    if (!this.host.isSubscribed() || this.host.isClosed())
      throw new Error('Coordinated document is not open');
    const engine = this.engine;
    const peer = this.host.getLibp2p().peerId?.toString();
    if (!peer) return;
    this.redeliveryDeferredUntil = undefined;
    this.redeliverySentAt = Date.now();
    this.redeliveryBackoff = engine.hasHeldFrames()
      ? Math.min(this.redeliveryBackoff * 2, REDELIVERY_PERIOD_MS[0])
      : REDELIVERY_MIN_SPACING_MS;
    this.scheduleSecurityRedelivery(
      engine.hasHeldFrames()
        ? this.redeliveryBackoff
        : jitter(REDELIVERY_PERIOD_MS),
      true,
    );
    const frame = await engine.createRedeliveryRequest(peer);
    engine.assertPublicationDispatchAllowed();
    await this.host.getPubsub().publish(this.host.getTopic(), frame);
    if (engine.canRequestCatchUp() && engine.hasHeldFrames())
      this.awaitRedeliveryProgress(engine.heldProgress);
  }

  async retrySecurityPublications(): Promise<SecurityPublicationReport> {
    if (!this.host.isSubscribed())
      throw new Error('Coordinated document is not open');
    if (this.securityPublicationQueued) return this.securityPublicationQueued;
    const engine = this.engine;
    const topic = this.host.getTopic();
    const previous = this.securityPublicationTask ?? Promise.resolve();
    const task: Promise<SecurityPublicationReport> = previous
      .catch(() => {})
      .then(async () => {
        if (this.securityPublicationQueued === task)
          this.securityPublicationQueued = undefined;
        const pubsub = this.host.getPubsub();
        const unreachable =
          typeof pubsub.getSubscribers === 'function' &&
          pubsub.getSubscribers(topic).length === 0;
        if (unreachable) {
          const pending = await engine.hasQueuedPublications();
          if (pending !== undefined) return { sent: 0, pending, dropped: 0 };
        }
        let sent = 0,
          dropped = 0,
          waiting = false,
          undelivered = false;
        do {
          const batch = await engine.dispatchablePublications();
          dropped += batch.dropped;
          waiting = batch.waiting;
          undelivered = batch.undelivered;
          if (unreachable)
            return {
              sent,
              pending:
                batch.publications.length !== 0 || undelivered || waiting,
              dropped,
            };
          for (const { row, send } of batch.publications) {
            engine.assertPublicationDispatchAllowed();
            const result: unknown = await pubsub.publish(topic, send);
            if (!securityPublicationReachedPeers(result))
              return { sent, pending: true, dropped };
            if (
              !(await engine.publicationDispatched(
                row,
                send,
                publicationRecipients(result, this.host.getLocalPeerId()),
              ))
            )
              undelivered = true;
            sent++;
          }
        } while (await engine.continueResend());
        return { sent, pending: waiting || undelivered, dropped };
      })
      .finally(() => {
        if (this.securityPublicationTask === task)
          this.securityPublicationTask = undefined;
        if (this.securityPublicationQueued === task)
          this.securityPublicationQueued = undefined;
      });
    this.securityPublicationTask = task;
    this.securityPublicationQueued = task;
    return task;
  }

  async change(change: ChangeFnType, message?: string): Promise<void> {
    if (!this.host.isSubscribed())
      throw new Error('Coordinated document is not open');
    await this.engine.change(change, message);
    const rosterIsCurrent = this.engine.captureStrictNotificationGuard();
    if (rosterIsCurrent) {
      this.host.fireStrictLocalHandlers(rosterIsCurrent);
    } else {
      this.host.fireNonStrictLocalHandlers(this.engine.document);
    }
    try {
      await this.retrySecurityPublications();
    } catch {
      throw new Error(
        'Document change committed; call retrySecurityPublications to retry encrypted delivery',
      );
    }
  }

  private catchUpEngine() {
    if (!this.host.isSubscribed() || this.host.isClosed())
      throw new Error('Coordinated document is not open');
    return this.engine;
  }

  private async sendSecurityCatchUp(): Promise<void> {
    const engine = this.catchUpEngine();
    const peer = this.host.getLibp2p().peerId?.toString();
    if (!peer) return;
    const now = Date.now();
    this.catchUpSentAt = now;
    this.catchUpRetryAt = now + this.catchUpBackoff;
    this.scheduleSecurityCatchUp(this.catchUpBackoff, false, true);
    this.catchUpBackoff = Math.min(
      this.catchUpBackoff * 2,
      CATCH_UP_MAX_RETRY_MS,
    );
    const frame = await engine.createTopicCatchUpRequest(peer);
    engine.assertPublicationDispatchAllowed();
    await this.host.getPubsub().publish(this.host.getTopic(), frame);
  }

  private securityCatchUpNeeded(): boolean {
    if (
      !this.engine.canRequestCatchUp() ||
      !this.host.isSubscribed() ||
      this.host.isClosed()
    )
      return false;
    if (this.catchUpForHeld && !this.engine.hasHeldFrames())
      this.catchUpForHeld = false;
    return this.catchUpForHeld || this.engine.needsJoinCatchUp();
  }

  private scheduleSecurityCatchUp(
    delayMs: number,
    soon = false,
    replace = false,
  ): void {
    if (
      !this.engine.topicCatchUpEnabled ||
      !this.host.isSubscribed() ||
      this.host.isClosed()
    )
      return;
    const now = Date.now();
    const due = Math.max(
      now + delayMs,
      soon ? this.catchUpSentAt + CATCH_UP_MIN_RETRY_MS : this.catchUpRetryAt,
    );
    if (this.catchUpTimer !== undefined) {
      if (!replace && this.catchUpDue <= due) return;
      clearTimeout(this.catchUpTimer);
    }
    this.catchUpDue = due;
    this.catchUpTimer = setTimeout(() => {
      this.catchUpTimer = undefined;
      if (this.securityCatchUpNeeded())
        void this.sendSecurityCatchUp().catch(() => {});
    }, due - now);
    unrefTimer(this.catchUpTimer);
  }

  private resetSecurityCatchUp(): void {
    if (this.catchUpTimer !== undefined) clearTimeout(this.catchUpTimer);
    this.catchUpTimer = undefined;
    this.catchUpForHeld = false;
    this.catchUpRetryAt = -Infinity;
    this.catchUpBackoff = CATCH_UP_MIN_RETRY_MS;
  }

  private async answerSecurityCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<void> {
    if (!this.host.isSubscribed() || this.host.isClosed()) return;
    const checkpoint = await this.engine.answerTopicCatchUp(frame, from);
    if (!checkpoint || !this.host.isSubscribed() || this.host.isClosed())
      return;
    this.engine.assertPublicationDispatchAllowed();
    await this.host.getPubsub().publish(this.host.getTopic(), checkpoint);
  }

  private async receiveSecurityCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<void> {
    if (!this.host.isSubscribed() || this.host.isClosed()) return;
    if (isDocumentCatchUpRefusalFrame(frame)) {
      if (
        (await this.engine.receiveTopicCatchUpRefusal(frame, from)) &&
        this.catchUpTimer !== undefined
      ) {
        clearTimeout(this.catchUpTimer);
        this.catchUpTimer = undefined;
      }
      return;
    }
    if (!(await this.engine.receiveTopicCatchUp(frame, from))) return;
    if (!this.securityCatchUpNeeded()) this.resetSecurityCatchUp();
    const rosterIsCurrent = this.engine.captureStrictNotificationGuard()!;
    await this.host.fireStrictRemoteHandlers(rosterIsCurrent);
  }

  private awaitRedeliveryProgress(mark: number): void {
    if (!this.host.isSubscribed() || this.host.isClosed()) return;
    if (this.redeliveryProgressTimer !== undefined) {
      if (this.redeliveryProgressMark === mark) return;
      clearTimeout(this.redeliveryProgressTimer);
    }
    this.redeliveryProgressMark = mark;
    this.redeliveryProgressTimer = setTimeout(() => {
      this.redeliveryProgressTimer = undefined;
      if (
        !this.host.isSubscribed() ||
        this.host.isClosed() ||
        !this.engine.hasHeldFrames() ||
        this.engine.heldProgress !== mark
      )
        return;
      this.catchUpForHeld = true;
      this.scheduleSecurityCatchUp(0);
    }, CATCH_UP_REDELIVERY_WAIT_MS);
    unrefTimer(this.redeliveryProgressTimer);
  }

  private scheduleSecurityRedelivery(delayMs: number, replace = false): void {
    if (!this.host.isSubscribed() || this.host.isClosed()) return;
    const now = Date.now();
    const due = Math.max(
      now + delayMs,
      this.redeliverySentAt + REDELIVERY_MIN_SPACING_MS,
    );
    if (this.redeliveryTimer !== undefined) {
      if (!replace && this.redeliveryDue <= due) return;
      clearTimeout(this.redeliveryTimer);
    }
    this.redeliveryDue = due;
    this.redeliveryTimer = setTimeout(() => {
      this.redeliveryTimer = undefined;
      if (!this.host.isSubscribed() || this.host.isClosed()) return;
      const now = Date.now();
      this.redeliveryDeferredUntil ??= now + REDELIVERY_BACKLOG_WAIT_MS;
      if (
        this.engine.hasReceivedBacklog() &&
        now < this.redeliveryDeferredUntil
      ) {
        this.scheduleSecurityRedelivery(REDELIVERY_BACKLOG_POLL_MS);
        return;
      }
      this.redeliveryDeferredUntil = undefined;
      void this.requestSecurityRedelivery().catch(() => {});
    }, due - now);
    unrefTimer(this.redeliveryTimer);
  }

  private async answerSecurityRedelivery(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<void> {
    if (!this.host.isSubscribed() || this.host.isClosed()) return;
    const answer = await this.engine.answerRedelivery(frame, from);
    if (answer.delivered && this.host.isSubscribed() && !this.host.isClosed())
      void this.retrySecurityPublications().catch(() => {});
    const publish = async (frames: readonly Uint8Array[]) => {
      for (const value of frames) {
        if (!this.host.isSubscribed() || this.host.isClosed()) return;
        this.engine.assertPublicationDispatchAllowed();
        await this.host.getPubsub().publish(this.host.getTopic(), value);
      }
    };
    await publish(answer.own);
    if (answer.others.length === 0) return;
    await new Promise<void>((resolve) =>
      unrefTimer(
        setTimeout(
          resolve,
          Math.min(answer.rank, REDELIVERY_RESPONSE_MAX_RANK) *
            REDELIVERY_RESPONSE_STEP_MS +
            jitter(REDELIVERY_RESPONSE_JITTER_MS),
        ),
      ),
    );
    if (this.host.isSubscribed() && !this.host.isClosed())
      await publish(this.engine.unansweredRedeliveries(answer));
  }
}
