/**
 * Automatic catch-up ("anti-entropy") for default, non-coordinated sync.
 *
 * A document asks members for missed updates with the existing signed sync
 * request. It asks when it opens, when a peer subscribed to its topic
 * connects, when the CRDT buffers changes whose dependencies are missing,
 * when a frame names a change that cannot be fetched, when a member
 * advertises a head it does not hold, when a writer's load notice shows that
 * this replica lacks some of its state, and periodically with jitter. When a
 * detected gap outlives a request and the evidence is strong enough, it
 * loads through the authenticated V4 load path, preferring a writer that
 * advertised newer state. A request also follows a frame that added a
 * change, so that its author learns a member holds it.
 */

import {
  LoadQuorumFailedError,
  type LoadQuorumFailedReason,
} from './load-quorum.js';

/** Why a catch-up request was scheduled. */
export type AntiEntropyTrigger =
  | 'open'
  | 'peer-subscribed'
  | 'pending-changes'
  | 'missing-change'
  | 'advertised-state'
  | 'load-notice'
  | 'acknowledgment'
  | 'periodic';

/** Tuning for automatic catch-up. Every field is optional in `PeerborneConfig`. */
export interface AntiEntropyConfig {
  /** Run automatic catch-up for default documents. Default: true. */
  enabled: boolean;
  /**
   * Mean delay between periodic requests. Each delay is drawn uniformly from
   * two thirds to four thirds of this value. Default: 45 000 ms (30-60 s).
   */
  intervalMs: number;
  /**
   * Minimum delay between this document's requests. It doubles while a
   * detected gap persists, up to `intervalMs`. A request that acknowledges
   * an applied change waits only the 2000 ms sync-request rate limit.
   * Default: 5000 ms; at least that rate limit.
   */
  minRequestIntervalMs: number;
  /**
   * One member, or one peer seen as a member, triggers at most one request
   * per kind of signal within this window; all other peers share one window.
   * Default: 30 000 ms.
   */
  peerCooldownMs: number;
  /** Load once a detected gap outlives a request by this long. Default: 15 000 ms. */
  loadAfterMs: number;
  /**
   * Minimum delay between this document's loads. It doubles after each load
   * that leaves the gap open, up to 64 times, and is reset only by a repair.
   * After the third load of a gap that a responder answered without
   * corroboration it is 64 times. A member's verified advertisement or notice
   * undoes the doublings of loads that reached no responder, at most once
   * per member every 5 minutes, doubling to 2 hours. Default: 60 000 ms.
   */
  loadIntervalMs: number;
}

export const defaultAntiEntropyConfig: Readonly<AntiEntropyConfig> =
  Object.freeze({
    enabled: true,
    intervalMs: 45_000,
    minRequestIntervalMs: 5_000,
    peerCooldownMs: 30_000,
    loadAfterMs: 15_000,
    loadIntervalMs: 60_000,
  });

const MIN_REQUEST_INTERVAL_MS = 2_000;

const MAX_DELAY_MS = 24 * 60 * 60 * 1000;

/**
 * Validate a partial configuration and merge it over the defaults.
 *
 * @throws {TypeError} If the value is not a plain object, a field is unknown,
 *   or `enabled` is not a boolean.
 * @throws {RangeError} If a delay is not an integer in range.
 */
export function resolveAntiEntropyConfig(
  overrides?: Partial<AntiEntropyConfig>,
): AntiEntropyConfig {
  if (overrides === undefined) return { ...defaultAntiEntropyConfig };
  if (
    typeof overrides !== 'object' ||
    overrides === null ||
    Array.isArray(overrides)
  ) {
    throw new TypeError('antiEntropy must be an object');
  }
  const config: AntiEntropyConfig = { ...defaultAntiEntropyConfig };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) continue;
    if (key === 'enabled') {
      if (typeof value !== 'boolean')
        throw new TypeError('antiEntropy.enabled must be a boolean');
      config.enabled = value;
      continue;
    }
    if (!(key in defaultAntiEntropyConfig))
      throw new TypeError(`Unknown antiEntropy option: ${key}`);
    if (
      typeof value !== 'number' ||
      !Number.isSafeInteger(value) ||
      value < 1_000 ||
      value > MAX_DELAY_MS
    )
      throw new RangeError(
        `antiEntropy.${key} must be an integer from 1000 to ${MAX_DELAY_MS}`,
      );
    config[key as Exclude<keyof AntiEntropyConfig, 'enabled'>] = value;
  }
  if (config.minRequestIntervalMs < MIN_REQUEST_INTERVAL_MS)
    throw new RangeError(
      `antiEntropy.minRequestIntervalMs must be at least ${MIN_REQUEST_INTERVAL_MS}`,
    );
  if (config.minRequestIntervalMs > config.intervalMs)
    throw new RangeError(
      'antiEntropy.minRequestIntervalMs must not exceed intervalMs',
    );
  return config;
}

export type AntiEntropyRequestOutcome = 'sent' | 'rate-limited' | 'not-ready';
export type AntiEntropyLoadOutcome = 'loaded' | 'not-served' | 'failed';

/** Something automatic catch-up did. */
export type AntiEntropyEvent =
  | {
      readonly type: 'gap';
      readonly at: number;
      readonly trigger: AntiEntropyTrigger;
    }
  | {
      readonly type: 'request';
      readonly at: number;
      readonly triggers: readonly AntiEntropyTrigger[];
      readonly outcome: AntiEntropyRequestOutcome | 'failed';
    }
  | {
      readonly type: 'load';
      readonly at: number;
      readonly peer?: string;
      readonly outcome: AntiEntropyLoadOutcome;
    }
  /** Every signal of the gap was resolved: its heads and changes are held. */
  | { readonly type: 'repaired'; readonly at: number; readonly afterMs: number }
  /**
   * The gap closed without being resolved: an advertisement expired or a
   * load left its head or change unknown. Backoff is kept.
   */
  | {
      readonly type: 'abandoned';
      readonly at: number;
      readonly afterMs: number;
    };

/** A point-in-time view of automatic catch-up for one document. */
export interface AntiEntropyStatus {
  readonly enabled: boolean;
  readonly running: boolean;
  readonly phase: 'idle' | 'requesting' | 'loading';
  /**
   * A detected gap (missing dependencies, unfetched changes, newer advertised
   * state or a writer's load notice) is open.
   */
  readonly gap: boolean;
  readonly requests: number;
  readonly loads: number;
  /** Signals dropped by a cooldown or penalty, and periodic requests postponed by an equivalent request. */
  readonly suppressed: number;
  readonly lastRequestAt?: number;
  readonly lastLoad?: Readonly<{
    at: number;
    peer?: string;
    outcome: AntiEntropyLoadOutcome;
  }>;
  readonly nextRunAt?: number;
}

export type AntiEntropyHandler = (
  event: AntiEntropyEvent,
  status: AntiEntropyStatus,
) => void;

export const disabledAntiEntropyStatus: AntiEntropyStatus = Object.freeze({
  enabled: false,
  running: false,
  phase: 'idle',
  gap: false,
  requests: 0,
  loads: 0,
  suppressed: 0,
});

/** Document operations that automatic catch-up drives. */
export interface AntiEntropyHost {
  /** Publish one signed sync request through the existing rate limit. */
  request(): Promise<AntiEntropyRequestOutcome>;
  /** The CRDT holds remote changes waiting for missing dependencies. */
  hasPendingChanges(): boolean;
  /** The change CID is held or covered by held state. */
  isKnown(cid: string): boolean;
  /** An authenticated load can be attempted. */
  canLoad(): boolean;
  isConnected(peer: string): boolean;
  /** Check that the writer authorization and advertisement are still current. */
  canLoadFromSoleWriter?(writer: SoleWriterAdvertisement): boolean;
  /** Run the authenticated load, preferring `peer`, until `signal` aborts. */
  load(
    peer: string | undefined,
    signal: AbortSignal,
    soleWriter?: SoleWriterAdvertisement,
  ): Promise<boolean>;
}

/**
 * A verified sync request from the document's sole writer, or from the only
 * writer besides this replica's own writer key, such as a founder for its one
 * collaborator. No other writer could corroborate that writer's state.
 */
export interface SoleWriterAdvertisement {
  readonly member: string;
  readonly peer: string;
  readonly writerVersion: number;
  readonly issuedAtMs: number;
  /**
   * The witness is this replica's own writer key, signed on another of its
   * devices. Its load trusts only that key, from that peer, however many
   * other writers exist.
   */
  readonly ownKey?: boolean;
}

export interface AntiEntropyClock {
  now(): number;
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  random(): number;
}

const systemClock: AntiEntropyClock = {
  now: () => Date.now(),
  setTimeout(callback, ms) {
    const handle = setTimeout(callback, ms) as unknown as { unref?(): void };
    handle.unref?.();
    return handle;
  },
  clearTimeout: (handle) =>
    clearTimeout(handle as ReturnType<typeof setTimeout>),
  random: () => Math.random(),
};

// Tokens a periodic request leaves for gap-driven ones.
const RESERVED_REQUEST_TOKENS = 4;
// Share of the request rate that periodic requests are planned for.
const PERIODIC_REQUEST_SHARE = 0.5;
// An acknowledgment follows the first change it covers by one to two seconds.
const ACKNOWLEDGMENT_DELAY_MS = 1_000;

/**
 * Work shared by every document of one Peerborne instance: a token bucket for
 * catch-up requests, the periodic interval scale, and bounds on concurrent
 * loads and per-peer load rate.
 */
export class AntiEntropyBudget {
  private tokens: number;
  private refilledAt?: number;
  private loads = 0;
  private documents = 0;
  private waiting = 0;
  private readonly peerLoads = new Map<string, number>();

  constructor(
    private readonly requestsPerSecond = 4,
    private readonly burst = 16,
    private readonly maxConcurrentLoads = 1,
    private readonly peerLoadSpacingMs = 10_000,
  ) {
    this.tokens = burst;
  }

  /** Count an open document until the returned function is called. */
  register(): () => void {
    this.documents++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.documents--;
    };
  }

  get openDocuments(): number {
    return this.documents;
  }

  /**
   * Factor that stretches each document's periodic interval so all open
   * documents together plan at most half of the request rate.
   */
  periodicScale(intervalMs: number): number {
    const capacity =
      (this.requestsPerSecond * PERIODIC_REQUEST_SHARE * intervalMs) / 1000;
    return Math.max(1, this.documents / capacity);
  }

  /**
   * Take a request token. A periodic request leaves a reserve for requests
   * that a detected gap or a new peer triggered.
   */
  takeRequest(now: number, periodic = false): boolean {
    if (this.refilledAt !== undefined && now > this.refilledAt) {
      this.tokens = Math.min(
        this.burst,
        this.tokens + ((now - this.refilledAt) * this.requestsPerSecond) / 1000,
      );
    }
    this.refilledAt = now;
    if (this.tokens < 1 + (periodic ? RESERVED_REQUEST_TOKENS : 0))
      return false;
    this.tokens--;
    return true;
  }

  /** A document starts or stops waiting for a token. */
  wait(waiting: boolean): void {
    this.waiting = Math.max(0, this.waiting + (waiting ? 1 : -1));
  }

  /** Delay before a waiting document asks again, spread over the queue. */
  retryDelay(random: number): number {
    return Math.max(
      250,
      ((1 + this.waiting) / this.requestsPerSecond) * 1000 * (0.5 + random),
    );
  }

  acquireLoad(peer: string | undefined, now: number): (() => void) | undefined {
    if (this.loads >= this.maxConcurrentLoads) return;
    if (peer !== undefined) {
      const last = this.peerLoads.get(peer);
      if (last !== undefined && now - last < this.peerLoadSpacingMs) return;
      remember(this.peerLoads, peer, now, MAX_TRACKED_PEERS);
    }
    this.loads++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.loads--;
    };
  }
}

const budgets = new WeakMap<object, AntiEntropyBudget>();

/** The budget shared by the documents of `owner`, usually a Peerborne instance. */
export function antiEntropyBudgetFor(owner: object): AntiEntropyBudget {
  let budget = budgets.get(owner);
  if (budget === undefined) {
    budget = new AntiEntropyBudget();
    budgets.set(owner, budget);
  }
  return budget;
}

const MAX_TRACKED_PEERS = 256;
const MAX_ADVERTISERS = 32;
const MAX_MISSING_CHANGES = 64;
const MAX_UNRESOLVED_CHANGES = 256;
const MAX_REQUEST_BACKOFF = 8;
const MAX_LOAD_BACKOFF = 64;
const MAX_ADVERTISEMENT_CHECKS = 4;
const ADVERTISEMENT_CHECK_REFILL_MS = 2_000;
// This many equivalent advertisements substitute for local evidence.
const CORROBORATING_MEMBERS = 2;
// Answered uncorroborated loads per gap before the next waits the longest backoff.
const MAX_LOCAL_GAP_LOADS = 3;
const MEMBER_PEER_TTL_MS = 60 * 60 * 1000;
const UNRESOLVED_CHANGE_TTL_MS = 60 * 60 * 1000;
const MEMBER_PENALTY_MS = 5 * 60 * 1000;
const MAX_MEMBER_PENALTY_MS = 2 * 60 * 60 * 1000;
/**
 * A catch-up load is aborted after this long, and its load slot is released
 * even if the load ignores the abort, so other repairs can proceed. Each block
 * a load fetches has its own stall deadline, so this only bounds a load that
 * stops making progress some other way.
 */
export const CATCH_UP_LOAD_DEADLINE_MS = 5 * 60_000;
const UNKNOWN_PEER = '\0unknown';
const GAP_TRIGGERS: readonly AntiEntropyTrigger[] = [
  'pending-changes',
  'missing-change',
  'advertised-state',
  'load-notice',
];

interface Advertisement {
  readonly peer: string;
  readonly head: string;
  readonly writer: boolean;
  readonly at: number;
  readonly soleWriter?: SoleWriterAdvertisement;
  /** Signed by this replica's own key, which is never penalized. */
  readonly own: boolean;
}

// Load failures that show a responder served state it could not back: a
// response that contradicted its advertisement or named blocks it could not
// serve, or authorities that disagree. A load that reached no responder, a
// failure to reach one, a timeout or a local conflict blames nobody and only
// backs off.
const BLAMED_LOAD_FAILURES: ReadonlySet<LoadQuorumFailedReason> = new Set<
  LoadQuorumFailedReason
>([
  'bind-check-failed-all-agreeing-peers',
  'divergent-authority',
  'no-agreement',
  'conflicting-quorum',
]);

function blamesResponder(error: unknown): boolean {
  return (
    error instanceof LoadQuorumFailedError &&
    BLAMED_LOAD_FAILURES.has(error.reason)
  );
}

interface LoadNoticeRecord {
  readonly peer: string;
  /** When the member's notice was first recorded while this gap is open. */
  readonly at: number;
  readonly held: () => boolean;
  readonly soleWriter?: SoleWriterAdvertisement;
  /** Signed by this replica's own key, which is never penalized. */
  readonly own: boolean;
}

function holds(notice: LoadNoticeRecord): boolean {
  try {
    return notice.held();
  } catch {
    return false;
  }
}

/** Settle with `work`, or reject once `signal` aborts, whichever is first. */
function untilAborted<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason);
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
    void Promise.resolve(work)
      .then(resolve, reject)
      .finally(() => signal.removeEventListener('abort', onAbort));
  });
}

function remember<V>(
  map: Map<string, V>,
  key: string,
  value: V,
  limit: number,
): void {
  map.delete(key);
  map.set(key, value);
  if (map.size > limit) map.delete(map.keys().next().value!);
}

/**
 * Schedules automatic catch-up for one open document.
 *
 * Advertisements are keyed by the verified member that sent them, so one
 * identity counts once however many PeerIds it uses. A head only one member
 * advertises is asked for over gossip but never loaded for, unless that member
 * is the sole writer; a load needs two members advertising the same head,
 * local evidence (pending CRDT state or an unfetched change), or a current
 * sole-writer advertisement, which is preferred to local evidence. A writer's
 * load notice counts as that writer advertising state this replica lacks
 * until the replica holds it; notices from two writers corroborate each
 * other, and a head advertisement never retracts a notice. After three
 * loads that a responder answered without corroboration, a gap that stays
 * open waits the longest load backoff between loads. A load that leaves an
 * advertised head or a change unknown penalizes that member, or remembers that
 * change as unresolvable, and closes that part of the gap as abandoned rather
 * than repaired. A load that reached no responder, or failed only to reach
 * one or in time, blames no member, leaves unfetched changes open and only
 * doubles the backoff. Until a load from the peer it tried is answered, an
 * advertisement or notice from that peer expires without a penalty, as does
 * one whose peer is disconnected. Neither expires while a load that may
 * reach its peer runs, so that load's outcome decides first. Time this
 * replica's timer spends overdue, while its event loop is blocked or its
 * process suspended, does not count toward either expiry. A member's next
 * verified advertisement or notice undoes those doublings, at most once per
 * member per window unless a load ran while that member was disconnected.
 * This replica's own key is never penalized.
 */
export class AntiEntropy {
  private closed = false;
  private timer: unknown;
  private timerAt?: number;
  /** When the armed timer is due: `timerAt`, or when it was armed if later. */
  private timerDueAt?: number;
  private phase: AntiEntropyStatus['phase'] = 'idle';
  private readonly triggers = new Set<AntiEntropyTrigger>();
  private triggerReadyAt = 0;
  private periodicAt = 0;
  private periodicPostponed = false;
  private waitingForToken = false;
  private requestRetryAt = 0;
  private lastRequestAt?: number;
  private requestBackoff = 0;
  private acknowledgmentAt?: number;
  private acknowledgments = 0;
  private readonly peerSignals = new Map<string, number>();
  private readonly memberPeers = new Map<string, number>();
  private readonly advertised = new Map<string, Advertisement>();
  private readonly noticed = new Map<string, LoadNoticeRecord>();
  private readonly penalties = new Map<
    string,
    { readonly until: number; readonly strikes: number }
  >();
  private readonly missing = new Set<string>();
  private readonly unresolved = new Map<string, number>();
  /** Peers whose last catch-up load reached no responder. */
  private readonly unreached = new Map<string, number>();
  private gapSince?: number;
  private gapRequestAt?: number;
  private gapTrigger: AntiEntropyTrigger = 'periodic';
  private gapAbandoned = false;
  private localGapLoads = 0;
  private loadNotBefore = 0;
  private loadBackoff = 1;
  /** The load backoff that loads a responder answered set on their own. */
  private answeredLoadBackoff = 1;
  private readonly backoffRestores = new Map<
    string,
    {
      readonly until: number;
      readonly restores: number;
      readonly peer: string;
      /** A load ran while `peer` was disconnected. */
      readonly unreachable: boolean;
    }
  >();
  private loading?: {
    readonly controller: AbortController;
    /** The peer the load targets, or undefined when any peer may answer. */
    readonly peer: string | undefined;
  };
  private requests = 0;
  private loads = 0;
  private suppressed = 0;
  private lastLoad?: AntiEntropyStatus['lastLoad'];
  private advertisementTokens = MAX_ADVERTISEMENT_CHECKS;
  private advertisementCheckedAt?: number;
  private readonly closeCallbacks: Array<() => void> = [];
  private releaseBudget?: () => void;

  constructor(
    private readonly config: AntiEntropyConfig,
    private readonly host: AntiEntropyHost,
    private readonly budget: AntiEntropyBudget,
    private readonly onEvent: (event: AntiEntropyEvent) => void = () => {},
    private readonly clock: AntiEntropyClock = systemClock,
  ) {}

  /** Schedule the first request and the periodic cycle. */
  start(): void {
    if (this.closed || this.releaseBudget) return;
    this.releaseBudget = this.budget.register();
    this.periodicAt = this.clock.now() + this.jitteredInterval();
    this.trigger('open');
  }

  /** Stop scheduling and abort a load in progress. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.clearTimer();
    this.loading?.controller.abort(new Error('Document closed'));
    this.releaseBudget?.();
    if (this.waitingForToken) this.budget.wait(false);
    this.triggers.clear();
    this.advertised.clear();
    this.noticed.clear();
    this.missing.clear();
    for (const callback of this.closeCallbacks.splice(0)) callback();
  }

  /** Run `callback` once when catch-up closes, for example to remove listeners. */
  onClose(callback: () => void): void {
    if (this.closed) callback();
    else this.closeCallbacks.push(callback);
  }

  status(): AntiEntropyStatus {
    return Object.freeze({
      enabled: true,
      running: !this.closed,
      phase: this.phase,
      gap: this.gapSince !== undefined,
      requests: this.requests,
      loads: this.loads,
      suppressed: this.suppressed,
      ...(this.lastRequestAt === undefined
        ? {}
        : { lastRequestAt: this.lastRequestAt }),
      ...(this.lastLoad === undefined ? {} : { lastLoad: this.lastLoad }),
      ...(this.timerAt === undefined ? {} : { nextRunAt: this.timerAt }),
    });
  }

  /** `peer` sent a verified member request or writer frame. */
  memberPeer(peer: string): void {
    if (this.closed || peer === '') return;
    remember(this.memberPeers, peer, this.clock.now(), MAX_TRACKED_PEERS);
  }

  /**
   * A peer subscribed to the document topic, for example after reconnecting.
   * Topic names are public, so a peer that this node did not dial (`dialed`)
   * and has not recently seen as a member shares one cooldown with every
   * other such peer.
   */
  peerSubscribed(peer: string, dialed = false): void {
    const seen = this.memberPeers.get(peer);
    const known =
      dialed ||
      (seen !== undefined && this.clock.now() - seen < MEMBER_PEER_TTL_MS);
    this.trigger('peer-subscribed', known ? peer : UNKNOWN_PEER);
  }

  /** Remote state was applied; check whether the CRDT is waiting for dependencies. */
  remoteStateApplied(): void {
    if (this.closed) return;
    if (this.gapSince === undefined) {
      if (this.host.hasPendingChanges()) this.gap('pending-changes');
      return;
    }
    if (this.refreshGap() && this.host.hasPendingChanges())
      this.trigger('pending-changes');
    else this.arm();
  }

  /**
   * A frame added a change that this replica did not hold. A request follows
   * one to two seconds later, and at least two seconds after the previous
   * request, so the change's author sees a request signed by this member,
   * from its own PeerId, that names the change, even when GossipSub carried
   * the frame only through a relay. Changes applied before that request
   * share it.
   */
  acknowledge(): void {
    if (this.closed) return;
    this.acknowledgments++;
    this.acknowledgmentAt ??=
      this.clock.now() + ACKNOWLEDGMENT_DELAY_MS * (1 + this.clock.random());
    this.arm();
  }

  /** A frame named a change that could not be fetched. */
  missingChange(cid: string): void {
    if (this.closed || this.host.isKnown(cid)) return;
    const unresolvedUntil = this.unresolved.get(cid);
    if (unresolvedUntil !== undefined && unresolvedUntil > this.clock.now()) {
      this.suppressed++;
      return;
    }
    this.missing.delete(cid);
    this.missing.add(cid);
    if (this.missing.size > MAX_MISSING_CHANGES)
      this.missing.delete(this.missing.values().next().value!);
    this.gap('missing-change');
  }

  /**
   * Whether `member`'s advertisement of `head` should be verified and
   * recorded. Callers ask before spending a signature verification. One
   * member is admitted once per cooldown, not while it is penalized, and at
   * most four checks are admitted at once, refilled at one per two seconds.
   */
  admitAdvertisement(member: string, head: string): boolean {
    if (this.closed || this.host.isKnown(head)) return false;
    const previous = this.advertised.get(member);
    if (
      previous?.head === head &&
      (previous.soleWriter === undefined ||
        this.canLoadFromSoleWriter(previous.soleWriter))
    )
      return false;
    const now = this.clock.now();
    const penalty = this.penalties.get(member);
    if (
      (penalty !== undefined && penalty.until > now) ||
      !this.peerSignalAllowed('advertised-state', member, now) ||
      !this.takeAdvertisementCheck(now)
    ) {
      this.suppressed++;
      return false;
    }
    return true;
  }

  /**
   * A verified request from `member`, sent by `peer`, names `head` as its
   * own head, and this replica lacks it. It replaces that member's earlier
   * advertisement. `own` marks a request signed by this replica's own key on
   * another of its devices, which an unresolved head never penalizes.
   */
  advertisement(
    member: string,
    peer: string,
    head: string,
    writer: boolean,
    soleWriter?: Pick<SoleWriterAdvertisement, 'writerVersion' | 'issuedAtMs'>,
    own = false,
  ): void {
    if (this.closed || this.host.isKnown(head)) return;
    remember(
      this.advertised,
      member,
      {
        peer,
        head,
        writer,
        at: this.clock.now(),
        soleWriter:
          writer && soleWriter ? { ...soleWriter, member, peer } : undefined,
        own,
      },
      MAX_ADVERTISERS,
    );
    this.restoreLoadBackoff(member, peer);
    this.gap('advertised-state', member);
  }

  /**
   * Whether a load notice from writer `member` should be verified. Like an
   * advertisement, one member is admitted once per cooldown and not while it
   * is penalized, within the shared verification budget. A notice that
   * claims this replica's own key (`own`) is never held back by a penalty,
   * which an unresolved advertisement from another of its devices can earn.
   */
  admitLoadNotice(member: string, own = false): boolean {
    if (this.closed) return false;
    const now = this.clock.now();
    const penalty = own ? undefined : this.penalties.get(member);
    if (
      (penalty !== undefined && penalty.until > now) ||
      !this.peerSignalAllowed('load-notice', member, now) ||
      !this.takeAdvertisementCheck(now)
    ) {
      this.suppressed++;
      return false;
    }
    return true;
  }

  /**
   * A verified load notice from writer `member`, published by `peer`, shows
   * that this replica lacks some of that writer's state until `held()` is
   * true. It replaces the member's earlier notice but keeps when that one
   * was first recorded, so a notice that stays unresolved expires. `own`
   * marks a notice signed by this replica's own key, which expires and
   * fails to load without a penalty.
   */
  loadNotice(
    member: string,
    peer: string,
    held: () => boolean,
    soleWriter?: Pick<
      SoleWriterAdvertisement,
      'writerVersion' | 'issuedAtMs' | 'ownKey'
    >,
    own = false,
  ): void {
    const notice: LoadNoticeRecord = {
      peer,
      at: this.noticed.get(member)?.at ?? this.clock.now(),
      held,
      soleWriter: soleWriter ? { ...soleWriter, member, peer } : undefined,
      own,
    };
    if (this.closed || holds(notice)) return;
    remember(this.noticed, member, notice, MAX_ADVERTISERS);
    this.restoreLoadBackoff(member, peer);
    this.gap('load-notice', member);
  }

  /**
   * Whether a request from `member` naming a head this replica holds should
   * be verified to retract that member's earlier advertisement.
   */
  admitRetraction(member: string): boolean {
    return (
      !this.closed &&
      this.advertised.has(member) &&
      this.takeAdvertisementCheck(this.clock.now())
    );
  }

  /**
   * A verified request shows that `member` no longer advertises an unknown
   * head. The head did not become known, so the gap is not counted repaired.
   */
  retractAdvertisement(member: string): void {
    if (this.closed || !this.advertised.delete(member)) return;
    this.gapAbandoned = true;
    if (this.gapSince !== undefined && !this.refreshGap()) this.arm();
  }

  /**
   * Another member asked with the same head. Writers answer on the shared
   * topic, so this replica postpones its next periodic request once.
   */
  equivalentRequest(): void {
    if (
      this.closed ||
      this.periodicPostponed ||
      this.triggers.size > 0 ||
      this.gapSince !== undefined
    )
      return;
    this.periodicPostponed = true;
    this.periodicAt = this.clock.now() + this.jitteredInterval();
    this.suppressed++;
    this.arm();
  }

  /**
   * The application sent a request itself. It counts as the request after
   * which an open gap's load is due.
   */
  manualRequest(): void {
    if (this.closed) return;
    const now = this.clock.now();
    this.acknowledgmentAt = undefined;
    this.lastRequestAt = now;
    this.periodicAt = now + this.jitteredInterval();
    if (this.gapSince !== undefined) this.gapRequestAt ??= now;
    this.arm();
  }

  private takeAdvertisementCheck(now: number): boolean {
    if (this.advertisementCheckedAt !== undefined)
      this.advertisementTokens = Math.min(
        MAX_ADVERTISEMENT_CHECKS,
        this.advertisementTokens +
          Math.max(0, now - this.advertisementCheckedAt) /
            ADVERTISEMENT_CHECK_REFILL_MS,
      );
    this.advertisementCheckedAt = now;
    if (this.advertisementTokens < 1) return false;
    this.advertisementTokens--;
    return true;
  }

  private trigger(reason: AntiEntropyTrigger, peer?: string): void {
    if (this.closed) return;
    const now = this.clock.now();
    if (peer !== undefined) {
      if (!this.peerSignalAllowed(reason, peer, now)) {
        this.suppressed++;
        return;
      }
      remember(this.peerSignals, `${reason}\0${peer}`, now, MAX_TRACKED_PEERS);
    }
    if (this.triggers.size === 0)
      this.triggerReadyAt = now + 500 + this.clock.random() * 1000;
    this.triggers.add(reason);
    this.arm();
  }

  private peerSignalAllowed(
    reason: AntiEntropyTrigger,
    peer: string,
    now: number,
  ): boolean {
    const last = this.peerSignals.get(`${reason}\0${peer}`);
    return last === undefined || now - last >= this.config.peerCooldownMs;
  }

  private gap(reason: AntiEntropyTrigger, peer?: string): void {
    if (this.closed) return;
    if (this.gapSince === undefined) {
      const now = this.clock.now();
      this.gapSince = now;
      this.gapTrigger = reason;
      this.emit({ type: 'gap', at: now, trigger: reason });
    }
    this.trigger(reason, peer);
  }

  private advertisementTtl(): number {
    return 3 * this.config.intervalMs;
  }

  /**
   * Drop resolved signals, and expired ones unless a running load may reach
   * their peer. Returns whether a gap remains open.
   */
  private refreshGap(): boolean {
    const now = this.clock.now();
    this.excuseOverdueTime(now);
    const expires = ({ at, peer }: Advertisement | LoadNoticeRecord) =>
      now - at >= this.advertisementTtl() &&
      (this.loading === undefined ||
        (this.loading.peer !== undefined && this.loading.peer !== peer));
    for (const [member, advertisement] of this.advertised) {
      if (this.host.isKnown(advertisement.head)) this.advertised.delete(member);
      else if (expires(advertisement)) {
        if (this.unreachable(advertisement)) {
          this.advertised.delete(member);
          this.gapAbandoned = true;
        } else this.penalize(member, now);
      }
    }
    for (const [member, notice] of this.noticed) {
      if (holds(notice)) this.noticed.delete(member);
      else if (expires(notice))
        this.dropNotice(
          member,
          notice,
          now,
          notice.own || this.unreachable(notice),
        );
    }
    for (const cid of this.missing)
      if (this.host.isKnown(cid)) this.missing.delete(cid);
    const open =
      this.advertised.size > 0 ||
      this.noticed.size > 0 ||
      this.missing.size > 0 ||
      this.host.hasPendingChanges();
    if (open) {
      if (this.gapSince === undefined) {
        this.gapSince = now;
        this.gapTrigger = 'pending-changes';
        this.emit({ type: 'gap', at: now, trigger: 'pending-changes' });
      }
    } else if (this.gapSince !== undefined) {
      const afterMs = now - this.gapSince;
      const abandoned = this.gapAbandoned;
      this.gapSince = undefined;
      this.gapRequestAt = undefined;
      this.gapAbandoned = false;
      this.localGapLoads = 0;
      for (const reason of GAP_TRIGGERS) this.triggers.delete(reason);
      if (abandoned) {
        this.emit({ type: 'abandoned', at: now, afterMs });
      } else {
        this.requestBackoff = 0;
        this.loadBackoff = 1;
        this.answeredLoadBackoff = 1;
        this.backoffRestores.clear();
        this.unreached.clear();
        this.emit({ type: 'repaired', at: now, afterMs });
      }
    }
    return open;
  }

  private jitteredInterval(): number {
    return Math.round(
      this.config.intervalMs *
        this.budget.periodicScale(this.config.intervalMs) *
        (2 / 3 + (this.clock.random() * 2) / 3),
    );
  }

  private nextRequestAt(): number {
    const spacing = Math.min(
      this.config.intervalMs,
      this.config.minRequestIntervalMs * 2 ** this.requestBackoff,
    );
    const earliest =
      this.lastRequestAt === undefined ? 0 : this.lastRequestAt + spacing;
    const wanted =
      this.triggers.size > 0
        ? this.triggerReadyAt
        : this.gapSince !== undefined
          ? earliest
          : this.periodicAt;
    const at = Math.max(wanted, earliest, this.requestRetryAt);
    if (this.acknowledgmentAt === undefined) return at;
    return Math.min(
      at,
      Math.max(
        this.acknowledgmentAt,
        this.lastRequestAt === undefined
          ? 0
          : this.lastRequestAt + MIN_REQUEST_INTERVAL_MS,
        this.requestRetryAt,
      ),
    );
  }

  private nextLoadAt(): number | undefined {
    if (this.gapRequestAt === undefined) return;
    return Math.max(
      this.gapRequestAt + this.config.loadAfterMs,
      this.loadNotBefore,
    );
  }

  private clearTimer(): void {
    if (this.timer !== undefined) this.clock.clearTimeout(this.timer);
    this.timer = undefined;
    this.timerAt = undefined;
    this.timerDueAt = undefined;
  }

  /**
   * Move the recorded time of each open advertisement and notice later by
   * the part of its age during which the armed timer was overdue, when this
   * replica could neither ask for nor load the state it describes.
   */
  private excuseOverdueTime(now: number): void {
    const due = this.timerDueAt;
    if (this.timer === undefined || due === undefined || now <= due) return;
    this.timerDueAt = now;
    const excused = (at: number): number => at + now - Math.max(at, due);
    for (const [member, advertisement] of this.advertised)
      this.advertised.set(member, {
        ...advertisement,
        at: excused(advertisement.at),
      });
    for (const [member, notice] of this.noticed)
      this.noticed.set(member, { ...notice, at: excused(notice.at) });
  }

  private arm(): void {
    if (this.closed || this.phase !== 'idle') return;
    const requestAt = this.nextRequestAt();
    const loadAt = this.nextLoadAt();
    const at = loadAt === undefined ? requestAt : Math.min(requestAt, loadAt);
    if (this.timer !== undefined && this.timerAt === at) return;
    const now = this.clock.now();
    this.excuseOverdueTime(now);
    this.clearTimer();
    this.timerAt = at;
    this.timerDueAt = Math.max(at, now);
    this.timer = this.clock.setTimeout(
      () => void this.fire(),
      Math.max(0, at - now),
    );
  }

  private async fire(): Promise<void> {
    this.excuseOverdueTime(this.clock.now());
    this.timer = undefined;
    this.timerAt = undefined;
    this.timerDueAt = undefined;
    if (this.closed || this.phase !== 'idle') return;
    try {
      if (this.gapSince !== undefined) this.refreshGap();
      const now = this.clock.now();
      const loadAt = this.nextLoadAt();
      if (loadAt !== undefined && now >= loadAt) await this.runLoad(now);
      else if (now >= this.nextRequestAt()) await this.runRequest(now);
    } finally {
      this.arm();
    }
  }

  private async runRequest(now: number): Promise<void> {
    const periodic = this.triggers.size === 0 && this.gapSince === undefined;
    if (!this.budget.takeRequest(now, periodic)) {
      if (!this.waitingForToken) {
        this.waitingForToken = true;
        this.budget.wait(true);
      }
      this.requestRetryAt = now + this.budget.retryDelay(this.clock.random());
      return;
    }
    if (this.waitingForToken) {
      this.waitingForToken = false;
      this.budget.wait(false);
    }
    const acknowledging = this.acknowledgmentAt !== undefined;
    const acknowledgments = this.acknowledgments;
    const triggers: AntiEntropyTrigger[] =
      this.triggers.size > 0
        ? [...this.triggers]
        : this.gapSince !== undefined
          ? [this.gapTrigger]
          : acknowledging
            ? []
            : ['periodic'];
    if (acknowledging) triggers.push('acknowledgment');
    this.triggers.clear();
    this.phase = 'requesting';
    let outcome: AntiEntropyRequestOutcome | 'failed';
    try {
      outcome = await this.host.request();
    } catch {
      outcome = 'failed';
    } finally {
      this.phase = 'idle';
    }
    if (this.closed) return;
    const at = this.clock.now();
    if (this.acknowledgments === acknowledgments)
      this.acknowledgmentAt = undefined;
    if (outcome === 'sent') this.requests++;
    this.lastRequestAt = at;
    this.periodicAt = at + this.jitteredInterval();
    this.periodicPostponed = false;
    if (this.refreshGap()) {
      if (outcome !== 'not-ready') this.gapRequestAt ??= at;
      this.requestBackoff = Math.min(
        this.requestBackoff + 1,
        MAX_REQUEST_BACKOFF,
      );
    }
    this.emit({ type: 'request', at, triggers, outcome });
  }

  /**
   * Enough distinct members that advertise one head, or enough writers whose
   * load notices are open.
   */
  private corroboratingMembers(): string[] | undefined {
    const byHead = new Map<string, string[]>();
    for (const [member, { head }] of this.advertised) {
      const members = byHead.get(head) ?? [];
      members.push(member);
      byHead.set(head, members);
    }
    for (const members of byHead.values())
      if (members.length >= CORROBORATING_MEMBERS) return members;
    if (this.noticed.size >= CORROBORATING_MEMBERS)
      return [...this.noticed.keys()];
    return undefined;
  }

  private loadTarget(members: Iterable<string>): string | undefined {
    const candidates = new Set(members);
    const newest = [...this.advertised].reverse();
    for (const [member, { peer, writer }] of newest)
      if (candidates.has(member) && writer && this.host.isConnected(peer))
        return peer;
    for (const [member, { peer }] of [...this.noticed].reverse())
      if (candidates.has(member) && this.host.isConnected(peer)) return peer;
    return undefined;
  }

  private canLoadFromSoleWriter(writer: SoleWriterAdvertisement): boolean {
    return (
      this.host.isConnected(writer.peer) &&
      this.host.canLoadFromSoleWriter?.(writer) === true
    );
  }

  private async runLoad(now: number): Promise<void> {
    const corroborated = this.corroboratingMembers();
    const localGap = this.missing.size > 0 || this.host.hasPendingChanges();
    const soleWriter =
      corroborated === undefined
        ? [...this.noticed.values(), ...this.advertised.values()].find(
            ({ soleWriter }) =>
              soleWriter !== undefined &&
              this.canLoadFromSoleWriter(soleWriter),
          )?.soleWriter
        : undefined;
    if (
      !this.host.canLoad() ||
      (corroborated === undefined && !localGap && soleWriter === undefined)
    ) {
      // Without the load path or enough evidence, unfetched changes escalate
      // no further and advertisements wait for corroboration or expiry.
      if (!this.host.canLoad()) this.abandonMissing(now);
      this.loadNotBefore = now + this.config.loadIntervalMs * this.loadBackoff;
      this.refreshGap();
      return;
    }
    const peer =
      soleWriter?.peer ??
      this.loadTarget(corroborated ?? []) ??
      this.loadTarget([...this.advertised.keys(), ...this.noticed.keys()]);
    const release = this.budget.acquireLoad(peer, now);
    if (release === undefined) {
      this.loadNotBefore = now + 1_000 + this.clock.random() * 2_000;
      return;
    }
    for (const [member, restore] of this.backoffRestores)
      if (!restore.unreachable && !this.host.isConnected(restore.peer))
        this.backoffRestores.set(member, { ...restore, unreachable: true });
    const loading = new AbortController();
    this.loading = { controller: loading, peer };
    this.phase = 'loading';
    const deadline = this.clock.setTimeout(
      () => loading.abort(new Error('Catch-up load deadline exceeded')),
      CATCH_UP_LOAD_DEADLINE_MS,
    );
    let outcome: AntiEntropyLoadOutcome;
    let blamed = false;
    try {
      outcome = (await untilAborted(
        this.host.load(peer, loading.signal, soleWriter),
        loading.signal,
      ))
        ? 'loaded'
        : 'not-served';
    } catch (error) {
      outcome = 'failed';
      blamed = blamesResponder(error);
    } finally {
      this.clock.clearTimeout(deadline);
      release();
      this.loading = undefined;
      this.phase = 'idle';
    }
    if (this.closed) return;
    const at = this.clock.now();
    this.loads++;
    const answered = outcome === 'loaded' || blamed;
    if (peer !== undefined) {
      if (answered) this.unreached.delete(peer);
      else remember(this.unreached, peer, at, MAX_TRACKED_PEERS);
    }
    if (answered && corroborated === undefined) this.localGapLoads++;
    const penalized = answered && this.penalizeUnresolved(at, peer);
    const unresolved = (answered && this.abandonMissing(at)) || penalized;
    const open = this.refreshGap();
    if (open || unresolved || outcome !== 'loaded') {
      const longest = answered && this.localGapLoads >= MAX_LOCAL_GAP_LOADS;
      this.loadBackoff = longest
        ? MAX_LOAD_BACKOFF
        : Math.min(this.loadBackoff * 2, MAX_LOAD_BACKOFF);
      if (answered)
        this.answeredLoadBackoff = longest
          ? MAX_LOAD_BACKOFF
          : Math.min(this.answeredLoadBackoff * 2, MAX_LOAD_BACKOFF);
    }
    this.loadNotBefore = at + this.config.loadIntervalMs * this.loadBackoff;
    this.lastLoad = Object.freeze({
      at,
      ...(peer === undefined ? {} : { peer }),
      outcome,
    });
    this.emit({
      type: 'load',
      at,
      ...(peer === undefined ? {} : { peer }),
      outcome,
    });
  }

  /**
   * Members whose advertised head a load did not reveal are penalized, and
   * so is the writer whose noticed state a load from its own `peer` did not
   * reveal, after a load that returned state or whose response failed
   * verification. Other writers' notices stay open until they expire.
   */
  private penalizeUnresolved(now: number, peer: string | undefined): boolean {
    let penalized = false;
    for (const [member, { head }] of this.advertised)
      if (!this.host.isKnown(head)) {
        this.penalize(member, now);
        penalized = true;
      }
    for (const [member, notice] of this.noticed)
      if (notice.peer === peer && !holds(notice)) {
        this.dropNotice(member, notice, now);
        penalized = true;
      }
    return penalized;
  }

  /**
   * The last load from the record's peer reached no responder, or the peer
   * is disconnected, so its expiry is not penalized.
   */
  private unreachable(record: Advertisement | LoadNoticeRecord): boolean {
    return (
      this.unreached.has(record.peer) || !this.host.isConnected(record.peer)
    );
  }

  /**
   * A verified advertisement or notice from `member`, sent by `peer`, shows
   * that members are reachable again, so the load backoff drops back to what
   * answered loads set and the next load is due that long after the last
   * one. One member restores it at most once per five minutes, doubling to
   * two hours, so a member whose loads never answer cannot keep loads
   * frequent. A load that ran while the peer of the member's last restore
   * was disconnected lifts that limit, so the member restores the backoff
   * again once it reconnects.
   */
  private restoreLoadBackoff(member: string, peer: string): void {
    if (this.loadBackoff === this.answeredLoadBackoff) return;
    const now = this.clock.now();
    const previous = this.backoffRestores.get(member);
    if (previous !== undefined && previous.until > now && !previous.unreachable)
      return;
    const restores = (previous?.restores ?? 0) + 1;
    remember(
      this.backoffRestores,
      member,
      {
        restores,
        until:
          now +
          Math.min(
            MAX_MEMBER_PENALTY_MS,
            MEMBER_PENALTY_MS * 2 ** Math.min(restores - 1, 16),
          ),
        peer,
        unreachable: false,
      },
      MAX_TRACKED_PEERS,
    );
    this.loadBackoff = this.answeredLoadBackoff;
    if (this.lastLoad !== undefined)
      this.loadNotBefore = Math.min(
        this.loadNotBefore,
        this.lastLoad.at + this.config.loadIntervalMs * this.loadBackoff,
      );
    this.arm();
  }

  /** Close an unresolved notice, penalizing its writer unless `excused`. */
  private dropNotice(
    member: string,
    notice: LoadNoticeRecord,
    now: number,
    excused = notice.own,
  ): void {
    if (!excused) {
      this.penalize(member, now);
      return;
    }
    this.noticed.delete(member);
    this.gapAbandoned = true;
  }

  /**
   * Drop `member`'s advertisement as unresolved and ignore its next ones for
   * five minutes, doubling with each strike up to two hours. This replica's
   * own key is never penalized.
   */
  private penalize(member: string, now: number): void {
    if (this.advertised.get(member)?.own !== true) {
      const strikes = (this.penalties.get(member)?.strikes ?? 0) + 1;
      remember(
        this.penalties,
        member,
        {
          strikes,
          until:
            now +
            Math.min(
              MAX_MEMBER_PENALTY_MS,
              MEMBER_PENALTY_MS * 2 ** Math.min(strikes - 1, 16),
            ),
        },
        MAX_TRACKED_PEERS,
      );
    }
    this.advertised.delete(member);
    if (this.noticed.get(member)?.own !== true) this.noticed.delete(member);
    this.gapAbandoned = true;
  }

  /** Unfetched changes that a load or the lack of one did not reveal are ignored for a while. */
  private abandonMissing(now: number): boolean {
    let abandoned = false;
    for (const cid of this.missing) {
      if (this.host.isKnown(cid)) continue;
      remember(
        this.unresolved,
        cid,
        now + UNRESOLVED_CHANGE_TTL_MS,
        MAX_UNRESOLVED_CHANGES,
      );
      this.gapAbandoned = true;
      abandoned = true;
    }
    this.missing.clear();
    return abandoned;
  }

  private emit(event: AntiEntropyEvent): void {
    try {
      this.onEvent(Object.freeze(event));
    } catch {
      // Observers cannot interrupt catch-up.
    }
  }
}
