/** How long a responder serves the load response it advertised. */
export const ADVERTISED_LOAD_RESPONSE_TTL_MS = 30_000;

/** The most advertised load responses one document keeps at once. */
export const MAX_ADVERTISED_LOAD_RESPONSES = 16;

/**
 * The most advertised load responses one signer may have retained, and the
 * most it may have in preparation, on one document. Its devices may load at
 * once, so a further advertisement is still answered and displaces the
 * signer's oldest one in preparation, which is then not retained.
 */
export const MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER = 4;

/**
 * The most bytes that the advertised load responses of every document of one
 * node hold, whether retained or in preparation.
 */
export const MAX_ADVERTISED_LOAD_RESPONSE_BYTES = 64 * 1024 * 1024;

/** The signed, serialized load response behind a security advertisement. */
export interface AdvertisedLoadResponse {
  readonly plaintext: Uint8Array;
  readonly hasSnapshot: boolean;
  /** The authorization revision its plan was captured under. */
  readonly revision: string;
  /** The application security state its plan carries. */
  readonly securityState: unknown;
}

interface Hold {
  bytes: number;
  evict?: () => void;
}

/**
 * The bytes that retained and preparing load responses hold across every
 * document of one node. A new hold evicts the oldest retained responses until
 * it fits; responses still in preparation are never evicted.
 */
export class AdvertisedLoadResponseBudget {
  private readonly _holds = new Map<object, Hold>();
  private _bytes = 0;

  constructor(readonly maxBytes = MAX_ADVERTISED_LOAD_RESPONSE_BYTES) {}

  get byteLength(): number {
    return this._bytes;
  }

  /**
   * Hold `bytes` for `owner`, replacing what it held and making it the newest
   * hold. Returns false, holding nothing new, when it cannot fit.
   */
  hold(owner: object, bytes: number): boolean {
    const held = this._holds.get(owner)?.bytes ?? 0;
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > this.maxBytes)
      return false;
    let evictable = 0;
    for (const [other, hold] of this._holds)
      if (other !== owner && hold.evict !== undefined) evictable += hold.bytes;
    if (this._bytes - held + bytes - evictable > this.maxBytes) return false;
    for (const [other, hold] of [...this._holds]) {
      if (this._bytes - held + bytes <= this.maxBytes) break;
      if (other !== owner && hold.evict !== undefined) hold.evict();
    }
    this._holds.delete(owner);
    this._holds.set(owner, { bytes });
    this._bytes += bytes - held;
    return true;
  }

  /** Let a newer hold evict `owner` by calling `evict`. */
  evictable(owner: object, evict: () => void): void {
    const hold = this._holds.get(owner);
    if (hold !== undefined) hold.evict = evict;
  }

  release(owner: object): void {
    const hold = this._holds.get(owner);
    if (hold === undefined) return;
    this._holds.delete(owner);
    this._bytes -= hold.bytes;
  }
}

const budgets = new WeakMap<object, AdvertisedLoadResponseBudget>();

/** The budget shared by the advertised load responses of `node`'s documents. */
export function advertisedLoadResponseBudget(
  node: object,
): AdvertisedLoadResponseBudget {
  let budget = budgets.get(node);
  if (budget === undefined) {
    budget = new AdvertisedLoadResponseBudget();
    budgets.set(node, budget);
  }
  return budget;
}

/** A load response being prepared for one signer's advertisement. */
export interface AdvertisedLoadResponsePreparation {
  /**
   * Record the blocks the captured state names and hold `estimate` bytes for
   * it. Returns false when the budget cannot hold it.
   */
  capture(cids: readonly string[], estimate: number): boolean;
  /** Retain the response for this exact request, if it still fits. */
  retain(
    challenge: string,
    signature: string,
    response: AdvertisedLoadResponse,
  ): void;
  release(): void;
}

interface Preparation {
  readonly signer: string;
  cids: readonly string[];
  release(): void;
}

interface Entry extends AdvertisedLoadResponse {
  readonly signer: string;
  readonly cids: readonly string[];
  readonly expiresAt: number;
}

/**
 * The load responses a document advertised, keyed by the signed request that
 * asked for them, so that a later doc-load or snapshot-load for the same
 * request serves exactly the advertised plan. An entry is served only to a
 * request with the same challenge and signature, only under the authorization
 * revision it was captured in, and only until it expires. Each signer keeps
 * at most a few entries and evicts its own oldest first; past the document's
 * entry bound or the node's byte budget, the oldest entries are evicted.
 */
export class AdvertisedLoadResponses {
  private readonly _entries = new Map<string, Entry>();
  private readonly _preparing = new Set<Preparation>();
  private _bytes = 0;
  private _closed = false;
  private _timer?: ReturnType<typeof setTimeout>;

  constructor(
    private readonly _budget = new AdvertisedLoadResponseBudget(),
    private readonly _now: () => number = () => performance.now(),
    private readonly _ttlMs = ADVERTISED_LOAD_RESPONSE_TTL_MS,
    private readonly _maxEntries = MAX_ADVERTISED_LOAD_RESPONSES,
    private readonly _maxPerSigner = MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER,
  ) {}

  get size(): number {
    return this._entries.size;
  }

  /** Plaintext bytes this document's retained responses hold. */
  get byteLength(): number {
    return this._bytes;
  }

  get preparing(): number {
    return this._preparing.size;
  }

  /**
   * Begin preparing a response for `signer`, displacing the signer's oldest
   * response in preparation once it has its limit, or return undefined when
   * the store is closed. A displaced preparation retains nothing.
   */
  prepare(signer: string): AdvertisedLoadResponsePreparation | undefined {
    if (this._closed) return undefined;
    const own = [...this._preparing].filter(
      (preparation) => preparation.signer === signer,
    );
    for (const displaced of own.slice(
      0,
      Math.max(0, own.length - this._maxPerSigner + 1),
    ))
      displaced.release();
    let open = true;
    const preparation: Preparation = {
      signer,
      cids: [],
      release: () => {
        if (!open) return;
        open = false;
        this._preparing.delete(preparation);
        this._budget.release(preparation);
      },
    };
    const release = preparation.release;
    this._preparing.add(preparation);
    return {
      capture: (cids, estimate) => {
        if (!open || this._closed || !this._budget.hold(preparation, estimate))
          return false;
        preparation.cids = cids;
        return true;
      },
      retain: (challenge, signature, response) => {
        if (!open) return;
        const cids = preparation.cids;
        release();
        if (this._closed) return;
        this._retain(signer, cids, challenge, signature, response);
      },
      release,
    };
  }

  /**
   * The response advertised to this exact request, if it is unexpired and
   * was captured under `revision`. An entry that is expired or was captured
   * under another revision is dropped; while `revision` is undefined, an ACL
   * change is in flight and the entry is kept.
   */
  get(
    challenge: string,
    signature: string,
    revision: string | undefined,
  ): AdvertisedLoadResponse | undefined {
    const key = requestKey(challenge, signature);
    const entry = this._entries.get(key);
    if (entry === undefined || revision === undefined) return undefined;
    if (entry.expiresAt <= this._now() || entry.revision !== revision) {
      this._delete(key);
      return undefined;
    }
    return entry;
  }

  has(challenge: string, signature: string): boolean {
    return this._entries.has(requestKey(challenge, signature));
  }

  delete(challenge: string, signature: string): void {
    this._delete(requestKey(challenge, signature));
  }

  /** The blocks responses in preparation and unexpired responses name. */
  protectedCids(): string[] {
    this._expire();
    return [
      ...[...this._preparing].flatMap((preparation) => preparation.cids),
      ...[...this._entries.values()].flatMap((entry) => entry.cids),
    ];
  }

  /** Drop every response and refuse later ones, as at close. */
  clear(): void {
    this._closed = true;
    for (const key of [...this._entries.keys()]) this._delete(key);
    for (const preparation of [...this._preparing]) preparation.release();
    if (this._timer !== undefined) clearTimeout(this._timer);
    this._timer = undefined;
  }

  private _retain(
    signer: string,
    cids: readonly string[],
    challenge: string,
    signature: string,
    response: AdvertisedLoadResponse,
  ): void {
    const key = requestKey(challenge, signature);
    this._delete(key);
    this._expire();
    let ownEntries = 0;
    for (const entry of this._entries.values())
      if (entry.signer === signer) ownEntries++;
    for (const [oldest, entry] of [...this._entries]) {
      if (ownEntries < this._maxPerSigner) break;
      if (entry.signer !== signer) continue;
      this._delete(oldest);
      ownEntries--;
    }
    for (const [oldest] of [...this._entries]) {
      if (this._entries.size < this._maxEntries) break;
      this._delete(oldest);
    }
    const entry: Entry = {
      signer,
      cids,
      plaintext: response.plaintext,
      hasSnapshot: response.hasSnapshot,
      revision: response.revision,
      securityState: response.securityState,
      expiresAt: this._now() + this._ttlMs,
    };
    if (!this._budget.hold(entry, entry.plaintext.byteLength)) return;
    this._budget.evictable(entry, () => this._delete(key));
    this._entries.set(key, entry);
    this._bytes += entry.plaintext.byteLength;
    this._scheduleExpiry();
  }

  /** Release expired responses even when no later request arrives. */
  private _scheduleExpiry(): void {
    if (this._timer !== undefined) return;
    const [oldest] = this._entries.values();
    if (oldest === undefined) return;
    const timer = setTimeout(
      () => {
        this._timer = undefined;
        this._expire();
        this._scheduleExpiry();
      },
      Math.max(0, oldest.expiresAt - this._now()),
    );
    (timer as { unref?: () => void }).unref?.();
    this._timer = timer;
  }

  private _expire(): void {
    const now = this._now();
    for (const [key, entry] of [...this._entries])
      if (entry.expiresAt <= now) this._delete(key);
  }

  private _delete(key: string): void {
    const entry = this._entries.get(key);
    if (entry === undefined) return;
    this._entries.delete(key);
    this._bytes -= entry.plaintext.byteLength;
    this._budget.release(entry);
  }
}

function requestKey(challenge: string, signature: string): string {
  return `${challenge}\0${signature}`;
}

/**
 * The byte and string lengths of `values`, which any serialization of them
 * takes at least.
 */
export function loadResponseValueBytes(values: readonly unknown[]): number {
  let bytes = 0;
  const pending: unknown[] = [...values];
  let visited = 0;
  while (pending.length > 0 && visited++ < 1_000_000) {
    const value = pending.pop();
    if (ArrayBuffer.isView(value)) bytes += value.byteLength;
    else if (typeof value === 'string') bytes += value.length;
    else if (value !== null && typeof value === 'object')
      for (const item of Object.values(value)) pending.push(item);
  }
  return bytes;
}

/**
 * Bytes a load response serializing values of `valueBytes` byte and string
 * lengths is likely to take: grown by a third for base64, with a fixed
 * allowance for the rest of the message.
 */
export function estimateLoadResponseBytes(valueBytes: number): number {
  return Math.ceil((valueBytes * 4) / 3) + 64 * 1024;
}
