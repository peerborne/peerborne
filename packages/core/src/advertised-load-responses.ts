/** How long a responder serves the load response it advertised. */
export const ADVERTISED_LOAD_RESPONSE_TTL_MS = 30_000;

/** The most advertised load responses one document keeps at once. */
export const MAX_ADVERTISED_LOAD_RESPONSES = 16;

/** The most plaintext bytes one document's advertised load responses hold. */
export const MAX_ADVERTISED_LOAD_RESPONSE_BYTES = 32 * 1024 * 1024;

/** The signed, serialized load response behind a security advertisement. */
export interface AdvertisedLoadResponse {
  readonly plaintext: Uint8Array;
  readonly hasSnapshot: boolean;
  /** The authorization revision its plan was captured under. */
  readonly revision: string;
  /** The blocks its loader may fetch from this replica. */
  readonly cids: readonly string[];
}

interface Entry extends AdvertisedLoadResponse {
  readonly expiresAt: number;
}

/**
 * The load responses a document advertised, keyed by the signed request that
 * asked for them, so that a later doc-load or snapshot-load for the same
 * request serves exactly the advertised plan. An entry is served only to a
 * request with the same challenge and signature, only under the authorization
 * revision it was captured in, and only until it expires. The oldest entries
 * are evicted first once the count or byte bound would be exceeded.
 */
export class AdvertisedLoadResponses {
  private readonly _entries = new Map<string, Entry>();
  private _bytes = 0;
  private _reservations = 0;
  private _generation = 0;
  private _timer?: ReturnType<typeof setTimeout>;

  constructor(
    private readonly _now: () => number = () => performance.now(),
    private readonly _ttlMs = ADVERTISED_LOAD_RESPONSE_TTL_MS,
    private readonly _maxEntries = MAX_ADVERTISED_LOAD_RESPONSES,
    private readonly _maxBytes = MAX_ADVERTISED_LOAD_RESPONSE_BYTES,
  ) {}

  /** Changes whenever a response is reserved or stored. */
  get generation(): number {
    return this._generation;
  }

  get size(): number {
    return this._entries.size;
  }

  get byteLength(): number {
    return this._bytes;
  }

  /**
   * Mark a response as being prepared from state captured now, until the
   * returned release runs.
   */
  reserve(): () => void {
    this._reservations++;
    this._generation++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this._reservations--;
    };
  }

  /** Whether a response is being prepared, whose blocks are not yet known. */
  isPreparing(): boolean {
    return this._reservations > 0;
  }

  /** The blocks unexpired responses name. */
  protectedCids(): string[] {
    this._expire();
    return [...this._entries.values()].flatMap((entry) => entry.cids);
  }

  put(
    challenge: string,
    signature: string,
    response: AdvertisedLoadResponse,
  ): void {
    const bytes = response.plaintext.byteLength;
    if (bytes > this._maxBytes) return;
    const key = requestKey(challenge, signature);
    this._delete(key);
    this._expire();
    for (const [oldest] of this._entries) {
      if (
        this._entries.size < this._maxEntries &&
        this._bytes + bytes <= this._maxBytes
      )
        break;
      this._delete(oldest);
    }
    this._entries.set(key, {
      plaintext: response.plaintext,
      hasSnapshot: response.hasSnapshot,
      revision: response.revision,
      cids: response.cids,
      expiresAt: this._now() + this._ttlMs,
    });
    this._bytes += bytes;
    this._generation++;
    this._scheduleExpiry();
  }

  /**
   * The response advertised to this exact request, if it is unexpired and
   * was captured under `revision`. A stale entry is dropped.
   */
  get(
    challenge: string,
    signature: string,
    revision: string | undefined,
  ): AdvertisedLoadResponse | undefined {
    const key = requestKey(challenge, signature);
    const entry = this._entries.get(key);
    if (entry === undefined) return undefined;
    if (entry.expiresAt <= this._now() || entry.revision !== revision) {
      this._delete(key);
      return undefined;
    }
    return entry;
  }

  clear(): void {
    this._entries.clear();
    this._bytes = 0;
    this._generation++;
    if (this._timer !== undefined) clearTimeout(this._timer);
    this._timer = undefined;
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
    for (const [key, entry] of this._entries)
      if (entry.expiresAt <= now) this._delete(key);
  }

  private _delete(key: string): void {
    const entry = this._entries.get(key);
    if (entry === undefined) return;
    this._entries.delete(key);
    this._bytes -= entry.plaintext.byteLength;
  }
}

function requestKey(challenge: string, signature: string): string {
  return `${challenge}\0${signature}`;
}
