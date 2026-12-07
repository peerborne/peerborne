/**
 * Lowest average rate at which a load response must move once its first
 * bytes do. A loader stops reading a response that falls behind it, and a
 * responder stops writing one that has had this rate's time. At this rate a
 * 10 MiB response takes 80 s, so with the default 5 s load timeout one
 * peer's whole budget ({@link loadPeerTransferBudgetMs}) is 90 s, and a
 * catch-up load, which anti-entropy aborts after 5 minutes, can spend it on
 * three peers after its 5 s probe.
 */
export const MIN_LOAD_TRANSFER_BYTES_PER_SECOND = 128 * 1024;

/** Time `byteLength` bytes take at {@link MIN_LOAD_TRANSFER_BYTES_PER_SECOND}. */
export function loadTransferAllowanceMs(byteLength: number): number {
  return Math.ceil((byteLength * 1000) / MIN_LOAD_TRANSFER_BYTES_PER_SECOND);
}

/**
 * Time one peer's load responses, its snapshot-load and doc-load together,
 * may take in one load: `graceMs` for the first bytes, `graceMs` more, and
 * the allowance of a response of `responseLimit` bytes.
 */
export function loadPeerTransferBudgetMs(
  graceMs: number,
  responseLimit: number,
): number {
  return 2 * graceMs + loadTransferAllowanceMs(responseLimit);
}

/**
 * Runs `expire` once, `graceMs` after it is created unless bytes moved since,
 * and never later than `capAt`. Bytes `read()` extend it to `graceMs` after
 * they arrive, but no later than `graceMs` plus the allowance of every byte
 * read since the first. Bytes `written()` extend it to `graceMs` plus their
 * allowance after the first write, since a writer cannot observe its bytes
 * leave.
 */
export class TransferDeadline {
  private _at: number;
  private _timer: ReturnType<typeof setTimeout> | undefined;
  private _firstAt: number | undefined;
  private _bytes = 0;

  constructor(
    private readonly _graceMs: number,
    private readonly _expire: () => void,
    private readonly _capAt = Infinity,
  ) {
    const now = Date.now();
    this._at = Math.min(now + _graceMs, _capAt);
    this._timer = setTimeout(this._check, Math.max(0, this._at - now));
  }

  read(byteLength: number): void {
    const now = this._moved(byteLength);
    if (now === undefined) return;
    this._extendTo(Math.min(now + this._graceMs, this._rateLimitedAt()));
  }

  written(byteLength: number): void {
    if (this._moved(byteLength) === undefined) return;
    this._extendTo(this._rateLimitedAt());
  }

  clear(): void {
    if (this._timer !== undefined) clearTimeout(this._timer);
    this._timer = undefined;
  }

  private _moved(byteLength: number): number | undefined {
    if (this._timer === undefined || !(byteLength > 0)) return undefined;
    const now = Date.now();
    this._firstAt ??= now;
    this._bytes += byteLength;
    return now;
  }

  private _rateLimitedAt(): number {
    return (
      this._firstAt! + this._graceMs + loadTransferAllowanceMs(this._bytes)
    );
  }

  private _extendTo(at: number): void {
    const capped = Math.min(at, this._capAt);
    if (capped > this._at) this._at = capped;
  }

  private readonly _check = (): void => {
    if (this._timer === undefined) return;
    const left = this._at - Date.now();
    if (left > 0) {
      this._timer = setTimeout(this._check, left);
      return;
    }
    this._timer = undefined;
    this._expire();
  };
}
