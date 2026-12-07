/**
 * Lowest average rate at which a load response must move once its first
 * bytes do. A loader stops reading a response that falls behind it, and a
 * responder stops writing one that has had this rate's time, so once the
 * first bytes move, a peer that trickles bytes holds a stream for at most a
 * grace period plus the time the response's bytes take at this rate.
 */
export const MIN_LOAD_TRANSFER_BYTES_PER_SECOND = 64 * 1024;

/** Time `byteLength` bytes take at {@link MIN_LOAD_TRANSFER_BYTES_PER_SECOND}. */
export function loadTransferAllowanceMs(byteLength: number): number {
  return Math.ceil((byteLength * 1000) / MIN_LOAD_TRANSFER_BYTES_PER_SECOND);
}

/**
 * Runs `expire` once, `graceMs` after it is created unless bytes moved since.
 * Bytes `read()` extend it to `graceMs` after they arrive, but no later than
 * `graceMs` plus the allowance of every byte read since the first. Bytes
 * `written()` extend it to `graceMs` plus their allowance after the first
 * write, since a writer cannot observe its bytes leave.
 */
export class TransferDeadline {
  private _at: number;
  private _timer: ReturnType<typeof setTimeout> | undefined;
  private _firstAt: number | undefined;
  private _bytes = 0;

  constructor(
    private readonly _graceMs: number,
    private readonly _expire: () => void,
  ) {
    this._at = Date.now() + _graceMs;
    this._timer = setTimeout(this._check, _graceMs);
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
    if (at > this._at) this._at = at;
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
