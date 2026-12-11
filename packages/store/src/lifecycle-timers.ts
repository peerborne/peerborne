export const MAX_TIMER_DELAY_MS = 2_147_483_647;
export const DEFAULT_UNDELIVERED_CLOSE_DELAY_MS = 30 * 60 * 1000;

export function validateCloseDelays(
  closeDelay: number,
  undeliveredCloseDelay: number,
): void {
  if (!(closeDelay >= 0 && closeDelay <= MAX_TIMER_DELAY_MS)) {
    throw new RangeError(
      'closeDelay must be from 0 to 2147483647 milliseconds',
    );
  }
  if (!(
    undeliveredCloseDelay === Infinity ||
    (undeliveredCloseDelay >= 0 && undeliveredCloseDelay <= MAX_TIMER_DELAY_MS)
  )) {
    throw new RangeError(
      'undeliveredCloseDelay must be Infinity or from 0 to 2147483647 milliseconds',
    );
  }
}

export class CloseDelayScheduler {
  private pending: { timer?: ReturnType<typeof setTimeout> } | undefined;

  cancel(): void {
    if (this.pending?.timer !== undefined) {
      clearTimeout(this.pending.timer);
    }
    this.pending = undefined;
  }

  schedule(delay: number, onFire: () => void): void {
    if (this.pending || delay === Infinity) return;
    const scheduled: { timer?: ReturnType<typeof setTimeout> } = {};
    this.pending = scheduled;
    const run = () => {
      if (this.pending !== scheduled) return;
      this.pending = undefined;
      onFire();
    };
    if (delay > 0) {
      scheduled.timer = setTimeout(run, delay);
      (scheduled.timer as { unref?: () => void }).unref?.();
    } else {
      queueMicrotask(run);
    }
  }
}
