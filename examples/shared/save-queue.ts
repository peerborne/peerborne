interface WaitingSave<Option> {
  option?: Option;
  saved: Promise<void>;
}

/**
 * Runs saves one at a time. A request made while a save waits shares it,
 * since the waiting save captures the state when it starts, so at most one
 * save runs and one waits however often saves are requested. A request with
 * an option joins a waiting save that has none or the same one.
 */
export class SaveQueue<Option> {
  private tail: Promise<void> = Promise.resolve();
  private waiting?: WaitingSave<Option>;

  constructor(
    private readonly save: (option: Option | undefined) => Promise<void>,
  ) {}

  request(option?: Option): Promise<void> {
    const waiting = this.waiting;
    if (
      waiting &&
      (option === undefined ||
        waiting.option === undefined ||
        waiting.option === option)
    ) {
      waiting.option ??= option;
      return waiting.saved;
    }
    const next: WaitingSave<Option> = { option, saved: Promise.resolve() };
    next.saved = this.tail
      .catch(() => undefined)
      .then(() => {
        if (this.waiting === next) this.waiting = undefined;
        return this.save(next.option);
      });
    this.waiting = next;
    this.tail = next.saved;
    return next.saved;
  }

  /** Resolve once every requested save has finished, whether or not it failed. */
  settled(): Promise<void> {
    return this.tail.catch(() => undefined);
  }
}
