/** The most invitation bootstraps whose blocks one document retains at once. */
export const MAX_RETAINED_INVITATION_BOOTSTRAPS = 4;

interface RetainedBootstrap {
  readonly cids: readonly string[];
  readonly untilMs: number;
  readonly readerRevocations: number;
}

/**
 * The blocks a document stored itself that its invitation bootstraps cite
 * without their changes. A recipient fetches them from the founder before it
 * can apply its acceptance, so garbage collection keeps them while that
 * acceptance can still complete: until its catch-up window ends, and while no
 * reader has been removed since it was built. A bootstrap built again for the
 * same join request replaces the one before it, and past the bound the oldest
 * bootstrap is dropped.
 */
export class InvitationBootstrapRetention {
  private readonly _retained = new Map<string, RetainedBootstrap>();

  constructor(
    private readonly _now: () => number = () => Date.now(),
    private readonly _max = MAX_RETAINED_INVITATION_BOOTSTRAPS,
  ) {}

  get size(): number {
    return this._retained.size;
  }

  retain(
    request: string,
    cids: readonly string[],
    untilMs: number,
    readerRevocations: number,
  ): void {
    this._retained.delete(request);
    if (cids.length === 0 || !(untilMs > this._now())) return;
    this._retained.set(request, {
      cids: [...new Set(cids)],
      untilMs,
      readerRevocations,
    });
    while (this._retained.size > this._max)
      this._retained.delete(this._retained.keys().next().value!);
  }

  /** The blocks of every bootstrap that can still be applied. */
  protectedCids(readerRevocations: number): string[] {
    const now = this._now();
    const cids: string[] = [];
    for (const [request, retained] of this._retained) {
      if (
        !(retained.untilMs > now) ||
        retained.readerRevocations !== readerRevocations
      ) {
        this._retained.delete(request);
        continue;
      }
      for (const cid of retained.cids) cids.push(cid);
    }
    return cids;
  }
}
