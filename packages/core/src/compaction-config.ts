/**
 * Configuration for history compaction behavior.
 *
 * Compaction creates snapshot nodes in the Merkle-DAG that summarize
 * the full CRDT state, allowing peers to skip replaying the full change history.
 */
export interface CompactionConfig {
  /**
   * Enable periodic automatic compaction. When false, snapshots are manual
   * (`document.snapshot()`) except for the depth bound: a writer whose
   * retained sync tree reaches 256 levels always snapshots and prunes,
   * because each change nests that tree one level deeper and serialization
   * rejects trees deeper than 512 levels.
   */
  enabled: boolean;

  /** Create a snapshot every N document changes (ACL changes do not count). */
  snapshotInterval: number;

  /** Minimum document changes before the first snapshot, to avoid premature snapshots. */
  minChangesBeforeSnapshot: number;

  /**
   * Prune old nodes from the in-memory sync tree after a snapshot. ACL nodes
   * are always preserved. A depth-bound snapshot prunes even when this is
   * false.
   */
  pruneAfterSnapshot: boolean;

  /**
   * After pruning the in-memory sync tree, delete the orphaned blocks from the
   * Helia blockstore. Opt-in because deletion is destructive: once a block is
   * gone, peers that lazy-load it via {@link PeerborneDocument.loadChangeBlock}
   * or that re-broadcast the change will not be able to fetch the data locally.
   *
   * Only blocks that this document stored for its own changes while this
   * option was on are deleted, never blocks fetched from peers or stored by
   * another document or the application, even when a change tree names them.
   * Deletion preserves current tree references, snapshot boundaries, recent
   * tips and existing Helia pins. A changed retention lease pauses the pass;
   * `collectGarbage()` can retry retained candidates. One block deletion holds
   * the mutation queue until its I/O settles, then yields to pending work.
   * The record of stored blocks, and so the candidate metadata, is bounded to
   * 32,768 identifiers of at most 512 code units each; once it is full, the
   * oldest stored block is forgotten and kept. This is not a total blockstore
   * quota or browser heap bound.
   * CIDs remain in `_hashes` for incoming-message deduplication.
   *
   * Has no effect when `pruneAfterSnapshot` is false.
   */
  gcAfterPrune: boolean;

  /**
   * Keep at least N recent change nodes after pruning so slightly-behind
   * peers can catch up. A depth-bound prune always keeps the 128 most recent
   * inline changes instead.
   */
  keepRecentNodes: number;
}

/**
 * Default compaction configuration.
 * Compaction is disabled by default until explicitly enabled.
 */
export const defaultCompactionConfig: CompactionConfig = {
  enabled: false,
  snapshotInterval: 500,
  minChangesBeforeSnapshot: 100,
  pruneAfterSnapshot: true,
  gcAfterPrune: false,
  keepRecentNodes: 50,
};

function assertNonNegativeSafeInteger(name: string, value: unknown): void {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(
      `Compaction config ${name} must be a non-negative safe integer`,
    );
  }
}

function assertBoolean(name: string, value: unknown): void {
  if (typeof value !== 'boolean') {
    throw new TypeError(`Compaction config ${name} must be a boolean`);
  }
}

export function mergeCompactionConfig(
  overrides?: Partial<CompactionConfig> | null,
): CompactionConfig {
  const definedOverrides = Object.entries(overrides ?? {}).filter(
    ([, value]) => value != null,
  );

  const merged: CompactionConfig = {
    ...defaultCompactionConfig,
    ...Object.fromEntries(definedOverrides),
  };

  assertBoolean('enabled', merged.enabled);
  assertBoolean('pruneAfterSnapshot', merged.pruneAfterSnapshot);
  assertBoolean('gcAfterPrune', merged.gcAfterPrune);
  assertNonNegativeSafeInteger('snapshotInterval', merged.snapshotInterval);
  assertNonNegativeSafeInteger(
    'minChangesBeforeSnapshot',
    merged.minChangesBeforeSnapshot,
  );
  assertNonNegativeSafeInteger('keepRecentNodes', merged.keepRecentNodes);

  return merged;
}
