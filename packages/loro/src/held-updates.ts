import {
  LoroDoc,
  decodeImportBlobMeta,
  type OpId,
  type PeerID,
} from 'loro-crdt';

export type Version = Map<PeerID, number>;

export interface BlobRange {
  readonly mode: string;
  readonly start: ReadonlyArray<readonly [PeerID, number]>;
  readonly end: ReadonlyArray<readonly [PeerID, number]>;
  readonly dependencies: readonly OpId[];
}

/** The most updates a document holds while their dependencies are missing. */
export const MAX_WAITING_UPDATES = 4096;

/** Aggregate byte cap for waiting updates held per document. */
export const MAX_WAITING_BYTES = 16 * 1024 * 1024;

/**
 * The most updates that may trap Loro during validation of one document. Each
 * trap leaks the fork it happened in, so the document is retired after that.
 */
export const MAX_TRAPPED_UPDATES = 16;

const ranges = new WeakMap<Uint8Array, BlobRange>();

export function rangeOf(blob: Uint8Array): BlobRange {
  let range = ranges.get(blob);
  if (range === undefined) {
    const meta = decodeImportBlobMeta(blob, true);
    range = {
      mode: meta.mode,
      start: [...meta.partialStartVersionVector.toJSON()],
      end: [...meta.partialEndVersionVector.toJSON()],
      dependencies: meta.startFrontiers,
    };
    ranges.set(blob, range);
  }
  return range;
}

export function expectMode(
  blob: Uint8Array,
  mode: 'update' | 'snapshot',
): BlobRange {
  const range = rangeOf(blob);
  if (range.mode !== mode) {
    throw new Error(`Expected a Loro ${mode}, received ${range.mode}`);
  }
  return range;
}

export function covers(version: Version, range: BlobRange): boolean {
  return range.end.every(([peer, end]) => (version.get(peer) ?? 0) >= end);
}

export function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index++) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

/**
 * Updates held for one document, found by their bytes. Past `capacity`, the
 * oldest update of the peer holding the most is evicted, so one writer cannot
 * push out everyone else's.
 */
export class HeldUpdates {
  private readonly updates = new Set<Uint8Array>();
  private readonly buckets = new Map<string, Uint8Array[]>();
  private totalBytes = 0;

  constructor(
    private readonly capacity: number,
    private readonly maxBytes: number = Number.POSITIVE_INFINITY,
  ) {}

  private static key(blob: Uint8Array): string {
    // Bytes 16 to 19 hold the header checksum.
    return `${blob.byteLength}:${blob[16]},${blob[17]},${blob[18]},${blob[19]}`;
  }

  private static author(blob: Uint8Array): PeerID | undefined {
    const range = rangeOf(blob);
    const startByPeer = new Map<PeerID, number>(range.start);
    for (const [peer, end] of range.end) {
      if (end > (startByPeer.get(peer) ?? 0)) return peer;
    }
    return range.end[0]?.[0];
  }

  get size(): number {
    return this.updates.size;
  }

  values(): IterableIterator<Uint8Array> {
    return this.updates.values();
  }

  find(blob: Uint8Array): Uint8Array | undefined {
    if (this.updates.has(blob)) return blob;
    return this.buckets
      .get(HeldUpdates.key(blob))
      ?.find((held) => sameBytes(held, blob));
  }

  add(blob: Uint8Array): void {
    if (this.find(blob) !== undefined) return;
    if (blob.byteLength > this.maxBytes) {
      throw new RangeError(
        `Loro waiting update exceeds the ${this.maxBytes}-byte limit`,
      );
    }
    const owned = new Uint8Array(blob);
    this.updates.add(owned);
    this.totalBytes += owned.byteLength;
    const key = HeldUpdates.key(owned);
    this.buckets.set(key, [...(this.buckets.get(key) ?? []), owned]);
    while (
      this.updates.size > this.capacity ||
      this.totalBytes > this.maxBytes
    ) {
      const stats = new Map<
        PeerID | undefined,
        { bytes: number; count: number }
      >();
      for (const update of this.updates) {
        const author = HeldUpdates.author(update);
        const current = stats.get(author) ?? { bytes: 0, count: 0 };
        current.bytes += update.byteLength;
        current.count++;
        stats.set(author, current);
      }
      let heaviest: PeerID | undefined;
      let heaviestStats = { bytes: -1, count: -1 };
      for (const [author, current] of stats) {
        if (
          current.bytes > heaviestStats.bytes ||
          (current.bytes === heaviestStats.bytes &&
            current.count > heaviestStats.count)
        ) {
          heaviest = author;
          heaviestStats = current;
        }
      }
      let evicted = false;
      for (const update of this.updates) {
        if (HeldUpdates.author(update) === heaviest) {
          this.delete(update);
          evicted = true;
          break;
        }
      }
      if (!evicted) break;
    }
  }

  delete(blob: Uint8Array): void {
    if (!this.updates.delete(blob)) return;
    this.totalBytes -= blob.byteLength;
    const key = HeldUpdates.key(blob);
    const bucket = this.buckets.get(key)!.filter((held) => held !== blob);
    if (bucket.length > 0) this.buckets.set(key, bucket);
    else this.buckets.delete(key);
  }
}

export function held(
  registry: WeakMap<LoroDoc, HeldUpdates>,
  document: LoroDoc,
  capacity: number,
  maxBytes: number = Number.POSITIVE_INFINITY,
): HeldUpdates {
  let updates = registry.get(document);
  if (updates === undefined) {
    registry.set(document, (updates = new HeldUpdates(capacity, maxBytes)));
  }
  return updates;
}

/**
 * Selects the `candidates` that integrate on `document`, each after the ones
 * it depends on. An update is examined again only when the peer it waits for
 * advances.
 */
export function integrable(
  document: LoroDoc,
  candidates: Iterable<Uint8Array>,
): Uint8Array[] {
  const version: Version = document.oplogVersion().toJSON();
  const selected: Uint8Array[] = [];
  const blocked = new Map<PeerID, Uint8Array[]>();
  const pending = [...candidates].reverse();
  while (pending.length > 0) {
    const blob = pending.pop()!;
    const range = rangeOf(blob);
    const missing =
      range.dependencies.find(
        ({ peer, counter }) => (version.get(peer) ?? 0) <= counter,
      )?.peer ??
      range.start.find(
        ([peer, start]) => (version.get(peer) ?? 0) < start,
      )?.[0];
    if (missing !== undefined) {
      const waiting = blocked.get(missing);
      if (waiting === undefined) blocked.set(missing, [blob]);
      else waiting.push(blob);
      continue;
    }
    selected.push(blob);
    for (const [peer, end] of range.end) {
      if ((version.get(peer) ?? 0) >= end) continue;
      version.set(peer, end);
      const released = blocked.get(peer);
      if (released === undefined) continue;
      blocked.delete(peer);
      for (let index = released.length - 1; index >= 0; index--) {
        pending.push(released[index]!);
      }
    }
  }
  return selected;
}
