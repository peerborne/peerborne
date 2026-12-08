import type { CollectionConfig, PendingMutation } from '@tanstack/db';
import type { DocumentStore } from '@peerborne/store';

export interface PeerborneRowMutation<
  Row extends object,
  Key extends string | number,
> {
  readonly type: 'insert' | 'update' | 'delete';
  readonly key: Key;
  readonly value: Row;
  readonly changes: Partial<Row>;
}

export interface PeerborneCollectionOptions<
  Row extends object,
  Key extends string | number,
  Doc,
  Change,
  PublicKey,
> {
  id: string;
  store: DocumentStore<Doc, Change, PublicKey>;
  getKey: (row: Row) => Key;
  /** Return plain, structured-cloneable rows with unique, stable keys. */
  select: (document: Doc) => readonly Row[];
  /** Translate field changes into CRDT operations; do not replace whole documents. */
  mutate: (mutations: readonly PeerborneRowMutation<Row, Key>[]) => Change;
}

function cloneValue<T>(value: T): T {
  try {
    return structuredClone(value);
  } catch {
    return fallbackClone(value) as T;
  }
}

function fallbackClone(value: unknown, seen = new WeakMap<object, unknown>()): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (value instanceof Date) return new Date(value.getTime());
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
  }
  if (seen.has(value)) return seen.get(value);
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    seen.set(value, out);
    for (let i = 0; i < value.length; i++) {
      out[i] = fallbackClone(value[i], seen);
    }
    return out;
  }
  const out: Record<string, unknown> = {};
  seen.set(value, out);
  for (const key of Object.keys(value as Record<string, unknown>)) {
    out[key] = fallbackClone((value as Record<string, unknown>)[key], seen);
  }
  return out;
}

/**
 * Experimental eager collection projection for the declared TanStack DB peer
 * range. Each document notification replaces the complete row snapshot.
 * This does not implement query-driven network synchronization or persistence.
 * Construct during SSR, but start/preload the collection only in its owner runtime.
 * The collection fails when the store reports an error or a retired document,
 * so it never projects an edit that a retired document discarded. A mutation
 * made before any query starts the collection's sync starts it first.
 */
export function peerborneCollectionOptions<
  Row extends object,
  Key extends string | number,
  Doc,
  Change,
  PublicKey,
>(
  options: PeerborneCollectionOptions<Row, Key, Doc, Change, PublicKey>,
): CollectionConfig<Row, Key> {
  const persist = async ({
    transaction,
    collection,
  }: {
    transaction: { mutations: readonly PendingMutation<Row>[] };
    collection: unknown;
  }) => {
    const mutations = transaction.mutations.filter(
      (mutation) => mutation.collection === collection,
    );
    if (options.store.getSnapshot().status !== 'ready') {
      await (collection as { preload(): Promise<void> }).preload();
      const snapshot = options.store.getSnapshot();
      if (snapshot.status === 'ready' && snapshot.data !== undefined) {
        const existingKeys = new Set(
          options.select(snapshot.data).map((row) => options.getKey(row)),
        );
        for (const mutation of mutations) {
          if (mutation.type === 'insert' && existingKeys.has(mutation.key as Key)) {
            throw new Error(
              `Duplicate key "${String(mutation.key)}" in Peerborne collection insert`,
            );
          }
        }
      }
    }
    await options.store.change(
      options.mutate(
        mutations.map((mutation) => ({
          type: mutation.type,
          key: mutation.key as Key,
          value: cloneValue(mutation.modified),
          changes: cloneValue(mutation.changes),
        })),
      ),
      'Collection change',
    );
  };

  return {
    id: options.id,
    getKey: options.getKey,
    startSync: false,
    onInsert: persist,
    onUpdate: persist,
    onDelete: persist,
    sync: {
      rowUpdateMode: 'full',
      sync: ({ begin, write, commit, markReady, fail }) => {
        let active = true;
        let unsubscribe = () => {};
        let release = () => {};
        const stopWithError = (error: unknown) => {
          if (!active) return;
          active = false;
          unsubscribe();
          release();
          fail(error);
        };
        const refresh = () => {
          if (!active) return;
          const snapshot = options.store.getSnapshot();
          if (snapshot.status === 'error' || snapshot.status === 'retired') {
            stopWithError(snapshot.error);
            return;
          }
          if (snapshot.status !== 'ready' || snapshot.data === undefined)
            return;
          try {
            const rows = options
              .select(snapshot.data)
              .map((row) => cloneValue(row));
            const keys = new Set<Key>();
            for (const row of rows) {
              const key = options.getKey(row);
              if (keys.has(key))
                throw new Error(
                  'Duplicate key in Peerborne collection projection',
                );
              keys.add(key);
            }
            begin({ snapshot: true });
            for (const value of rows) write({ type: 'insert', value });
            const applied = commit();
            if (applied !== true) {
              void applied.then(
                () => {
                  if (active) markReady();
                },
                stopWithError,
              );
            } else {
              markReady();
            }
          } catch (error) {
            stopWithError(error);
          }
        };
        unsubscribe = options.store.subscribe(refresh);
        release = options.store.connect();
        refresh();
        return () => {
          active = false;
          unsubscribe();
          release();
        };
      },
    },
  };
}
