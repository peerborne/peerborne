import {
  CloseDelayScheduler,
  DEFAULT_UNDELIVERED_CLOSE_DELAY_MS,
  validateCloseDelays,
} from './lifecycle-timers.js';
import type {
  DocumentDeliveryFailure,
  DocumentHandle,
  DocumentHandleFactory,
  DocumentSnapshot,
  DocumentStore,
  DocumentStoreOptions,
} from './types.js';

let nextSubscription = 0;

/**
 * Create one store per node/document path and share it between consumers.
 * Construction and subscription are safe during server rendering. Call start()
 * or connect() in the browser to open the document. Changes retain their promise.
 *
 * A managed store calls `createHandle`, such as `() => peerborne.doc(path)`,
 * for every open and closes that handle when it stops. It never reopens a
 * closed handle: a durable BeeKEM fork guard or coordinated document refuses.
 * While a delivery failure is outstanding, the final release keeps the
 * document open for `undeliveredCloseDelay`, because the undelivered change
 * exists only in that handle.
 * A fresh handle loads the document from a peer, so a remount after a close
 * needs a connected peer that holds it, or a factory that restores the
 * document's latest checkpoint with `restoreEncryptedCheckpoint()` before
 * returning the handle.
 */
export function createDocumentStore<Doc, Change, PublicKey>(
  createHandle: DocumentHandleFactory<Doc, Change, PublicKey>,
  options?: DocumentStoreOptions & { manageLifecycle?: true },
): DocumentStore<Doc, Change, PublicKey>;
/** An unmanaged store subscribes to a handle that the caller opens and closes. */
export function createDocumentStore<Doc, Change, PublicKey>(
  document: DocumentHandle<Doc, Change, PublicKey>,
  options: DocumentStoreOptions & { manageLifecycle: false },
): DocumentStore<Doc, Change, PublicKey>;
export function createDocumentStore<Doc, Change, PublicKey>(
  source:
    | DocumentHandle<Doc, Change, PublicKey>
    | DocumentHandleFactory<Doc, Change, PublicKey>,
  options: DocumentStoreOptions = {},
): DocumentStore<Doc, Change, PublicKey> {
  const id = `peerborne-store-${nextSubscription++}`;
  const manageLifecycle = options.manageLifecycle !== false;
  const closeDelay = options.closeDelay ?? 0;
  const undeliveredCloseDelay =
    options.undeliveredCloseDelay ?? DEFAULT_UNDELIVERED_CLOSE_DELAY_MS;
  if (manageLifecycle !== (typeof source === 'function')) {
    throw new TypeError(
      manageLifecycle
        ? 'A managed document store needs a function that creates a handle'
        : 'An unmanaged document store needs the handle its caller opens',
    );
  }
  validateCloseDelays(closeDelay, undeliveredCloseDelay);

  const createHandle = typeof source === 'function' ? source : () => source;
  let document = typeof source === 'function' ? undefined : source;
  const initial: DocumentSnapshot<Doc, PublicKey> = Object.freeze({
    status: 'idle',
    data: undefined,
    readers: Object.freeze([]),
    writers: Object.freeze([]),
    revision: 0,
    error: undefined,
    deliveryFailure: undefined,
  });
  let snapshot = initial;
  let opened = false;
  let retired = false;
  let started = false;
  let connected = 0;
  let generation = 0;
  let activeGeneration: number | undefined;
  let openingHandle: DocumentHandle<Doc, Change, PublicKey> | undefined;
  const closingHandles = new WeakMap<object, Promise<void>>();
  const closeHandleOnce = (
    handle: DocumentHandle<Doc, Change, PublicKey>,
  ): Promise<void> => {
    const existing = closingHandles.get(handle);
    if (existing) return existing;
    const closing = Promise.resolve(handle.close()).then(
      () => undefined,
      () => undefined,
    );
    closingHandles.set(handle, closing);
    return closing;
  };
  const closeScheduler = new CloseDelayScheduler();
  let tail = Promise.resolve();
  const listeners = new Set<() => void>();

  function publish(next: Omit<DocumentSnapshot<Doc, PublicKey>, 'revision'>) {
    snapshot = Object.freeze({
      ...next,
      readers: Object.freeze([...next.readers]),
      writers: Object.freeze([...next.writers]),
      revision: snapshot.revision + 1,
    });
    for (const listener of [...listeners]) listener();
  }

  function retire(error: unknown) {
    retired = true;
    if (manageLifecycle) activeGeneration = undefined;
    publish({ ...initial, status: 'retired', error });
    closeScheduler.cancel();
    scheduleClose();
  }

  function enqueue(action: () => Promise<void>): Promise<void> {
    const task = tail.then(action);
    tail = task.catch(() => {});
    return task;
  }

  function unused(): boolean {
    return connected === 0 && !started;
  }

  function holding(): boolean {
    return !retired && snapshot.deliveryFailure !== undefined;
  }

  function scheduleClose() {
    if (!unused()) return;
    const held = holding();
    const delay = held ? undeliveredCloseDelay : closeDelay;
    closeScheduler.schedule(delay, () => {
      void enqueue(async () => {
        if (!unused()) return;
        if (!held && holding()) {
          scheduleClose();
          return;
        }
        activeGeneration = undefined;
        await deactivate();
      }).catch(() => {});
    });
  }

  async function finishCleanup(
    shouldClose: boolean,
    errors: unknown[],
    message: string,
  ): Promise<void> {
    const current = document;
    if (manageLifecycle) document = undefined;
    retired = false;
    if (current) {
      try {
        current.unsubscribe(id);
        current.unsubscribeDeliveryState(id);
      } catch (error) {
        errors.push(error);
      }
      if (shouldClose) {
        try {
          await current.close();
        } catch (error) {
          errors.push(error);
        }
      }
    }
    if (errors.length > 0) {
      const error =
        errors.length === 1 ? errors[0] : new AggregateError(errors, message);
      publish({ ...initial, status: 'error', error });
      throw error;
    }
    publish({ ...initial, status: 'closed' });
  }

  function activate(): Promise<void> {
    const gen = generation;
    activeGeneration = gen;
    const opening = () => {
      if (snapshot.status !== 'opening')
        publish({ ...initial, status: 'opening' });
    };
    if (!opened || (retired && manageLifecycle)) opening();
    return enqueue(async () => {
      if (gen !== generation) return;
      if (opened && !(retired && manageLifecycle)) return;
      if (retired && manageLifecycle) {
        const prev = document;
        document = undefined;
        opened = false;
        retired = false;
        if (prev) {
          try {
            prev.unsubscribe(id);
            prev.unsubscribeDeliveryState(id);
          } catch {
            // best-effort cleanup of retired handle
          }
          try {
            await prev.close();
          } catch {
            // best-effort cleanup of retired handle
          }
        }
        if (gen !== generation) return;
      }
      opening();
      let latest: { readers: PublicKey[]; writers: PublicKey[] } | undefined;
      let currentHandle: DocumentHandle<Doc, Change, PublicKey> | undefined;
      try {
        if (!document) {
          const created = createHandle();
          document = 'then' in created ? await created : created;
        }
        const current = document;
        currentHandle = current;
        if (gen !== generation) {
          if (manageLifecycle) {
            document = undefined;
            await closeHandleOnce(current);
          }
          return;
        }
        const isRetired = (
          handle: DocumentHandle<Doc, Change, PublicKey> | undefined,
        ): boolean => handle?.retired === true;
        if (isRetired(current)) {
          opened = true;
          retire(new Error('Document handle was retired'));
          return;
        }
        const live = () => opened && !retired && document === current;
        const ready = (
          data: Doc,
          readers: PublicKey[],
          writers: PublicKey[],
          deliveryFailure: DocumentDeliveryFailure | undefined,
        ) =>
          publish({
            status: 'ready',
            data,
            readers,
            writers,
            error: undefined,
            deliveryFailure,
          });
        current.subscribe(id, (data, readers, writers) => {
          latest = { readers, writers };
          if (live()) ready(data, readers, writers, snapshot.deliveryFailure);
        });
        current.subscribeDeliveryState(id, (failure) => {
          if (!live()) return;
          publish({ ...snapshot, deliveryFailure: failure });
          if (failure === undefined) {
            closeScheduler.cancel();
            scheduleClose();
          }
        });
        if (manageLifecycle) {
          openingHandle = current;
          try {
            await current.open();
          } finally {
            if (openingHandle === current) openingHandle = undefined;
          }
        }
        if (gen !== generation) {
          current.unsubscribe(id);
          current.unsubscribeDeliveryState(id);
          if (manageLifecycle) {
            document = undefined;
            await closeHandleOnce(current);
          }
          return;
        }
        if (isRetired(current)) {
          opened = true;
          retire(new Error('Document handle was retired'));
          return;
        }
        const [readers, writers] = await Promise.all([
          current.getReaders(),
          current.getWriters(),
        ]);
        if (gen !== generation) {
          current.unsubscribe(id);
          current.unsubscribeDeliveryState(id);
          if (manageLifecycle) {
            document = undefined;
            await closeHandleOnce(current);
          }
          return;
        }
        if (isRetired(current)) {
          opened = true;
          retire(new Error('Document handle was retired'));
          return;
        }
        opened = true;
        ready(
          current.document,
          latest?.readers ?? readers,
          latest?.writers ?? writers,
          current.deliveryFailure,
        );
      } catch (cause) {
        opened = false;
        if (activeGeneration === gen) activeGeneration = undefined;
        if (gen !== generation) {
          currentHandle?.unsubscribe(id);
          currentHandle?.unsubscribeDeliveryState(id);
          if (manageLifecycle && currentHandle) {
            if (document === currentHandle) document = undefined;
            await closeHandleOnce(currentHandle);
          }
          return;
        }
        if (currentHandle?.retired === true) {
          opened = true;
          retire(
            cause instanceof Error
              ? cause
              : new Error('Document handle was retired'),
          );
          return;
        }
        return finishCleanup(
          manageLifecycle,
          [cause],
          'Document open and cleanup failed',
        );
      }
    });
  }

  function deactivate(): Promise<void> {
    const shouldClose = opened && manageLifecycle;
    opened = false;
    return finishCleanup(shouldClose, [], 'Document cleanup failed');
  }

  return {
    getSnapshot: () => snapshot,
    getServerSnapshot: () => initial,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    start() {
      started = true;
      closeScheduler.cancel();
      return activate();
    },
    stop() {
      generation++;
      activeGeneration = undefined;
      started = false;
      closeScheduler.cancel();
      if (manageLifecycle && openingHandle !== undefined) {
        const toAbort = openingHandle;
        openingHandle = undefined;
        void closeHandleOnce(toAbort);
      }
      return enqueue(deactivate);
    },
    connect() {
      connected++;
      closeScheduler.cancel();
      if (activeGeneration !== generation || (retired && manageLifecycle))
        void activate().catch(() => {});
      let released = false;
      return () => {
        if (released) return;
        released = true;
        connected--;
        scheduleClose();
      };
    },
    change(change, message) {
      return enqueue(async () => {
        const current = document;
        if (!opened || !current) throw new Error('Document store is closed');
        try {
          await current.change(change, message);
          if (snapshot.error !== undefined)
            publish({ ...snapshot, error: undefined });
        } catch (error) {
          if (current.retired === true) retire(error);
          else publish({ ...snapshot, error });
          throw error;
        }
      });
    },
  };
}
