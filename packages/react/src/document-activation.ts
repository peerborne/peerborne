import type { Peerborne, PeerborneDocument } from '@peerborne/core';
import type { PeerborneContextOpenResult } from './context.js';
import type {
  PeerborneDocumentInitialization,
  PeerborneHookCaches,
} from './hooks-cache.js';

export const RETAINED_DOCUMENT_SUBSCRIPTION = 'usePeerborneDocumentState-retained';

const taskDocs = new WeakMap<Promise<unknown>, object>();
const retiredClosedDocs = new WeakSet<object>();

export type OpenTask<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> = Promise<
  PeerborneContextOpenResult<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >
>;

/**
 * Joins or starts a shared document activation for `documentPath`. A caller
 * adopts an in-flight activation of the other initialization mode only if it
 * succeeds, and otherwise runs its own.
 */
export function joinDocumentActivation<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  peerborne: Peerborne<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  hookCaches: PeerborneHookCaches,
  documentPath: string,
  initialization: PeerborneDocumentInitialization,
): OpenTask<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  type Task = OpenTask<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  const { openTasks, openTaskModes, closingTasks, createdPaths } = hookCaches;

  // A path this node created opens instead: creating it again would found
  // a different document.
  const activate = async (mode: PeerborneDocumentInitialization): Task => {
    const pendingClose = closingTasks.get(documentPath);
    if (pendingClose) {
      await pendingClose.catch(() => {});
    }
    const docRef = peerborne.doc(documentPath);
    if (!docRef) {
      throw new Error(`Failed to open/find document: ${documentPath}`);
    }
    const creating = mode === 'create' && !createdPaths.has(documentPath);
    await (creating ? docRef.create() : docRef.open());
    if (creating) createdPaths.add(documentPath);
    try {
      const readers = await docRef.getReaders();
      const writers = await docRef.getWriters();
      return { docRef, readers, writers };
    } catch (error) {
      await docRef.close().catch(() => {});
      throw error;
    }
  };

  const shareTask = (task: Task, mode: PeerborneDocumentInitialization): Task => {
    openTasks.set(documentPath, task);
    openTaskModes.set(task, mode);
    void task.then(
      (result) => {
        if (result.docRef) {
          taskDocs.set(task, result.docRef);
        }
      },
      () => {},
    );
    return task;
  };

  const existing = openTasks.get(documentPath) as Task | undefined;
  if (!existing) {
    return shareTask(activate(initialization), initialization);
  }
  if (openTaskModes.get(existing) !== initialization) {
    return shareTask(
      existing.catch(() => activate(initialization)),
      initialization,
    );
  }
  return existing;
}

/**
 * Awaits a shared activation task, evicting failed tasks and following a
 * replacement task that superseded the one joined while `isActive()` is true.
 */
export function retireDocumentActivation(
  hookCaches: PeerborneHookCaches,
  documentPath: string,
  docRef: PeerborneDocument<any, any, any, any, any, any>,
  matchingTask?: Promise<unknown>,
): void {
  const {
    openTasks,
    openTaskResults,
    closingTasks,
    retainedDocuments,
    retentionTimers,
  } = hookCaches;
  if (retainedDocuments.delete(docRef)) {
    clearTimeout(retentionTimers.get(documentPath));
    retentionTimers.delete(documentPath);
  }
  docRef.unsubscribeDeliveryState?.(RETAINED_DOCUMENT_SUBSCRIPTION);
  const currentTask = openTasks.get(documentPath);
  if (
    currentTask !== undefined &&
    (matchingTask !== undefined
      ? currentTask === matchingTask
      : taskDocs.get(currentTask) === docRef)
  ) {
    openTasks.delete(documentPath);
  }
  if (openTaskResults.get(documentPath)?.docRef === docRef) {
    openTaskResults.delete(documentPath);
  }
  if (typeof docRef.close === 'function' && !retiredClosedDocs.has(docRef)) {
    retiredClosedDocs.add(docRef);
    const previous = closingTasks.get(documentPath);
    const closing = Promise.resolve(previous)
      .catch(() => {})
      .then(() => docRef.close())
      .catch(() => {})
      .finally(() => {
        if (closingTasks.get(documentPath) === closing) {
          closingTasks.delete(documentPath);
        }
      });
    closingTasks.set(documentPath, closing);
  }
}

export async function awaitDocumentActivation<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  hookCaches: PeerborneHookCaches,
  documentPath: string,
  task: OpenTask<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  isActive: () => boolean,
): Promise<
  PeerborneContextOpenResult<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >
> {
  type Task = OpenTask<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  const { openTasks } = hookCaches;
  try {
    const result = await task;
    if (result.docRef?.retired) {
      if (openTasks.get(documentPath) === task) {
        retireDocumentActivation(hookCaches, documentPath, result.docRef, task);
      }
      throw new Error(`Document ${documentPath} was retired`);
    }
    return result;
  } catch (error) {
    const latest = openTasks.get(documentPath) as Task | undefined;
    if (latest === task) {
      openTasks.delete(documentPath);
    }
    if (!isActive() || !latest || latest === task) {
      throw error;
    }
    return awaitDocumentActivation(hookCaches, documentPath, latest, isActive);
  }
}

/**
 * Schedules cleanup after the last subscriber detaches from `documentPath`.
 * A document this node created stays open while a change is not known to have
 * reached a member, for at most `hookCaches.retainedCloseDelayMs`.
 */
export function releaseDocumentOnLastUnsubscribe(
  hookCaches: PeerborneHookCaches,
  documentPath: string,
): void {
  const {
    openTasks,
    closingTasks,
    subscriberCounts,
    createdPaths,
    retainedDocuments,
    retentionTimers,
  } = hookCaches;

  const pendingTask = openTasks.get(documentPath);
  if (!pendingTask) {
    return;
  }

  const unused = () =>
    (subscriberCounts.get(documentPath) || 0) === 0 &&
    openTasks.get(documentPath) === pendingTask;

  const release = (
    docRef: PeerborneDocument<any, any, any, any, any, any>,
  ) => {
    clearTimeout(retentionTimers.get(documentPath));
    retentionTimers.delete(documentPath);
    docRef.unsubscribeDeliveryState(RETAINED_DOCUMENT_SUBSCRIPTION);
    openTasks.delete(documentPath);
    if (typeof docRef.close === 'function') {
      const closing = docRef
        .close()
        .catch(() => {})
        .finally(() => {
          if (closingTasks.get(documentPath) === closing) {
            closingTasks.delete(documentPath);
          }
        });
      closingTasks.set(documentPath, closing);
    }
  };

  pendingTask
    .then((result) => {
      if (!unused()) return;
      const docRef = result.docRef;
      if (!docRef) {
        openTasks.delete(documentPath);
        return;
      }
      if (
        createdPaths.has(documentPath) &&
        !docRef.retired &&
        docRef.deliveryFailure !== undefined
      ) {
        retainedDocuments.add(docRef);
        clearTimeout(retentionTimers.get(documentPath));
        const expiry = setTimeout(() => {
          if (unused()) release(docRef);
        }, hookCaches.retainedCloseDelayMs);
        (expiry as { unref?: () => void }).unref?.();
        retentionTimers.set(documentPath, expiry);
        docRef.subscribeDeliveryState(
          RETAINED_DOCUMENT_SUBSCRIPTION,
          (failure) => {
            if (failure === undefined && unused()) release(docRef);
          },
        );
        return;
      }
      release(docRef);
    })
    .catch(() => {
      if (openTasks.get(documentPath) === pendingTask) {
        openTasks.delete(documentPath);
      }
    });
}
