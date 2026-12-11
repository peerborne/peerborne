import { beforeEach, describe, expect, jest, test } from '@jest/globals';
import {
  awaitDocumentActivation,
  joinDocumentActivation,
  releaseDocumentOnLastUnsubscribe,
  RETAINED_DOCUMENT_SUBSCRIPTION,
} from './document-activation.js';
import {
  getPeerborneHookCaches,
  resetPeerborneHookCaches,
} from './hooks-cache.js';

function createMockDoc() {
  let deliveryListener: ((failure: unknown) => void) | undefined;
  const doc: any = {
    document: { text: 'initial' },
    retired: false,
    deliveryFailure: undefined as unknown,
    open: jest.fn<() => Promise<void>>().mockResolvedValue(undefined),
    create: jest.fn<() => Promise<void>>().mockResolvedValue(undefined),
    close: jest.fn<() => Promise<void>>().mockResolvedValue(undefined),
    getReaders: jest.fn<() => Promise<string[]>>().mockResolvedValue(['r1']),
    getWriters: jest.fn<() => Promise<string[]>>().mockResolvedValue(['w1']),
    subscribeDeliveryState: jest.fn((_id: string, cb: (f: unknown) => void) => {
      deliveryListener = cb;
    }),
    unsubscribeDeliveryState: jest.fn(),
    emitDelivery(failure: unknown) {
      doc.deliveryFailure = failure;
      deliveryListener?.(failure);
    },
  };
  return doc;
}

describe('document-activation helpers', () => {
  beforeEach(() => {
    resetPeerborneHookCaches();
  });

  test('joinDocumentActivation shares an in-flight activation of the same mode', async () => {
    const doc = createMockDoc();
    const peerborne: any = { doc: jest.fn(() => doc) };
    const caches = getPeerborneHookCaches(peerborne);

    const t1 = joinDocumentActivation(peerborne, caches, '/a', 'open');
    const t2 = joinDocumentActivation(peerborne, caches, '/a', 'open');
    expect(t2).toBe(t1);

    const result = await t1;
    expect(result).toEqual({ docRef: doc, readers: ['r1'], writers: ['w1'] });
    expect(doc.open).toHaveBeenCalledTimes(1);
    expect(doc.create).not.toHaveBeenCalled();
  });

  test('joinDocumentActivation falls back to the caller mode when a differing activation fails', async () => {
    const firstDoc = createMockDoc();
    firstDoc.open.mockRejectedValueOnce(new Error('not found'));
    const secondDoc = createMockDoc();
    const peerborne: any = {
      doc: jest.fn()
        .mockReturnValueOnce(firstDoc)
        .mockReturnValueOnce(secondDoc),
    };
    const caches = getPeerborneHookCaches(peerborne);

    const openTask = joinDocumentActivation(peerborne, caches, '/b', 'open');
    const createTask = joinDocumentActivation(peerborne, caches, '/b', 'create');
    expect(createTask).not.toBe(openTask);

    const result = await awaitDocumentActivation(
      caches,
      '/b',
      openTask,
      () => true,
    );
    expect(result.docRef).toBe(secondDoc);
    expect(secondDoc.create).toHaveBeenCalledTimes(1);
    expect(caches.createdPaths.has('/b')).toBe(true);
  });

  test('awaitDocumentActivation evicts failed activation when no replacement exists', async () => {
    const doc = createMockDoc();
    doc.open.mockRejectedValueOnce(new Error('boom'));
    const peerborne: any = { doc: jest.fn(() => doc) };
    const caches = getPeerborneHookCaches(peerborne);

    const task = joinDocumentActivation(peerborne, caches, '/c', 'open');
    await expect(
      awaitDocumentActivation(caches, '/c', task, () => true),
    ).rejects.toThrow('boom');
    expect(caches.openTasks.has('/c')).toBe(false);
  });

  test('releaseDocumentOnLastUnsubscribe retains created undelivered doc until delivery clears', async () => {
    const doc = createMockDoc();
    doc.deliveryFailure = { documentPath: '/d', changeId: 'cid-1', error: new Error('offline') };
    const peerborne: any = { doc: jest.fn(() => doc) };
    const caches = getPeerborneHookCaches(peerborne);
    caches.retainedCloseDelayMs = 60_000;

    await joinDocumentActivation(peerborne, caches, '/d', 'create');
    releaseDocumentOnLastUnsubscribe(caches, '/d');
    await Promise.resolve();
    await Promise.resolve();

    expect(doc.close).not.toHaveBeenCalled();
    expect(caches.retainedDocuments.has(doc)).toBe(true);
    expect(doc.subscribeDeliveryState).toHaveBeenCalledWith(
      RETAINED_DOCUMENT_SUBSCRIPTION,
      expect.any(Function),
    );

    doc.emitDelivery(undefined);
    expect(doc.unsubscribeDeliveryState).toHaveBeenCalledWith(
      RETAINED_DOCUMENT_SUBSCRIPTION,
    );
    expect(doc.close).toHaveBeenCalledTimes(1);
    expect(caches.openTasks.has('/d')).toBe(false);
  });
});
