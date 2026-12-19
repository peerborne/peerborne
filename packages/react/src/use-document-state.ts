import type {
  ChangeDeliveryFailure,
  Peerborne,
  PeerborneDocument,
  RemoveWriterOptions,
} from '@peerborne/core';
import { useContext, useEffect, useRef, useState } from 'react';
import {
  deleteCacheEntry,
  PeerborneContext,
  setCacheEntry,
} from './context.js';
import {
  awaitDocumentActivation,
  joinDocumentActivation,
  releaseDocumentOnLastUnsubscribe,
  retireDocumentActivation,
} from './document-activation.js';
import {
  getPeerborneDocumentCacheKey,
  getPeerborneHookCaches,
  type PeerborneDocumentInitialization,
} from './hooks-cache.js';

export function usePeerborneDocumentState<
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
  documentPath: string,
  originFilter: 'all' | 'remote' | 'local' = 'all',
  initialization: PeerborneDocumentInitialization = 'open',
): [
  DocType | undefined,
  (fn: ChangeFnType, message?: string) => void,
  {
    readers: PublicKey[];
    /** Resend the Welcome to an existing reader; it cannot add a new identity. */
    resendReaderWelcome: (
      user: PublicKey,
      readerKemPublicKey: Uint8Array,
    ) => Promise<void>;
    removeReader: (user: PublicKey) => Promise<void>;
    writers: PublicKey[];
    addWriter: (user: PublicKey) => Promise<void>;
    removeWriter: (
      user: PublicKey,
      options?: RemoveWriterOptions,
    ) => Promise<void>;
    setKemKeyPair: (keyPair: CryptoKeyPair | undefined) => Promise<void>;
  },
  Error | undefined,
  ChangeDeliveryFailure | undefined,
] {
  const {
    docCache,
    docDataCache,
    docReadersCache,
    docWritersCache,
    setDocCache,
    setDocDataCache,
    setDocReadersCache,
    setDocWritersCache,
  } = useContext(PeerborneContext);
  const hookCaches = getPeerborneHookCaches(peerborne);
  const documentCacheKey = getPeerborneDocumentCacheKey(hookCaches, documentPath);
  const latestDocCacheRef = useRef(docCache);
  latestDocCacheRef.current = docCache;
  const subscriptionIdRef = useRef(`usePeerborneDocumentState-${Math.random().toString(36).slice(2)}`);
  const activationKey = `${documentCacheKey}\0${initialization}\0${originFilter}`;
  const [activationFailure, setActivationFailure] = useState<{
    key: string;
    error: Error;
  }>();
  const [delivery, setDelivery] = useState<{
    key: string;
    failure: ChangeDeliveryFailure | undefined;
  }>();

  useEffect(() => {
    const {
      openTaskResults,
      subscriberCounts,
      activationRetries,
      retainedDocuments,
    } = hookCaches;
    let active = true;
    let subscribedDocRef: PeerborneDocument<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    > | null = null;

    subscriberCounts.set(documentPath, (subscriberCounts.get(documentPath) || 0) + 1);

    const updateContext = (
      docRef: PeerborneDocument<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      current: DocType,
      readers: PublicKey[],
      writers: PublicKey[],
    ) => {
      setCacheEntry(setDocCache, documentCacheKey, docRef);
      setCacheEntry(setDocDataCache, documentCacheKey, current);
      setCacheEntry(setDocReadersCache, documentCacheKey, readers);
      setCacheEntry(setDocWritersCache, documentCacheKey, writers);
    };

    // A consumer whose activation failed stays counted, so it retries once
    // another consumer activates the path and holds its own subscription.
    const run = async () => {
      try {
        const result = await awaitDocumentActivation(
          hookCaches,
          documentPath,
          joinDocumentActivation(peerborne, hookCaches, documentPath, initialization),
          () => active,
        );
        if (!active || !result.docRef) return;

        const cachedResult = openTaskResults.get(documentPath);
        const activeCached =
          cachedResult?.docRef && !cachedResult.docRef.retired
            ? cachedResult
            : undefined;
        if (cachedResult && !activeCached) {
          openTaskResults.delete(documentPath);
        }
        const docRef = (activeCached?.docRef || result.docRef) as PeerborneDocument<
          DocType,
          ChangesType,
          ChangeFnType,
          PrivateKey,
          PublicKey,
          DocumentKey
        >;
        let { readers: activatedReaders, writers: activatedWriters } = result;
        if (!activeCached && retainedDocuments.has(docRef)) {
          [activatedReaders, activatedWriters] = await Promise.all([
            docRef.getReaders(),
            docRef.getWriters(),
          ]);
          if (!active) return;
        }
        const settled = openTaskResults.get(documentPath);
        const current = (settled?.document ?? docRef.document) as DocType;
        const readers = (settled?.readers ?? activatedReaders ?? []) as PublicKey[];
        const writers = (settled?.writers ?? activatedWriters ?? []) as PublicKey[];
        openTaskResults.set(documentPath, { docRef, document: current, readers, writers });
        updateContext(docRef, current, readers, writers);

        const syncDelivery = (failure = docRef.deliveryFailure) => {
          if (!active) return;
          setDelivery((previous) =>
            previous?.key === activationKey && previous.failure === failure
              ? previous
              : { key: activationKey, failure },
          );
        };
        docRef.subscribe(
          subscriptionIdRef.current,
          (currentDoc, nextReaders, nextWriters) => {
            if (!active) return;
            openTaskResults.set(documentPath, {
              docRef,
              document: currentDoc,
              readers: nextReaders,
              writers: nextWriters,
            });
            updateContext(docRef, currentDoc, nextReaders, nextWriters);
          },
          originFilter,
        );
        docRef.subscribeDeliveryState(subscriptionIdRef.current, syncDelivery);
        subscribedDocRef = docRef;
        syncDelivery();
        setActivationFailure(undefined);
      } catch (error) {
        if (active) {
          console.warn(`Failed to open/find document: ${documentPath}`);
          setActivationFailure({
            key: activationKey,
            error: error instanceof Error ? error : new Error(String(error)),
          });
          const retries = activationRetries.get(documentPath) ?? new Set();
          retries.add(run);
          activationRetries.set(documentPath, retries);
        }
        return;
      }

      const retries = activationRetries.get(documentPath);
      activationRetries.delete(documentPath);
      retries?.forEach((retry) => {
        if (retry !== run) retry();
      });
    };

    run();

    return () => {
      active = false;
      setActivationFailure(undefined);
      subscribedDocRef?.unsubscribe(subscriptionIdRef.current);
      subscribedDocRef?.unsubscribeDeliveryState(subscriptionIdRef.current);

      const retries = activationRetries.get(documentPath);
      retries?.delete(run);
      if (retries?.size === 0) {
        activationRetries.delete(documentPath);
      }

      const count = (subscriberCounts.get(documentPath) || 1) - 1;
      if (count > 0) {
        subscriberCounts.set(documentPath, count);
        return;
      }

      subscriberCounts.delete(documentPath);
      openTaskResults.delete(documentPath);
      deleteCacheEntry(setDocCache, documentCacheKey);
      deleteCacheEntry(setDocDataCache, documentCacheKey);
      deleteCacheEntry(setDocReadersCache, documentCacheKey);
      deleteCacheEntry(setDocWritersCache, documentCacheKey);

      releaseDocumentOnLastUnsubscribe(hookCaches, documentPath);
    };
  }, [activationKey, documentCacheKey, documentPath, hookCaches, initialization, originFilter, peerborne]);

  const requireOpenDocument = () => {
    const docRef = docCache[documentCacheKey];
    if (!docRef) throw new Error(`Document ${documentPath} is not open`);
    return docRef;
  };

  return [
    docDataCache[documentCacheKey],
    (fn: ChangeFnType, message?: string) => {
      const docRef = docCache[documentCacheKey];
      if (!docRef) return;
      Promise.resolve(docRef.change(fn, message))
        .then(() => {
          if (docRef.retired) {
            retireDocumentActivation(hookCaches, documentPath, docRef);
            if (latestDocCacheRef.current[documentCacheKey] === docRef) {
              deleteCacheEntry(setDocCache, documentCacheKey);
              deleteCacheEntry(setDocDataCache, documentCacheKey);
              deleteCacheEntry(setDocReadersCache, documentCacheKey);
              deleteCacheEntry(setDocWritersCache, documentCacheKey);
            }
          }
        })
        .catch((error: unknown) => {
          if (docRef.retired) {
            retireDocumentActivation(hookCaches, documentPath, docRef);
            if (latestDocCacheRef.current[documentCacheKey] === docRef) {
              deleteCacheEntry(setDocCache, documentCacheKey);
              deleteCacheEntry(setDocDataCache, documentCacheKey);
              deleteCacheEntry(setDocReadersCache, documentCacheKey);
              deleteCacheEntry(setDocWritersCache, documentCacheKey);
            }
          }
          setActivationFailure({
            key: activationKey,
            error: error instanceof Error ? error : new Error(String(error)),
          });
        });
    },
    {
      readers: docReadersCache[documentCacheKey] ?? [],
      resendReaderWelcome: async (
        user: PublicKey,
        readerKemPublicKey: Uint8Array,
      ) => {
        await requireOpenDocument().addReader(user, readerKemPublicKey);
      },
      removeReader: async (user: PublicKey) => {
        await requireOpenDocument().removeReader(user);
      },
      writers: docWritersCache[documentCacheKey] ?? [],
      addWriter: async (user: PublicKey) => {
        await requireOpenDocument().addWriter(user);
      },
      removeWriter: async (user: PublicKey, options?: RemoveWriterOptions) => {
        await requireOpenDocument().removeWriter(user, options);
      },
      setKemKeyPair: async (keyPair: CryptoKeyPair | undefined) => {
        await requireOpenDocument().setKemKeyPair(keyPair);
      },
    },
    activationFailure?.key === activationKey ? activationFailure.error : undefined,
    delivery?.key === activationKey ? delivery.failure : undefined,
  ];
}
