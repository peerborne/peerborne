/**
 * Per-Peerborne caches shared by usePeerborneDocumentState hook instances.
 *
 * Extracted into a separate internal module so that test files can reset
 * caches between tests without adding test-only exports to the public
 * hooks API surface. This module is NOT re-exported from the package
 * index.
 */

import type { PeerborneDocument } from '@peerborne/core';

/* eslint-disable @typescript-eslint/no-explicit-any */
export type PeerborneContextOpenResultAny = {
  docRef?: PeerborneDocument<any, any, any, any, any, any>;
  document?: any;
  readers?: any[];
  writers?: any[];
};

export type PeerborneDocumentInitialization = 'open' | 'create';

export type PeerborneHookCaches = {
  contextKeyPrefix: string;
  openTasks: Map<string, Promise<PeerborneContextOpenResultAny>>;
  openTaskModes: WeakMap<
    Promise<PeerborneContextOpenResultAny>,
    PeerborneDocumentInitialization
  >;
  openTaskResults: Map<string, PeerborneContextOpenResultAny>;
  closingTasks: Map<string, Promise<void>>;
  subscriberCounts: Map<string, number>;
  activationRetries: Map<string, Set<() => void>>;
  createdPaths: Set<string>;
  retainedDocuments: WeakSet<PeerborneDocument<any, any, any, any, any, any>>;
  retentionTimers: Map<string, ReturnType<typeof setTimeout>>;
  /** How long a created, undelivered document stays open with no subscriber. */
  retainedCloseDelayMs: number;
};

/** Matches the default `undeliveredCloseDelay` of `@peerborne/store`. */
export const RETAINED_DOCUMENT_CLOSE_DELAY_MS = 30 * 60 * 1000;

let cachesByPeerborne = new WeakMap<object, PeerborneHookCaches>();
let nextContextKeyPrefix = 0;

export function getPeerborneHookCaches(peerborne: object): PeerborneHookCaches {
  let caches = cachesByPeerborne.get(peerborne);
  if (!caches) {
    caches = {
      contextKeyPrefix: `peerborne-${nextContextKeyPrefix++}:`,
      openTasks: new Map(),
      openTaskModes: new WeakMap(),
      openTaskResults: new Map(),
      closingTasks: new Map(),
      subscriberCounts: new Map(),
      activationRetries: new Map(),
      createdPaths: new Set(),
      retainedDocuments: new WeakSet(),
      retentionTimers: new Map(),
      retainedCloseDelayMs: RETAINED_DOCUMENT_CLOSE_DELAY_MS,
    };
    cachesByPeerborne.set(peerborne, caches);
  }
  return caches;
}

export { getPeerborneDocumentCacheKey } from './document-cache-key.js';

export function resetPeerborneHookCaches(): void {
  cachesByPeerborne = new WeakMap();
  nextContextKeyPrefix = 0;
}
/* eslint-enable @typescript-eslint/no-explicit-any */
