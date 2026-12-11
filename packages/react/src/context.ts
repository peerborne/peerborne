import type { PeerborneDocument } from '@peerborne/core';
import {
  createContext,
  type Dispatch,
  type SetStateAction,
} from 'react';

export type PeerborneContextOpenResult<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> = {
  docRef?: PeerborneDocument<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  readers?: PublicKey[];
  writers?: PublicKey[];
};

export const PeerborneContext = createContext<{
  // Cache keys are scoped by Peerborne instance and document path.
  docCache: Record<string, PeerborneDocument<any, any, any, any, any, any>>;
  docDataCache: Record<string, any>;
  docReadersCache: Record<string, any[]>;
  docWritersCache: Record<string, any[]>;
  setDocCache: Dispatch<
    SetStateAction<Record<string, PeerborneDocument<any, any, any, any, any, any>>>
  >;
  setDocDataCache: Dispatch<SetStateAction<Record<string, any>>>;
  setDocReadersCache: Dispatch<SetStateAction<Record<string, any[]>>>;
  setDocWritersCache: Dispatch<SetStateAction<Record<string, any[]>>>;
}>({
  // Default no-op setters; real implementations are provided by the context provider component.
  docCache: {},
  docDataCache: {},
  docReadersCache: {},
  docWritersCache: {},
  setDocCache: () => {},
  setDocDataCache: () => {},
  setDocReadersCache: () => {},
  setDocWritersCache: () => {},
});

export function setCacheEntry<Cache extends Record<string, Value>, Value>(
  setter: Dispatch<SetStateAction<Cache>>,
  key: string,
  value: Value,
): void {
  setter((cache) => {
    return { ...cache, [key]: value };
  });
}

export function deleteCacheEntry<Cache extends Record<string, unknown>>(
  setter: Dispatch<SetStateAction<Cache>>,
  key: string,
): void {
  setter((cache) => {
    if (!(key in cache)) return cache;
    const next = { ...cache };
    delete next[key];
    return next;
  });
}
