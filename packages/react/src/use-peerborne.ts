import {
  ACLProvider,
  AuthProvider,
  ChangesSerializer,
  CRDTProvider,
  KeychainProvider,
  LoadMessageSerializer,
  Peerborne,
  PeerborneConfig,
  SyncMessageSerializer,
} from '@peerborne/core';
import { useEffect, useState } from 'react';

export function usePeerborne<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  privateKey: PrivateKey | undefined,
  publicKey: PublicKey | undefined,
  provider: CRDTProvider<DocType, ChangesType, ChangeFnType>,
  changesSerializer: ChangesSerializer<ChangesType>,
  syncMessageSerializer: SyncMessageSerializer<ChangesType>,
  loadMessageSerializer: LoadMessageSerializer,
  authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>,
  aclProvider: ACLProvider<ChangesType, PublicKey>,
  keychainProvider: KeychainProvider<ChangesType, DocumentKey>,
  config?: PeerborneConfig,
) {
  const [peerborne, setPeerborne] = useState<
    | Peerborne<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >
    | undefined
  >();

  useEffect(() => {
    let cancelled = false;
    setPeerborne(undefined);
    let created:
      | Peerborne<
          DocType,
          ChangesType,
          ChangeFnType,
          PrivateKey,
          PublicKey,
          DocumentKey
        >
      | undefined;

    (async () => {
      if (privateKey && publicKey) {
        const instance = new Peerborne(
          privateKey,
          publicKey,
          provider,
          changesSerializer,
          syncMessageSerializer,
          loadMessageSerializer,
          authProvider,
          aclProvider,
          keychainProvider,
        );
        created = instance;
        await instance.initialize(config);
        if (cancelled) {
          await instance.stop?.().catch(() => {});
          return;
        }
        setPeerborne(instance);
      }
    })().catch((err) => {
      if (!cancelled) {
        console.warn('usePeerborne: failed to initialize Peerborne instance', err);
      }
    });

    return () => {
      cancelled = true;
      const toStop = created;
      created = undefined;
      if (toStop) {
        void toStop.stop?.().catch(() => {});
      }
    };
  }, [privateKey, publicKey]);

  return peerborne;
}
