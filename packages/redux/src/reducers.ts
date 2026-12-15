import {
  PeerborneActions,
  CONNECT,
  OPEN_DOCUMENT,
  SYNC_DOCUMENT,
  CHANGE_DOCUMENT,
  INITIALIZE,
  CLOSE_DOCUMENT,
  DELIVERY_FAILURE,
  PEER_CONNECT,
  PEER_DISCONNECT,
} from './actions.js';
import {
  ACLProvider,
  AuthProvider,
  ChangesSerializer,
  Peerborne,
  CRDTProvider,
  KeychainProvider,
  LoadMessageSerializer,
  SyncMessageSerializer,
} from '@peerborne/core';
import type { PeerborneDocumentState, PeerborneState } from './types.js';

export type { PeerborneDocumentState, PeerborneState };

export function initialState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  privateKey: PrivateKey,
  publicKey: PublicKey,
  provider: CRDTProvider<DocType, ChangesType, ChangeFnType>,
  changesSerializer: ChangesSerializer<ChangesType>,
  syncMessageSerializer: SyncMessageSerializer<ChangesType>,
  loadMessageSerializer: LoadMessageSerializer,
  authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>,
  aclProvider: ACLProvider<ChangesType, PublicKey>,
  keychainProvider: KeychainProvider<ChangesType, DocumentKey>,
): PeerborneState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey
> {
  return {
    node: new Peerborne(
      privateKey,
      publicKey,
      provider,
      changesSerializer,
      syncMessageSerializer,
      loadMessageSerializer,
      authProvider,
      aclProvider,
      keychainProvider,
    ),
    documents: {},
    peers: [],
  };
}

export function peerborneReducer<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  privateKey: PrivateKey,
  publicKey: PublicKey,
  provider: CRDTProvider<DocType, ChangesType, ChangeFnType>,
  changesSerializer: ChangesSerializer<ChangesType>,
  syncMessageSerializer: SyncMessageSerializer<ChangesType>,
  loadMessageSerializer: LoadMessageSerializer,
  authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>,
  aclProvider: ACLProvider<ChangesType, PublicKey>,
  keychainProvider: KeychainProvider<ChangesType, DocumentKey>,
): (
  state:
    | PeerborneState<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >
    | undefined,
  action: PeerborneActions<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
) => PeerborneState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey
> {
  return (
    state: PeerborneState<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    > = initialState(
      privateKey,
      publicKey,
      provider,
      changesSerializer,
      syncMessageSerializer,
      loadMessageSerializer,
      authProvider,
      aclProvider,
      keychainProvider,
    ),
    action: PeerborneActions<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ): PeerborneState<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  > => {
    switch (action.type) {
      case INITIALIZE:
      case CONNECT: {
        return {
          ...state,
        };
      }
      case OPEN_DOCUMENT: {
        if (action.documentRef.retired) {
          console.warn('Ignoring retired document in OPEN_DOCUMENT:', action.documentId);
          return state;
        }
        if (Object.hasOwn(state.documents, action.documentId)) {
          console.warn('Overwriting already open document:', action.documentId);
        }

        const documents = {
          ...state.documents,
          [action.documentId]: {
            documentRef: action.documentRef,
            document: action.documentRef.document,
            peers: [],
            revision: 0,
            deliveryFailure: action.documentRef.deliveryFailure,
          },
        };

        return {
          ...state,
          documents,
        };
      }
      case CLOSE_DOCUMENT: {
        if (!Object.hasOwn(state.documents, action.documentId)) {
          console.warn(
            'Trying to close a document that is not currently open:',
            action.documentId,
          );
          return state;
        }

        const documents = { ...state.documents };
        delete documents[action.documentId];

        return {
          ...state,
          documents,
        };
      }
      case CHANGE_DOCUMENT:
      case SYNC_DOCUMENT: {
        if (!Object.hasOwn(state.documents, action.documentId)) {
          console.warn(
            'Trying to sync document that is not open',
            action.documentId,
          );
          return state;
        }
        const existing = state.documents[action.documentId];
        const documents = {
          ...state.documents,
          [action.documentId]: {
            ...existing,
            document: action.document,
            revision: (existing.revision ?? 0) + 1,
          },
        };
        return {
          ...state,
          documents,
        };
      }
      case DELIVERY_FAILURE: {
        if (!Object.hasOwn(state.documents, action.documentId)) {
          return state;
        }
        return {
          ...state,
          documents: {
            ...state.documents,
            [action.documentId]: {
              ...state.documents[action.documentId],
              deliveryFailure: action.deliveryFailure,
            },
          },
        };
      }
      case PEER_CONNECT: {
        const currentPeers = new Set(state.peers);
        if (currentPeers.has(action.peerAddress)) {
          return state;
        }
        currentPeers.add(action.peerAddress);
        const peers = [...currentPeers];
        return {
          ...state,
          peers,
        };
      }
      case PEER_DISCONNECT: {
        const peers = state.peers.filter((addr) => addr !== action.peerAddress);
        if (state.peers.length === peers.length) {
          return state;
        }
        return {
          ...state,
          peers,
        };
      }
      default: {
        return state;
      }
    }
  };
}
