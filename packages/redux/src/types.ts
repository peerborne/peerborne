import type {
  ChangeDeliveryFailure,
  Peerborne,
  PeerborneDocument,
} from '@peerborne/core';

export interface PeerborneDocumentState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  documentRef: PeerborneDocument<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  document: DocType;
  peers?: string[];
  /** Monotonic revision incremented on local and remote document updates. */
  revision?: number;
  /** The document's latest local change not known to have reached a member. */
  deliveryFailure?: ChangeDeliveryFailure;
}

export interface PeerborneState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  node: Peerborne<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  documents: {
    [documentPath: string]: PeerborneDocumentState<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
  };
  peers: string[];
}

export type PeerborneStateSelector<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  RootStateType = PeerborneState<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
> = (
  rootState: RootStateType,
) => PeerborneState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey
>;
