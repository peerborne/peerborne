import type { UnixFS } from '@helia/unixfs';
import type { CID } from 'multiformats/cid';
import type { AuthProvider } from './auth-provider.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { CompactionConfig } from './compaction-config.js';
import {
  crdtDocumentChangeNode,
  type CRDTChangeNodeKind,
} from './crdt-change-node.js';
import { rememberOwnBlock } from './blockstore-gc.js';
import {
  DocumentBlockReadLimitError,
  MAX_DOCUMENT_BLOCK_BYTES,
  readDocumentBlock,
  type DocumentBlockReadOptions,
} from './document-block-reader.js';
import {
  documentPayloadAAD,
  type DocumentPayloadKind,
} from './document-payload-aad.js';
import {
  awaitLoadWork,
  throwIfLoadAborted,
} from './document-prepared-commit.js';
import { concatBytes } from './internal/bytes.js';
import type { Keychain } from './keychain.js';
import type { KeychainProvider } from './keychain-provider.js';

export interface DocumentBlockStoreHost<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly documentPath: string;
  readonly swarm: {
    readonly heliaNode: {
      readonly blockstore: Parameters<typeof readDocumentBlock>[0];
    };
  };
  readonly heliaFs: UnixFS;
  readonly _authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly _keychainProvider: KeychainProvider<ChangesType, DocumentKey>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  readonly _keychain: Keychain<ChangesType, DocumentKey>;
  readonly _compactionConfig: CompactionConfig;
  readonly _ownBlocks: Set<string>;
  readonly _gcCandidates: Set<string>;
  _bootstrapLoadApplicationRevision: number;
  _oversizedEditClose?: Promise<void>;
  _closeDocument(): Promise<void>;
  _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind): Uint8Array;
  _decryptBlock(
    blockKeyID: Uint8Array,
    nonce: Uint8Array,
    data: Uint8Array,
    kind: DocumentPayloadKind,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ): Promise<Uint8Array | undefined>;
  _readBlock(
    hash: CID,
    options?: DocumentBlockReadOptions,
  ): Promise<Uint8Array>;
  _decodeBlock(
    hash: CID,
    block: Uint8Array,
    signal?: AbortSignal,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ): Promise<ChangesType>;
}

export function payloadAAD(
  documentPath: string,
  keyID: Uint8Array,
  kind: DocumentPayloadKind,
): Uint8Array {
  return documentPayloadAAD(documentPath, keyID, kind);
}

export async function decryptDocumentBlock<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBlockStoreHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  blockKeyID: Uint8Array,
  nonce: Uint8Array,
  data: Uint8Array,
  kind: DocumentPayloadKind,
  getKey: (keyID: Uint8Array) => DocumentKey | undefined = (keyID) =>
    doc._keychain.getKey(keyID),
): Promise<Uint8Array | undefined> {
  try {
    const key = getKey(blockKeyID);
    if (key) {
      return await doc._authProvider.decrypt(
        data,
        key,
        nonce,
        doc._payloadAAD(blockKeyID, kind),
      );
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export async function readEncryptedDocumentBlock<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBlockStoreHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  hash: CID,
  options?: DocumentBlockReadOptions,
): Promise<Uint8Array> {
  throwIfLoadAborted(options?.signal);
  const block = await awaitLoadWork(
    readDocumentBlock(doc.swarm.heliaNode.blockstore, hash, options),
    options?.signal,
  );
  throwIfLoadAborted(options?.signal);
  return block;
}

export async function decodeEncryptedDocumentBlock<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBlockStoreHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  hash: CID,
  block: Uint8Array,
  signal?: AbortSignal,
  getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
): Promise<ChangesType> {
  const blockKeyID = block.slice(0, doc._keychainProvider.keyIDLength);
  const blockNonce = block.slice(
    doc._keychainProvider.keyIDLength,
    doc._keychainProvider.keyIDLength + doc._authProvider.nonceBytes,
  );
  const blockData = block.slice(
    doc._keychainProvider.keyIDLength + doc._authProvider.nonceBytes,
  );
  const content = await awaitLoadWork(
    doc._decryptBlock(blockKeyID, blockNonce, blockData, 'block', getKey),
    signal,
  );
  throwIfLoadAborted(signal);
  if (!content) {
    throw new Error(`Failed to decrypt block (CID: ${hash})`);
  }
  const changes = doc._changesSerializer.deserializeChanges(content);
  throwIfLoadAborted(signal);
  return changes;
}

export async function getEncryptedDocumentBlock<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBlockStoreHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  hash: CID,
  options?: DocumentBlockReadOptions,
  getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
): Promise<ChangesType> {
  return doc._decodeBlock(
    hash,
    await doc._readBlock(hash, options),
    options?.signal,
    getKey,
  );
}

export async function putEncryptedDocumentBlock<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBlockStoreHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  block: ChangesType,
  kind?: CRDTChangeNodeKind,
): Promise<string> {
  const [documentKeyID, documentKey] = await doc._keychain.current();
  if (!documentKey) {
    throw new Error(`Document ${doc.documentPath} has an empty keychain!`);
  }
  const content = doc._changesSerializer.serializeChanges(block);
  const { nonce, data } = await doc._authProvider.encrypt(
    content,
    documentKey,
    doc._payloadAAD(documentKeyID, 'block'),
  );
  if (!nonce) {
    throw new Error(`Failed to encrypt change block! Nonce cannot be empty`);
  }
  const encryptedBytes =
    documentKeyID.byteLength + nonce.byteLength + data.byteLength;
  if (encryptedBytes > MAX_DOCUMENT_BLOCK_BYTES) {
    if (kind === crdtDocumentChangeNode) {
      doc._bootstrapLoadApplicationRevision++;
      doc._oversizedEditClose = Promise.resolve().then(() =>
        doc._closeDocument(),
      );
      void doc._oversizedEditClose.catch(() => {});
    }
    throw new DocumentBlockReadLimitError(
      'Encrypted document block exceeds the byte limit',
    );
  }
  const blockData = concatBytes([documentKeyID, nonce, data]);
  const cid = (await doc.heliaFs.addBytes(blockData)).toString();
  if (
    kind === crdtDocumentChangeNode &&
    doc._compactionConfig.gcAfterPrune &&
    doc._compactionConfig.pruneAfterSnapshot
  )
    rememberOwnBlock(doc._ownBlocks, doc._gcCandidates, cid);
  return cid;
}
