import { Base64 } from 'js-base64';
import { CID } from 'multiformats';
import { isPaddedBase64 } from './internal/base64.js';
import { snapshotEnumerableOwnDataObject } from './internal/data-snapshot.js';
import { copyUnsharedUint8Array } from './internal/bytes.js';
import type { SerializedBeeKEMWelcomeV2 } from './beekem-welcome-wire.js';
import { snapshotBoundedChangeTree } from './change-tree-walk.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { CRDTSyncMessage } from './crdt-sync-message.js';
import {
  MAX_RECENT_TIPS,
  validateRemoteSyncTreeAliases,
} from './merkle-cross-links.js';
import { canRetainGcCandidate } from './policy/retention.js';
import { MAX_SNAPSHOT_INCLUDES } from './snapshot-signature-payload.js';

export const MAX_DOCUMENT_CHECKPOINT_BYTES = 64 * 1024 * 1024;
const MAX_CHECKPOINT_CIDS = 100_000;
const MAX_CHECKPOINT_SIGNATURE_BYTES = 8192;
const ENCRYPTED_CHECKPOINT_FORMAT = 'peerborne/encrypted-document-checkpoint/1';
const ENCRYPTED_CHECKPOINT_NONCE_BYTES = 12;
const ENCRYPTED_CHECKPOINT_TAG_BYTES = 16;
const MIN_ENCRYPTED_CHECKPOINT_BYTES =
  ENCRYPTED_CHECKPOINT_NONCE_BYTES + 4 + 2 + ENCRYPTED_CHECKPOINT_TAG_BYTES;
const MAX_ENCRYPTED_CHECKPOINT_BYTES =
  ENCRYPTED_CHECKPOINT_NONCE_BYTES +
  4 +
  MAX_DOCUMENT_CHECKPOINT_BYTES +
  MAX_CHECKPOINT_SIGNATURE_BYTES +
  ENCRYPTED_CHECKPOINT_TAG_BYTES;

/**
 * A plaintext checkpoint from `exportPlaintextCheckpoint()`. The payload is
 * unencrypted binary holding the document's state and its raw document keys.
 * Never store it unencrypted and never send it over a network. Prefer
 * `exportEncryptedCheckpoint()`.
 */
export interface DocumentCheckpoint {
  payload: Uint8Array;
  signature: Uint8Array;
}

/** @internal Capture the signed envelope once before any asynchronous work. */
export function captureDocumentCheckpoint(
  checkpoint: DocumentCheckpoint,
): DocumentCheckpoint {
  const record = snapshotEnumerableOwnDataObject<Record<string, unknown>>(
    checkpoint,
    'Document checkpoint',
  );
  if (Object.keys(record).sort().join() !== 'payload,signature')
    throw new TypeError('Invalid checkpoint envelope');
  return {
    payload: copyUnsharedUint8Array(
      record.payload,
      1,
      MAX_DOCUMENT_CHECKPOINT_BYTES,
      'Checkpoint payload',
    ),
    signature: copyUnsharedUint8Array(
      record.signature,
      1,
      MAX_CHECKPOINT_SIGNATURE_BYTES,
      'Checkpoint signature',
    ),
  };
}

/** @internal Copy sealed checkpoint bytes once before any asynchronous work. */
export function captureEncryptedDocumentCheckpoint(
  sealed: unknown,
): Uint8Array<ArrayBuffer> {
  return copyUnsharedUint8Array(
    sealed,
    MIN_ENCRYPTED_CHECKPOINT_BYTES,
    MAX_ENCRYPTED_CHECKPOINT_BYTES,
    'Encrypted checkpoint',
  ) as Uint8Array<ArrayBuffer>;
}

/** @internal */
export function assertCheckpointStorageKey(
  key: unknown,
  usage: 'encrypt' | 'decrypt',
): asserts key is CryptoKey {
  const candidate = key as CryptoKey;
  if (
    Object.prototype.toString.call(key) !== '[object CryptoKey]' ||
    candidate.type !== 'secret' ||
    candidate.algorithm.name !== 'AES-GCM' ||
    (candidate.algorithm as AesKeyAlgorithm).length !== 256 ||
    !candidate.usages.includes(usage)
  )
    throw new TypeError(
      `Checkpoint storage key must be a 256-bit AES-GCM key that can ${usage}`,
    );
}

function encryptedCheckpointAssociatedData(
  documentPath: string,
): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(
    JSON.stringify([ENCRYPTED_CHECKPOINT_FORMAT, documentPath]),
  );
}

/** @internal Seal a captured checkpoint to one document path under an AES-GCM storage key. */
export async function sealDocumentCheckpoint(
  checkpoint: DocumentCheckpoint,
  documentPath: string,
  storageKey: CryptoKey,
): Promise<Uint8Array> {
  assertCheckpointStorageKey(storageKey, 'encrypt');
  const { payload, signature } = captureDocumentCheckpoint(checkpoint);
  const cleartext = new Uint8Array(4 + payload.length + signature.length);
  try {
    new DataView(cleartext.buffer).setUint32(0, payload.length);
    cleartext.set(payload, 4);
    cleartext.set(signature, 4 + payload.length);
    const nonce = crypto.getRandomValues(
      new Uint8Array(ENCRYPTED_CHECKPOINT_NONCE_BYTES),
    );
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: encryptedCheckpointAssociatedData(documentPath),
        },
        storageKey,
        cleartext,
      ),
    );
    const sealed = new Uint8Array(nonce.length + ciphertext.length);
    sealed.set(nonce);
    sealed.set(ciphertext, nonce.length);
    return sealed;
  } finally {
    cleartext.fill(0);
    payload.fill(0);
  }
}

/** @internal Authenticate and decrypt a sealed checkpoint for one document path. */
export async function openSealedDocumentCheckpoint(
  sealed: unknown,
  documentPath: string,
  storageKey: CryptoKey,
): Promise<DocumentCheckpoint> {
  assertCheckpointStorageKey(storageKey, 'decrypt');
  const bytes = captureEncryptedDocumentCheckpoint(sealed);
  let cleartext: Uint8Array<ArrayBuffer>;
  try {
    cleartext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: bytes.subarray(0, ENCRYPTED_CHECKPOINT_NONCE_BYTES),
          additionalData: encryptedCheckpointAssociatedData(documentPath),
        },
        storageKey,
        bytes.subarray(ENCRYPTED_CHECKPOINT_NONCE_BYTES),
      ),
    );
  } catch {
    throw new Error('Encrypted checkpoint could not be authenticated');
  }
  try {
    const payloadLength = new DataView(cleartext.buffer).getUint32(0);
    const signatureLength = cleartext.length - 4 - payloadLength;
    if (
      payloadLength < 1 ||
      payloadLength > MAX_DOCUMENT_CHECKPOINT_BYTES ||
      signatureLength < 1 ||
      signatureLength > MAX_CHECKPOINT_SIGNATURE_BYTES
    )
      throw new TypeError('Invalid encrypted checkpoint');
    return {
      payload: cleartext.slice(4, 4 + payloadLength),
      signature: cleartext.slice(4 + payloadLength),
    };
  } finally {
    cleartext.fill(0);
  }
}

/** @internal Hash only owned, validated checkpoint payload bytes. */
export async function digestDocumentCheckpointPayload(
  payload: Uint8Array,
): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest('SHA-256', payload as Uint8Array<ArrayBuffer>),
  );
}

/**
 * Compute the SHA-256 commitment of a locally exported checkpoint: of the
 * bytes `exportEncryptedCheckpoint()` returned, or of the payload of a
 * `exportPlaintextCheckpoint()` result. Pass it to the matching restore
 * method. Store this digest independently of rollbackable checkpoint storage.
 */
export async function documentCheckpointCommitment(
  checkpoint: Uint8Array | DocumentCheckpoint,
): Promise<Uint8Array> {
  if (ArrayBuffer.isView(checkpoint)) {
    const payload = captureEncryptedDocumentCheckpoint(checkpoint);
    try {
      return await digestDocumentCheckpointPayload(payload);
    } finally {
      payload.fill(0);
    }
  }
  const { payload, signature } = captureDocumentCheckpoint(checkpoint);
  try {
    return await digestDocumentCheckpointPayload(payload);
  } finally {
    payload.fill(0);
    signature.fill(0);
  }
}

/**
 * A checkpoint export would exceed `MAX_DOCUMENT_CHECKPOINT_BYTES`. Nothing is
 * exported, so an application that saves only after a successful export keeps
 * its previous checkpoint.
 */
export class DocumentCheckpointLimitError extends RangeError {
  constructor(
    readonly byteLength: number,
    readonly limit: number,
  ) {
    super(
      `Document checkpoint of ${byteLength} bytes exceeds the ${limit}-byte limit`,
    );
    this.name = 'DocumentCheckpointLimitError';
  }
}

/**
 * @internal CRDT changes as a checkpoint stores them: a byte string or a list
 * of them as they are, and any other value as its serializer's bytes.
 */
export type CheckpointChanges =
  | { readonly kind: 'serialized'; readonly bytes: Uint8Array }
  | { readonly kind: 'bytes'; readonly bytes: Uint8Array }
  | { readonly kind: 'list'; readonly items: readonly Uint8Array[] };

const CHECKPOINT_CHANGES_KINDS = ['serialized', 'bytes', 'list'] as const;
/** Bounds the objects decoding one list allocates; longer lists are serialized. */
const MAX_CHECKPOINT_LIST_ITEMS = 65_536;

/** @internal */
export function checkpointChanges<ChangesType>(
  changes: ChangesType,
  serializer: ChangesSerializer<ChangesType>,
): CheckpointChanges {
  if (changes instanceof Uint8Array) return { kind: 'bytes', bytes: changes };
  if (
    Array.isArray(changes) &&
    changes.length <= MAX_CHECKPOINT_LIST_ITEMS &&
    changes.every((item) => item instanceof Uint8Array)
  )
    return { kind: 'list', items: changes };
  return { kind: 'serialized', bytes: serializer.serializeChanges(changes) };
}

/** @internal Rebuild changes that own their bytes from a checkpoint section. */
export function restoreCheckpointChanges<ChangesType>(
  changes: CheckpointChanges,
  serializer: ChangesSerializer<ChangesType>,
): ChangesType {
  switch (changes.kind) {
    case 'bytes':
      return new Uint8Array(changes.bytes) as ChangesType;
    case 'list':
      return changes.items.map((item) => new Uint8Array(item)) as ChangesType;
    default:
      return serializer.deserializeChanges(new Uint8Array(changes.bytes));
  }
}

/** @internal */
export function checkpointChangesByteLength(
  changes: CheckpointChanges,
): number {
  return changes.kind === 'list'
    ? changes.items.reduce((sum, item) => sum + item.length, 0)
    : changes.bytes.length;
}

/**
 * @internal How a checkpoint stores the document: `history` restores with
 * `remoteChange()`, `snapshot` with `applySnapshot()`, and `since-snapshot`
 * holds only the changes after the latest snapshot, which `remoteChange()`
 * applies to that snapshot's state.
 */
export type CheckpointDocumentForm = 'history' | 'snapshot' | 'since-snapshot';

/** @internal The latest snapshot, whose state a checkpoint stores once. */
export interface DocumentCheckpointSnapshot {
  state: CheckpointChanges;
  lastChangeNodeCID: string;
  compactedCount: number;
  includes: string[];
  signature: Uint8Array;
  timestamp: number;
}

/** @internal Current local checkpoint format; independent of network message formats. */
export interface DocumentCheckpointState {
  documentPath: string;
  owner: string;
  documentForm: CheckpointDocumentForm;
  document: CheckpointChanges;
  readers: CheckpointChanges;
  writers: CheckpointChanges;
  keychain: CheckpointChanges;
  actors: Uint8Array;
  writerActors: Uint8Array;
  readerActors: Uint8Array;
  /** The retained change tree, as an ordinary sync message without a snapshot. */
  message: Uint8Array;
  snapshot: DocumentCheckpointSnapshot | null;
  hashes: string[];
  ancestors: string[];
  recentTips: [string, string][];
  /** Recent reader and writer tips the retained tree does not describe, which a snapshot cannot cover. */
  aclTips: [string, 'reader' | 'writer'][];
  /** Each of `aclTips`' changes, serialized, in the same order. */
  aclTipChanges: readonly Uint8Array[];
  ownBlocks: string[];
  gcCandidates: string[];
  /** Known changes the latest snapshot covers, so a restored replica serves without snapshotting again. */
  snapshotCovered: string[];
  documentChangeCount: number;
  changesSinceSnapshot: number;
  historyVisibility: 'full_history' | 'current_only' | 'since_invited';
  invitationEpoch: Uint8Array | null;
  beekem: {
    generation: number;
    leafPublicKey: Uint8Array;
    sealedLeafPrivateKey: Uint8Array | null;
    welcome: SerializedBeeKEMWelcomeV2 | null;
    digest: Uint8Array | null;
    parentTreeHash: Uint8Array | null;
  } | null;
  readerLeaves: [string, number][];
  readerKemKeys: [string, Uint8Array][];
  welcomes: [number, SerializedBeeKEMWelcomeV2][];
}

export function checkpointEncode(bytes: Uint8Array): string {
  return Base64.fromUint8Array(
    copyUnsharedUint8Array(
      bytes,
      0,
      MAX_DOCUMENT_CHECKPOINT_BYTES,
      'Checkpoint bytes',
    ),
  );
}

export function checkpointDecode(value: unknown): Uint8Array {
  if (
    typeof value !== 'string' ||
    value.length > (MAX_DOCUMENT_CHECKPOINT_BYTES * 4) / 3 + 4 ||
    !isPaddedBase64(value)
  ) {
    throw new TypeError('Invalid checkpoint byte encoding');
  }
  const bytes = Base64.toUint8Array(value);
  if (
    bytes.length > MAX_DOCUMENT_CHECKPOINT_BYTES ||
    Base64.fromUint8Array(bytes) !== value
  ) {
    throw new TypeError('Invalid checkpoint byte encoding');
  }
  return bytes;
}

/*
 * Payload layout, with big-endian 32-bit lengths:
 *   magic     UTF-8 `peerborne/local-document-checkpoint/6`
 *   header    length and UTF-8 JSON of the fields that are not sections
 *   sections  each a length and its bytes, in CHECKPOINT_SECTIONS order
 * A changes section starts with its kind's index in CHECKPOINT_CHANGES_KINDS;
 * a list then holds a count and each item's length and bytes.
 */
const CHECKPOINT_FORMAT = 'peerborne/local-document-checkpoint/6';
const CHECKPOINT_MAGIC = Uint8Array.from(CHECKPOINT_FORMAT, (value) =>
  value.charCodeAt(0),
);
const CHECKPOINT_SECTIONS = [
  'document',
  'readers',
  'writers',
  'keychain',
  'actors',
  'writerActors',
  'readerActors',
  'message',
  'snapshotState',
  'aclTipChanges',
] as const;
const CHECKPOINT_HEADER_FIELDS = [
  'documentPath',
  'owner',
  'documentForm',
  'snapshot',
  'hashes',
  'ancestors',
  'recentTips',
  'aclTips',
  'ownBlocks',
  'gcCandidates',
  'snapshotCovered',
  'documentChangeCount',
  'changesSinceSnapshot',
  'historyVisibility',
  'invitationEpoch',
  'beekem',
  'readerLeaves',
  'readerKemKeys',
  'welcomes',
] as const;
const CHECKPOINT_DOCUMENT_FORMS: readonly string[] = [
  'history',
  'snapshot',
  'since-snapshot',
];

function invalidCheckpoint(): never {
  throw new TypeError('Invalid document checkpoint');
}

function u32(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value);
  return bytes;
}

function changesParts(changes: CheckpointChanges): Uint8Array[] {
  const kind = Uint8Array.of(CHECKPOINT_CHANGES_KINDS.indexOf(changes.kind));
  if (changes.kind !== 'list') return [kind, changes.bytes];
  const parts = [kind, u32(changes.items.length)];
  for (const item of changes.items) parts.push(u32(item.length), item);
  return parts;
}

const optionalEncode = (bytes: Uint8Array | null) =>
  bytes === null ? null : checkpointEncode(bytes);

/**
 * @internal Whether `value` can bound a snapshot: empty, or a canonical CID.
 * A replica refuses any other snapshot, so its checkpoints can store it.
 */
export function isSnapshotBoundary(value: unknown): value is string {
  if (value === '') return true;
  if (typeof value !== 'string' || value.length > 1024) return false;
  try {
    return CID.parse(value).toString() === value;
  } catch {
    return false;
  }
}

function assertWithinLimit(byteLength: number): void {
  if (byteLength > MAX_DOCUMENT_CHECKPOINT_BYTES)
    throw new DocumentCheckpointLimitError(
      byteLength,
      MAX_DOCUMENT_CHECKPOINT_BYTES,
    );
}

/**
 * Encode only a state that `decodeCheckpointState` accepts, so a stored
 * checkpoint always restores. A state over the size limit throws
 * `DocumentCheckpointLimitError` before any field is encoded or the payload
 * is allocated.
 */
export function encodeCheckpointState(
  state: DocumentCheckpointState,
): Uint8Array {
  const { snapshot, beekem } = state;
  let rawBytes = CHECKPOINT_MAGIC.length;
  for (const changes of [
    state.document,
    state.readers,
    state.writers,
    state.keychain,
    ...(snapshot === null ? [] : [snapshot.state]),
  ])
    rawBytes += checkpointChangesByteLength(changes);
  for (const bytes of [
    state.actors,
    state.writerActors,
    state.readerActors,
    state.message,
    snapshot?.signature,
    state.invitationEpoch,
    beekem?.leafPublicKey,
    beekem?.sealedLeafPrivateKey,
    beekem?.digest,
    beekem?.parentTreeHash,
    ...state.readerKemKeys.map(([, key]) => key),
    ...state.aclTipChanges,
  ])
    rawBytes += bytes?.length ?? 0;
  assertWithinLimit(rawBytes);
  const header = new TextEncoder().encode(
    JSON.stringify({
      documentPath: state.documentPath,
      owner: state.owner,
      documentForm: state.documentForm,
      snapshot:
        snapshot === null
          ? null
          : {
              lastChangeNodeCID: snapshot.lastChangeNodeCID,
              compactedCount: snapshot.compactedCount,
              includes: snapshot.includes,
              signature: checkpointEncode(snapshot.signature),
              timestamp: snapshot.timestamp,
            },
      hashes: state.hashes,
      ancestors: state.ancestors,
      recentTips: state.recentTips,
      aclTips: state.aclTips,
      ownBlocks: state.ownBlocks,
      gcCandidates: state.gcCandidates,
      snapshotCovered: state.snapshotCovered,
      documentChangeCount: state.documentChangeCount,
      changesSinceSnapshot: state.changesSinceSnapshot,
      historyVisibility: state.historyVisibility,
      invitationEpoch: optionalEncode(state.invitationEpoch),
      beekem:
        beekem === null
          ? null
          : {
              generation: beekem.generation,
              leafPublicKey: checkpointEncode(beekem.leafPublicKey),
              sealedLeafPrivateKey: optionalEncode(beekem.sealedLeafPrivateKey),
              welcome: beekem.welcome,
              digest: optionalEncode(beekem.digest),
              parentTreeHash: optionalEncode(beekem.parentTreeHash),
            },
      readerLeaves: state.readerLeaves,
      readerKemKeys: state.readerKemKeys.map(([authority, key]) => [
        authority,
        checkpointEncode(key),
      ]),
      welcomes: state.welcomes,
    }),
  );
  const sections: Uint8Array[][] = [
    changesParts(state.document),
    changesParts(state.readers),
    changesParts(state.writers),
    changesParts(state.keychain),
    [state.actors],
    [state.writerActors],
    [state.readerActors],
    [state.message],
    snapshot === null ? [] : changesParts(snapshot.state),
    changesParts({ kind: 'list', items: state.aclTipChanges }),
  ];
  const parts: Uint8Array[] = [CHECKPOINT_MAGIC, u32(header.length), header];
  for (const section of sections) {
    let length = 0;
    for (const part of section) length += part.length;
    parts.push(u32(length));
    for (const part of section) parts.push(part);
  }
  let byteLength = 0;
  for (const part of parts) byteLength += part.length;
  assertWithinLimit(byteLength);
  const encoded = new Uint8Array(byteLength);
  let offset = 0;
  for (const part of parts) {
    encoded.set(part, offset);
    offset += part.length;
  }
  decodeCheckpointState(encoded);
  return encoded;
}

/**
 * Require a checkpoint's retained change tree to be well formed and rooted at
 * a known CID. Everything beneath a known CID is covered by it, as in a merge,
 * so an adopted tree may still name ancestors the document has forgotten.
 */
export function assertCheckpointChangeHistory<ChangesType>(
  documentPath: string,
  message: CRDTSyncMessage<ChangesType>,
  hashes: ReadonlySet<string>,
): void {
  if (
    message.documentId !== documentPath ||
    !message.changeId ||
    !message.changes ||
    !hashes.has(message.changeId)
  )
    throw new Error('Invalid checkpoint change root');
  const tree = snapshotBoundedChangeTree(message.changeId, message.changes, {
    canonicalizeNodeId: (value) => CID.parse(value).toString(),
  });
  validateRemoteSyncTreeAliases(message.changeId, tree.root);
}

class CheckpointReader {
  private offset = 0;
  private readonly view: DataView;
  constructor(private readonly bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  get done(): boolean {
    return this.offset === this.bytes.length;
  }
  u32(): number {
    if (this.bytes.length - this.offset < 4) invalidCheckpoint();
    const value = this.view.getUint32(this.offset);
    this.offset += 4;
    return value;
  }
  take(length: number): Uint8Array {
    if (length > this.bytes.length - this.offset) invalidCheckpoint();
    const bytes = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return bytes;
  }
}

function readChanges(section: Uint8Array): CheckpointChanges {
  const kind = CHECKPOINT_CHANGES_KINDS[section[0] ?? -1];
  if (kind === undefined) invalidCheckpoint();
  if (kind !== 'list') return { kind, bytes: section.subarray(1) };
  const reader = new CheckpointReader(section.subarray(1));
  const count = reader.u32();
  if (count > MAX_CHECKPOINT_LIST_ITEMS || count > (section.length - 5) / 4)
    invalidCheckpoint();
  const items: Uint8Array[] = [];
  for (let index = 0; index < count; index++)
    items.push(reader.take(reader.u32()));
  if (!reader.done) invalidCheckpoint();
  return { kind, items };
}

const optionalDecode = (value: unknown) =>
  value === null ? null : checkpointDecode(value);

/**
 * Decode a checkpoint payload into views of its bytes. A caller copies what
 * it keeps, since restoration erases the payload afterwards.
 */
export function decodeCheckpointState(
  bytes: Uint8Array,
): DocumentCheckpointState {
  if (bytes.length > MAX_DOCUMENT_CHECKPOINT_BYTES) invalidCheckpoint();
  const reader = new CheckpointReader(bytes);
  const magic = reader.take(CHECKPOINT_MAGIC.length);
  if (magic.some((byte, index) => byte !== CHECKPOINT_MAGIC[index]))
    invalidCheckpoint();
  const header = reader.take(reader.u32());
  const [
    document,
    readers,
    writers,
    keychain,
    actors,
    writerActors,
    readerActors,
    message,
    snapshotState,
    aclTipSection,
  ] = CHECKPOINT_SECTIONS.map(() => reader.take(reader.u32())) as [
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
  ];
  if (!reader.done || message.length === 0) invalidCheckpoint();
  let state;
  try {
    state = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(header),
    );
  } catch {
    invalidCheckpoint();
  }
  if (
    state === null ||
    typeof state !== 'object' ||
    Array.isArray(state) ||
    Object.keys(state).length !== CHECKPOINT_HEADER_FIELDS.length ||
    CHECKPOINT_HEADER_FIELDS.some((field) => !Object.hasOwn(state, field)) ||
    typeof state.documentPath !== 'string' ||
    state.documentPath.length === 0 ||
    state.documentPath.length > 4096 ||
    typeof state.owner !== 'string' ||
    state.owner.length === 0 ||
    state.owner.length > 1024 ||
    !CHECKPOINT_DOCUMENT_FORMS.includes(state.documentForm) ||
    !['full_history', 'current_only', 'since_invited'].includes(
      state.historyVisibility,
    ) ||
    !Number.isSafeInteger(state.documentChangeCount) ||
    state.documentChangeCount < 0 ||
    !Number.isSafeInteger(state.changesSinceSnapshot) ||
    state.changesSinceSnapshot < 0 ||
    state.changesSinceSnapshot > state.documentChangeCount
  ) {
    invalidCheckpoint();
  }
  const cid = (value: unknown): void => {
    if (
      typeof value !== 'string' ||
      value.length > 1024 ||
      CID.parse(value).toString() !== value
    ) {
      throw new TypeError('Invalid checkpoint CID');
    }
  };
  function array(value: unknown): asserts value is unknown[] {
    if (!Array.isArray(value) || value.length > MAX_CHECKPOINT_CIDS)
      throw new TypeError('Invalid checkpoint collection');
  }
  for (const name of ['hashes', 'ancestors']) {
    array(state[name]);
    state[name].forEach(cid);
    if (new Set(state[name]).size !== state[name].length)
      throw new TypeError('Duplicate checkpoint CID');
  }
  if (state.hashes.length === 0)
    throw new TypeError('Checkpoint has no document history');
  const hashes = new Set(state.hashes);
  array(state.recentTips);
  if (state.recentTips.length > MAX_RECENT_TIPS)
    throw new TypeError('Too many checkpoint tips');
  state.recentTips.forEach((entry: unknown) => {
    if (
      !Array.isArray(entry) ||
      entry.length !== 2 ||
      !['document', 'reader', 'writer'].includes(entry[1]) ||
      !hashes.has(entry[0])
    ) {
      throw new TypeError('Invalid checkpoint tip');
    }
    cid(entry[0]);
  });
  array(state.aclTips);
  const recentKinds = new Map<string, string>(state.recentTips);
  const aclTips = new Set<string>();
  for (const entry of state.aclTips) {
    if (
      !Array.isArray(entry) ||
      entry.length !== 2 ||
      !['reader', 'writer'].includes(entry[1]) ||
      recentKinds.get(entry[0]) !== entry[1] ||
      aclTips.has(entry[0])
    )
      throw new TypeError('Invalid checkpoint ACL tip');
    aclTips.add(entry[0]);
  }
  const aclTipChanges = readChanges(aclTipSection);
  if (
    aclTipChanges.kind !== 'list' ||
    aclTipChanges.items.length !== aclTips.size ||
    aclTipChanges.items.some((item) => item.length === 0)
  )
    throw new TypeError('Invalid checkpoint ACL tip');
  array(state.ownBlocks);
  const ownBlocks = new Set<string>();
  for (const block of state.ownBlocks) {
    cid(block);
    if (
      ownBlocks.has(block) ||
      !canRetainGcCandidate(false, ownBlocks.size, block.length)
    )
      throw new TypeError('Invalid checkpoint own block');
    ownBlocks.add(block);
  }
  array(state.gcCandidates);
  const gcCandidates = new Set<string>();
  for (const candidate of state.gcCandidates) {
    cid(candidate);
    if (
      gcCandidates.has(candidate) ||
      !ownBlocks.has(candidate) ||
      !canRetainGcCandidate(false, gcCandidates.size, candidate.length)
    )
      throw new TypeError('Invalid checkpoint garbage collection candidate');
    gcCandidates.add(candidate);
  }
  array(state.snapshotCovered);
  const snapshotCovered = new Set<string>();
  for (const covered of state.snapshotCovered) {
    cid(covered);
    if (snapshotCovered.has(covered) || !hashes.has(covered))
      throw new TypeError('Invalid checkpoint snapshot coverage');
    snapshotCovered.add(covered);
  }
  let snapshot: DocumentCheckpointSnapshot | null = null;
  const node = state.snapshot;
  if (node === null) {
    if (snapshotState.length !== 0 || state.documentForm === 'since-snapshot')
      throw new TypeError('Invalid checkpoint snapshot');
  } else {
    if (
      typeof node !== 'object' ||
      Array.isArray(node) ||
      Object.keys(node).sort().join() !==
        'compactedCount,includes,lastChangeNodeCID,signature,timestamp' ||
      typeof node.lastChangeNodeCID !== 'string' ||
      !Number.isSafeInteger(node.timestamp) ||
      node.timestamp < 0 ||
      !Number.isSafeInteger(node.compactedCount) ||
      node.compactedCount < 0 ||
      node.compactedCount > 0xffff_ffff ||
      !Array.isArray(node.includes) ||
      node.includes.length > MAX_SNAPSHOT_INCLUDES ||
      new Set(node.includes).size !== node.includes.length ||
      node.includes.some(
        (id: unknown) => typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id),
      ) ||
      snapshotState.length === 0
    )
      throw new TypeError('Invalid checkpoint snapshot');
    if (!isSnapshotBoundary(node.lastChangeNodeCID))
      throw new TypeError('Invalid checkpoint CID');
    snapshot = {
      state: readChanges(snapshotState),
      lastChangeNodeCID: node.lastChangeNodeCID,
      compactedCount: node.compactedCount,
      includes: node.includes,
      signature: checkpointDecode(node.signature),
      timestamp: node.timestamp,
    };
  }
  const invitationEpoch = optionalDecode(state.invitationEpoch);
  if (invitationEpoch !== null && invitationEpoch.length !== 32)
    throw new TypeError('Invalid checkpoint epoch');
  for (const name of ['readerLeaves', 'readerKemKeys', 'welcomes']) {
    array(state[name]);
    const seen = new Set();
    for (const entry of state[name]) {
      if (!Array.isArray(entry) || entry.length !== 2 || seen.has(entry[0]))
        throw new TypeError('Invalid checkpoint membership collection');
      seen.add(entry[0]);
      if (name === 'welcomes') {
        if (!Number.isSafeInteger(entry[0]) || entry[0] < 0)
          throw new TypeError('Invalid checkpoint leaf');
      } else if (
        typeof entry[0] !== 'string' ||
        entry[0].length === 0 ||
        entry[0].length > 1024
      )
        throw new TypeError('Invalid checkpoint authority');
      if (
        name === 'readerLeaves' &&
        (!Number.isSafeInteger(entry[1]) || entry[1] < 0)
      )
        throw new TypeError('Invalid checkpoint leaf');
    }
  }
  const readerKemKeys = state.readerKemKeys.map(
    ([authority, encoded]: [string, unknown]) => {
      const key = checkpointDecode(encoded);
      if (key.length !== 65) throw new TypeError('Invalid checkpoint KEM key');
      return [authority, key];
    },
  );
  let beekem: DocumentCheckpointState['beekem'] = null;
  if (state.beekem !== null) {
    if (
      typeof state.beekem !== 'object' ||
      Object.keys(state.beekem).sort().join() !==
        'digest,generation,leafPublicKey,parentTreeHash,sealedLeafPrivateKey,welcome'
    )
      throw new TypeError('Invalid checkpoint BeeKEM state');
    if (
      !Number.isSafeInteger(state.beekem.generation) ||
      Object.is(state.beekem.generation, -0) ||
      state.beekem.generation < 0 ||
      state.beekem.generation > 0xffff_ffff
    )
      throw new TypeError('Invalid checkpoint BeeKEM generation');
    const leafPublicKey = checkpointDecode(state.beekem.leafPublicKey);
    if (leafPublicKey.length !== 65)
      throw new TypeError('Invalid checkpoint leaf key');
    const sealedLeafPrivateKey = optionalDecode(
      state.beekem.sealedLeafPrivateKey,
    );
    if (
      sealedLeafPrivateKey !== null &&
      (sealedLeafPrivateKey.length === 0 || sealedLeafPrivateKey.length > 8192)
    )
      throw new TypeError('Invalid checkpoint sealed leaf key');
    const digest = optionalDecode(state.beekem.digest);
    if (digest !== null && digest.length !== 32)
      throw new TypeError('Invalid checkpoint replay digest');
    const parentTreeHash = optionalDecode(state.beekem.parentTreeHash);
    if (parentTreeHash !== null && parentTreeHash.length !== 32)
      throw new TypeError('Invalid checkpoint BeeKEM predecessor');
    beekem = {
      generation: state.beekem.generation,
      leafPublicKey,
      sealedLeafPrivateKey,
      welcome: state.beekem.welcome,
      digest,
      parentTreeHash,
    };
  }
  return {
    documentPath: state.documentPath,
    owner: state.owner,
    documentForm: state.documentForm,
    document: readChanges(document),
    readers: readChanges(readers),
    writers: readChanges(writers),
    keychain: readChanges(keychain),
    actors,
    writerActors,
    readerActors,
    message,
    snapshot,
    hashes: state.hashes,
    ancestors: state.ancestors,
    recentTips: state.recentTips,
    aclTips: state.aclTips,
    aclTipChanges: aclTipChanges.items,
    ownBlocks: state.ownBlocks,
    gcCandidates: state.gcCandidates,
    snapshotCovered: state.snapshotCovered,
    documentChangeCount: state.documentChangeCount,
    changesSinceSnapshot: state.changesSinceSnapshot,
    historyVisibility: state.historyVisibility,
    invitationEpoch,
    beekem,
    readerLeaves: state.readerLeaves,
    readerKemKeys,
    welcomes: state.welcomes,
  };
}
