import type { GroupSecurityDocumentContext } from './group-security-coordinator.js';
import type { DocumentWritePaths } from './document-field-authorization.js';

export class DocumentJournalCapacityError extends Error {
  constructor() {
    super('Document journal capacity exceeded');
    this.name = 'DocumentJournalCapacityError';
  }
}

export interface DocumentJournalAnchor {
  readonly revision: number;
  readonly commitment: Uint8Array;
}

/** Must be stored independently of the journal; losing both defeats rollback detection. */
export interface DocumentJournalRollbackAnchor {
  load(key: string): Promise<DocumentJournalAnchor | undefined>;
  compareAndSwap(
    key: string,
    expected: DocumentJournalAnchor | undefined,
    next: DocumentJournalAnchor,
  ): Promise<boolean>;
}

export interface DocumentJournalPublication {
  readonly id: Uint8Array;
  readonly frame: Uint8Array;
}

export interface DocumentJournalStagedPublication {
  readonly id: Uint8Array;
  readonly bytes: number;
  /** A queued publication the accepted one replaces in the same commit. */
  readonly replaces?: Uint8Array;
}

export interface DocumentJournalRecoverySnapshot {
  readonly revision: number;
  readonly entries: ReadonlyArray<Uint8Array>;
  readonly pending?: { readonly token: Uint8Array };
}

export interface DocumentJournalSnapshot extends DocumentJournalRecoverySnapshot {
  readonly publications?: ReadonlyArray<DocumentJournalPublication>;
  readonly pending?: {
    readonly token: Uint8Array;
    readonly entry: Uint8Array;
    readonly publication?: DocumentJournalStagedPublication;
  };
}

/** Each mutation is one atomic transaction. A pending entry is never restored as accepted. */
export interface DocumentJournalStore {
  load(key: string): Promise<DocumentJournalSnapshot>;
  /** Accepted entries and a discardable pending token; pending/outbox bodies are not read. */
  loadRecoverySnapshot?(key: string): Promise<DocumentJournalRecoverySnapshot>;
  loadAcceptedHead?(
    key: string,
  ): Promise<{ readonly revision: number; readonly entry?: Uint8Array }>;
  loadPublications?(
    key: string,
  ): Promise<ReadonlyArray<DocumentJournalPublication>>;
  stage(
    key: string,
    expectedRevision: number,
    token: Uint8Array,
    entry: Uint8Array,
    publication?: DocumentJournalStagedPublication,
    checkpoint?: boolean,
  ): Promise<void>;
  commit(
    key: string,
    expectedRevision: number,
    token: Uint8Array,
    checkpoint: boolean,
    acceptedEntry: Uint8Array,
    acceptedPublication?: DocumentJournalPublication,
  ): Promise<void>;
  discard(key: string, token: Uint8Array): Promise<void>;
  publicationSent?(key: string, id: Uint8Array): Promise<void>;
  /** Remove every record stored under `key`. */
  delete?(key: string): Promise<void>;
  /** Replace the unsent publication `id` in its queue position. */
  replacePublication?(
    key: string,
    id: Uint8Array,
    publication: DocumentJournalPublication,
  ): Promise<void>;
}

export interface DocumentReplayReceipt {
  readonly memberId: Uint8Array;
  readonly sequence: number;
  readonly hash: Uint8Array;
}

export interface DocumentJournalItem {
  /** Published frame of a local entry; on restore, present while it is still unsent. */
  readonly outboundFrame?: Uint8Array;
  readonly checkpoint: boolean;
  readonly context: GroupSecurityDocumentContext;
  readonly changes: Uint8Array;
  readonly receipts: ReadonlyArray<DocumentReplayReceipt>;
  readonly authorityHead: Uint8Array;
  readonly authorityRecords: ReadonlyArray<Uint8Array>;
  /**
   * Required on every non-checkpoint entry and absent on checkpoints: the
   * bounded operation paths of a local entry's changes, `[]` for a peer's.
   */
  readonly operationPaths?: DocumentWritePaths;
  /**
   * The nonce of a local entry's encrypted frame, which identifies the frame
   * inside a coalesced publication. Absent on checkpoints and peers' entries.
   */
  readonly frameNonce?: Uint8Array;
  /** Only on checkpoints: the local frames still in the outbox whose entries they fold. */
  readonly carriedFrames?: ReadonlyArray<DocumentJournalCarriedFrame>;
  /**
   * A queued publication that `outboundFrame` replaces when the entry is
   * accepted. It is not stored with the entry.
   */
  readonly replacesPublication?: Uint8Array;
}

/**
 * A local frame still in the outbox that a checkpoint keeps re-signable, and
 * that its author can resend, after folding its entry.
 */
export interface DocumentJournalCarriedFrame {
  readonly context: GroupSecurityDocumentContext;
  readonly sequence: number;
  readonly nonce: Uint8Array;
  readonly changes: Uint8Array;
  /** Frames that share one record are encoded with it once and restored sharing it. */
  readonly operationPaths: DocumentWritePaths;
  /** The authority head, parent hash and content hash its signed frame binds. */
  readonly authorityHead: Uint8Array;
  readonly parent: Uint8Array;
  readonly hash: Uint8Array;
}

export interface PreparedDocumentJournal {
  commit(): Promise<void>;
  discard(): Promise<void>;
}

export interface PublicationBinding {
  readonly token: Uint8Array;
  readonly revision: number;
}

export interface StoredDocumentJournalItem extends DocumentJournalItem {
  readonly publicationBindings: ReadonlyArray<PublicationBinding>;
}

export const DOMAIN = Uint8Array.from(
  'peerborne/document-replay-journal/v1\0',
  (value) => value.charCodeAt(0),
);
/**
 * Frames a checkpoint carries: as many as a full outbox of 16 publications of
 * 1,024 frames, counting those kept for the controller, and its own.
 */
export const MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES = 16 * 1024 + 1;
/**
 * Encoded bound of carried frames: 16 MiB of changes in the outbox or kept
 * for the controller and the frame being written, twice the 4 MiB of distinct
 * carried path records for a re-sign in progress, each frame's signed binding,
 * and framing.
 */
export const MAX_CARRIED_BYTES = 28 * 1024 * 1024;
export const MAX_SNAPSHOT = 64 * 1024 * 1024;
export const MAX_ENTRY = MAX_SNAPSHOT + 17 * 1024 * 1024 + MAX_CARRIED_BYTES;
export const DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD = 32;
export const DOCUMENT_PUBLICATION_OVERHEAD = 72;
export const MAX_DOCUMENT_STORED_PUBLICATION_BYTES =
  1024 * 1024 + DOCUMENT_PUBLICATION_OVERHEAD;
export const PUBLICATION_DOMAIN = Uint8Array.from(
  'peerborne/document-journal-publication/v1\0',
  (value) => value.charCodeAt(0),
);
export const ACCEPTED_DOMAIN = Uint8Array.from(
  'peerborne/document-journal-accepted/v1\0',
  (value) => value.charCodeAt(0),
);
export const MAX_DOCUMENT_JOURNAL_ENTRIES = 128;
export const MAX_DOCUMENT_JOURNAL_BYTES = 128 * 1024 * 1024;
export const ZERO = new Uint8Array(32);
export const ENTRY = 0;
export const CHECKPOINT = 1;
export const DIVERGED = 2;
/** Encoded bound of a full recorded path list: 4,096 paths of 32 segments and 1 Mi units. */
export const MAX_OPERATION_PATH_BYTES = 4 * 1024 * 1024;
