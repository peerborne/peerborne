import {
  DocumentJournalCapacityError,
  type DocumentReplayJournal,
  type DocumentReplayReceipt,
} from './document-replay-journal.js';
import type {
  GroupDocumentEncryptionMaterial,
  GroupSecurityCoordinator,
  GroupSecurityDocumentContext,
  GroupSecurityDocumentPreparation,
} from './group-security-coordinator.js';
import type { captureDocumentAuthorityLease } from './captured-document-authority.js';
import type { DocumentWritePaths } from './document-field-authorization.js';
import type { DocumentCatchUpBinding } from './document-catch-up-wire.js';
import {
  documentFrameNonce,
  MAX_DOCUMENT_PUBLICATION_FRAMES,
  MAX_DOCUMENT_SECURITY_FRAME_BYTES,
  splitDocumentPublication,
} from './document-security-wire.js';
import { bytesToHex } from './internal/hex.js';

export interface DocumentMemberAuthority {
  readonly memberId: Uint8Array;
  readonly publicKey: string;
  readonly role: 1 | 2 | 3;
  /** Omit for whole-document writes; [] denies every operation. Map-key segments, not JSON pointer strings. */
  readonly writePaths?: DocumentWritePaths;
}

/** An application-pinned authority. A network-supplied roster is never a trust root. */
export interface DocumentAuthority {
  readonly documentId: string;
  readonly genesisId: Uint8Array;
  readonly headId: Uint8Array;
  /** True only when this authenticated history contains the accepted head as a prefix. */
  extendsHead(head: Uint8Array): boolean;
  assertCoordinator?(coordinator: GroupSecurityCoordinator): void;
  exportRecords?(): ReadonlyArray<Uint8Array>;
  applyUpdate?(
    coordinator: GroupSecurityCoordinator,
    encoded: Uint8Array,
  ): Promise<void>;
  /** Own data fields and a synchronous guard that invalidates when this captured authority changes. */
  capture(context: GroupSecurityDocumentContext): {
    readonly members: ReadonlyArray<DocumentMemberAuthority>;
    readonly headId: Uint8Array;
    isCurrent(): boolean;
  };
}

/** Outcome for this author's frames from the group context an update retired. */
export interface CoordinatedAuthorityUpdateResult {
  /** Frames re-signed as new frames in the current context. */
  readonly resent: number;
  /** Frames waiting for outbox space; they are re-signed as publications drain. */
  readonly waiting: number;
  /** Earlier frames of the retired context that are no longer retained. */
  readonly skipped: number;
  /** Frames the current roles or grants deny, with every later frame that depends on them. */
  readonly dropped: number;
  /**
   * The author can still write, but its replica holds edits its current grants
   * deny. The document is closed to further use; rebuild it from a checkpoint.
   */
  readonly diverged: boolean;
}

/** One of this author's frames, kept so a retired context's edits can be re-signed. */
export interface OwnFrame {
  readonly context: GroupSecurityDocumentContext;
  /** Local write order, kept by re-signed copies so native dependencies stay ordered. */
  readonly order: number;
  readonly sequence: number;
  readonly changes: Uint8Array;
  /** Bounded covering operation paths recorded when it was written. */
  readonly paths: DocumentWritePaths;
  /** Its encryption nonce, which finds it inside a coalesced publication. */
  readonly nonce?: Uint8Array;
  /** The signed binding, so the author can resend the frame after its ciphertext is gone. */
  readonly authorityHead: Uint8Array;
  readonly parent: Uint8Array;
  readonly hash: Uint8Array;
  /** Still in the outbox and not handed to any peer when queued: no peer can have received it. */
  readonly unsent?: boolean;
}

export interface OwnContextFrames {
  readonly context: GroupSecurityDocumentContext;
  readonly frames: OwnFrame[];
  bytes: number;
  /** Write order at the last frame accepted from a peer in this context. */
  remoteMark: number;
}

/**
 * The author's replica holds edits its current grants deny. Rebuild it from a
 * controller checkpoint into a journal with a new store, or the old one removed
 * with `deleteDiverged()`, and a new rollback anchor namespace.
 */
export class DocumentDivergedError extends Error {
  constructor() {
    super(
      'Coordinated document diverged from its current grants; rebuild it from a checkpoint',
    );
    this.name = 'DocumentDivergedError';
  }
}

export const MAX_OWN_FRAMES = 16 * MAX_DOCUMENT_PUBLICATION_FRAMES + 64;
export const MAX_OWN_BYTES = 32 * 1024 * 1024;
export const MAX_CARRIED_PATH_BYTES = 4 * 1024 * 1024;
export const SHARED_PATH_FRAMES = 16;
export const MAX_CARRIED_CHANGE_BYTES = 16 * 1024 * 1024;
export const WHOLE_DOCUMENT: DocumentWritePaths = Object.freeze([
  Object.freeze([]),
]);

export const ZERO_HASH = new Uint8Array(32);
export const MAX_PUBLICATIONS = 16;
export const MAX_PUBLICATION_BYTES = 16 * 1024 * 1024;
export const STORED_PUBLICATION_OVERHEAD = 72;
export const MAX_JOINED_PUBLICATION_BYTES =
  MAX_DOCUMENT_SECURITY_FRAME_BYTES - 2048;

export const MAX_HELD_FRAMES = 64;
export const MAX_HELD_FRAMES_PER_AUTHOR = 32;
export const MAX_HELD_BYTES = 8 * 1024 * 1024;
export const MAX_HELD_BYTES_PER_AUTHOR =
  (MAX_HELD_BYTES * MAX_HELD_FRAMES_PER_AUTHOR) / MAX_HELD_FRAMES;
export const HELD_FRAME_TTL_MS = 120_000;

export const REDELIVERY_RESPONSE_FRAMES = 64;
export const REDELIVERY_RESPONSE_BYTES = MAX_DOCUMENT_SECURITY_FRAME_BYTES;
export const RESEALED_FRAME_OVERHEAD = 4096;
export const REDELIVERY_REQUESTER_INTERVAL_MS = 2_000;
export const REDELIVERY_FRESHNESS_MS = 60_000;
export const REDELIVERY_FRAMES_PER_SECOND = 32;

export const CATCH_UP_MEMBER_INTERVAL_MS = 10_000;
export const CATCH_UP_PROCESS = { burst: 4, refillMs: 2_000 };
export const CATCH_UP_DOCUMENT = { burst: 2, refillMs: 4_000 };
export const MAX_TOPIC_CATCH_UPS = 4;

export const MAX_RETAINED_FRAMES_PER_AUTHOR = 64;
export const MAX_RETAINED_BYTES = 16 * 1024 * 1024;
export const MAX_RETAINED_PROCESS_BYTES = 64 * 1024 * 1024;
export const CHECKPOINT_SEAL_BYTES = 4096;

export const uninspected = (paths: DocumentWritePaths) =>
  paths.some((path) => path.length === 0);

export function utf8Bytes(text: string): number {
  let bytes = 0;
  for (let index = 0; index < text.length; index++) {
    const unit = text.charCodeAt(index);
    bytes +=
      unit < 0x80
        ? 1
        : unit < 0x800
          ? 2
          : unit >= 0xd800 && unit < 0xe000
            ? 2
            : 3;
  }
  return bytes;
}

export const encodedPathBytes = (paths: DocumentWritePaths) =>
  paths.reduce(
    (sum, path) =>
      sum +
      1 +
      path.reduce((bytes, segment) => bytes + 4 + utf8Bytes(segment), 0),
    2,
  );

export const samePaths = (a: DocumentWritePaths, b: DocumentWritePaths) =>
  a === b ||
  (a.length === b.length &&
    a.every(
      (path, index) =>
        path.length === b[index].length &&
        path.every((segment, at) => segment === b[index][at]),
    ));

export const pathBytes = (paths: DocumentWritePaths) =>
  paths.reduce(
    (sum, path) =>
      sum +
      64 +
      path.reduce((bytes, segment) => bytes + 32 + 2 * segment.length, 0),
    0,
  );

export const ownFrameBytes = (frame: OwnFrame) =>
  frame.changes.length + 160 + pathBytes(frame.paths);

export interface QueuedFrames {
  readonly rows: Uint8Array[];
  readonly parts: Uint8Array[][];
  readonly rowOf: Map<string, number>;
}

export function queueOf(rows: readonly Uint8Array[]): QueuedFrames {
  const parts = rows.map((row) => splitDocumentPublication(row));
  const rowOf = new Map<string, number>();
  parts.forEach((frames, row) => {
    for (const frame of frames)
      rowOf.set(bytesToHex(documentFrameNonce(frame)), row);
  });
  return { rows: [...rows], parts, rowOf };
}

export function outboxHolds(
  queued: QueuedFrames,
  nonce: Uint8Array | undefined,
): boolean {
  return nonce !== undefined && queued.rowOf.has(bytesToHex(nonce));
}

const ownFrameIds = new WeakMap<OwnFrame, string>();
export const ownFrameId = (frame: OwnFrame): string | undefined => {
  if (!frame.nonce) return undefined;
  let id = ownFrameIds.get(frame);
  if (id === undefined) ownFrameIds.set(frame, (id = bytesToHex(frame.nonce)));
  return id;
};

export function ownFramesAfter(
  frames: readonly OwnFrame[],
  sequence: number,
): number {
  let low = 0,
    high = frames.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (frames[middle].sequence <= sequence) low = middle + 1;
    else high = middle;
  }
  return low;
}

export function joinFrames(frames: readonly Uint8Array[]): Uint8Array {
  const result = new Uint8Array(
    frames.reduce((sum, frame) => sum + frame.length, 0),
  );
  let offset = 0;
  for (const frame of frames) {
    result.set(frame, offset);
    offset += frame.length;
  }
  return result;
}

export function concatFrames(head: Uint8Array, frame: Uint8Array): Uint8Array {
  const result = new Uint8Array(head.length + frame.length);
  result.set(head);
  result.set(frame, head.length);
  return result;
}

export class ResendDeniedError extends Error {}

export interface CoordinatedDocumentOptions {
  readonly coordinator: GroupSecurityCoordinator;
  readonly authority: DocumentAuthority;
  readonly journal?: DocumentReplayJournal;
  readonly persistPublications?: boolean;
  /** Append each local frame to the queued tail publication while it fits. */
  readonly joinPublications?: boolean;
  /**
   * Require the signed roles to enumerate the provider's exact decrypting
   * roster. Defaults to true when `authority` is a `DocumentAuthorityLog` and
   * the coordinator's provider implements `getAuthenticatedMemberIds`, the
   * configuration strict matching needs, and to false otherwise. Pass false
   * to opt out. With true, another authority throws here and a provider that
   * cannot report its members fails activation.
   */
  readonly requireGroupRosterMatch?: boolean;
  /**
   * Allow catch-up from the current unrestricted controller: requested on the
   * document topic, or relayed by the application.
   */
  readonly enableAuthenticatedCatchUp?: boolean;
  /**
   * On the controller, decide whether an authenticated member's topic request
   * gets a checkpoint, which holds the whole document state and its history.
   * Any answer but `true` refuses it. Without it, every current member does.
   */
  readonly authorizeCatchUp?: (
    memberId: Uint8Array,
  ) => boolean | Promise<boolean>;
  /**
   * Called when the controller refuses this replica's topic request; it then
   * stops requesting until `requestSecurityCatchUp()` is called. Without it,
   * a warning is logged.
   */
  readonly onCatchUpRefused?: (refusal: CoordinatedCatchUpRefusal) => void;
  /**
   * Called with the number of unsent frames dropped because they were sealed
   * for an earlier group context or authority head and their author cannot
   * re-sign them, or its current roles deny the re-signed frames. Without it,
   * a warning is logged.
   */
  readonly onPublicationsDropped?: (frames: number) => void;
}

/** Why the controller answered this replica's topic request without a checkpoint. */
export type CoordinatedCatchUpRefusal =
  | {
      /** The encoded snapshot exceeds the 512 KiB a checkpoint carries. */
      readonly reason: 'snapshot-too-large';
      readonly snapshotBytes: number;
    }
  | { readonly reason: 'denied' };

export interface DocumentGroupRosterBinding {
  readonly context: GroupSecurityDocumentContext;
  readonly authorityHead: Uint8Array;
  readonly isCurrent: () => boolean;
}

export interface Receipt {
  sequence: number;
  hash: Uint8Array;
}

export type AuthorityLease = ReturnType<typeof captureDocumentAuthorityLease>;

export interface CatchUpWork {
  readonly binding: DocumentCatchUpBinding;
  readonly roster: DocumentGroupRosterBinding;
  readonly lease: AuthorityLease;
  readonly material: GroupDocumentEncryptionMaterial;
  readonly work: GroupSecurityDocumentPreparation;
  assertCurrent(): void;
}

export interface CatchUpPreparation<Value> {
  readonly value: Value;
  isCurrent?(): boolean;
  commit?(): void;
}

export interface PendingCatchUp {
  readonly roster: DocumentGroupRosterBinding;
  readonly challenge: Uint8Array;
}

export interface TopicCatchUp extends PendingCatchUp {
  readonly issuedAt: number;
}

export function receiptEntries(
  receipts: ReadonlyMap<string, Receipt>,
): DocumentReplayReceipt[] {
  return [...receipts].map(([id, receipt]) => ({
    memberId: Uint8Array.from(id.match(/../g)!, (byte) => parseInt(byte, 16)),
    ...receipt,
  }));
}

/** Unsent changes fill the publication outbox; nothing was committed. */
export class DocumentPublicationBacklogError extends DocumentJournalCapacityError {
  constructor(waitingFor: 'peer' | 'controller' = 'peer') {
    super();
    this.name = 'DocumentPublicationBacklogError';
    this.message =
      waitingFor === 'peer'
        ? 'Document outbox capacity is full of unsent encrypted changes (16 publications, 16 MiB, 4 MiB of distinct recorded paths); deliver them to a document peer before changing the document again'
        : 'Document keeps as many encrypted changes as it can for the controller to acknowledge (16,385 frames, 16 MiB of deltas, 4 MiB of distinct recorded paths, counting the outbox); reach the controller before changing the document again';
  }
}

export interface OutboxTail {
  readonly bytes: Uint8Array;
  readonly frames: number;
  readonly aad: Uint8Array;
  readonly rows: number;
}

/** A frame that decrypted under the current epoch during pre-authentication. */
export interface AdmittedFrame {
  readonly frame: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly context: GroupSecurityDocumentContext;
  readonly aad: Uint8Array;
  readonly author: string;
  readonly sequence: number;
  readonly hash: Uint8Array;
  release(processed: boolean): boolean;
}

export interface WaitingFrame {
  copied: boolean;
}

export type HeldReason = 'gap' | 'dependency';

/** An authenticated frame whose author prefix or native dependencies are missing. */
export class HeldDocumentFrame extends Error {
  constructor(
    readonly reason: HeldReason,
    readonly context: GroupSecurityDocumentContext,
    readonly author: string,
    readonly sequence: number,
    readonly hash: Uint8Array,
    readonly ready?: () => boolean,
  ) {
    super('Document frame waits for its causal predecessors');
  }
}

/** An accepted frame kept for catch-up proofs and redelivery. */
export interface RetainedFrame {
  readonly sequence: number;
  readonly hash: Uint8Array;
  readonly signed: Uint8Array;
  readonly frame: Uint8Array;
  readonly order: number;
  observedAt: number;
}

export interface RetainedContextState {
  readonly context: GroupSecurityDocumentContext;
  readonly authors: Map<string, RetainedFrame[]>;
  bytes: number;
  order: number;
}

export interface Bucket {
  tokens: number;
  refilledAt: number;
}

export function refill(
  bucket: Bucket,
  limit: { burst: number; refillMs: number },
  now: number,
): void {
  bucket.tokens = Math.min(
    limit.burst,
    bucket.tokens + Math.max(0, now - bucket.refilledAt) / limit.refillMs,
  );
  bucket.refilledAt = now;
}

export function boundRecent(map: Map<string, number>): void {
  if (map.size > 256) map.delete(map.keys().next().value!);
}

/** Frames a responder resends: its own at once, others' after suppression. */
export interface CoordinatedRedeliveryAnswer {
  readonly own: readonly Uint8Array[];
  readonly others: readonly {
    readonly author: string;
    readonly sequence: number;
  }[];
  readonly since: number;
  /** This replica's position among the other current members, for staggering answers. */
  readonly rank: number;
  /** The request showed that frames still in this replica's outbox reached a member. */
  readonly delivered?: boolean;
}

export interface ChosenRedelivery
  extends Omit<CoordinatedRedeliveryAnswer, 'own'> {
  readonly own: ReadonlyArray<Uint8Array | OwnFrame>;
}

export interface SealedStage {
  readonly binding: DocumentCatchUpBinding;
  readonly lease: AuthorityLease;
  readonly material: GroupDocumentEncryptionMaterial;
  readonly work: GroupSecurityDocumentPreparation;
}

export function catchUpReceiptExtends(
  current: number,
  offered: number,
  suffixVerified: boolean,
): boolean {
  return current > 0 && offered > current && suffixVerified;
}

export interface HeldFrame {
  readonly frame: Uint8Array;
  readonly author: string;
  readonly sequence: number;
  readonly hash: Uint8Array;
  readonly heldAt: number;
  readonly holder: HeldFrames;
  readonly release: () => void;
  reason: HeldReason;
  attemptedAt: number;
  ready?: () => boolean;
}

export interface HeldFrames {
  readonly context: GroupSecurityDocumentContext;
  readonly frames: HeldFrame[];
  bytes: number;
  remove(entry: HeldFrame): void;
}

export function dependencyReady(ready: () => boolean): boolean {
  try {
    return ready() === true;
  } catch {
    return false;
  }
}
