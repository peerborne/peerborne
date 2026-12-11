import {
  DocumentBinaryReader,
  DocumentBinaryWriter,
} from './internal/document-binary.js';
import { bytesToHex } from './internal/hex.js';
import {
  documentContextsMatch,
  readDocumentContext,
  writeDocumentContext,
} from './document-security-wire.js';
import type { GroupSecurityDocumentContext } from './group-security-coordinator.js';
import {
  copyRecordedOperationPaths,
  MAX_RECORDED_OPERATION_PATHS,
  type DocumentWritePaths,
} from './document-field-authorization.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import {
  DocumentJournalCapacityError,
  MAX_CARRIED_BYTES,
  MAX_DOCUMENT_JOURNAL_BYTES,
  MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES,
  MAX_DOCUMENT_JOURNAL_ENTRIES,
  MAX_ENTRY,
  MAX_SNAPSHOT,
  type DocumentJournalAnchor,
  type DocumentJournalCarriedFrame,
  type DocumentJournalItem,
  type DocumentJournalRecoverySnapshot,
  type DocumentReplayReceipt,
  type PublicationBinding,
  type StoredDocumentJournalItem,
} from './document-replay-journal-types.js';

export function encodeItem(
  item: DocumentJournalItem,
  bindings: ReadonlyArray<PublicationBinding> = [],
): Uint8Array {
  const writer = new DocumentBinaryWriter(MAX_ENTRY);
  writeDocumentContext(writer, item.context);
  writer.fixed(
    copyUnsharedUint8Array(
      item.authorityHead,
      32,
      32,
      'journal authority head',
    ),
  );
  writer
    .bytes(item.changes, item.checkpoint ? MAX_SNAPSHOT : 512 * 1024)
    .integer(item.receipts.length, 2);
  if (
    item.receipts.length > 256 ||
    (!item.checkpoint && item.receipts.length !== 1)
  )
    throw new Error('Invalid journal receipts');
  const seen = new Set<string>();
  for (const receipt of item.receipts) {
    const member = copyUnsharedUint8Array(
        receipt.memberId,
        32,
        32,
        'journal member',
      ),
      id = bytesToHex(member);
    if (
      seen.has(id) ||
      !Number.isSafeInteger(receipt.sequence) ||
      receipt.sequence < 1
    )
      throw new Error('Invalid journal sequence');
    seen.add(id);
    writer
      .fixed(member)
      .integer(receipt.sequence, 8)
      .fixed(
        copyUnsharedUint8Array(receipt.hash, 32, 32, 'journal content hash'),
      );
  }
  if (
    !Array.isArray(item.authorityRecords) ||
    item.authorityRecords.length > 1024
  )
    throw new Error('Invalid journal authority history');
  writer.integer(item.authorityRecords.length, 2);
  let bytes = 0;
  for (const record of item.authorityRecords) {
    bytes += record.length;
    if (bytes > 16 * 1024 * 1024)
      throw new Error('Journal authority history exceeds bounds');
    writer.bytes(record, 1024 * 1024);
  }
  if (bindings.length > 16) throw new DocumentJournalCapacityError();
  writer.integer(bindings.length, 1);
  for (const binding of bindings) {
    if (!Number.isSafeInteger(binding.revision) || binding.revision < 1)
      throw new Error('Invalid publication binding');
    writer
      .fixed(
        copyUnsharedUint8Array(binding.token, 32, 32, 'publication binding'),
      )
      .integer(binding.revision, 8);
  }
  if (item.checkpoint) {
    if (item.operationPaths !== undefined || item.frameNonce !== undefined)
      throw new Error('Journal checkpoints carry no operation paths');
    const carried = item.carriedFrames ?? [];
    if (
      !Array.isArray(carried) ||
      carried.length > MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES
    )
      throw new Error('Invalid journal carried frames');
    writer.integer(carried.length, 2);
    let previous: GroupSecurityDocumentContext | undefined,
      total = 0;
    // A path record is written where a frame first uses it; later frames sharing it name its index.
    const records = new Map<DocumentWritePaths, number>();
    for (const frame of carried) {
      if (!Number.isSafeInteger(frame.sequence) || frame.sequence < 1)
        throw new Error('Invalid journal carried frames');
      const same =
        previous !== undefined &&
        documentContextsMatch(previous, frame.context);
      const part = new DocumentBinaryWriter(MAX_CARRIED_BYTES).integer(
        same ? 1 : 0,
        1,
      );
      if (!same) writeDocumentContext(part, frame.context);
      previous = frame.context;
      part
        .integer(frame.sequence, 8)
        .fixed(copyUnsharedUint8Array(frame.nonce, 12, 12, 'frame nonce'))
        .bytes(frame.changes, 512 * 1024);
      const record = records.get(frame.operationPaths) ?? records.size;
      part.integer(record, 2);
      if (record === records.size) {
        writePaths(part, frame.operationPaths);
        records.set(frame.operationPaths, record);
      }
      part
        .fixed(
          copyUnsharedUint8Array(frame.authorityHead, 32, 32, 'frame authority'),
        )
        .fixed(copyUnsharedUint8Array(frame.parent, 32, 32, 'frame parent'))
        .fixed(copyUnsharedUint8Array(frame.hash, 32, 32, 'frame hash'));
      const partBytes = part.finish();
      total += partBytes.length;
      if (total > MAX_CARRIED_BYTES) throw new DocumentJournalCapacityError();
      writer.fixed(partBytes);
    }
  } else {
    if (item.carriedFrames !== undefined)
      throw new Error('Only journal checkpoints carry frames');
    writePaths(writer, item.operationPaths);
    writer.integer(item.frameNonce === undefined ? 0 : 1, 1);
    if (item.frameNonce !== undefined)
      writer.fixed(
        copyUnsharedUint8Array(item.frameNonce, 12, 12, 'frame nonce'),
      );
  }
  return writer.finish();
}

function writePaths(writer: DocumentBinaryWriter, value: unknown): void {
  const paths = copyRecordedOperationPaths(value);
  writer.integer(paths.length, 2);
  for (const path of paths) {
    writer.integer(path.length, 1);
    for (const segment of path) writer.text(segment, 4096);
  }
}

function readPaths(reader: DocumentBinaryReader): DocumentWritePaths {
  const pathCount = reader.number(2);
  if (pathCount > MAX_RECORDED_OPERATION_PATHS)
    throw new Error('Invalid journal operation paths');
  const paths: string[][] = [];
  for (let index = 0; index < pathCount; index++) {
    const depth = reader.number(1);
    if (depth > 32) throw new Error('Invalid journal operation paths');
    const path: string[] = [];
    for (let segment = 0; segment < depth; segment++)
      path.push(reader.text(4096));
    paths.push(path);
  }
  return copyRecordedOperationPaths(paths);
}

export function decodeItem(
  bytes: Uint8Array,
  checkpoint: boolean,
): StoredDocumentJournalItem {
  const reader = new DocumentBinaryReader(bytes, MAX_ENTRY),
    context = readDocumentContext(reader),
    authorityHead = reader.fixed(32),
    changes = reader.bytes(checkpoint ? MAX_SNAPSHOT : 512 * 1024),
    count = reader.number(2);
  if (count > 256 || (!checkpoint && count !== 1))
    throw new Error('Invalid journal receipts');
  const receipts: DocumentReplayReceipt[] = [],
    seen = new Set<string>();
  for (let index = 0; index < count; index++) {
    const memberId = reader.fixed(32),
      sequence = reader.number(8),
      hash = reader.fixed(32),
      id = bytesToHex(memberId);
    if (!sequence || seen.has(id)) throw new Error('Invalid journal receipt');
    seen.add(id);
    receipts.push({ memberId, sequence, hash });
  }
  const authorityCount = reader.number(2),
    authorityRecords: Uint8Array[] = [];
  if (authorityCount > 1024)
    throw new Error('Invalid journal authority history');
  let total = 0;
  for (let index = 0; index < authorityCount; index++) {
    const record = reader.bytes(1024 * 1024);
    total += record.length;
    if (total > 16 * 1024 * 1024)
      throw new Error('Journal authority history exceeds bounds');
    authorityRecords.push(record);
  }
  const bindingCount = reader.number(1),
    publicationBindings: PublicationBinding[] = [];
  if (bindingCount > 16 || (!checkpoint && bindingCount > 1))
    throw new Error('Invalid publication bindings');
  for (let index = 0; index < bindingCount; index++)
    publicationBindings.push({
      token: reader.fixed(32),
      revision: reader.number(8),
    });
  let operationPaths: DocumentWritePaths | undefined,
    frameNonce: Uint8Array | undefined,
    carriedFrames: DocumentJournalCarriedFrame[] | undefined;
  if (!checkpoint) {
    operationPaths = readPaths(reader);
    const flag = reader.number(1);
    if (flag > 1) throw new Error('Invalid journal frame nonce');
    if (flag === 1) frameNonce = reader.fixed(12);
  } else {
    const carried = reader.number(2);
    if (carried > MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES)
      throw new Error('Invalid journal carried frames');
    carriedFrames = [];
    const records: DocumentWritePaths[] = [];
    let previous: GroupSecurityDocumentContext | undefined;
    for (let index = 0; index < carried; index++) {
      const same = reader.number(1);
      if (same > 1 || (same === 1 && previous === undefined))
        throw new Error('Invalid journal carried frames');
      const frameContext: GroupSecurityDocumentContext =
        same === 1 ? previous! : readDocumentContext(reader);
      if (
        same === 0 &&
        previous !== undefined &&
        documentContextsMatch(previous, frameContext)
      )
        throw new Error('Invalid journal carried frames');
      previous = frameContext;
      const sequence = reader.number(8);
      if (!sequence) throw new Error('Invalid journal carried frames');
      const nonce = reader.fixed(12),
        frameChanges = reader.bytes(512 * 1024),
        record = reader.number(2);
      if (record > records.length)
        throw new Error('Invalid journal carried frames');
      if (record === records.length) records.push(readPaths(reader));
      carriedFrames.push({
        context: frameContext,
        sequence,
        nonce,
        changes: frameChanges,
        operationPaths: records[record],
        authorityHead: reader.fixed(32),
        parent: reader.fixed(32),
        hash: reader.fixed(32),
      });
    }
  }
  reader.end();
  return {
    publicationBindings,
    checkpoint,
    context,
    changes,
    receipts,
    authorityHead,
    authorityRecords,
    ...(operationPaths ? { operationPaths } : {}),
    ...(frameNonce ? { frameNonce } : {}),
    ...(carriedFrames?.length ? { carriedFrames } : {}),
  };
}

export function captureJournalSnapshot(
  value: DocumentJournalRecoverySnapshot,
): DocumentJournalRecoverySnapshot {
  const revision = value.revision,
    source = value.entries;
  const count = Array.isArray(source)
    ? Object.getOwnPropertyDescriptor(source, 'length')?.value
    : undefined;
  if (
    !Number.isSafeInteger(revision) ||
    revision < 0 ||
    !Array.isArray(source) ||
    !Number.isSafeInteger(count) ||
    count < 0 ||
    count > MAX_DOCUMENT_JOURNAL_ENTRIES
  )
    throw new Error('Invalid journal snapshot');
  let bytes = 0;
  const entries: Uint8Array[] = [];
  for (let index = 0; index < count; index++) {
    const field = Object.getOwnPropertyDescriptor(source, index);
    if (!field || !('value' in field))
      throw new Error('Invalid journal entry ownership');
    const entry = copyUnsharedUint8Array(
      field.value,
      1,
      Math.min(MAX_ENTRY + 128, MAX_DOCUMENT_JOURNAL_BYTES - bytes),
      'journal entry',
    );
    bytes += entry.length;
    entries.push(entry);
  }
  const token = value.pending?.token;
  return {
    revision,
    entries,
    ...(token
      ? {
          pending: {
            token: copyUnsharedUint8Array(
              token,
              32,
              32,
              'pending journal token',
            ),
          },
        }
      : {}),
  };
}

export function copyAnchor(
  value: DocumentJournalAnchor | undefined,
): DocumentJournalAnchor | undefined {
  if (!value) return undefined;
  if (!Number.isSafeInteger(value.revision) || value.revision < 1)
    throw new Error('Invalid document journal anchor');
  return {
    revision: value.revision,
    commitment: copyUnsharedUint8Array(
      value.commitment,
      32,
      32,
      'journal anchor',
    ),
  };
}

export function documentJournalAnchorsEqual(
  a: DocumentJournalAnchor | undefined,
  b: DocumentJournalAnchor | undefined,
): boolean {
  return a === undefined
    ? b === undefined
    : b !== undefined &&
        a.revision === b.revision &&
        equalBytes(a.commitment, b.commitment);
}

export const digest = async (value: Uint8Array) =>
  new Uint8Array(
    await crypto.subtle.digest('SHA-256', value as Uint8Array<ArrayBuffer>),
  );
