import type {
  DocumentJournalPublication,
  DocumentJournalSnapshot,
  DocumentJournalStagedPublication,
} from './document-replay-journal.js';
import {
  DocumentJournalCapacityError,
  MAX_DOCUMENT_JOURNAL_BYTES,
  MAX_DOCUMENT_JOURNAL_ENTRIES,
  MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
} from './document-replay-journal.js';
import {
  copyUnsharedUint8Array,
  unsharedUint8ArrayByteLength,
} from './internal/bytes.js';
import { boundedFieldEnd } from './policy/frame-layout.js';
import {
  planJournalPublication,
  type JournalPublicationIndex,
  type JournalPublicationPlan,
} from './policy/journal-store.js';
import { bytesToHex } from './internal/hex.js';

export interface InMemoryJournalSnapshot extends DocumentJournalSnapshot {
  readonly pending?: NonNullable<DocumentJournalSnapshot['pending']> & {
    readonly checkpoint: boolean;
  };
}

export function assertJournalMutationInputs(
  revision: number,
  checkpoint: boolean,
): void {
  if (!Number.isSafeInteger(revision) || revision < 0)
    throw new TypeError('Invalid journal revision');
  if (typeof checkpoint !== 'boolean')
    throw new TypeError('Invalid journal checkpoint flag');
}

export function publicationIndex(
  publications: ReadonlyArray<DocumentJournalPublication>,
): JournalPublicationIndex[] {
  return publications.map((publication) => ({
    id: bytesToHex(publication.id),
    bytes: publication.frame.length,
  }));
}

/** The queue with publication `id` replaced in its position by `next`. */
export function replacedPublicationIndex(
  publications: readonly JournalPublicationIndex[],
  id: string,
  next: JournalPublicationIndex,
): JournalPublicationIndex[] {
  const position = publications.findIndex((value) => value.id === id);
  if (position === -1) throw new Error('Document publication is not queued');
  if (publications.some((value) => value.id === next.id && value.id !== id))
    throw new Error('Document publication is already queued');
  const result = publications.map((value, index) =>
    index === position ? { id: next.id, bytes: next.bytes } : value,
  );
  if (result.reduce((sum, value) => sum + value.bytes, 0) > 16 * 1024 * 1024)
    throw new DocumentJournalCapacityError();
  return result;
}

export function requirePublicationPlan(
  plan: JournalPublicationPlan,
): JournalPublicationPlan {
  if (plan.decision === 'duplicate')
    throw new Error('Document publication is already queued');
  if (plan.decision === 'capacity') throw new DocumentJournalCapacityError();
  return plan;
}

export function copyIndexedJournalBytes(
  value: unknown,
  declared: number,
  copied: number,
  field: string,
  exact = false,
): { bytes: Uint8Array; copied: number } {
  const length = unsharedUint8ArrayByteLength(
    value,
    1,
    MAX_DOCUMENT_JOURNAL_BYTES,
    field,
  );
  const end = boundedFieldEnd(
    declared,
    copied,
    length,
    exact ? declared : 1,
    exact ? declared : MAX_DOCUMENT_JOURNAL_BYTES,
    0,
  );
  if (end < 0) throw new Error('Journal row exceeds its byte index');
  return {
    bytes: copyUnsharedUint8Array(value, length, length, field),
    copied: end,
  };
}

export function readIndexedPublication(
  value: DocumentJournalPublication,
  index: { id: string; bytes: number },
): DocumentJournalPublication {
  const id = copyUnsharedUint8Array(value.id, 32, 32, 'publication id');
  if (bytesToHex(id) !== index.id)
    throw new Error('Publication index mismatch');
  return {
    id,
    frame: copyIndexedJournalBytes(
      value.frame,
      index.bytes,
      0,
      'publication frame',
      true,
    ).bytes,
  };
}

export function clone(
  value: DocumentJournalSnapshot | undefined,
): DocumentJournalSnapshot {
  if (!value) return { revision: 0, entries: [] };
  if (
    !Number.isSafeInteger(value.revision) ||
    value.revision < 0 ||
    !Array.isArray(value.entries) ||
    value.entries.length > MAX_DOCUMENT_JOURNAL_ENTRIES
  )
    throw new Error('Invalid journal store record');
  let bytes = 0;
  const entries = value.entries.map((entry) => {
    const owned = copyUnsharedUint8Array(
      entry,
      1,
      MAX_DOCUMENT_JOURNAL_BYTES - bytes,
      'stored journal entry',
    );
    bytes += owned.length;
    return owned;
  });
  if (
    value.publications !== undefined &&
    (!Array.isArray(value.publications) || value.publications.length > 16)
  )
    throw new Error('Invalid document publication queue');
  const publications = (value.publications ?? []).map((publication) =>
    ownPublication(publication),
  );
  if (
    publications.length > 16 ||
    publications.reduce(
      (sum, publication) => sum + publication.frame.length,
      0,
    ) >
      16 * 1024 * 1024
  )
    throw new Error('Document publication bound exceeded');
  const pending = value.pending && {
    token: copyUnsharedUint8Array(value.pending.token, 32, 32, 'journal token'),
    entry: copyUnsharedUint8Array(
      value.pending.entry,
      1,
      MAX_DOCUMENT_JOURNAL_BYTES,
      'pending journal entry',
    ),
    ...(value.pending.publication
      ? { publication: ownStagedPublication(value.pending.publication) }
      : {}),
  };
  return {
    revision: value.revision,
    entries,
    publications,
    ...(pending ? { pending } : {}),
  };
}

export function ownPublication(
  value: DocumentJournalPublication,
): DocumentJournalPublication {
  return {
    id: copyUnsharedUint8Array(value.id, 32, 32, 'publication id'),
    frame: copyUnsharedUint8Array(
      value.frame,
      1,
      MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
      'publication frame',
    ),
  };
}

export function cloneInMemory(
  value: InMemoryJournalSnapshot | undefined,
): InMemoryJournalSnapshot {
  const { pending, ...snapshot } = clone(value);
  return pending
    ? {
        ...snapshot,
        pending: { ...pending, checkpoint: value!.pending!.checkpoint },
      }
    : snapshot;
}

export function ownStagedPublication(
  value: DocumentJournalStagedPublication,
): DocumentJournalStagedPublication {
  const bytes = value.bytes;
  if (
    !Number.isSafeInteger(bytes) ||
    bytes < 1 ||
    bytes > MAX_DOCUMENT_STORED_PUBLICATION_BYTES
  )
    throw new Error('Invalid publication reservation');
  return {
    id: copyUnsharedUint8Array(value.id, 32, 32, 'publication id'),
    bytes,
    ...(value.replaces === undefined
      ? {}
      : {
          replaces: copyUnsharedUint8Array(
            value.replaces,
            32,
            32,
            'replaced publication id',
          ),
        }),
  };
}

/**
 * The queue a staged publication joins: without the publication it replaces,
 * which must still be queued.
 */
export function publicationBase(
  publications: readonly JournalPublicationIndex[],
  publication: DocumentJournalStagedPublication,
): readonly JournalPublicationIndex[] {
  if (publication.replaces === undefined) return publications;
  const plan = requirePublicationPlan(
    planJournalPublication(
      publications,
      bytesToHex(publication.replaces),
      0,
      false,
    ),
  );
  if (plan.publications.length === publications.length)
    throw new Error('Replaced document publication is not queued');
  return plan.publications;
}
