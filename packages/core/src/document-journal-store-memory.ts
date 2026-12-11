import type {
  DocumentJournalPublication,
  DocumentJournalSnapshot,
  DocumentJournalStagedPublication,
  DocumentJournalStore,
} from './document-replay-journal.js';
import {
  DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD,
  DocumentJournalCapacityError,
  MAX_DOCUMENT_JOURNAL_BYTES,
  MAX_DOCUMENT_JOURNAL_ENTRIES,
} from './document-replay-journal.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';
import {
  classifyJournalStage,
  isJournalCommitCurrent,
  planJournalPublication,
} from './policy/journal-store.js';
import {
  assertJournalMutationInputs,
  clone,
  cloneInMemory,
  ownPublication,
  ownStagedPublication,
  publicationBase,
  publicationIndex,
  replacedPublicationIndex,
  requirePublicationPlan,
  type InMemoryJournalSnapshot,
} from './document-journal-store-shared.js';

function staged(
  current: InMemoryJournalSnapshot,
  revision: number,
  token: Uint8Array,
  entry: Uint8Array,
  publication?: DocumentJournalStagedPublication,
  checkpoint = false,
): InMemoryJournalSnapshot {
  const decision = classifyJournalStage(
    current.revision,
    revision,
    !!current.pending,
    checkpoint,
    current.entries.length,
    current.entries.reduce((sum, value) => sum + value.length, 0),
    entry.length,
  );
  if (decision === 'conflict') throw new Error('Journal stage conflict');
  if (decision === 'capacity') throw new DocumentJournalCapacityError();
  if (publication)
    requirePublicationPlan(
      planJournalPublication(
        publicationBase(publicationIndex(current.publications ?? []), publication),
        bytesToHex(publication.id),
        publication.bytes,
        true,
      ),
    );
  return {
    ...current,
    pending: {
      token,
      entry,
      checkpoint,
      ...(publication ? { publication } : {}),
    },
  };
}

function committed(
  current: InMemoryJournalSnapshot,
  revision: number,
  token: Uint8Array,
  checkpoint: boolean,
  acceptedEntry: Uint8Array,
  acceptedPublication?: DocumentJournalPublication,
): InMemoryJournalSnapshot {
  if (
    !current.pending ||
    !isJournalCommitCurrent(
      current.revision,
      revision,
      true,
      equalBytes(current.pending.token, token),
      current.pending.checkpoint === checkpoint,
    )
  )
    throw new Error('Journal commit conflict');
  if (
    acceptedEntry.length !==
    current.pending.entry.length + DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD
  )
    throw new Error('Invalid accepted journal framing');
  if (
    !!current.pending.publication !== !!acceptedPublication ||
    (acceptedPublication &&
      (!equalBytes(
        acceptedPublication.id,
        current.pending.publication!.id,
      ) ||
        acceptedPublication.frame.length !==
          current.pending.publication!.bytes))
  )
    throw new Error('Accepted publication does not match reservation');
  const entries = checkpoint
    ? [acceptedEntry]
    : [...current.entries, acceptedEntry];
  if (
    entries.length > MAX_DOCUMENT_JOURNAL_ENTRIES ||
    entries.reduce((sum, entry) => sum + entry.length, 0) >
      MAX_DOCUMENT_JOURNAL_BYTES
  )
    throw new Error('Journal storage bound exceeded');
  const replaces = current.pending.publication?.replaces;
  const before = (current.publications ?? []).filter(
    (publication) =>
      replaces === undefined || !equalBytes(publication.id, replaces),
  );
  if (
    replaces !== undefined &&
    before.length === (current.publications ?? []).length
  )
    throw new Error('Replaced document publication is not queued');
  const publications = acceptedPublication
    ? [
        ...requirePublicationPlan(
          planJournalPublication(
            publicationIndex(before),
            bytesToHex(acceptedPublication.id),
            acceptedPublication.frame.length,
            true,
          ),
        ).retained.map((index) => before[index]),
        acceptedPublication,
      ]
    : current.publications ?? [];
  return {
    revision: revision + 1,
    entries,
    publications,
  };
}

function discarded(
  current: InMemoryJournalSnapshot,
  token: Uint8Array,
): InMemoryJournalSnapshot {
  if (!current.pending || !equalBytes(current.pending.token, token))
    return current;
  return {
    revision: current.revision,
    entries: current.entries,
    publications: current.publications,
  };
}

/** Reference store for deterministic simulations; it does not survive process exit. */
export class InMemoryDocumentJournalStore implements DocumentJournalStore {
  private readonly documents = new Map<string, InMemoryJournalSnapshot>();
  async load(key: string): Promise<DocumentJournalSnapshot> {
    return clone(this.documents.get(key));
  }
  async loadAcceptedHead(
    key: string,
  ): Promise<{ revision: number; entry?: Uint8Array }> {
    const value = this.documents.get(key),
      entry = value?.entries.at(-1);
    return {
      revision: value?.revision ?? 0,
      ...(entry ? { entry: entry.slice() } : {}),
    };
  }
  async loadPublications(
    key: string,
  ): Promise<ReadonlyArray<DocumentJournalPublication>> {
    return (this.documents.get(key)?.publications ?? []).map(ownPublication);
  }
  async stage(
    key: string,
    revision: number,
    token: Uint8Array,
    entry: Uint8Array,
    publication?: DocumentJournalStagedPublication,
    checkpoint = false,
  ): Promise<void> {
    assertJournalMutationInputs(revision, checkpoint);
    const ownToken = copyUnsharedUint8Array(token, 32, 32, 'journal token'),
      ownEntry = copyUnsharedUint8Array(
        entry,
        1,
        MAX_DOCUMENT_JOURNAL_BYTES,
        'journal entry',
      );
    this.documents.set(
      key,
      staged(
        cloneInMemory(this.documents.get(key)),
        revision,
        ownToken,
        ownEntry,
        publication && ownStagedPublication(publication),
        checkpoint,
      ),
    );
  }
  async commit(
    key: string,
    revision: number,
    token: Uint8Array,
    checkpoint: boolean,
    acceptedEntry: Uint8Array,
    acceptedPublication?: DocumentJournalPublication,
  ): Promise<void> {
    assertJournalMutationInputs(revision, checkpoint);
    const owned = copyUnsharedUint8Array(token, 32, 32, 'journal token');
    const accepted = copyUnsharedUint8Array(
      acceptedEntry,
      1,
      MAX_DOCUMENT_JOURNAL_BYTES,
      'accepted journal entry',
    );
    const publication =
      acceptedPublication && ownPublication(acceptedPublication);
    this.documents.set(
      key,
      committed(
        cloneInMemory(this.documents.get(key)),
        revision,
        owned,
        checkpoint,
        accepted,
        publication,
      ),
    );
  }
  async publicationSent(key: string, id: Uint8Array): Promise<void> {
    const ownId = copyUnsharedUint8Array(id, 32, 32, 'publication id'),
      current = cloneInMemory(this.documents.get(key));
    const before = current.publications ?? [];
    const plan = requirePublicationPlan(
      planJournalPublication(
        publicationIndex(before),
        bytesToHex(ownId),
        0,
        false,
      ),
    );
    this.documents.set(key, {
      ...current,
      publications: plan.retained.map((index) => before[index]),
    });
  }
  async delete(key: string): Promise<void> {
    this.documents.delete(key);
  }
  async replacePublication(
    key: string,
    id: Uint8Array,
    publication: DocumentJournalPublication,
  ): Promise<void> {
    const ownId = copyUnsharedUint8Array(id, 32, 32, 'publication id'),
      next = ownPublication(publication),
      current = cloneInMemory(this.documents.get(key)),
      before = current.publications ?? [];
    replacedPublicationIndex(
      publicationIndex(before),
      bytesToHex(ownId),
      { id: bytesToHex(next.id), bytes: next.frame.length },
    );
    this.documents.set(key, {
      ...current,
      publications: before.map((value) =>
        equalBytes(value.id, ownId) ? next : value,
      ),
    });
  }
  async discard(key: string, token: Uint8Array): Promise<void> {
    const owned = copyUnsharedUint8Array(token, 32, 32, 'journal token');
    this.documents.set(
      key,
      discarded(cloneInMemory(this.documents.get(key)), owned),
    );
  }
}
