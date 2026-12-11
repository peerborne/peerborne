import type {
  DocumentJournalPublication,
  DocumentJournalRecoverySnapshot,
  DocumentJournalSnapshot,
  DocumentJournalStagedPublication,
  DocumentJournalStore,
} from './document-replay-journal.js';
import {
  DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD,
  DocumentJournalCapacityError,
  MAX_DOCUMENT_JOURNAL_BYTES,
  MAX_DOCUMENT_JOURNAL_ENTRIES,
  MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
} from './document-replay-journal.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';
import { isDocumentJournalIndexValid } from './policy/journal-index.js';
import { planDocumentJournalRead } from './policy/document-journal.js';
import {
  classifyJournalStage,
  isJournalCommitCurrent,
  planJournalPublication,
  type JournalPublicationIndex,
} from './policy/journal-store.js';
import {
  assertJournalMutationInputs,
  copyIndexedJournalBytes,
  ownPublication,
  ownStagedPublication,
  publicationBase,
  readIndexedPublication,
  replacedPublicationIndex,
  requirePublicationPlan,
} from './document-journal-store-shared.js';

interface JournalHead {
  revision: number;
  revisions: number[];
  bytes: number;
  publications: readonly JournalPublicationIndex[];
  pending?: {
    token: Uint8Array;
    bytes: number;
    checkpoint: boolean;
    publicationBytes: number;
  };
}

function readHead(value: JournalHead | undefined): JournalHead {
  if (!value) return { revision: 0, revisions: [], bytes: 0, publications: [] };
  if (
    !Number.isSafeInteger(value.revision) ||
    value.revision < 0 ||
    !Number.isSafeInteger(value.bytes) ||
    value.bytes < 0 ||
    value.bytes > MAX_DOCUMENT_JOURNAL_BYTES ||
    !Array.isArray(value.revisions) ||
    value.revisions.length > MAX_DOCUMENT_JOURNAL_ENTRIES ||
    !Array.isArray(value.publications) ||
    value.publications.length > 16
  )
    throw new Error('Invalid journal head');
  let publicationBytes = 0;
  for (const revision of value.revisions) {
    if (!Number.isSafeInteger(revision))
      throw new Error('Invalid journal revision index');
  }
  if (
    !isDocumentJournalIndexValid(value.revision, value.revisions, value.bytes)
  )
    throw new Error('Journal head has an invalid retained revision index');
  const seen = new Set<string>();
  for (const publication of value.publications) {
    if (
      !/^[0-9a-f]{64}$/.test(publication.id) ||
      seen.has(publication.id) ||
      !Number.isSafeInteger(publication.bytes) ||
      publication.bytes < 1 ||
      publication.bytes > MAX_DOCUMENT_STORED_PUBLICATION_BYTES
    )
      throw new Error('Invalid publication index');
    seen.add(publication.id);
    publicationBytes += publication.bytes;
  }
  if (publicationBytes > 16 * 1024 * 1024)
    throw new Error('Publication byte bound exceeded');
  if (value.pending) {
    copyUnsharedUint8Array(
      value.pending.token,
      32,
      32,
      'pending journal token',
    );
    if (
      !Number.isSafeInteger(value.pending.bytes) ||
      value.pending.bytes < 1 ||
      value.pending.bytes > MAX_DOCUMENT_JOURNAL_BYTES ||
      typeof value.pending.checkpoint !== 'boolean' ||
      !Number.isSafeInteger(value.pending.publicationBytes) ||
      value.pending.publicationBytes < 0 ||
      value.pending.publicationBytes > MAX_DOCUMENT_STORED_PUBLICATION_BYTES
    )
      throw new Error('Invalid pending journal index');
  }
  return value;
}

/** Ciphertext-only WAL. Routine writes never read or rewrite the checkpoint. */
export class IndexedDBDocumentJournalStore implements DocumentJournalStore {
  private readonly database: Promise<IDBDatabase>;
  constructor(name: string, factory: IDBFactory = indexedDB) {
    if (!name || name.length > 256)
      throw new TypeError('Invalid journal database name');
    this.database = new Promise((resolve, reject) => {
      let failed = false;
      const request = factory.open(name, 1);
      request.onupgradeneeded = () => {
        for (const store of ['heads', 'entries', 'pending', 'publications'])
          request.result.createObjectStore(store);
      };
      request.onsuccess = () => {
        if (failed) {
          request.result.close();
          return;
        }
        request.result.onversionchange = () => request.result.close();
        resolve(request.result);
      };
      request.onerror = () => {
        failed = true;
        reject(new Error('Journal database could not be opened'));
      };
      request.onblocked = () => {
        failed = true;
        reject(new Error('Journal database upgrade is blocked'));
      };
    });
  }

  load(key: string): Promise<DocumentJournalSnapshot> {
    return this.readSnapshot(key, false);
  }

  loadRecoverySnapshot(key: string): Promise<DocumentJournalRecoverySnapshot> {
    return this.readSnapshot(key, true);
  }

  private readSnapshot(
    key: string,
    recovery: false,
  ): Promise<DocumentJournalSnapshot>;
  private readSnapshot(
    key: string,
    recovery: true,
  ): Promise<DocumentJournalRecoverySnapshot>;
  private async readSnapshot(
    key: string,
    recovery: boolean,
  ): Promise<DocumentJournalRecoverySnapshot> {
    const database = await this.database;
    return new Promise<DocumentJournalRecoverySnapshot>((resolve, reject) => {
      const transaction = database.transaction(
        recovery
          ? ['heads', 'entries']
          : ['heads', 'entries', 'pending', 'publications'],
        'readonly',
      );
      const request = transaction.objectStore('heads').get(key);
      let head: JournalHead,
        copiedBytes = 0,
        entries: Uint8Array[] = [],
        publications: DocumentJournalPublication[] = [],
        pending: DocumentJournalRecoverySnapshot['pending'];
      let failure: unknown;
      const guard = (action: () => void) => {
        try {
          action();
        } catch (error) {
          failure = error;
          transaction.abort();
        }
      };
      request.onsuccess = () =>
        guard(() => {
          head = readHead(request.result);
          const plan = planDocumentJournalRead(
            head.revisions.length,
            head.publications.length,
            !!head.pending,
            recovery,
          );
          for (let index = 0; index < plan.entries; index++) {
            const revision = head.revisions[index];
            const item = transaction
              .objectStore('entries')
              .get([key, revision]);
            item.onsuccess = () =>
              guard(() => {
                const owned = copyIndexedJournalBytes(
                  item.result,
                  head.bytes,
                  copiedBytes,
                  'stored journal entry',
                );
                entries[index] = owned.bytes;
                copiedBytes = owned.copied;
              });
          }
          for (let index = 0; index < plan.publications; index++) {
            const publication = head.publications[index];
            const item = transaction
              .objectStore('publications')
              .get([key, publication.id]);
            item.onsuccess = () =>
              guard(() => {
                publications[index] = readIndexedPublication(
                  item.result,
                  publication,
                );
              });
          }
          if (plan.pendingToken) {
            pending = {
              token: copyUnsharedUint8Array(
                head.pending!.token,
                32,
                32,
                'journal token',
              ),
            };
          }
          if (plan.pending) {
            const item = transaction.objectStore('pending').get(key);
            item.onsuccess = () =>
              guard(() => {
                if (
                  !item.result ||
                  !equalBytes(item.result.token, head.pending!.token)
                )
                  throw new Error('Pending journal index mismatch');
                const loaded: DocumentJournalSnapshot['pending'] = {
                  token: copyUnsharedUint8Array(
                    item.result.token,
                    32,
                    32,
                    'journal token',
                  ),
                  entry: copyIndexedJournalBytes(
                    item.result.entry,
                    head.pending!.bytes,
                    0,
                    'pending entry',
                    true,
                  ).bytes,
                  ...(item.result.publication
                    ? {
                        publication: ownStagedPublication(
                          item.result.publication,
                        ),
                      }
                    : {}),
                };
                pending = loaded;
              });
          }
        });
      transaction.oncomplete = () => {
        if (copiedBytes !== head.bytes) {
          reject(new Error('Journal byte index mismatch'));
          return;
        }
        resolve({
          revision: head.revision,
          entries,
          ...(!recovery ? { publications } : {}),
          ...(pending ? { pending } : {}),
        });
      };
      transaction.onabort = transaction.onerror = () =>
        reject(failure ?? new Error('Journal read failed'));
    });
  }

  async loadAcceptedHead(
    key: string,
  ): Promise<{ revision: number; entry?: Uint8Array }> {
    const database = await this.database;
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(
          ['heads', 'entries'],
          'readonly',
        ),
        request = transaction.objectStore('heads').get(key);
      let revision = 0,
        entry: Uint8Array | undefined,
        failure: unknown;
      request.onsuccess = () => {
        try {
          const head = readHead(request.result);
          revision = head.revision;
          if (revision) {
            const item = transaction
              .objectStore('entries')
              .get([key, revision]);
            item.onsuccess = () => {
              try {
                entry = copyIndexedJournalBytes(
                  item.result,
                  head.bytes,
                  0,
                  'accepted journal entry',
                ).bytes;
              } catch (error) {
                failure = error;
                transaction.abort();
              }
            };
          }
        } catch (error) {
          failure = error;
          transaction.abort();
        }
      };
      transaction.oncomplete = () =>
        resolve({ revision, ...(entry ? { entry } : {}) });
      transaction.onabort = transaction.onerror = () =>
        reject(failure ?? new Error('Journal head read failed'));
    });
  }

  async loadPublications(
    key: string,
  ): Promise<ReadonlyArray<DocumentJournalPublication>> {
    const database = await this.database;
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(
          ['heads', 'publications'],
          'readonly',
        ),
        request = transaction.objectStore('heads').get(key);
      const publications: DocumentJournalPublication[] = [];
      let failure: unknown;
      request.onsuccess = () => {
        try {
          const head = readHead(request.result);
          const plan = planDocumentJournalRead(
            0,
            head.publications.length,
            false,
            false,
          );
          for (let index = 0; index < plan.publications; index++) {
            const publication = head.publications[index];
            const item = transaction
              .objectStore('publications')
              .get([key, publication.id]);
            item.onsuccess = () => {
              try {
                publications[index] = readIndexedPublication(
                  item.result,
                  publication,
                );
              } catch (error) {
                failure = error;
                transaction.abort();
              }
            };
          }
        } catch (error) {
          failure = error;
          transaction.abort();
        }
      };
      transaction.oncomplete = () => resolve(publications);
      transaction.onabort = transaction.onerror = () =>
        reject(failure ?? new Error('Publication read failed'));
    });
  }

  stage(
    key: string,
    revision: number,
    token: Uint8Array,
    entry: Uint8Array,
    publication?: DocumentJournalStagedPublication,
    checkpoint = false,
  ): Promise<void> {
    assertJournalMutationInputs(revision, checkpoint);
    const ownedToken = copyUnsharedUint8Array(token, 32, 32, 'journal token'),
      ownedEntry = copyUnsharedUint8Array(
        entry,
        1,
        MAX_DOCUMENT_JOURNAL_BYTES,
        'journal entry',
      ),
      ownedPublication = publication && ownStagedPublication(publication);
    return this.update(key, ['pending'], (head, transaction) => {
      const decision = classifyJournalStage(
        head.revision,
        revision,
        !!head.pending,
        checkpoint,
        head.revisions.length,
        head.bytes,
        ownedEntry.length,
      );
      if (decision === 'conflict') throw new Error('Journal stage conflict');
      if (decision === 'capacity') throw new DocumentJournalCapacityError();
      if (ownedPublication)
        requirePublicationPlan(
          planJournalPublication(
            publicationBase(head.publications, ownedPublication),
            bytesToHex(ownedPublication.id),
            ownedPublication.bytes,
            true,
          ),
        );
      transaction.objectStore('pending').put(
        {
          token: ownedToken,
          entry: ownedEntry,
          ...(ownedPublication ? { publication: ownedPublication } : {}),
        },
        key,
      );
      transaction.objectStore('heads').put(
        {
          ...head,
          pending: {
            token: ownedToken,
            bytes: ownedEntry.length,
            checkpoint,
            publicationBytes: ownedPublication?.bytes ?? 0,
          },
        },
        key,
      );
    });
  }

  commit(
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
    return this.update(
      key,
      ['pending', 'entries', 'publications'],
      (head, transaction, abort) => {
        if (
          !head.pending ||
          !isJournalCommitCurrent(
            head.revision,
            revision,
            true,
            equalBytes(head.pending.token, owned),
            head.pending.checkpoint === checkpoint,
          ) ||
          accepted.length !==
            head.pending.bytes + DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD
        )
          throw new Error('Journal commit conflict');
        const request = transaction.objectStore('pending').get(key);
        request.onsuccess = () => {
          try {
            const pending = request.result;
            if (
              !pending ||
              !equalBytes(pending.token, owned) ||
              pending.entry.length !== head.pending!.bytes
            )
              throw new Error('Pending journal changed');
            const reservation =
              pending.publication && ownStagedPublication(pending.publication);
            if (
              !!reservation !== !!publication ||
              (publication?.frame.length ?? 0) !==
                head.pending!.publicationBytes ||
              (reservation &&
                (!publication ||
                  reservation.bytes !== publication.frame.length ||
                  !equalBytes(reservation.id, publication.id)))
            )
              throw new Error('Pending publication changed');
            const publications = publication
              ? requirePublicationPlan(
                  planJournalPublication(
                    publicationBase(head.publications, reservation!),
                    bytesToHex(publication.id),
                    publication.frame.length,
                    true,
                  ),
                ).publications
              : head.publications;
            const next = revision + 1;
            transaction.objectStore('entries').put(accepted, [key, next]);
            if (checkpoint)
              for (const old of head.revisions)
                transaction.objectStore('entries').delete([key, old]);
            if (reservation?.replaces)
              transaction
                .objectStore('publications')
                .delete([key, bytesToHex(reservation.replaces)]);
            if (publication)
              transaction
                .objectStore('publications')
                .put(publication, [key, bytesToHex(publication.id)]);
            transaction.objectStore('pending').delete(key);
            transaction.objectStore('heads').put(
              {
                revision: next,
                revisions: checkpoint ? [next] : [...head.revisions, next],
                bytes: checkpoint
                  ? accepted.length
                  : head.bytes + accepted.length,
                publications,
              },
              key,
            );
          } catch (error) {
            abort(error);
          }
        };
      },
    );
  }

  discard(key: string, token: Uint8Array): Promise<void> {
    const owned = copyUnsharedUint8Array(token, 32, 32, 'journal token');
    return this.update(key, ['pending'], (head, transaction) => {
      if (!head.pending || !equalBytes(head.pending.token, owned))
        return;
      transaction.objectStore('pending').delete(key);
      const { pending: _pending, ...remaining } = head;
      transaction.objectStore('heads').put(remaining, key);
    });
  }

  publicationSent(key: string, id: Uint8Array): Promise<void> {
    const owned = bytesToHex(
      copyUnsharedUint8Array(id, 32, 32, 'publication id'),
    );
    return this.update(key, ['publications'], (head, transaction) => {
      const plan = requirePublicationPlan(
        planJournalPublication(head.publications, owned, 0, false),
      );
      transaction.objectStore('publications').delete([key, owned]);
      transaction.objectStore('heads').put(
        {
          ...head,
          publications: plan.publications,
        },
        key,
      );
    });
  }

  replacePublication(
    key: string,
    id: Uint8Array,
    publication: DocumentJournalPublication,
  ): Promise<void> {
    const owned = bytesToHex(
        copyUnsharedUint8Array(id, 32, 32, 'publication id'),
      ),
      next = ownPublication(publication),
      nextId = bytesToHex(next.id);
    return this.update(key, ['publications'], (head, transaction) => {
      const publications = replacedPublicationIndex(head.publications, owned, {
        id: nextId,
        bytes: next.frame.length,
      });
      transaction.objectStore('publications').delete([key, owned]);
      transaction.objectStore('publications').put(next, [key, nextId]);
      transaction.objectStore('heads').put({ ...head, publications }, key);
    });
  }

  delete(key: string): Promise<void> {
    return this.update(
      key,
      ['entries', 'pending', 'publications'],
      (head, transaction) => {
        for (const revision of head.revisions)
          transaction.objectStore('entries').delete([key, revision]);
        for (const publication of head.publications)
          transaction.objectStore('publications').delete([key, publication.id]);
        transaction.objectStore('pending').delete(key);
        transaction.objectStore('heads').delete(key);
      },
    );
  }

  async close(): Promise<void> {
    (await this.database).close();
  }

  private async update(
    key: string,
    stores: string[],
    mutate: (
      head: JournalHead,
      transaction: IDBTransaction,
      abort: (error: unknown) => void,
    ) => void,
  ): Promise<void> {
    const database = await this.database;
    await new Promise<void>((resolve, reject) => {
      const transaction = database.transaction(
          ['heads', ...stores],
          'readwrite',
          { durability: 'strict' },
        ),
        request = transaction.objectStore('heads').get(key);
      let failure: unknown;
      const abort = (error: unknown) => {
        failure = error;
        transaction.abort();
      };
      request.onsuccess = () => {
        try {
          mutate(readHead(request.result), transaction, abort);
        } catch (error) {
          abort(error);
        }
      };
      transaction.oncomplete = () => resolve();
      transaction.onabort = transaction.onerror = () =>
        reject(failure ?? new Error('Journal transaction failed'));
    });
  }
}
