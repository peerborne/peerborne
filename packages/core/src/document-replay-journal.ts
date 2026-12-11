import {
  classifyDocumentJournalRecovery,
  canExposeDocumentJournalRecovery,
  canRecordDocumentPublicationBinding,
  recordDocumentPublicationBinding,
  canRetainDocumentPublicationBindings,
  retainDocumentPublicationBindings,
  selectDocumentPublicationBindings,
  isAcceptedDocumentPublicationToken,
} from './policy/document-journal.js';
import {
  DocumentBinaryReader,
  DocumentBinaryWriter,
} from './internal/document-binary.js';
import { bytesToHex } from './internal/hex.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import {
  ACCEPTED_DOMAIN,
  CHECKPOINT,
  DIVERGED,
  DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD,
  DOCUMENT_PUBLICATION_OVERHEAD,
  DOMAIN,
  DocumentJournalCapacityError,
  ENTRY,
  MAX_DOCUMENT_JOURNAL_BYTES,
  MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES,
  MAX_DOCUMENT_JOURNAL_ENTRIES,
  MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
  MAX_ENTRY,
  MAX_OPERATION_PATH_BYTES,
  PUBLICATION_DOMAIN,
  ZERO,
  type DocumentJournalAnchor,
  type DocumentJournalCarriedFrame,
  type DocumentJournalItem,
  type DocumentJournalPublication,
  type DocumentJournalRecoverySnapshot,
  type DocumentJournalRollbackAnchor,
  type DocumentJournalSnapshot,
  type DocumentJournalStagedPublication,
  type DocumentJournalStore,
  type DocumentReplayReceipt,
  type PreparedDocumentJournal,
  type PublicationBinding,
  type StoredDocumentJournalItem,
} from './document-replay-journal-types.js';
import {
  captureJournalSnapshot,
  copyAnchor,
  decodeItem,
  digest,
  documentJournalAnchorsEqual,
  encodeItem,
} from './document-replay-journal-codec.js';

export {
  DOCUMENT_JOURNAL_ACCEPTED_OVERHEAD,
  DOCUMENT_PUBLICATION_OVERHEAD,
  DocumentJournalCapacityError,
  MAX_DOCUMENT_JOURNAL_BYTES,
  MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES,
  MAX_DOCUMENT_JOURNAL_ENTRIES,
  MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
  type DocumentJournalAnchor,
  type DocumentJournalCarriedFrame,
  type DocumentJournalItem,
  type DocumentJournalPublication,
  type DocumentJournalRecoverySnapshot,
  type DocumentJournalRollbackAnchor,
  type DocumentJournalSnapshot,
  type DocumentJournalStagedPublication,
  type DocumentJournalStore,
  type DocumentReplayReceipt,
  type PreparedDocumentJournal,
} from './document-replay-journal-types.js';
export { documentJournalAnchorsEqual } from './document-replay-journal-codec.js';

/** Device-key encrypted WAL with accepted markers, periodic checkpoints and an independent rollback anchor. */
export class DocumentReplayJournal {
  private readonly storageKey: string;
  private readonly genesis: Uint8Array;
  private head?: DocumentJournalAnchor;
  private entryCount = 0;
  private retainedBytes = 0;
  private opened = false;
  private active = false;
  private failed = false;
  private divergedMarker = false;
  private acceptedPublicationBindings = new Map<string, number>();
  private pendingPublicationBindings = new Map<string, PublicationBinding>();

  constructor(
    private readonly documentId: string,
    genesis: Uint8Array,
    private readonly key: CryptoKey,
    private readonly store: DocumentJournalStore,
    private readonly anchor: DocumentJournalRollbackAnchor,
  ) {
    this.genesis = copyUnsharedUint8Array(genesis, 32, 32, 'journal genesis');
    this.storageKey = bytesToHex(this.genesis);
    if (
      key.type !== 'secret' ||
      key.algorithm.name !== 'AES-GCM' ||
      key.extractable ||
      !key.usages.includes('encrypt') ||
      !key.usages.includes('decrypt')
    )
      throw new Error('Journal requires a nonextractable AES-GCM device key');
  }

  assertBinding(documentId: string, genesis: Uint8Array): void {
    if (
      this.documentId !== documentId ||
      !equalBytes(genesis, this.genesis)
    )
      throw new Error('Document journal binding mismatch');
  }

  get needsCheckpoint(): boolean {
    return (
      this.entryCount >= MAX_DOCUMENT_JOURNAL_ENTRIES - 1 ||
      this.retainedBytes >
        MAX_DOCUMENT_JOURNAL_BYTES - 18 * 1024 * 1024 - MAX_OPERATION_PATH_BYTES
    );
  }
  get revision(): number {
    return this.head?.revision ?? 0;
  }
  /** The accepted branch ends in an authenticated divergence marker; it takes no more entries. */
  get diverged(): boolean {
    return this.divergedMarker;
  }

  async restore(): Promise<ReadonlyArray<DocumentJournalItem>> {
    if (this.failed || this.active)
      throw new Error('Document journal is unavailable');
    this.active = true;
    try {
      const loadRecovery = this.store.loadRecoverySnapshot;
      const snapshot = captureJournalSnapshot(
        loadRecovery === undefined
          ? await this.store.load(this.storageKey)
          : await Reflect.apply(loadRecovery, this.store, [this.storageKey]),
      );
      const anchored = copyAnchor(await this.anchor.load(this.storageKey));
      let bytes = 0,
        previous: Uint8Array | undefined,
        previousRevision = 0,
        authenticated = true;
      const items: StoredDocumentJournalItem[] = [],
        itemRevisions: number[] = [];
      let acceptedBindings = new Map<string, number>();
      let last:
        | { revision: number; commitment: Uint8Array; parent: Uint8Array }
        | undefined;
      let diverged = false;
      for (const owned of snapshot.entries) {
        if (diverged)
          throw new Error('Journal entry follows a divergence marker');
        bytes += owned.length;
        const accepted = new DocumentBinaryReader(owned, MAX_ENTRY + 128);
        const payload = accepted.bytes(MAX_ENTRY + 96),
          acceptance = accepted.fixed(28);
        accepted.end();
        const reader = new DocumentBinaryReader(payload, MAX_ENTRY + 128),
          revision = reader.number(8),
          marker = reader.number(1),
          parent = reader.fixed(32),
          nonce = reader.fixed(12),
          ciphertext = reader.bytes(MAX_ENTRY + 16);
        reader.end();
        if (
          !revision ||
          marker > DIVERGED ||
          (previous &&
            (!equalBytes(previous, parent) ||
              revision !== previousRevision + 1)) ||
          (!previous &&
            marker !== CHECKPOINT &&
            (revision !== 1 || !equalBytes(parent, ZERO)))
        )
          throw new Error('Journal causal chain is invalid');
        const acceptedMarker = await this.verifyAcceptedMarker(
          revision,
          payload,
          acceptance,
        );
        authenticated = authenticated && acceptedMarker;
        if (!acceptedMarker)
          throw new Error(
            'Journal entry has no authenticated acceptance marker',
          );
        const aad = this.aad(revision, marker, parent);
        const plaintext = await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: nonce as Uint8Array<ArrayBuffer>,
            additionalData: aad as Uint8Array<ArrayBuffer>,
          },
          this.key,
          ciphertext as Uint8Array<ArrayBuffer>,
        );
        if (marker === DIVERGED) {
          if (plaintext.byteLength !== 0)
            throw new Error('Invalid journal divergence marker');
          diverged = true;
          previous = await digest(owned);
          previousRevision = revision;
          last = { revision, commitment: previous, parent };
          continue;
        }
        const item = decodeItem(
          new Uint8Array(plaintext),
          marker === CHECKPOINT,
        );
        if (previous && item.checkpoint)
          throw new Error('Noninitial journal checkpoint');
        for (const binding of item.publicationBindings) {
          const token = bytesToHex(binding.token);
          if (
            !canRecordDocumentPublicationBinding(
              acceptedBindings,
              token,
              binding.revision,
              revision,
              item.checkpoint,
              MAX_DOCUMENT_JOURNAL_ENTRIES + 16,
            )
          )
            throw new Error('Invalid accepted publication binding');
          acceptedBindings = recordDocumentPublicationBinding(
            acceptedBindings,
            token,
            binding.revision,
            MAX_DOCUMENT_JOURNAL_ENTRIES + 16,
          );
        }
        items.push(item);
        itemRevisions.push(revision);
        previous = await digest(owned);
        previousRevision = revision;
        last = { revision, commitment: previous, parent };
      }
      if ((last?.revision ?? 0) !== snapshot.revision || (!last && anchored))
        throw new Error('Journal rollback or eviction detected');
      const stored = last && {
        revision: last.revision,
        commitment: last.commitment,
      };
      const recovery = classifyDocumentJournalRecovery(
        snapshot.revision,
        anchored?.revision ?? 0,
        documentJournalAnchorsEqual(anchored, stored),
        !!last && equalBytes(last.parent, anchored?.commitment ?? ZERO),
        authenticated,
      );
      if (recovery === 'reject')
        throw new Error('Journal rollback or substitution detected');
      if (recovery === 'finish-anchor') {
        if (
          !(await this.anchor.compareAndSwap(
            this.storageKey,
            copyAnchor(anchored),
            copyAnchor(stored)!,
          )) ||
          !documentJournalAnchorsEqual(
            stored,
            copyAnchor(await this.anchor.load(this.storageKey)),
          )
        )
          throw new Error('Journal anchor conflict');
      }
      if (snapshot.pending)
        await this.store.discard(
          this.storageKey,
          copyUnsharedUint8Array(
            snapshot.pending.token,
            32,
            32,
            'journal pending token',
          ),
        );
      const publications = await this.readPublications(
        acceptedBindings,
        stored?.revision ?? 0,
      );
      const finalAnchor = copyAnchor(await this.anchor.load(this.storageKey));
      if (
        !canExposeDocumentJournalRecovery(
          recovery,
          documentJournalAnchorsEqual(stored, finalAnchor),
        )
      )
        throw new Error('Journal anchor changed during recovery');
      for (const [index, frame] of publications.frames.entries()) {
        const entry = itemRevisions.indexOf(publications.revisions[index]);
        if (entry !== -1 && !items[entry].checkpoint)
          items[entry] = { ...items[entry], outboundFrame: frame };
      }
      this.acceptedPublicationBindings = acceptedBindings;
      this.pendingPublicationBindings = publications.bindings;
      this.head = stored;
      this.entryCount = snapshot.entries.length;
      this.retainedBytes = bytes;
      this.divergedMarker = diverged;
      this.opened = true;
      return items;
    } catch (error) {
      this.failed = true;
      throw error;
    } finally {
      this.active = false;
    }
  }

  async prepare(item: DocumentJournalItem): Promise<PreparedDocumentJournal> {
    const checkpoint = item.checkpoint;
    const outboundFrame =
      item.outboundFrame === undefined
        ? undefined
        : copyUnsharedUint8Array(
            item.outboundFrame,
            1,
            1024 * 1024,
            'outbound document frame',
          );
    const replaced =
      item.replacesPublication === undefined
        ? undefined
        : await digest(
            copyUnsharedUint8Array(
              item.replacesPublication,
              1,
              1024 * 1024,
              'replaced document frame',
            ),
          );
    const replacedBinding =
      replaced && this.pendingPublicationBindings.get(bytesToHex(replaced));
    if (replaced && (!outboundFrame || !replacedBinding))
      throw new Error('Replaced document publication is not queued');
    if (
      !this.opened ||
      this.failed ||
      this.active ||
      this.divergedMarker ||
      this.revision === Number.MAX_SAFE_INTEGER ||
      (this.needsCheckpoint && !checkpoint)
    )
      throw new Error('Document journal is unavailable or needs compaction');
    if (typeof checkpoint !== 'boolean')
      throw new Error('Invalid journal checkpoint flag');
    this.active = true;
    const expected = copyAnchor(this.head),
      revision = this.revision + 1,
      token = crypto.getRandomValues(new Uint8Array(32));
    const beforeBindings = this.acceptedPublicationBindings;
    let candidateBindings = beforeBindings;
    let done = false;
    try {
      const binding: PublicationBinding | undefined =
        outboundFrame === undefined
          ? undefined
          : { token: crypto.getRandomValues(new Uint8Array(32)), revision };
      const kept = [...this.pendingPublicationBindings.values()].filter(
        (value) => value !== replacedBinding,
      );
      const bindings = checkpoint
        ? [...kept, ...(binding ? [binding] : [])]
        : binding
          ? [binding]
          : [];
      if (checkpoint) {
        const pending = kept.map((value) => bytesToHex(value.token));
        if (!canRetainDocumentPublicationBindings(beforeBindings, pending, 16))
          throw new Error('Invalid pending publication bindings');
        candidateBindings = retainDocumentPublicationBindings(
          beforeBindings,
          pending,
          16,
        );
      }
      if (binding) {
        const bindingId = bytesToHex(binding.token);
        if (
          beforeBindings.has(bindingId) ||
          !canRecordDocumentPublicationBinding(
            candidateBindings,
            bindingId,
            revision,
            revision,
            false,
            MAX_DOCUMENT_JOURNAL_ENTRIES + 16,
          )
        )
          throw new Error('Invalid new publication binding');
        candidateBindings = recordDocumentPublicationBinding(
          candidateBindings,
          bindingId,
          revision,
          MAX_DOCUMENT_JOURNAL_ENTRIES + 16,
        );
      }
      const plaintext = encodeItem(item, bindings);
      const entry = await this.sealEntry(
        expected,
        revision,
        checkpoint ? CHECKPOINT : ENTRY,
        plaintext,
      );
      const publication =
        outboundFrame === undefined
          ? undefined
          : {
              bytes: outboundFrame.length + DOCUMENT_PUBLICATION_OVERHEAD,
              id: new Uint8Array() as Uint8Array,
            };
      if (publication) {
        if (typeof this.store.publicationSent !== 'function')
          throw new Error('Journal store lacks publication support');
        publication.id = await digest(outboundFrame!);
      }
      await this.store.stage(
        this.storageKey,
        expected?.revision ?? 0,
        token.slice(),
        entry.slice(),
        publication && {
          id: publication.id.slice(),
          bytes: publication.bytes,
          ...(replaced ? { replaces: replaced.slice() } : {}),
        },
        checkpoint,
      );
      return {
        commit: async () => {
          if (done)
            throw new Error('Journal preparation has already completed');
          done = true;
          try {
            const { next, bytes } = await this.acceptStaged(
              expected,
              revision,
              token,
              checkpoint,
              entry,
              publication &&
                (async () => ({
                  id: publication.id.slice(),
                  frame: await this.sealPublication(
                    revision,
                    publication.id,
                    binding!.token,
                    outboundFrame!,
                  ),
                })),
            );
            this.acceptedPublicationBindings =
              selectDocumentPublicationBindings(
                beforeBindings,
                candidateBindings,
                true,
              );
            if (replaced)
              this.pendingPublicationBindings.delete(bytesToHex(replaced));
            if (publication && binding)
              this.pendingPublicationBindings.set(
                bytesToHex(publication.id),
                binding,
              );
            this.head = next;
            this.entryCount = checkpoint ? 1 : this.entryCount + 1;
            this.retainedBytes = checkpoint
              ? bytes
              : this.retainedBytes + bytes;
          } catch (error) {
            this.acceptedPublicationBindings =
              selectDocumentPublicationBindings(
                beforeBindings,
                candidateBindings,
                false,
              );
            this.failed = true;
            throw error;
          } finally {
            this.active = false;
          }
        },
        discard: async () => {
          if (done) return;
          done = true;
          try {
            await this.store.discard(this.storageKey, token.slice());
            this.acceptedPublicationBindings =
              selectDocumentPublicationBindings(
                beforeBindings,
                candidateBindings,
                false,
              );
          } catch (error) {
            this.failed = true;
            throw error;
          } finally {
            this.active = false;
          }
        },
      };
    } catch (error) {
      this.acceptedPublicationBindings = selectDocumentPublicationBindings(
        beforeBindings,
        candidateBindings,
        false,
      );
      if (!(error instanceof DocumentJournalCapacityError)) this.failed = true;
      this.active = false;
      throw error;
    }
  }

  /**
   * Durably end the accepted branch with an authenticated divergence marker.
   * It advances the rollback anchor, so dropping it reads as a rollback, and
   * the journal takes no further entries. Only a new journal starts clear.
   */
  async markDiverged(): Promise<void> {
    if (this.divergedMarker) return;
    if (
      !this.opened ||
      this.failed ||
      this.active ||
      this.revision === Number.MAX_SAFE_INTEGER
    )
      throw new Error('Document journal is unavailable');
    this.active = true;
    try {
      const expected = copyAnchor(this.head),
        revision = this.revision + 1,
        token = crypto.getRandomValues(new Uint8Array(32));
      const entry = await this.sealEntry(
        expected,
        revision,
        DIVERGED,
        new Uint8Array(),
      );
      await this.store.stage(
        this.storageKey,
        expected?.revision ?? 0,
        token.slice(),
        entry.slice(),
        undefined,
        false,
      );
      const { next, bytes } = await this.acceptStaged(
        expected,
        revision,
        token,
        false,
        entry,
      );
      this.head = next;
      this.entryCount++;
      this.retainedBytes += bytes;
      this.divergedMarker = true;
    } catch (error) {
      this.failed = true;
      throw error;
    } finally {
      this.active = false;
    }
  }

  private async sealEntry(
    expected: DocumentJournalAnchor | undefined,
    revision: number,
    marker: number,
    plaintext: Uint8Array,
  ): Promise<Uint8Array> {
    if (
      !documentJournalAnchorsEqual(
        expected,
        copyAnchor(await this.anchor.load(this.storageKey)),
      )
    )
      throw new Error('Document journal anchor changed');
    const parent = expected?.commitment ?? ZERO,
      nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: this.aad(
            revision,
            marker,
            parent,
          ) as Uint8Array<ArrayBuffer>,
        },
        this.key,
        plaintext as Uint8Array<ArrayBuffer>,
      ),
    );
    return new DocumentBinaryWriter(MAX_ENTRY + 128)
      .integer(revision, 8)
      .integer(marker, 1)
      .fixed(parent)
      .fixed(nonce)
      .bytes(ciphertext, MAX_ENTRY + 16)
      .finish();
  }

  /** Accept a staged entry, confirm the stored head, then advance the independent anchor. */
  private async acceptStaged(
    expected: DocumentJournalAnchor | undefined,
    revision: number,
    token: Uint8Array,
    checkpoint: boolean,
    entry: Uint8Array,
    publication?: () => Promise<DocumentJournalPublication>,
  ): Promise<{ next: DocumentJournalAnchor; bytes: number }> {
    const accepted = await this.createAcceptedEntry(revision, entry);
    const commitment = await digest(accepted);
    await this.store.commit(
      this.storageKey,
      expected?.revision ?? 0,
      token.slice(),
      checkpoint,
      accepted.slice(),
      publication && (await publication()),
    );
    const actual = this.store.loadAcceptedHead
      ? await this.store.loadAcceptedHead(this.storageKey)
      : await this.store.load(this.storageKey).then((value) => ({
          revision: value.revision,
          entry: value.entries.at(-1),
        }));
    if (
      actual.revision !== revision ||
      !actual.entry ||
      !equalBytes(
        await digest(
          copyUnsharedUint8Array(
            actual.entry,
            1,
            MAX_ENTRY + 128,
            'accepted journal entry',
          ),
        ),
        commitment,
      )
    )
      throw new Error('Journal accepted marker was not persisted');
    const next = { revision, commitment };
    if (
      !(await this.anchor.compareAndSwap(
        this.storageKey,
        copyAnchor(expected),
        copyAnchor(next)!,
      ))
    )
      throw new Error('Document journal anchor conflict');
    if (
      !documentJournalAnchorsEqual(
        next,
        copyAnchor(await this.anchor.load(this.storageKey)),
      )
    )
      throw new Error('Document journal anchor was not persisted');
    return { next, bytes: accepted.length };
  }

  async pendingPublications(): Promise<ReadonlyArray<Uint8Array>> {
    if (!this.opened || this.failed || this.active)
      throw new Error('Document journal is unavailable');
    try {
      const result = await this.readPublications(
        this.acceptedPublicationBindings,
        this.revision,
      );
      if (
        this.failed ||
        this.active ||
        !documentJournalAnchorsEqual(
          this.head,
          copyAnchor(await this.anchor.load(this.storageKey)),
        )
      )
        throw new Error('Publication anchor is not current');
      this.pendingPublicationBindings = result.bindings;
      return result.frames;
    } catch (error) {
      this.failed = true;
      throw error;
    }
  }

  private async readPublications(
    accepted: Map<string, number>,
    maximumRevision: number,
  ): Promise<{
    frames: Uint8Array[];
    revisions: number[];
    bindings: Map<string, PublicationBinding>;
  }> {
    const publications = this.store.loadPublications
      ? await this.store.loadPublications(this.storageKey)
      : (await this.store.load(this.storageKey)).publications;
    if (publications === undefined)
      return {
        frames: [],
        revisions: [],
        bindings: new Map<string, PublicationBinding>(),
      };
    if (!Array.isArray(publications) || publications.length > 16)
      throw new Error('Invalid document publication queue');
    let bytes = 0;
    const owned = publications.map((value) => {
      const frame = copyUnsharedUint8Array(
        value.frame,
        1,
        Math.min(
          MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
          16 * 1024 * 1024 - bytes,
        ),
        'stored document publication',
      );
      bytes += frame.length;
      return {
        id: copyUnsharedUint8Array(value.id, 32, 32, 'publication id'),
        frame,
      };
    });
    const result: Uint8Array[] = [],
      revisions: number[] = [],
      bindings = new Map<string, PublicationBinding>();
    const seenTokens = new Set<string>();
    for (const publication of owned) {
      const reader = new DocumentBinaryReader(
        publication.frame,
        MAX_DOCUMENT_STORED_PUBLICATION_BYTES,
      );
      const revision = reader.number(8),
        token = reader.fixed(32),
        nonce = reader.fixed(12),
        ciphertext = reader.bytes(1024 * 1024 + 16);
      reader.end();
      const id = bytesToHex(publication.id),
        tokenId = bytesToHex(token);
      if (
        !isAcceptedDocumentPublicationToken(
          accepted,
          tokenId,
          revision,
          maximumRevision,
        ) ||
        bindings.has(id) ||
        seenTokens.has(tokenId)
      )
        throw new Error(
          'Publication is not bound to the accepted journal branch',
        );
      const plaintext = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: nonce as Uint8Array<ArrayBuffer>,
          additionalData: this.publicationAAD(
            revision,
            publication.id,
            token,
          ) as Uint8Array<ArrayBuffer>,
        },
        this.key,
        ciphertext as Uint8Array<ArrayBuffer>,
      );
      const frame = copyUnsharedUint8Array(
        new Uint8Array(plaintext),
        1,
        1024 * 1024,
        'accepted publication',
      );
      if (!equalBytes(await digest(frame), publication.id))
        throw new Error('Publication commitment mismatch');
      result.push(frame);
      revisions.push(revision);
      bindings.set(id, { token, revision });
      seenTokens.add(tokenId);
    }
    return { frames: result, revisions, bindings };
  }

  private publicationAAD(
    revision: number,
    id: Uint8Array,
    token: Uint8Array,
  ): Uint8Array {
    return new DocumentBinaryWriter()
      .fixed(PUBLICATION_DOMAIN)
      .text(this.documentId)
      .fixed(this.genesis)
      .integer(revision, 8)
      .fixed(id)
      .fixed(token)
      .finish();
  }

  private async sealPublication(
    revision: number,
    id: Uint8Array,
    token: Uint8Array,
    frame: Uint8Array,
  ): Promise<Uint8Array> {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: this.publicationAAD(
            revision,
            id,
            token,
          ) as Uint8Array<ArrayBuffer>,
        },
        this.key,
        frame as Uint8Array<ArrayBuffer>,
      ),
    );
    return new DocumentBinaryWriter(MAX_DOCUMENT_STORED_PUBLICATION_BYTES)
      .integer(revision, 8)
      .fixed(token)
      .fixed(nonce)
      .bytes(ciphertext, 1024 * 1024 + 16)
      .finish();
  }

  /**
   * Delete a restored diverged journal from its store, so a rebuild can reuse
   * the store. The rollback anchor still holds the diverged head, so the
   * rebuilt journal needs a new anchor namespace. Frames re-signed before the
   * divergence drain only while the diverged document stays open; deletion is
   * refused while any publication is unsent unless `discardUnsent` is set.
   */
  async deleteDiverged({ discardUnsent = false } = {}): Promise<void> {
    if (!this.opened || this.failed || this.active || !this.divergedMarker)
      throw new Error('Only a restored diverged journal can be deleted');
    if (typeof this.store.delete !== 'function')
      throw new Error('Journal store cannot delete a journal');
    this.active = true;
    try {
      const unsent = this.store.loadPublications
        ? await this.store.loadPublications(this.storageKey)
        : ((await this.store.load(this.storageKey)).publications ?? []);
      if (unsent.length > 0 && discardUnsent !== true)
        throw new Error('Diverged journal still holds unsent publications');
      this.failed = true;
      await this.store.delete(this.storageKey);
    } finally {
      this.active = false;
    }
  }

  async publicationSent(frame: Uint8Array): Promise<void> {
    if (!this.store.publicationSent)
      throw new Error('Journal store lacks publication support');
    const id = await digest(frame);
    await this.store.publicationSent(this.storageKey, id);
    this.pendingPublicationBindings.delete(bytesToHex(id));
  }

  /**
   * Replace an unsent publication with `next`, which keeps its binding to the
   * accepted entry and its place in the queue.
   */
  async replacePublication(frame: Uint8Array, next: Uint8Array): Promise<void> {
    if (!this.opened || this.failed || this.active)
      throw new Error('Document journal is unavailable');
    if (!this.store.replacePublication)
      throw new Error('Journal store cannot replace a publication');
    const owned = copyUnsharedUint8Array(
      next,
      1,
      1024 * 1024,
      'outbound document frame',
    );
    const id = await digest(frame),
      binding = this.pendingPublicationBindings.get(bytesToHex(id));
    if (!binding) throw new Error('Publication is not queued');
    const nextId = await digest(owned);
    const sealed = await this.sealPublication(
      binding.revision,
      nextId,
      binding.token,
      owned,
    );
    await this.store.replacePublication(this.storageKey, id, {
      id: nextId,
      frame: sealed,
    });
    this.pendingPublicationBindings.delete(bytesToHex(id));
    this.pendingPublicationBindings.set(bytesToHex(nextId), binding);
  }

  private acceptanceAAD(revision: number, commitment: Uint8Array): Uint8Array {
    return new DocumentBinaryWriter()
      .fixed(ACCEPTED_DOMAIN)
      .text(this.documentId)
      .fixed(this.genesis)
      .integer(revision, 8)
      .fixed(commitment)
      .finish();
  }

  private async createAcceptedEntry(
    revision: number,
    entry: Uint8Array,
  ): Promise<Uint8Array> {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const aad = this.acceptanceAAD(revision, await digest(entry));
    const tag = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: aad as Uint8Array<ArrayBuffer>,
        },
        this.key,
        new Uint8Array(),
      ),
    );
    if (tag.length !== 16) throw new Error('Invalid journal acceptance tag');
    return new DocumentBinaryWriter(MAX_ENTRY + 128)
      .bytes(entry, MAX_ENTRY + 96)
      .fixed(nonce)
      .fixed(tag)
      .finish();
  }

  private async verifyAcceptedMarker(
    revision: number,
    entry: Uint8Array,
    marker: Uint8Array,
  ): Promise<boolean> {
    const aad = this.acceptanceAAD(revision, await digest(entry));
    try {
      const plaintext = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: marker.slice(0, 12) as Uint8Array<ArrayBuffer>,
          additionalData: aad as Uint8Array<ArrayBuffer>,
        },
        this.key,
        marker.slice(12) as Uint8Array<ArrayBuffer>,
      );
      return plaintext.byteLength === 0;
    } catch {
      return false;
    }
  }

  private aad(
    revision: number,
    marker: number,
    parent: Uint8Array,
  ): Uint8Array {
    return new DocumentBinaryWriter()
      .fixed(DOMAIN)
      .text(this.documentId)
      .fixed(this.genesis)
      .integer(revision, 8)
      .integer(marker, 1)
      .fixed(parent)
      .finish();
  }
}

/** Test/reference anchor. Persistence and independent storage are application responsibilities. */
export class InMemoryDocumentJournalRollbackAnchor implements DocumentJournalRollbackAnchor {
  private readonly values = new Map<string, DocumentJournalAnchor>();
  async load(key: string): Promise<DocumentJournalAnchor | undefined> {
    return copyAnchor(this.values.get(key));
  }
  async compareAndSwap(
    key: string,
    expected: DocumentJournalAnchor | undefined,
    next: DocumentJournalAnchor,
  ): Promise<boolean> {
    if (!documentJournalAnchorsEqual(this.values.get(key), expected))
      return false;
    this.values.set(key, copyAnchor(next)!);
    return true;
  }
}
