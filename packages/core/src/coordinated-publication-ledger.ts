import {
  DocumentJournalCapacityError,
  MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES,
  type DocumentJournalCarriedFrame,
  type DocumentReplayJournal,
  type DocumentReplayReceipt,
} from './document-replay-journal.js';
import type {
  GroupSecurityCoordinator,
  GroupSecurityDocumentContext,
} from './group-security-coordinator.js';
import { DocumentAuthorityLog } from './document-authority-log.js';
import type { DocumentWritePaths } from './document-field-authorization.js';
import { contentRolePermits } from './policy/document-content.js';
import { bytesToHex } from './internal/hex.js';
import { equalBytes } from './internal/bytes.js';
import {
  documentContextsMatch,
  documentFrameNonce,
  splitDocumentPublication,
} from './document-security-wire.js';
import { MAX_MEMBER_PEERS, MEMBER_PEER_TTL_MS } from './delivery-evidence.js';
import {
  AuthorityLease,
  CoordinatedAuthorityUpdateResult,
  DocumentAuthority,
  DocumentPublicationBacklogError,
  MAX_CARRIED_CHANGE_BYTES,
  MAX_CARRIED_PATH_BYTES,
  MAX_OWN_BYTES,
  MAX_OWN_FRAMES,
  MAX_PUBLICATION_BYTES,
  MAX_PUBLICATIONS,
  OutboxTail,
  OwnContextFrames,
  OwnFrame,
  QueuedFrames,
  ResendDeniedError,
  SHARED_PATH_FRAMES,
  STORED_PUBLICATION_OVERHEAD,
  encodedPathBytes,
  joinFrames,
  outboxHolds,
  ownFrameBytes,
  ownFrameId,
  ownFramesAfter,
  queueOf,
  samePaths,
} from './coordinated-document-types.js';
import type { CoordinatedSealedCrypto } from './coordinated-sealed-crypto.js';

export interface CoordinatedPublicationLedgerOptions {
  readonly documentId: string;
  readonly coordinator: GroupSecurityCoordinator;
  readonly authority: DocumentAuthority;
  readonly journal?: DocumentReplayJournal;
  readonly persistPublications?: boolean;
  readonly onPublicationsDropped?: (frames: number) => void;
  readonly getAuthority: (
    context: GroupSecurityDocumentContext,
  ) => AuthorityLease;
  readonly crypto: Pick<
    CoordinatedSealedCrypto<unknown, unknown, unknown>,
    'frameKey' | 'decryptsUnder'
  >;
}

export class CoordinatedPublicationLedger {
  own?: OwnContextFrames;
  ownOrder = 0;
  resendQueue: OwnFrame[] = [];
  publications: Uint8Array[] = [];
  outboxTail: OutboxTail | null | undefined;

  readonly unsent = new Map<
    string,
    { readonly paths: DocumentWritePaths; readonly changes: number }
  >();
  readonly unsentPaths = new Map<DocumentWritePaths, number>();
  unsentPathBytes = 0;
  unsentChangeBytes = 0;

  readonly dispatched = new Set<string>();
  readonly delivered = new Set<string>();
  private confirmed?: {
    context: GroupSecurityDocumentContext;
    sequence: number;
  };
  private controllerHolds?: {
    context: GroupSecurityDocumentContext;
    sequence: number;
  };
  private readonly memberPeers = new Map<
    string,
    {
      readonly member: string;
      readonly context: GroupSecurityDocumentContext;
      readonly authorityHead: Uint8Array;
      readonly seenAt: number;
    }
  >();

  constructor(private readonly options: CoordinatedPublicationLedgerOptions) {}

  /** Record an own frame, returning the frames of a context it replaces. */
  recordOwn(frame: OwnFrame): OwnContextFrames | undefined {
    let replaced: OwnContextFrames | undefined;
    if (!this.own || !documentContextsMatch(this.own.context, frame.context)) {
      replaced = this.own;
      this.own = {
        context: frame.context,
        frames: [],
        bytes: 0,
        remoteMark: -1,
      };
    }
    const own = this.own;
    own.frames.push(frame);
    own.bytes += ownFrameBytes(frame);
    while (own.frames.length > MAX_OWN_FRAMES || own.bytes > MAX_OWN_BYTES) {
      const lacks = this.controllerLacks(own);
      const index = own.frames.findIndex(
        (value, at) =>
          at < lacks && !this.unsent.has(ownFrameId(value) ?? ''),
      );
      if (index === -1) break;
      const [oldest] = own.frames.splice(index, 1);
      own.bytes -= ownFrameBytes(oldest);
    }
    return replaced;
  }

  /** Whether this member controls `context`, so its own frames there are the controller's. */
  controlsContext(context: GroupSecurityDocumentContext): boolean {
    const local = this.options.coordinator.localMemberId;
    if (
      documentContextsMatch(context, this.options.coordinator.documentContext)
    ) {
      try {
        const member = this.options
          .getAuthority(context)
          .members.get(bytesToHex(local));
        return member !== undefined && contentRolePermits(member.role, true);
      } catch {
        // The retired history below still names the controller.
      }
    }
    const authority = this.options.authority;
    const controller =
      authority instanceof DocumentAuthorityLog
        ? authority.controllerAtHead(context.controlHead)
        : undefined;
    return controller !== undefined && equalBytes(controller, local);
  }

  controllerLacks(own: OwnContextFrames): number {
    if (!this.options.persistPublications || this.controlsContext(own.context))
      return own.frames.length;
    const held =
      this.controllerHolds &&
      documentContextsMatch(this.controllerHolds.context, own.context)
        ? this.controllerHolds.sequence
        : 0;
    return ownFramesAfter(own.frames, held);
  }

  assertControllerBacklog(
    context: GroupSecurityDocumentContext,
    paths: DocumentWritePaths,
    changes: number,
  ): void {
    const own = this.own,
      counted = new Set<DocumentWritePaths>();
    let frames = this.unsent.size + this.resendQueue.length + 1,
      bytes = this.unsentChangeBytes + changes,
      pathBytes = this.unsentPathBytes + this.addedPathBytes(paths, counted);
    if (own && documentContextsMatch(own.context, context))
      for (
        let index = this.controllerLacks(own);
        index < own.frames.length;
        index++
      ) {
        const frame = own.frames[index];
        if (this.unsent.has(ownFrameId(frame) ?? '')) continue;
        frames++;
        bytes += frame.changes.length;
        pathBytes += this.addedPathBytes(frame.paths, counted);
      }
    if (
      frames > MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES ||
      bytes > MAX_CARRIED_CHANGE_BYTES ||
      pathBytes > MAX_CARRIED_PATH_BYTES
    )
      throw new DocumentPublicationBacklogError('controller');
  }

  addedPathBytes(
    paths: DocumentWritePaths,
    counted: Set<DocumentWritePaths>,
  ): number {
    if (this.unsentPaths.has(paths) || counted.has(paths)) return 0;
    counted.add(paths);
    return encodedPathBytes(paths);
  }

  sharedPaths(paths: DocumentWritePaths): DocumentWritePaths {
    const frames = this.own?.frames ?? [];
    for (
      let index = frames.length - 1;
      index >= Math.max(0, frames.length - SHARED_PATH_FRAMES);
      index--
    )
      if (samePaths(frames[index].paths, paths)) return frames[index].paths;
    return paths;
  }

  markUnsent(
    nonce: Uint8Array,
    paths: DocumentWritePaths,
    changes: number,
  ): void {
    const id = bytesToHex(nonce);
    if (this.unsent.has(id)) return;
    this.unsent.set(id, { paths, changes });
    const sharing = this.unsentPaths.get(paths) ?? 0;
    if (sharing === 0) this.unsentPathBytes += encodedPathBytes(paths);
    this.unsentPaths.set(paths, sharing + 1);
    this.unsentChangeBytes += changes;
  }

  markSent(publication: Uint8Array, kept?: Uint8Array): void {
    const remaining = new Set(
      kept
        ? splitDocumentPublication(kept).map((frame) =>
            bytesToHex(documentFrameNonce(frame)),
          )
        : [],
    );
    for (const frame of splitDocumentPublication(publication)) {
      const id = bytesToHex(documentFrameNonce(frame));
      if (remaining.has(id)) continue;
      this.dispatched.delete(id);
      this.delivered.delete(id);
      const entry = this.unsent.get(id);
      if (entry === undefined) continue;
      this.unsent.delete(id);
      const sharing = this.unsentPaths.get(entry.paths)!;
      if (sharing === 1) {
        this.unsentPaths.delete(entry.paths);
        this.unsentPathBytes -= encodedPathBytes(entry.paths);
      } else this.unsentPaths.set(entry.paths, sharing - 1);
      this.unsentChangeBytes -= entry.changes;
    }
  }

  markRemote(context: GroupSecurityDocumentContext): void {
    if (this.own && documentContextsMatch(this.own.context, context))
      this.own.remoteMark = this.ownOrder;
  }

  noteDeliveryEvidence(
    peer: string,
    member: string,
    {
      context,
      authorityHead,
    }: { context: GroupSecurityDocumentContext; authorityHead: Uint8Array },
    receipts: readonly DocumentReplayReceipt[],
    fromController: boolean,
  ): boolean {
    this.memberPeers.delete(peer);
    this.memberPeers.set(peer, {
      member,
      context,
      authorityHead,
      seenAt: Date.now(),
    });
    if (this.memberPeers.size > MAX_MEMBER_PEERS)
      this.memberPeers.delete(this.memberPeers.keys().next().value!);
    const local = this.options.coordinator.localMemberId;
    const receipt = receipts.find((value) => equalBytes(value.memberId, local));
    const own = this.own;
    if (!receipt || !own || !documentContextsMatch(own.context, context))
      return false;
    const shown = ownFramesAfter(own.frames, receipt.sequence - 1);
    if (
      own.frames[shown]?.sequence !== receipt.sequence ||
      !equalBytes(own.frames[shown].hash, receipt.hash)
    )
      return false;
    if (
      fromController &&
      !(
        this.controllerHolds &&
        documentContextsMatch(this.controllerHolds.context, context) &&
        this.controllerHolds.sequence >= receipt.sequence
      )
    )
      this.controllerHolds = { context, sequence: receipt.sequence };
    if (
      this.confirmed !== undefined &&
      documentContextsMatch(this.confirmed.context, context) &&
      this.confirmed.sequence >= receipt.sequence
    )
      return false;
    const from = ownFramesAfter(
      own.frames,
      this.confirmed && documentContextsMatch(this.confirmed.context, context)
        ? this.confirmed.sequence
        : 0,
    );
    this.confirmed = { context, sequence: receipt.sequence };
    let newly = false;
    for (let index = from; index <= shown; index++) {
      const { nonce } = own.frames[index];
      if (!nonce) continue;
      const id = bytesToHex(nonce);
      if (!this.unsent.has(id) || this.delivered.has(id)) continue;
      this.delivered.add(id);
      newly = true;
    }
    return newly;
  }

  *ownSuffix(
    context: GroupSecurityDocumentContext,
    sequence: number,
    hash: Uint8Array,
  ): Generator<OwnFrame> {
    const own = this.own;
    if (!own || !documentContextsMatch(own.context, context)) return;
    const frames = own.frames;
    const low = ownFramesAfter(frames, sequence);
    const first = frames[low];
    if (
      !first ||
      first.sequence !== sequence + 1 ||
      !equalBytes(first.parent, hash)
    )
      return;
    for (
      let index = low, next = sequence + 1;
      index < frames.length && frames[index].sequence === next;
      index++, next++
    )
      yield frames[index];
  }

  carriedRetired(
    retired: OwnContextFrames | undefined,
    queued: QueuedFrames,
    unsentOnly = false,
  ): { carried: OwnFrame[]; skipped: number } | undefined {
    if (
      !this.options.persistPublications ||
      !retired ||
      retired.frames.length === 0 ||
      documentContextsMatch(
        retired.context,
        this.options.coordinator.documentContext,
      )
    )
      return undefined;
    const committed = this.controlsContext(retired.context);
    const lacks = this.controllerLacks(retired);
    const carried = retired.frames.flatMap((frame, index) => {
      const queuedFrame = outboxHolds(queued, frame.nonce);
      return queuedFrame ||
        (!unsentOnly &&
          (index >= lacks ||
            (!committed && frame.order > retired.remoteMark)))
        ? [
            {
              ...frame,
              unsent:
                queuedFrame &&
                !this.dispatched.has(bytesToHex(frame.nonce!)) &&
                !this.delivered.has(bytesToHex(frame.nonce!)),
            },
          ]
        : [];
    });
    return {
      carried,
      skipped:
        retired.frames[0].sequence - 1 + retired.frames.length - carried.length,
    };
  }

  queueRetired(
    retired: OwnContextFrames | undefined,
    queued: QueuedFrames,
    unsentOnly = false,
  ): number {
    const selection = this.carriedRetired(retired, queued, unsentOnly);
    if (!selection) return 0;
    const waiting = new Map(
      [...this.resendQueue, ...selection.carried].map((frame) => [
        frame.order,
        frame,
      ]),
    );
    this.resendQueue = [...waiting.values()].sort((a, b) => a.order - b.order);
    return selection.skipped;
  }

  async resendRetired(
    retired: OwnContextFrames | undefined,
    applyResend: (entry: OwnFrame) => Promise<void>,
    onDiverged: () => void,
    onJournalFailure: () => void,
  ): Promise<CoordinatedAuthorityUpdateResult> {
    let skipped = 0;
    try {
      skipped = this.queueRetired(retired, await this.queuedFrames());
      const drained = await this.drainResend(
        applyResend,
        onDiverged,
        onJournalFailure,
      );
      return { ...drained, skipped: skipped + drained.skipped };
    } catch {
      return {
        resent: 0,
        waiting: this.resendQueue.length,
        skipped,
        dropped: 0,
        diverged: false,
      };
    }
  }

  async queuedFrames(): Promise<QueuedFrames> {
    return queueOf(
      this.options.journal
        ? await this.options.journal.pendingPublications()
        : this.publications.map((frame) => frame.slice()),
    );
  }

  async checkpointCarry(
    current?: DocumentJournalCarriedFrame,
  ): Promise<DocumentJournalCarriedFrame[]> {
    if (!this.options.persistPublications) return [];
    const queued = await this.queuedFrames();
    const frames = new Map<string, OwnFrame>();
    const own = this.own;
    const lacks = own ? this.controllerLacks(own) : 0;
    for (const [index, frame] of (own?.frames ?? []).entries())
      if (frame.nonce && (index >= lacks || outboxHolds(queued, frame.nonce)))
        frames.set(bytesToHex(frame.nonce), frame);
    for (const frame of this.resendQueue)
      if (outboxHolds(queued, frame.nonce))
        frames.set(bytesToHex(frame.nonce!), frame);
    const carried = [...frames.values()]
      .sort((a, b) => a.order - b.order)
      .map(
        (frame): DocumentJournalCarriedFrame => ({
          context: frame.context,
          sequence: frame.sequence,
          nonce: frame.nonce!,
          changes: frame.changes,
          operationPaths: frame.paths,
          authorityHead: frame.authorityHead,
          parent: frame.parent,
          hash: frame.hash,
        }),
      );
    return current ? [...carried, current] : carried;
  }

  async withdrawFrames(
    queued: QueuedFrames,
    nonces: readonly (Uint8Array | undefined)[],
  ): Promise<void> {
    const byRow = new Map<number, Set<string>>();
    for (const nonce of nonces) {
      if (!nonce) continue;
      const id = bytesToHex(nonce),
        row = queued.rowOf.get(id);
      if (row === undefined) continue;
      const ids = byRow.get(row) ?? new Set<string>();
      ids.add(id);
      byRow.set(row, ids);
    }
    for (const [row, ids] of byRow) {
      const before = queued.rows[row];
      const rest = queued.parts[row].filter(
        (frame) => !ids.has(bytesToHex(documentFrameNonce(frame))),
      );
      const next = rest.length === 0 ? undefined : joinFrames(rest);
      if (next) await this.replacePublication(before, next);
      else {
        await this.removePublication(before);
        this.outboxTail = undefined;
      }
      for (const id of ids) queued.rowOf.delete(id);
      queued.rows[row] = next ?? new Uint8Array();
      queued.parts[row] = rest;
    }
  }

  async replacePublication(frame: Uint8Array, next: Uint8Array): Promise<void> {
    if (this.options.journal)
      await this.options.journal.replacePublication(frame, next);
    else
      this.publications = this.publications.map((value) =>
        equalBytes(value, frame) ? next.slice() : value,
      );
    this.markSent(frame, next);
    if (this.outboxTail && equalBytes(this.outboxTail.bytes, frame))
      this.outboxTail = undefined;
  }

  private async resign(
    entry: OwnFrame,
    queued: QueuedFrames,
    applyResend: (entry: OwnFrame) => Promise<void>,
  ): Promise<void> {
    try {
      await applyResend(entry);
    } catch (error) {
      if (
        this.options.journal ||
        !(error instanceof DocumentJournalCapacityError) ||
        !entry.nonce
      )
        throw error;
      const row = queued.rowOf.get(bytesToHex(entry.nonce));
      const waiting = new Set(
        this.resendQueue.flatMap((frame) =>
          frame.nonce ? [bytesToHex(frame.nonce)] : [],
        ),
      );
      if (
        row === undefined ||
        !queued.parts[row].every((frame) =>
          waiting.has(bytesToHex(documentFrameNonce(frame))),
        )
      )
        throw error;
      await this.withdrawFrames(
        queued,
        queued.parts[row].map((frame) => documentFrameNonce(frame)),
      );
      await applyResend(entry);
    }
  }

  async drainResend(
    applyResend: (entry: OwnFrame) => Promise<void>,
    onDiverged: () => void,
    onJournalFailure: () => void,
  ): Promise<CoordinatedAuthorityUpdateResult> {
    let resent = 0,
      dropped = 0,
      skipped = 0,
      diverged = false;
    if (this.resendQueue.length === 0)
      return { resent, waiting: 0, skipped, dropped, diverged };
    const queued = await this.queuedFrames();
    while (this.resendQueue.length > 0) {
      const entry = this.resendQueue[0];
      try {
        await this.resign(entry, queued, applyResend);
      } catch (error) {
        if (!(error instanceof ResendDeniedError)) break;
        if (!entry.unsent) {
          this.resendQueue.shift();
          skipped++;
          continue;
        }
        const denied = this.resendQueue;
        this.resendQueue = [];
        dropped = denied.length;
        this.reportDropped(dropped);
        if (this.localMemberWrites()) {
          diverged = true;
          onDiverged();
          try {
            await this.options.journal?.markDiverged();
          } catch {
            onJournalFailure();
          }
        }
        await this.withdrawFrames(
          queued,
          denied.map((frame) => frame.nonce),
        ).catch(() => {});
        break;
      }
      this.resendQueue.shift();
      resent++;
      await this.withdrawFrames(queued, [entry.nonce]);
    }
    return {
      resent,
      waiting: this.resendQueue.length,
      skipped,
      dropped,
      diverged,
    };
  }

  resignableFrames(): Set<string> {
    const ids = new Set<string>();
    const add = (frames: readonly OwnFrame[]) => {
      for (const frame of frames)
        if (frame.nonce) ids.add(bytesToHex(frame.nonce));
    };
    add(this.resendQueue);
    if (
      this.own &&
      !documentContextsMatch(
        this.own.context,
        this.options.coordinator.documentContext,
      )
    )
      add(this.own.frames);
    return ids;
  }

  localMemberWrites(): boolean {
    try {
      const member = this.options
        .getAuthority(this.options.coordinator.documentContext)
        .members.get(bytesToHex(this.options.coordinator.localMemberId));
      return member !== undefined && contentRolePermits(member.role, false);
    } catch {
      return false;
    }
  }

  async pendingPublicationsBody(
    assertDispatchAllowed: () => void,
  ): Promise<ReadonlyArray<Uint8Array>> {
    assertDispatchAllowed();
    if (!this.options.journal)
      return this.publications.map((frame) => frame.slice());
    const frames = await this.options.journal.pendingPublications();
    assertDispatchAllowed();
    return frames;
  }

  async publicationDispatchedBody(
    owned: Uint8Array,
    ids: readonly string[],
    peers: readonly string[] | undefined,
  ): Promise<boolean> {
    const member =
      peers === undefined ||
      this.reachesMember(peers) ||
      !this.hasOtherMembers();
    for (const id of ids) {
      if (!this.unsent.has(id)) continue;
      this.dispatched.add(id);
      if (member) this.delivered.add(id);
    }
    if (
      !this.rowDelivered(splitDocumentPublication(owned)) ||
      !(await this.stillQueued(owned))
    )
      return false;
    await this.removePublication(owned);
    return true;
  }

  private async stillQueued(row: Uint8Array): Promise<boolean> {
    const tail = this.outboxTail;
    if (tail === null) return false;
    if (tail === undefined) {
      const rows = this.options.journal
        ? await this.options.journal.pendingPublications()
        : this.publications;
      return rows.some((value) => equalBytes(value, row));
    }
    return !(
      tail.bytes.length > row.length &&
      equalBytes(tail.bytes.subarray(0, row.length), row)
    );
  }

  private rowDelivered(parts: readonly Uint8Array[]): boolean {
    return parts.every((frame) =>
      this.delivered.has(bytesToHex(documentFrameNonce(frame))),
    );
  }

  private reachesMember(peers: readonly string[]): boolean {
    const context = this.options.coordinator.documentContext;
    let lease: AuthorityLease;
    try {
      lease = this.options.getAuthority(context);
    } catch {
      return false;
    }
    const now = Date.now();
    return peers.some((peer) => {
      const proof = this.memberPeers.get(peer);
      return (
        proof !== undefined &&
        now - proof.seenAt < MEMBER_PEER_TTL_MS &&
        documentContextsMatch(proof.context, context) &&
        equalBytes(proof.authorityHead, lease.headId) &&
        lease.members.has(proof.member)
      );
    });
  }

  private hasOtherMembers(): boolean {
    try {
      return (
        this.options.getAuthority(this.options.coordinator.documentContext)
          .members.size > 1
      );
    } catch {
      return true;
    }
  }

  async dispatchablePublicationsBody(
    assertDispatchAllowed: () => void,
  ): Promise<{
    readonly publications: ReadonlyArray<{
      readonly row: Uint8Array;
      readonly send: Uint8Array;
    }>;
    readonly dropped: number;
    readonly waiting: boolean;
    readonly undelivered: boolean;
  }> {
    assertDispatchAllowed();
    const rows = this.options.journal
      ? await this.options.journal.pendingPublications()
      : this.publications.map((frame) => frame.slice());
    assertDispatchAllowed();
    const publications: { row: Uint8Array; send: Uint8Array }[] = [];
    const remaining: Uint8Array[] = [];
    let dropped = 0,
      kept = 0,
      undelivered = false,
      last = 0,
      tail: Uint8Array | undefined;
    const key = rows.length === 0 ? undefined : await this.options.crypto.frameKey();
    assertDispatchAllowed();
    const resignable = this.resignableFrames();
    for (const row of rows) {
      const parts = splitDocumentPublication(row);
      if (await this.options.crypto.decryptsUnder(parts[0], key!)) {
        if (this.rowDelivered(parts)) {
          await this.removePublication(row);
          continue;
        }
        remaining.push(row);
        tail = row;
        last = parts.length;
        const first = parts.findIndex(
          (frame) =>
            !this.dispatched.has(bytesToHex(documentFrameNonce(frame))),
        );
        if (first === -1) undelivered = true;
        else
          publications.push({
            row,
            send: first === 0 ? row : joinFrames(parts.slice(first)),
          });
      } else if (
        parts.some((frame) =>
          resignable.has(bytesToHex(documentFrameNonce(frame))),
        )
      ) {
        remaining.push(row);
        kept++;
      } else {
        dropped += parts.length;
        await this.removePublication(row);
      }
    }
    this.outboxTail =
      remaining.length === 0
        ? null
        : tail !== undefined && remaining.at(-1) === tail
          ? {
              bytes: tail,
              frames: last,
              aad: key!.aad,
              rows: remaining.length,
            }
          : undefined;
    if (dropped !== 0) this.reportDropped(dropped);
    return { publications, dropped, waiting: kept !== 0, undelivered };
  }

  hasQueuedPublicationsValue(): boolean | undefined {
    return this.outboxTail === undefined ? undefined : this.outboxTail !== null;
  }

  reportDropped(frames: number): void {
    const report = this.options.onPublicationsDropped;
    if (!report) {
      console.warn(
        `[${this.options.documentId}] dropped ${frames} unsent change frame(s) sealed for an earlier group epoch or authority; current members did not receive them.`,
      );
      return;
    }
    try {
      report(frames);
    } catch {
      // The application's handler cannot affect publication state.
    }
  }

  async loadOutboxTail(): Promise<void> {
    const rows = this.options.journal
      ? await this.options.journal.pendingPublications()
      : this.publications.map((frame) => frame.slice());
    const last = rows.at(-1);
    if (!last) {
      this.outboxTail = null;
      return;
    }
    const parts = splitDocumentPublication(last);
    const key = await this.options.crypto.frameKey();
    this.outboxTail = {
      bytes: last,
      frames: parts.length,
      aad: (await this.options.crypto.decryptsUnder(parts[0], key))
        ? key.aad
        : new Uint8Array(),
      rows: rows.length,
    };
  }

  async removePublication(frame: Uint8Array): Promise<void> {
    if (this.options.journal) await this.options.journal.publicationSent(frame);
    else
      this.publications = this.publications.filter(
        (value) => !equalBytes(value, frame),
      );
    this.markSent(frame);
    if (this.outboxTail && equalBytes(this.outboxTail.bytes, frame))
      this.outboxTail = undefined;
  }

  async outboxIsFull(bytes: number): Promise<boolean> {
    try {
      const rows = await this.options.journal!.pendingPublications();
      const queued = rows.reduce(
        (sum, row) => sum + row.length + STORED_PUBLICATION_OVERHEAD,
        0,
      );
      return (
        rows.length >= MAX_PUBLICATIONS ||
        queued + bytes + STORED_PUBLICATION_OVERHEAD > MAX_PUBLICATION_BYTES
      );
    } catch {
      return false;
    }
  }
}
