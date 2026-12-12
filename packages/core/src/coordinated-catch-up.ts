import type {
  DocumentJournalCarriedFrame,
  DocumentReplayJournal,
  DocumentReplayReceipt,
  PreparedDocumentJournal,
} from './document-replay-journal.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { CRDTProvider } from './crdt-provider.js';
import type {
  CRDTDocumentSession,
  PreparedDocumentChange,
} from './document-crdt-session.js';
import type {
  GroupSecurityCoordinator,
  GroupSecurityDocumentContext,
} from './group-security-coordinator.js';
import type { PreparedGroupDocumentOperation } from './group-document-operation.js';
import type { CapturedDocumentMember } from './policy/authority-capture.js';
import { contentRolePermits } from './policy/document-content.js';
import { admitDocumentCatchUpReceipt } from './policy/document-catch-up.js';
import {
  advanceDocumentCheckpoint,
  type DocumentCheckpointPhase,
} from './policy/document-journal.js';
import { bytesToHex } from './internal/hex.js';
import {
  copyUnsharedUint8Array,
  equalBytes,
  unsharedUint8ArrayByteLength,
} from './internal/bytes.js';
import {
  decodeDocumentCatchUpCheckpoint,
  decodeDocumentCatchUpRefusal,
  decodeDocumentCatchUpRequest,
  decodeDocumentTopicCatchUpRequest,
  decodeEncryptedDocumentCatchUp,
  documentCatchUpAAD,
  encodeDocumentCatchUpCheckpoint,
  encodeDocumentCatchUpRefusal,
  encodeDocumentCatchUpRequest,
  encodeDocumentTopicCatchUpRequest,
  MAX_DOCUMENT_CATCH_UP_REQUEST_BYTES,
  MAX_DOCUMENT_CATCH_UP_SUFFIX_FRAMES,
  MAX_DOCUMENT_CATCH_UP_TOPIC_REQUEST_BYTES,
  type DocumentCatchUpBinding,
  type DocumentCatchUpCheckpoint,
  type DocumentCatchUpRequest,
  type DocumentTopicCatchUpRequest,
} from './document-catch-up-wire.js';
import {
  decodeDocumentContent,
  decodeSignedDocumentContent,
  documentContextsMatch,
  MAX_DOCUMENT_CONTENT_BYTES,
  MAX_DOCUMENT_SECURITY_FRAME_BYTES,
} from './document-security-wire.js';
import {
  AuthorityLease,
  Bucket,
  CATCH_UP_DOCUMENT,
  CATCH_UP_MEMBER_INTERVAL_MS,
  CATCH_UP_PROCESS,
  CatchUpPreparation,
  CatchUpWork,
  CHECKPOINT_SEAL_BYTES,
  CoordinatedCatchUpRefusal,
  DocumentAuthority,
  DocumentGroupRosterBinding,
  MAX_TOPIC_CATCH_UPS,
  PendingCatchUp,
  Receipt,
  REDELIVERY_FRESHNESS_MS,
  TopicCatchUp,
  boundRecent,
  catchUpReceiptExtends,
  receiptEntries,
  refill,
} from './coordinated-document-types.js';
import type { CoordinatedFrameBuffers } from './coordinated-frame-buffers.js';
import type { CoordinatedSealedCrypto } from './coordinated-sealed-crypto.js';
import type { CoordinatedPublicationLedger } from './coordinated-publication-ledger.js';

const catchUpAnswers = { tokens: CATCH_UP_PROCESS.burst, refilledAt: 0 };

function takeCatchUpAnswer(share: Bucket, now: number): boolean {
  refill(share, CATCH_UP_DOCUMENT, now);
  refill(catchUpAnswers, CATCH_UP_PROCESS, now);
  if (share.tokens < 1 || catchUpAnswers.tokens < 1) return false;
  share.tokens--;
  catchUpAnswers.tokens--;
  return true;
}

export interface CoordinatedCatchUpOptions<Document, Changes, Change> {
  readonly documentId: string;
  readonly genesisId: Uint8Array;
  readonly coordinator: GroupSecurityCoordinator;
  readonly authority: DocumentAuthority;
  readonly journal?: DocumentReplayJournal;
  readonly crdt: CRDTProvider<Document, Changes, Change>;
  readonly serializer: ChangesSerializer<Changes>;
  readonly session: CRDTDocumentSession<Document, Changes, Change>;
  readonly enableAuthenticatedCatchUp?: boolean;
  readonly authorizeCatchUp?: (
    memberId: Uint8Array,
  ) => boolean | Promise<boolean>;
  readonly onCatchUpRefused?: (refusal: CoordinatedCatchUpRefusal) => void;
  readonly buffers: CoordinatedFrameBuffers;
  readonly crypto: Pick<
    CoordinatedSealedCrypto<unknown, unknown, unknown>,
    'key' | 'openCatchUp' | 'openTopicCatchUp' | 'verifyCatchUp' | 'verifySigned' | 'sealCatchUp'
  >;
  readonly ledger: CoordinatedPublicationLedger;
  readonly enqueue: <T>(
    bytes: number,
    capture: () => () => Promise<T>,
    draining?: boolean,
    local?: boolean,
  ) => Promise<T>;
  readonly receivedTurn: <T>(work: () => Promise<T>) => Promise<T>;
  readonly assertUsable: () => void;
  readonly assertActivated: () => void;
  readonly assertCurrentGroupRoster: (
    binding?: DocumentGroupRosterBinding,
  ) => void;
  readonly assertDispatchAllowed: () => void;
  readonly getRosterBinding: () => DocumentGroupRosterBinding | undefined;
  readonly getAuthority: (
    context: GroupSecurityDocumentContext,
  ) => AuthorityLease;
  readonly receiptsAt: (
    context: GroupSecurityDocumentContext,
  ) => Map<string, Receipt>;
  readonly sortedReceipts: (
    context: GroupSecurityDocumentContext,
  ) => Map<string, Receipt>;
  readonly isClosedOrFailed: () => boolean;
  readonly markFailed: () => void;
  readonly getContentVersion: () => number;
  readonly onCheckpointCommitted: (
    receipts: Map<string, Receipt>,
    context: GroupSecurityDocumentContext,
    authorityLease: () => boolean,
  ) => void;
  readonly onAppliedCheckpoint: () => Promise<void>;
}

export class CoordinatedCatchUpManager<Document, Changes, Change> {
  private pendingCatchUp?: PendingCatchUp;
  topicCatchUps: TopicCatchUp[] = [];
  private readonly catchUpAnswer = {
    answered: new Map<string, number>(),
    issued: new Map<string, number>(),
  };
  private staleCatchUps = 0;
  private readonly catchUpShare: Bucket = {
    tokens: CATCH_UP_DOCUMENT.burst,
    refilledAt: 0,
  };
  private oversized?: { readonly version: number; readonly bytes: number };
  private catchUpRefusal?: CoordinatedCatchUpRefusal;
  joining = false;

  constructor(
    private readonly options: CoordinatedCatchUpOptions<
      Document,
      Changes,
      Change
    >,
  ) {}

  clear(): void {
    this.pendingCatchUp = undefined;
    this.topicCatchUps = [];
  }

  get staleCatchUpRequests(): number {
    return this.staleCatchUps;
  }

  get topicCatchUpEnabled(): boolean {
    return this.options.enableAuthenticatedCatchUp === true;
  }

  resumeCatchUp(): void {
    this.catchUpRefusal = undefined;
  }

  needsJoinCatchUp(isOpenAndUsable: boolean): boolean {
    return this.joining && this.canRequestCatchUp(isOpenAndUsable);
  }

  canRequestCatchUp(isOpenAndUsable: boolean): boolean {
    if (
      !this.options.enableAuthenticatedCatchUp ||
      this.catchUpRefusal !== undefined ||
      !isOpenAndUsable
    )
      return false;
    try {
      const lease = this.options.getAuthority(
        this.options.coordinator.documentContext,
      );
      return (
        lease.members.has(
          bytesToHex(this.options.coordinator.localMemberId),
        ) && !this.controlsCatchUp(lease)
      );
    } catch {
      return false;
    }
  }

  controlsCatchUp(lease: AuthorityLease): boolean {
    try {
      this.catchUpController(lease, this.options.coordinator.localMemberId);
      return true;
    } catch {
      return false;
    }
  }

  catchUpController(
    lease: AuthorityLease,
    memberId: Uint8Array,
  ): CapturedDocumentMember {
    const id = bytesToHex(memberId);
    const member = lease.members.get(id);
    const paths = lease.writePaths.get(id);
    if (
      !member ||
      !contentRolePermits(member.role, true) ||
      (paths !== undefined && !paths.some((path) => path.length === 0))
    )
      throw new Error(
        'Document catch-up requires the unrestricted current controller',
      );
    return member;
  }

  assertCatchUpBinding(
    expected: DocumentCatchUpBinding,
    value: DocumentCatchUpBinding,
  ): void {
    if (
      value.documentId !== expected.documentId ||
      !equalBytes(value.genesisId, expected.genesisId) ||
      !equalBytes(value.authorityHead, expected.authorityHead) ||
      !documentContextsMatch(value.context, expected.context)
    )
      throw new Error('Document catch-up context mismatch');
  }

  createCatchUpRequest(): Promise<Uint8Array> {
    return this.enqueueCatchUp(undefined, 0, 0, (input) =>
      this.runCatchUp(input, async (stage) => {
        const requesterId = this.options.coordinator.localMemberId;
        const member = stage.lease.members.get(bytesToHex(requesterId));
        if (!member) throw new Error('Local member has no document authority');
        const challenge = crypto.getRandomValues(new Uint8Array(32));
        const value = await this.options.crypto.sealCatchUp(
          stage,
          'request',
          encodeDocumentCatchUpRequest({
            ...stage.binding,
            requesterId,
            challenge,
            receipts: receiptEntries(
              this.options.sortedReceipts(stage.binding.context),
            ),
          }),
          member,
        );
        return {
          value,
          commit: () => {
            this.pendingCatchUp = { roster: stage.roster, challenge };
          },
        };
      }),
    );
  }

  createCatchUpCheckpoint(request: Uint8Array): Promise<Uint8Array> {
    return this.enqueueCatchUp(
      request,
      MAX_DOCUMENT_CATCH_UP_REQUEST_BYTES,
      MAX_DOCUMENT_CONTENT_BYTES + MAX_DOCUMENT_SECURITY_FRAME_BYTES,
      (input) =>
        this.runCatchUp(input, async (stage) => {
          const controllerId = this.options.coordinator.localMemberId;
          this.catchUpController(stage.lease, controllerId);
          const signed = await this.options.crypto.openCatchUp(
            stage,
            'request',
            input,
          );
          const body = decodeDocumentCatchUpRequest(signed.unsigned);
          this.assertCatchUpBinding(stage.binding, body);
          const requester = stage.lease.members.get(
            bytesToHex(body.requesterId),
          );
          if (!requester || equalBytes(body.requesterId, controllerId))
            throw new Error('Document catch-up requester is unauthorized');
          await this.options.crypto.verifyCatchUp(stage, signed, requester);
          return {
            value: await this.sealCheckpoint(stage, body, 'checkpoint'),
          };
        }),
    );
  }

  applyCatchUpCheckpoint(checkpoint: Uint8Array): Promise<void> {
    return this.enqueueCatchUp(
      checkpoint,
      MAX_DOCUMENT_SECURITY_FRAME_BYTES,
      MAX_DOCUMENT_CONTENT_BYTES,
      async (input) => {
        const pending = this.pendingCatchUp;
        if (!pending)
          throw new Error('No document catch-up request is pending');
        await this.mergeCatchUpCheckpoint(
          input,
          'checkpoint',
          pending,
          () => this.pendingCatchUp === pending,
          () => {
            this.pendingCatchUp = undefined;
          },
        );
        await this.options.onAppliedCheckpoint();
      },
    );
  }

  createTopicCatchUpRequest(requesterPeer: string): Promise<Uint8Array> {
    return this.enqueueCatchUp(
      undefined,
      0,
      0,
      (input) =>
        this.runCatchUp(input, async (stage) => {
          const requesterId = this.options.coordinator.localMemberId;
          const member = stage.lease.members.get(bytesToHex(requesterId));
          if (!member)
            throw new Error('Local member has no document authority');
          if (this.controlsCatchUp(stage.lease))
            throw new Error('The document controller has no catch-up source');
          const challenge = crypto.getRandomValues(new Uint8Array(32));
          const issuedAt = Date.now();
          const value = await this.options.crypto.sealCatchUp(
            stage,
            'topic-request',
            encodeDocumentTopicCatchUpRequest({
              ...stage.binding,
              requesterId,
              challenge,
              requesterPeer,
              issuedAt,
              receipts: receiptEntries(
                this.options.sortedReceipts(stage.binding.context),
              ),
            }),
            member,
          );
          return {
            value,
            commit: () => {
              this.topicCatchUps = [
                ...this.topicCatchUps.slice(1 - MAX_TOPIC_CATCH_UPS),
                { roster: stage.roster, challenge, issuedAt },
              ];
            },
          };
        }),
      true,
    );
  }

  async answerTopicCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<Uint8Array | undefined> {
    const length = unsharedUint8ArrayByteLength(
      frame,
      1,
      MAX_DOCUMENT_CATCH_UP_TOPIC_REQUEST_BYTES + 64,
      'document catch-up request',
    );
    if (from !== undefined && (typeof from !== 'string' || from.length > 1024))
      throw new TypeError('Invalid document frame sender');
    if (!this.options.enableAuthenticatedCatchUp) return undefined;
    this.options.assertUsable();
    this.options.assertActivated();
    this.options.assertDispatchAllowed();
    const roster = this.options.getRosterBinding()!;
    const context = this.options.coordinator.documentContext;
    const lease = this.options.getAuthority(context);
    if (!this.controlsCatchUp(lease)) return undefined;
    let request: DocumentTopicCatchUpRequest;
    let refusal: CoordinatedCatchUpRefusal | undefined;
    const releases = this.options.buffers.reserveReceived(length, from);
    try {
      const envelope = decodeEncryptedDocumentCatchUp(
        'topic-request',
        copyUnsharedUint8Array(
          frame,
          length,
          length,
          'document catch-up request',
        ),
      );
      const binding: DocumentCatchUpBinding = {
        documentId: this.options.documentId,
        genesisId: this.options.genesisId,
        authorityHead: lease.headId,
        context,
      };
      const signed = await this.options.crypto.openTopicCatchUp(
        context,
        documentCatchUpAAD('topic-request', binding),
        envelope,
      );
      if (!signed) throw new Error('Document catch-up request does not decrypt');
      const body = decodeDocumentTopicCatchUpRequest(signed.unsigned);
      this.assertCatchUpBinding(binding, body);
      if (from === undefined || body.requesterPeer !== from)
        throw new Error('Document catch-up request is not from its signer');
      const requesterId = bytesToHex(body.requesterId);
      const requester = lease.members.get(requesterId);
      if (
        !requester ||
        equalBytes(body.requesterId, this.options.coordinator.localMemberId)
      )
        throw new Error('Document catch-up requester is unauthorized');
      const state = this.catchUpAnswer;
      const stale = () =>
        Math.abs(Date.now() - body.issuedAt) > REDELIVERY_FRESHNESS_MS;
      const replayed = () =>
        body.issuedAt <= (state.issued.get(requesterId) ?? -1);
      if (stale()) {
        this.staleCatchUps++;
        return undefined;
      }
      if (replayed()) return undefined;
      await this.options.crypto.verifySigned(signed, requester);
      if (
        !lease.isCurrent() ||
        this.options.getRosterBinding() !== roster ||
        !documentContextsMatch(
          context,
          this.options.coordinator.documentContext,
        )
      )
        throw new Error('Document catch-up request is no longer current');
      if (stale() || replayed()) return undefined;
      state.issued.set(requesterId, body.issuedAt);
      boundRecent(state.issued);
      if (
        Date.now() - (state.answered.get(requesterId) ?? -Infinity) <
        CATCH_UP_MEMBER_INTERVAL_MS
      )
        return undefined;
      const authorized = await this.authorizesCatchUp(body.requesterId);
      if (
        !lease.isCurrent() ||
        this.options.getRosterBinding() !== roster ||
        !documentContextsMatch(
          context,
          this.options.coordinator.documentContext,
        )
      )
        throw new Error('Document catch-up request is no longer current');
      const now = Date.now();
      if (
        now - (state.answered.get(requesterId) ?? -Infinity) <
        CATCH_UP_MEMBER_INTERVAL_MS
      )
        return undefined;
      if (!authorized) refusal = { reason: 'denied' };
      else if (this.oversized?.version === this.options.getContentVersion())
        refusal = {
          reason: 'snapshot-too-large',
          snapshotBytes: this.oversized.bytes,
        };
      else if (!takeCatchUpAnswer(this.catchUpShare, now)) return undefined;
      state.answered.set(requesterId, now);
      boundRecent(state.answered);
      request = body;
    } finally {
      for (const release of releases.reverse()) release();
    }
    const work = this.options.buffers.reserveReceived(
      MAX_DOCUMENT_CONTENT_BYTES + MAX_DOCUMENT_SECURITY_FRAME_BYTES,
      from,
    );
    try {
      return await this.options.receivedTurn(() =>
        this.runCatchUp(new Uint8Array(), async (stage) => {
          if (stage.roster !== roster)
            throw new Error('Document catch-up authority changed');
          this.assertCatchUpBinding(stage.binding, request);
          return {
            value: refusal
              ? await this.sealRefusal(stage, request, refusal)
              : await this.sealCheckpoint(stage, request, 'topic-checkpoint'),
          };
        }),
      );
    } finally {
      for (const release of work.reverse()) release();
    }
  }

  async receiveTopicCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<boolean> {
    const length = unsharedUint8ArrayByteLength(
      frame,
      1,
      MAX_DOCUMENT_SECURITY_FRAME_BYTES,
      'document catch-up checkpoint',
    );
    if (from !== undefined && (typeof from !== 'string' || from.length > 1024))
      throw new TypeError('Invalid document frame sender');
    if (!this.options.enableAuthenticatedCatchUp) return false;
    this.options.assertUsable();
    if (this.outstandingCatchUps().length === 0) return false;
    this.options.assertActivated();
    const releases = this.options.buffers.reserveReceived(
      2 * length + MAX_DOCUMENT_CONTENT_BYTES,
      from,
    );
    try {
      const owned = copyUnsharedUint8Array(
        frame,
        length,
        length,
        'document catch-up checkpoint',
      );
      const context = this.options.coordinator.documentContext;
      const signed = await this.options.crypto.openTopicCatchUp(
        context,
        documentCatchUpAAD('topic-checkpoint', {
          documentId: this.options.documentId,
          genesisId: this.options.genesisId,
          authorityHead: this.options.getAuthority(context).headId,
          context,
        }),
        decodeEncryptedDocumentCatchUp('topic-checkpoint', owned),
      );
      if (!signed) return false;
      const body = decodeDocumentCatchUpCheckpoint(
        signed.unsigned,
        'topic-checkpoint',
      );
      const pending = this.outstandingCatchUps().find((entry) =>
        equalBytes(entry.challenge, body.challenge),
      );
      if (
        !pending ||
        !equalBytes(body.requesterId, this.options.coordinator.localMemberId)
      )
        return false;
      await this.options.receivedTurn(async () => {
        await this.mergeCatchUpCheckpoint(
          owned,
          'topic-checkpoint',
          pending,
          () => this.topicCatchUps.includes(pending),
          () => {
            this.topicCatchUps = [];
          },
        );
        await this.options.onAppliedCheckpoint();
      });
      return true;
    } finally {
      for (const release of releases.reverse()) release();
    }
  }

  async receiveTopicCatchUpRefusal(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<boolean> {
    const length = unsharedUint8ArrayByteLength(
      frame,
      1,
      MAX_DOCUMENT_CATCH_UP_TOPIC_REQUEST_BYTES + 64,
      'document catch-up refusal',
    );
    if (from !== undefined && (typeof from !== 'string' || from.length > 1024))
      throw new TypeError('Invalid document frame sender');
    if (!this.options.enableAuthenticatedCatchUp) return false;
    this.options.assertUsable();
    if (this.outstandingCatchUps().length === 0) return false;
    this.options.assertActivated();
    const releases = this.options.buffers.reserveReceived(length, from);
    try {
      const context = this.options.coordinator.documentContext;
      const lease = this.options.getAuthority(context);
      const binding: DocumentCatchUpBinding = {
        documentId: this.options.documentId,
        genesisId: this.options.genesisId,
        authorityHead: lease.headId,
        context,
      };
      const signed = await this.options.crypto.openTopicCatchUp(
        context,
        documentCatchUpAAD('topic-refusal', binding),
        decodeEncryptedDocumentCatchUp(
          'topic-refusal',
          copyUnsharedUint8Array(
            frame,
            length,
            length,
            'document catch-up refusal',
          ),
        ),
      );
      if (!signed) return false;
      const body = decodeDocumentCatchUpRefusal(signed.unsigned);
      this.assertCatchUpBinding(binding, body);
      const pending = this.outstandingCatchUps().find((entry) =>
        equalBytes(entry.challenge, body.challenge),
      );
      if (
        !pending ||
        !equalBytes(body.requesterId, this.options.coordinator.localMemberId)
      )
        return false;
      await this.options.crypto.verifySigned(
        signed,
        this.catchUpController(lease, body.controllerId),
      );
      if (!lease.isCurrent() || !this.topicCatchUps.includes(pending))
        return false;
      this.topicCatchUps = [];
      this.catchUpRefusal =
        body.reason === 'denied'
          ? { reason: 'denied' }
          : { reason: body.reason, snapshotBytes: body.snapshotBytes };
      this.reportRefusal(this.catchUpRefusal);
      return true;
    } finally {
      for (const release of releases.reverse()) release();
    }
  }

  private async sealCheckpoint(
    stage: CatchUpWork,
    body: DocumentCatchUpRequest,
    kind: 'checkpoint' | 'topic-checkpoint',
  ): Promise<Uint8Array> {
    const controllerId = this.options.coordinator.localMemberId;
    const controller = this.catchUpController(stage.lease, controllerId);
    stage.assertCurrent();
    const receipts = this.options.sortedReceipts(stage.binding.context);
    const snapshot = this.options.serializer.serializeChanges(
      this.options.crdt.getSnapshot!(this.options.session.document),
    );
    if (
      kind === 'topic-checkpoint' &&
      snapshot.length > MAX_DOCUMENT_CONTENT_BYTES
    ) {
      this.oversized = {
        version: this.options.getContentVersion(),
        bytes: snapshot.length,
      };
      return this.sealRefusal(stage, body, {
        reason: 'snapshot-too-large',
        snapshotBytes: snapshot.length,
      });
    }
    const base = {
      documentId: body.documentId,
      genesisId: body.genesisId,
      authorityHead: body.authorityHead,
      context: body.context,
      requesterId: body.requesterId,
      challenge: body.challenge,
      controllerId,
      receipts: receiptEntries(receipts),
      suffixes: [],
      snapshot,
    };
    const { offered, suffixes } = this.catchUpSuffixes(
      stage.binding.context,
      receipts,
      body.receipts,
      body.requesterId,
      MAX_DOCUMENT_SECURITY_FRAME_BYTES -
        CHECKPOINT_SEAL_BYTES -
        encodeDocumentCatchUpCheckpoint(base, kind).length,
    );
    return this.options.crypto.sealCatchUp(
      stage,
      kind,
      encodeDocumentCatchUpCheckpoint(
        { ...base, receipts: receiptEntries(offered), suffixes },
        kind,
      ),
      controller,
    );
  }

  private sealRefusal(
    stage: CatchUpWork,
    body: DocumentCatchUpRequest,
    refusal: CoordinatedCatchUpRefusal,
  ): Promise<Uint8Array> {
    const controllerId = this.options.coordinator.localMemberId;
    const controller = this.catchUpController(stage.lease, controllerId);
    stage.assertCurrent();
    return this.options.crypto.sealCatchUp(
      stage,
      'topic-refusal',
      encodeDocumentCatchUpRefusal({
        documentId: body.documentId,
        genesisId: body.genesisId,
        authorityHead: body.authorityHead,
        context: body.context,
        requesterId: body.requesterId,
        challenge: body.challenge,
        controllerId,
        reason: refusal.reason,
        snapshotBytes:
          refusal.reason === 'snapshot-too-large' ? refusal.snapshotBytes : 0,
      }),
      controller,
    );
  }

  private async authorizesCatchUp(memberId: Uint8Array): Promise<boolean> {
    const authorize = this.options.authorizeCatchUp;
    if (!authorize) return true;
    try {
      return (await authorize(memberId.slice())) === true;
    } catch {
      return false;
    }
  }

  private reportRefusal(refusal: CoordinatedCatchUpRefusal): void {
    const report = this.options.onCatchUpRefused;
    if (!report) {
      console.warn(
        refusal.reason === 'denied'
          ? `[${this.options.documentId}] the document controller refused catch-up for this member.`
          : `[${this.options.documentId}] the document snapshot is ${refusal.snapshotBytes} bytes, over the 524288 a catch-up checkpoint carries.`,
      );
      return;
    }
    try {
      report(refusal);
    } catch {
      // The application's handler cannot affect catch-up state.
    }
  }

  private outstandingCatchUps(): TopicCatchUp[] {
    const now = Date.now();
    const roster = this.options.getRosterBinding();
    this.topicCatchUps = this.topicCatchUps.filter(
      (entry) =>
        entry.roster === roster &&
        Math.abs(now - entry.issuedAt) <= 2 * REDELIVERY_FRESHNESS_MS,
    );
    return this.topicCatchUps;
  }

  private enqueueCatchUp<Value>(
    frame: Uint8Array | undefined,
    maximum: number,
    workBytes: number,
    run: (input: Uint8Array) => Promise<Value>,
    local = false,
  ): Promise<Value> {
    try {
      if (!this.options.enableAuthenticatedCatchUp)
        throw new Error('Authenticated document catch-up is disabled');
      const length =
        frame === undefined
          ? 0
          : unsharedUint8ArrayByteLength(
              frame,
              1,
              maximum,
              'document catch-up frame',
            );
      return this.options.enqueue(
        length + workBytes,
        () => {
          const owned =
            frame === undefined
              ? new Uint8Array()
              : copyUnsharedUint8Array(
                  frame,
                  length,
                  length,
                  'document catch-up frame',
                );
          return () => run(owned);
        },
        false,
        local,
      );
    } catch (error) {
      return Promise.reject(error);
    }
  }

  private async runCatchUp<Value>(
    input: Uint8Array,
    prepare: (
      stage: CatchUpWork,
      input: Uint8Array,
    ) => Promise<CatchUpPreparation<Value>>,
  ): Promise<Value> {
    this.options.assertActivated();
    const roster = this.options.getRosterBinding();
    if (!roster) throw new Error('Authenticated group roster is unavailable');
    this.options.assertCurrentGroupRoster(roster);
    let preparation: Promise<PreparedGroupDocumentOperation> | undefined;
    let value!: Value;
    try {
      await this.options.coordinator.runDocumentOperation(
        roster.context,
        input,
        (captured, owned, signal, work) => {
          preparation = (async () => {
            const lease = this.options.getAuthority(captured);
            const isCurrent = () =>
              !signal.aborted &&
              !this.options.isClosedOrFailed() &&
              this.options.getRosterBinding() === roster &&
              lease.isCurrent() &&
              roster.isCurrent();
            const assertCurrent = () => {
              if (!isCurrent())
                throw new Error('Document catch-up authority changed');
              this.options.assertCurrentGroupRoster(roster);
            };
            assertCurrent();
            const staged = await prepare(
              {
                binding: {
                  documentId: this.options.documentId,
                  genesisId: this.options.genesisId,
                  authorityHead: lease.headId,
                  context: captured,
                },
                roster,
                lease,
                material: await this.options.crypto.key(captured, work),
                work,
                assertCurrent,
              },
              owned,
            );
            return {
              isAuthorizationCurrent: () =>
                isCurrent() && (staged.isCurrent?.() ?? true),
              commit: () => {
                staged.commit?.();
                value = staged.value;
              },
            };
          })();
          return preparation;
        },
      );
      return value;
    } finally {
      await preparation?.then(
        () => {},
        () => {},
      );
    }
  }

  private async mergeCatchUpCheckpoint(
    input: Uint8Array,
    kind: 'checkpoint' | 'topic-checkpoint',
    pending: PendingCatchUp,
    isPending: () => boolean,
    consume: () => void,
  ): Promise<void> {
    let plan: PreparedDocumentChange<Changes> | undefined;
    let journal: PreparedDocumentJournal | undefined;
    let phase: DocumentCheckpointPhase = 'private';
    const failAttempt = () => {
      phase = advanceDocumentCheckpoint(phase, 'fail', true);
      if (phase === 'poisoned') this.options.markFailed();
    };
    try {
      const { context, receipts, lease } = await this.runCatchUp(
        input,
        async (stage, owned) => {
          if (!isPending() || pending.roster !== stage.roster)
            throw new Error('Document catch-up request authority changed');
          const localId = this.options.coordinator.localMemberId;
          if (!stage.lease.members.has(bytesToHex(localId)))
            throw new Error('Local member has no document authority');
          const signed = await this.options.crypto.openCatchUp(
            stage,
            kind,
            owned,
          );
          const body = decodeDocumentCatchUpCheckpoint(signed.unsigned, kind);
          this.assertCatchUpBinding(stage.binding, body);
          if (
            !equalBytes(body.requesterId, localId) ||
            !equalBytes(body.challenge, pending.challenge)
          )
            throw new Error(
              'Document catch-up response has no matching request',
            );
          const controller = this.catchUpController(
            stage.lease,
            body.controllerId,
          );
          await this.options.crypto.verifyCatchUp(stage, signed, controller);
          stage.assertCurrent();
          const context = stage.binding.context;
          const extended = await this.verifiedCatchUpExtensions(stage, body);
          stage.assertCurrent();
          const receipts = this.mergeCatchUpReceipts(
            stage.lease,
            context,
            localId,
            body.receipts,
            extended,
          );
          plan = this.options.session.prepareMergeSnapshot!(
            this.options.serializer.deserializeChanges(body.snapshot),
          );
          if (!plan.snapshot)
            throw new Error('CRDT provider cannot checkpoint merged state');
          const { value: carried } = await stage.work.observe<
            DocumentJournalCarriedFrame[]
          >(this.options.ledger.checkpointCarry());
          const { value } = await stage.work.observe<PreparedDocumentJournal>(
            this.options.journal!.prepare({
              checkpoint: true,
              context,
              changes: this.options.serializer.serializeChanges(
                plan.snapshot(),
              ),
              receipts: receiptEntries(receipts),
              authorityHead: stage.lease.headId,
              authorityRecords: this.options.authority.exportRecords!(),
              ...(carried.length ? { carriedFrames: carried } : {}),
            }),
          );
          journal = value;
          return {
            value: { context, receipts, lease: stage.lease },
            isCurrent: () => plan!.isCurrent(),
          };
        },
      );
      if (!isPending())
        throw new Error('Document catch-up response has no matching request');
      phase = advanceDocumentCheckpoint(
        phase,
        'authorize',
        !this.options.isClosedOrFailed() &&
          this.options.getRosterBinding() === pending.roster &&
          lease.isCurrent() &&
          documentContextsMatch(
            context,
            this.options.coordinator.documentContext,
          ),
      );
      if (phase !== 'authorized')
        throw new Error('Document catch-up authority changed before acceptance');
      consume();
      await journal!.commit();
      phase = advanceDocumentCheckpoint(phase, 'anchor', true);
      await this.runCatchUp(new Uint8Array(), async (stage) => {
        if (stage.roster !== pending.roster || !lease.isCurrent())
          throw new Error(
            'Document catch-up authority changed after acceptance',
          );
        return {
          value: undefined,
          isCurrent: () => plan!.isCurrent(),
          commit: () => {
            phase = advanceDocumentCheckpoint(
              phase,
              'expose',
              stage.roster === pending.roster && lease.isCurrent(),
            );
            if (phase !== 'visible')
              throw new Error(
                'Document catch-up authority changed after acceptance',
              );
            try {
              plan!.commit();
            } catch (error) {
              failAttempt();
              throw error;
            }
            this.options.onCheckpointCommitted(
              receipts,
              context,
              lease.isCurrent,
            );
            this.joining = false;
          },
        };
      });
    } catch (error) {
      failAttempt();
      throw error;
    } finally {
      plan?.discard();
      try {
        await journal?.discard();
      } catch {
        this.options.markFailed();
        throw new Error('Document journal cleanup failed; reopen is required');
      }
    }
  }

  private mergeCatchUpReceipts(
    lease: AuthorityLease,
    context: GroupSecurityDocumentContext,
    localId: Uint8Array,
    offered: readonly DocumentReplayReceipt[],
    extended: ReadonlySet<string>,
  ): Map<string, Receipt> {
    const receipts = new Map(this.options.receiptsAt(context));
    const local = bytesToHex(localId);
    const retained = this.options.buffers.retained;
    for (const { memberId, sequence, hash } of offered) {
      const id = bytesToHex(memberId);
      const writer = lease.members.get(id);
      if (!writer || !contentRolePermits(writer.role, false))
        throw new Error(
          'Document catch-up receipt names an unauthorized writer',
        );
      const current = receipts.get(id);
      const admission = admitDocumentCatchUpReceipt(
        current?.sequence ?? 0,
        sequence,
        current !== undefined && equalBytes(current.hash, hash),
        id !== local,
      );
      const extends_ =
        admission === 'conflict' &&
        id !== local &&
        catchUpReceiptExtends(
          current?.sequence ?? 0,
          sequence,
          extended.has(id),
        );
      const behind =
        admission === 'conflict' &&
        current !== undefined &&
        sequence < current.sequence &&
        retained !== undefined &&
        documentContextsMatch(retained.context, context) &&
        retained.authors
          .get(id)
          ?.some(
            (frame) =>
              frame.sequence === sequence && equalBytes(frame.hash, hash),
          ) === true;
      if (admission === 'conflict' && !extends_ && !behind)
        throw new Error(
          'Document catch-up receipt conflicts with the accepted head',
        );
      if (admission === 'adopt' || extends_)
        receipts.set(id, { sequence, hash });
    }
    return receipts;
  }

  private catchUpSuffixes(
    context: GroupSecurityDocumentContext,
    receipts: ReadonlyMap<string, Receipt>,
    requested: readonly DocumentReplayReceipt[],
    requesterId: Uint8Array,
    room: number,
  ): { offered: Map<string, Receipt>; suffixes: Uint8Array[] } {
    const requester = bytesToHex(requesterId);
    const offered = new Map(receipts);
    const suffixes: Uint8Array[] = [];
    let bytes = 0;
    for (const { memberId, sequence, hash } of requested) {
      const author = bytesToHex(memberId);
      const head = receipts.get(author)?.sequence ?? 0;
      if (author === requester || sequence >= head) continue;
      const base = this.options.buffers.retained?.authors
        .get(author)
        ?.find((frame) => frame.sequence === sequence);
      if (base && !equalBytes(base.hash, hash)) continue;
      const suffix =
        this.options.buffers.retainedSuffix(
          context,
          this.options.coordinator.documentContext,
          author,
          sequence,
          hash,
          head,
        ) ?? [];
      let included = 0;
      for (const frame of suffix) {
        const cost = frame.signed.length + 4;
        if (
          suffixes.length >= MAX_DOCUMENT_CATCH_UP_SUFFIX_FRAMES ||
          bytes + cost > room
        )
          break;
        suffixes.push(frame.signed.slice());
        bytes += cost;
        included++;
      }
      if (included < suffix.length || suffix.length === 0)
        offered.set(
          author,
          included === 0
            ? { sequence, hash }
            : {
                sequence: suffix[included - 1].sequence,
                hash: suffix[included - 1].hash,
              },
        );
    }
    return { offered, suffixes };
  }

  private async verifiedCatchUpExtensions(
    stage: CatchUpWork,
    body: DocumentCatchUpCheckpoint,
  ): Promise<Set<string>> {
    const current = this.options.receiptsAt(stage.binding.context);
    const offered = new Map(
      body.receipts.map((receipt) => [bytesToHex(receipt.memberId), receipt]),
    );
    const chains = new Map<
      string,
      {
        unsigned: Uint8Array;
        signature: Uint8Array;
        sequence: number;
        parent: Uint8Array;
      }[]
    >();
    for (const encoded of body.suffixes) {
      const signed = decodeSignedDocumentContent(encoded);
      const frame = decodeDocumentContent(signed.unsigned);
      if (
        frame.documentId !== this.options.documentId ||
        !equalBytes(frame.genesisId, this.options.genesisId) ||
        !equalBytes(frame.authorityHead, stage.binding.authorityHead) ||
        !documentContextsMatch(frame.context, stage.binding.context) ||
        frame.kind !== 'change'
      )
        throw new Error('Document catch-up suffix context mismatch');
      const author = bytesToHex(frame.memberId);
      const chain = chains.get(author) ?? [];
      chain.push({ ...signed, sequence: frame.sequence, parent: frame.parent });
      chains.set(author, chain);
    }
    const extended = new Set<string>();
    for (const [author, chain] of chains) {
      const local = current.get(author);
      const head = offered.get(author);
      const writer = stage.lease.members.get(author);
      if (!local || !head || !writer || !contentRolePermits(writer.role, false))
        continue;
      const links = chain.filter((link) => link.sequence > local.sequence);
      if (links.length !== head.sequence - local.sequence) continue;
      let parent = local.hash;
      for (const [index, link] of links.entries()) {
        if (
          link.sequence !== local.sequence + index + 1 ||
          !equalBytes(link.parent, parent)
        )
          break;
        try {
          await this.options.crypto.verifyCatchUp(stage, link, writer);
        } catch {
          break;
        }
        const { value: digest } = await stage.work.observe<ArrayBuffer>(
          (async () =>
            crypto.subtle.digest(
              'SHA-256',
              link.unsigned as Uint8Array<ArrayBuffer>,
            ))(),
        );
        parent = new Uint8Array(digest);
        if (index === links.length - 1 && equalBytes(parent, head.hash))
          extended.add(author);
      }
    }
    return extended;
  }
}
