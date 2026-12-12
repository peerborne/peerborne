import {
  DocumentJournalCapacityError,
  type DocumentJournalCarriedFrame,
  type PreparedDocumentJournal,
} from './document-replay-journal.js';
import type { AuthProvider } from './auth-provider.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { CRDTProvider } from './crdt-provider.js';
import {
  DocumentCausalDependencyError,
  type CRDTDocumentSession,
  type PreparedDocumentChange,
} from './document-crdt-session.js';
import type {
  GroupDocumentEncryptionMaterial,
  GroupSecurityDocumentContext,
  GroupSecurityDocumentPreparation,
} from './group-security-coordinator.js';
import {
  GroupDocumentOperationBudget,
  type PreparedGroupDocumentOperation,
} from './group-document-operation.js';
import { bytesToHex } from './internal/hex.js';
import { isWellFormedUtf16 } from './internal/canonical-encoding.js';
import { captureDocumentAuthorityLease } from './captured-document-authority.js';
import {
  assertDocumentGroupRoster,
  DocumentAuthorityLog,
  type PreparedDocumentRosterUpdate,
} from './document-authority-log.js';
import {
  assertDocumentOperationsAllowed,
  recordDocumentOperationPaths,
  type DocumentWritePaths,
} from './document-field-authorization.js';
import type { CapturedDocumentMember } from './policy/authority-capture.js';
import {
  copyUnsharedUint8Array,
  equalBytes,
  unsharedUint8ArrayByteLength,
} from './internal/bytes.js';
import {
  admitContentSequence,
  contentRolePermits,
  nextContentSequence,
} from './policy/document-content.js';
import { canActivateRecoveredDocument } from './policy/document-journal.js';
import {
  decodeDocumentContent,
  decodeEncryptedDocumentContent,
  decodeSignedDocumentContent,
  documentContentAAD,
  documentContextsMatch,
  documentFrameEpochTag,
  documentFrameNonce,
  encodeDocumentContent,
  encodeEncryptedDocumentContent,
  encodeSignedDocumentContent,
  MAX_DOCUMENT_CONTENT_BYTES,
  MAX_DOCUMENT_PUBLICATION_FRAMES,
  MAX_DOCUMENT_SECURITY_FRAME_BYTES,
  splitDocumentPublication,
} from './document-security-wire.js';
import {
  AdmittedFrame,
  CoordinatedAuthorityUpdateResult,
  CoordinatedDocumentOptions,
  CoordinatedRedeliveryAnswer,
  DocumentDivergedError,
  DocumentGroupRosterBinding,
  DocumentPublicationBacklogError,
  HeldDocumentFrame,
  HeldReason,
  MAX_CARRIED_PATH_BYTES,
  MAX_JOINED_PUBLICATION_BYTES,
  MAX_PUBLICATION_BYTES,
  MAX_PUBLICATIONS,
  OutboxTail,
  OwnContextFrames,
  OwnFrame,
  Receipt,
  ResendDeniedError,
  SealedStage,
  WHOLE_DOCUMENT,
  ZERO_HASH,
  concatFrames,
  outboxHolds,
  receiptEntries,
  uninspected,
} from './coordinated-document-types.js';
import { CoordinatedFrameBuffers } from './coordinated-frame-buffers.js';
import { CoordinatedSealedCrypto } from './coordinated-sealed-crypto.js';
import { CoordinatedPublicationLedger } from './coordinated-publication-ledger.js';
import { CoordinatedRedeliveryManager } from './coordinated-redelivery.js';
import { CoordinatedCatchUpManager } from './coordinated-catch-up.js';

export {
  DocumentDivergedError,
  DocumentPublicationBacklogError,
} from './coordinated-document-types.js';
export type {
  DocumentMemberAuthority,
  DocumentAuthority,
  CoordinatedAuthorityUpdateResult,
  CoordinatedDocumentOptions,
  CoordinatedCatchUpRefusal,
  DocumentGroupRosterBinding,
  CoordinatedRedeliveryAnswer,
} from './coordinated-document-types.js';

const aggregate = new GroupDocumentOperationBudget(64, 64 * 1024 * 1024);

/** Coordinator-backed mutation path, deliberately separate from the BeeKEM wire protocol. */
export class CoordinatedDocument<
  Document,
  Changes,
  Change,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  private readonly session: CRDTDocumentSession<Document, Changes, Change>;
  private readonly budget = new GroupDocumentOperationBudget(
    16,
    16 * 1024 * 1024,
  );
  private readonly buffers = new CoordinatedFrameBuffers();
  private readonly crypto: CoordinatedSealedCrypto<
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  private readonly ledger: CoordinatedPublicationLedger;
  private readonly redeliveryManager: CoordinatedRedeliveryManager;
  private readonly catchUpManager: CoordinatedCatchUpManager<
    Document,
    Changes,
    Change
  >;

  private tail: Promise<void> = Promise.resolve();
  private readonly localLane: Array<() => Promise<unknown>> = [];
  private receipts = new Map<string, Receipt>();
  private receiptsContext?: GroupSecurityDocumentContext;
  private recovered = false;
  private activated = false;
  private rosterBinding?: DocumentGroupRosterBinding;
  private persistedAuthorityLease?: () => boolean;
  private diverged = false;
  private contentVersion = 0;
  private holdsContent = false;
  private closed = false;
  private failed = false;
  private readonly genesisId: Uint8Array;

  constructor(
    readonly documentId: string,
    initial: Document,
    private readonly crdt: CRDTProvider<Document, Changes, Change>,
    private readonly serializer: ChangesSerializer<Changes>,
    private readonly auth: AuthProvider<PrivateKey, PublicKey, DocumentKey>,
    private readonly privateKey: PrivateKey,
    private readonly publicKey: PublicKey,
    private readonly options: CoordinatedDocumentOptions,
  ) {
    const {
      authority,
      coordinator,
      journal,
      persistPublications,
      joinPublications,
      requireGroupRosterMatch,
      enableAuthenticatedCatchUp,
      authorizeCatchUp,
      onCatchUpRefused,
      onPublicationsDropped,
    } = options;
    if (
      !documentId ||
      documentId.length > 4096 ||
      !isWellFormedUtf16(documentId) ||
      authority.documentId !== documentId
    )
      throw new TypeError('Invalid coordinated document identity');
    if (typeof crdt.createDocumentSession !== 'function')
      throw new TypeError(
        'Coordinated documents require detached CRDT preparation',
      );
    if (
      requireGroupRosterMatch !== undefined &&
      typeof requireGroupRosterMatch !== 'boolean'
    )
      throw new TypeError('Group roster matching flag must be boolean');
    const strictGroupRoster =
      requireGroupRosterMatch ??
      (authority instanceof DocumentAuthorityLog &&
        coordinator.reportsAuthenticatedMembers === true);
    if (strictGroupRoster && !(authority instanceof DocumentAuthorityLog))
      throw new Error(
        'Strict group roster matching requires a signed document authority log',
      );
    if (
      enableAuthenticatedCatchUp !== undefined &&
      typeof enableAuthenticatedCatchUp !== 'boolean'
    )
      throw new TypeError('Document catch-up flag must be boolean');
    if (
      onPublicationsDropped !== undefined &&
      typeof onPublicationsDropped !== 'function'
    )
      throw new TypeError('Dropped publication handler must be a function');
    if (authorizeCatchUp !== undefined && typeof authorizeCatchUp !== 'function')
      throw new TypeError('Catch-up authorization must be a function');
    if (onCatchUpRefused !== undefined && typeof onCatchUpRefused !== 'function')
      throw new TypeError('Catch-up refusal handler must be a function');
    if (
      enableAuthenticatedCatchUp &&
      (!strictGroupRoster ||
        !journal ||
        typeof crdt.getSnapshot !== 'function')
    )
      throw new TypeError(
        'Document catch-up requires strict roster matching, a journal, and native snapshots',
      );

    this.options = {
      coordinator,
      authority,
      journal,
      persistPublications,
      joinPublications:
        persistPublications === true && joinPublications === true,
      requireGroupRosterMatch: strictGroupRoster,
      enableAuthenticatedCatchUp,
      authorizeCatchUp,
      onCatchUpRefused,
      onPublicationsDropped,
    };
    this.genesisId = copyUnsharedUint8Array(
      authority.genesisId,
      32,
      32,
      'document authority root',
    );
    authority.assertCoordinator?.(coordinator);
    journal?.assertBinding(documentId, this.genesisId);
    this.session = crdt.createDocumentSession(initial);
    if (
      enableAuthenticatedCatchUp &&
      typeof this.session.prepareMergeSnapshot !== 'function'
    ) {
      this.session.close();
      throw new TypeError(
        'Document catch-up requires detached native snapshot preparation',
      );
    }

    this.crypto = new CoordinatedSealedCrypto({
      documentId,
      genesisId: this.genesisId,
      coordinator,
      auth,
      privateKey,
      publicKey,
      isUsableForKey: () => !this.closed && !this.failed,
      getAuthority: (context) => this.authority(context),
    });

    this.ledger = new CoordinatedPublicationLedger({
      documentId,
      coordinator,
      authority,
      journal,
      persistPublications,
      onPublicationsDropped,
      getAuthority: (context) => this.authority(context),
      crypto: this.crypto,
    });

    this.catchUpManager = new CoordinatedCatchUpManager({
      documentId,
      genesisId: this.genesisId,
      coordinator,
      authority,
      journal,
      crdt,
      serializer,
      session: this.session,
      enableAuthenticatedCatchUp,
      authorizeCatchUp,
      onCatchUpRefused,
      buffers: this.buffers,
      crypto: this.crypto,
      ledger: this.ledger,
      enqueue: (bytes, capture, draining, local) =>
        this.enqueue(bytes, capture, draining, local),
      receivedTurn: (work) => this.receivedTurn(work),
      assertUsable: () => this.assertUsable(),
      assertActivated: () => this.assertActivated(),
      assertCurrentGroupRoster: (binding) =>
        this.assertCurrentGroupRoster(binding),
      assertDispatchAllowed: () =>
        this.assertPublicationDispatchAllowed(this.rosterBinding, false),
      getRosterBinding: () => this.rosterBinding,
      getAuthority: (context) => this.authority(context),
      receiptsAt: (context) => this.receiptsAt(context),
      sortedReceipts: (context) => this.sortedReceipts(context),
      isClosedOrFailed: () => this.closed || this.failed,
      markFailed: () => {
        this.failed = true;
      },
      getContentVersion: () => this.contentVersion,
      onCheckpointCommitted: (receipts, context, authorityLease) => {
        this.receipts = receipts;
        this.receiptsContext = context;
        this.persistedAuthorityLease = authorityLease;
        this.holdsContent = true;
        this.contentVersion++;
      },
      onAppliedCheckpoint: async () => {
        this.buffers.appliedFrames++;
        await this.releaseHeld();
      },
    });

    this.redeliveryManager = new CoordinatedRedeliveryManager({
      documentId,
      genesisId: this.genesisId,
      coordinator,
      buffers: this.buffers,
      crypto: this.crypto,
      ledger: this.ledger,
      assertUsable: () => this.assertUsable(),
      assertActivated: () => this.assertActivated(),
      assertDispatchAllowed: () =>
        this.assertPublicationDispatchAllowed(this.rosterBinding, false),
      getAuthority: (context) => this.authority(context),
      sortedReceipts: (context) => this.sortedReceipts(context),
      assertCatchUpBinding: (expected, value) =>
        this.catchUpManager.assertCatchUpBinding(expected, value),
    });
  }

  private get inbound() {
    return this.buffers.inbound;
  }

  private get admittedFrames() {
    return this.buffers.admittedFrames;
  }

  private get retained() {
    return this.buffers.retained;
  }

  private get held() {
    return this.buffers.held;
  }

  private get own() {
    return this.ledger.own;
  }

  private set own(value: CoordinatedPublicationLedger['own']) {
    this.ledger.own = value;
  }

  private get topicCatchUps() {
    return this.catchUpManager.topicCatchUps;
  }

  get document(): Document {
    this.assertUsable();
    this.assertActivated();
    this.assertCurrentGroupRoster();
    return this.session.document;
  }

  get routingId(): string {
    return bytesToHex(this.genesisId);
  }

  async publicKeys(writersOnly: boolean): Promise<PublicKey[]> {
    this.assertUsable();
    const binding = this.rosterBinding;
    if (this.options.requireGroupRosterMatch) this.assertActivated();
    this.assertCurrentGroupRoster(binding);
    const lease = this.authority(this.options.coordinator.documentContext);
    const result: PublicKey[] = [];
    for (const member of lease.members.values()) {
      if (!writersOnly || contentRolePermits(member.role, false)) {
        result.push(await this.auth.deserializePublicKey(member.publicKey));
        this.assertCurrentGroupRoster(binding);
      }
    }
    if (!lease.isCurrent()) throw new Error('Document authority changed');
    if (this.options.requireGroupRosterMatch) {
      this.assertUsable();
      this.assertActivated();
      this.assertCurrentGroupRoster(binding);
    }
    return result;
  }

  private assertUsable(draining = false): void {
    if (this.diverged && !draining) throw new DocumentDivergedError();
    if (this.closed || this.failed)
      throw new Error('Coordinated document must be reopened');
  }

  private assertActivated(): void {
    if (
      (this.options.journal || this.options.requireGroupRosterMatch) &&
      !this.activated
    )
      throw new Error('Document activation is not complete');
  }

  private assertCurrentGroupRoster(binding = this.rosterBinding): void {
    if (
      this.options.requireGroupRosterMatch &&
      (!binding ||
        !binding.isCurrent() ||
        !documentContextsMatch(
          binding.context,
          this.options.coordinator.documentContext,
        ))
    ) {
      throw new Error('Authenticated group roster is not current');
    }
  }

  private async prepareGroupRoster(
    context: GroupSecurityDocumentContext,
    lease: ReturnType<typeof captureDocumentAuthorityLease>,
    work: GroupSecurityDocumentPreparation,
  ): Promise<DocumentGroupRosterBinding> {
    const current = this.rosterBinding;
    if (
      current?.isCurrent() &&
      documentContextsMatch(current.context, context) &&
      equalBytes(current.authorityHead, lease.headId)
    ) {
      return current;
    }
    assertDocumentGroupRoster(
      lease.members.keys(),
      await work.readAuthenticatedMemberIds(),
    );
    return { context, authorityHead: lease.headId, isCurrent: lease.isCurrent };
  }

  private enqueue<T>(
    bytes: number,
    capture: () => () => Promise<T>,
    draining = false,
    local = false,
  ): Promise<T> {
    let owned: (() => void) | undefined,
      shared: (() => void) | undefined;
    try {
      this.assertUsable(draining);
      shared = aggregate.reserve(bytes);
      owned = this.budget.reserve(bytes);
      const work = capture();
      let started: Promise<T> | undefined,
        start!: (value: Promise<T>) => void;
      const finished = new Promise<T>((resolve) => {
        start = resolve;
      });
      const run = (): Promise<T> => {
        if (!started) {
          const index = this.localLane.indexOf(run);
          if (index !== -1) this.localLane.splice(index, 1);
          started = (async () => {
            this.assertUsable(draining);
            return work();
          })();
          start(started);
        }
        return started;
      };
      if (local) this.localLane.push(run);
      const turn = this.tail.then(run);
      const settled = finished.finally(() => {
        owned!();
        shared!();
      });
      this.tail = turn.then(
        () => {},
        () => {},
      );
      return settled;
    } catch (error) {
      owned?.();
      shared?.();
      return Promise.reject(error);
    }
  }

  private async serveLocal(): Promise<void> {
    while (
      this.localLane.length !== 0 &&
      !this.buffers.ownFramesWaiting(
        bytesToHex(this.options.coordinator.localMemberId),
      )
    )
      await this.localLane[0]().then(
        () => {},
        () => {},
      );
  }

  private receivedTurn<Value>(work: () => Promise<Value>): Promise<Value> {
    const result = this.tail.then(async () => {
      await this.serveLocal();
      this.assertUsable();
      this.assertActivated();
      return work();
    });
    this.tail = result.then(
      () => {},
      () => {},
    );
    return result;
  }

  async activate(): Promise<void> {
    await this.enqueue(0, () => async () => {
      this.activated = false;
      await this.recover();
      const context = this.options.coordinator.documentContext;
      await this.options.coordinator.runDocumentOperation(
        context,
        new Uint8Array(),
        async (captured, _input, _signal, work) => {
          const lease = this.authority(captured);
          const own = lease.members.get(
            bytesToHex(this.options.coordinator.localMemberId),
          );
          if (!own) throw new Error('Local member has no document authority');
          const { value } = await work.observe<string>(
            this.auth.serializePublicKey(this.publicKey),
          );
          if (typeof value !== 'string' || value !== own.publicKey)
            throw new Error('Document signing identity mismatch');
          const roster = this.options.requireGroupRosterMatch
            ? await this.prepareGroupRoster(captured, lease, work)
            : undefined;
          return {
            isAuthorizationCurrent: () =>
              canActivateRecoveredDocument(
                this.recovered,
                !this.closed && !this.failed,
                lease.isCurrent(),
              ),
            commit: () => {
              this.rosterBinding = roster;
              this.activated = true;
              this.catchUpManager.joining =
                !this.holdsContent && !this.catchUpManager.controlsCatchUp(lease);
            },
          };
        },
      );
      await this.drainResend().catch(() => {});
    });
  }

  change(change: Change, message = ''): Promise<Uint8Array> {
    if (typeof message !== 'string' || message.length > 4096)
      return Promise.reject(new TypeError('Invalid change message'));
    return this.enqueue(
      MAX_DOCUMENT_CONTENT_BYTES,
      () => async () => {
        this.assertActivated();
        if (this.ledger.resendQueue.length > 0) {
          await this.drainResend();
          if (this.ledger.resendQueue.length > 0)
            throw new DocumentPublicationBacklogError();
        }
        return this.apply(undefined, change, message);
      },
      false,
      true,
    );
  }

  receive(frame: Uint8Array, sender?: string): Promise<boolean> {
    const reserved: Array<Array<() => void>> = [];
    const release = (index?: number) => {
      for (const releases of index === undefined
        ? reserved
        : [reserved[index] ?? []])
        for (const value of releases.splice(0).reverse()) value();
    };
    try {
      unsharedUint8ArrayByteLength(
        frame,
        1,
        MAX_DOCUMENT_SECURITY_FRAME_BYTES,
        'document frame',
      );
      if (
        sender !== undefined &&
        (typeof sender !== 'string' || sender.length > 1024)
      )
        throw new TypeError('Invalid document frame sender');
      this.assertUsable();
      const frames = splitDocumentPublication(frame);
      const charge = (index: number) => {
        const releases = (reserved[index] ??= []);
        const bytes = 2 * frames[index].length;
        try {
          releases.push(...this.buffers.reserveFrameCharge(bytes, sender));
        } catch (error) {
          release(index);
          throw error;
        }
      };
      for (let index = 0; index < frames.length; index++) charge(index);
      const getReceiptsState = () => ({
        receipts: this.receipts,
        receiptsAt: (context: GroupSecurityDocumentContext) =>
          this.receiptsAt(context),
      });
      const admitted = this.buffers.admitFrames(
        frames,
        (index) => () => release(index),
        (index) => {
          try {
            charge(index);
            return true;
          } catch {
            return false;
          }
        },
        {
          getDocumentContext: () => this.options.coordinator.documentContext,
          getLocalMemberHex: () =>
            bytesToHex(this.options.coordinator.localMemberId),
          getFrameKey: () => this.frameKey(),
          getReceiptsState,
        },
      );
      admitted.then(undefined, () => release());
      const result = this.tail.then(async () => {
        await this.serveLocal();
        const accepted = await admitted;
        await this.serveLocal();
        this.assertUsable();
        this.assertActivated();
        let applied = false,
          failed = false,
          failure: unknown,
          stopped = accepted.length;
        const retry: AdmittedFrame[] = [];
        const delivered =
          accepted.length === 0
            ? undefined
            : this.buffers.deliveryCheck(accepted[0].context, getReceiptsState);
        const observe =
          accepted.length === 0
            ? undefined
            : this.buffers.copyObserver(accepted[0].context);
        for (const [index, value] of accepted.entries()) {
          await this.serveLocal();
          let processed = false;
          try {
            if (delivered!(value))
              observe!(value.author, value.sequence, value.frame);
            else if (await this.receiveOwned(value.frame, value))
              applied = true;
            processed = true;
          } catch (error) {
            failed = true;
            failure = error;
            stopped = index + 1;
          } finally {
            if (value.release(processed)) retry.push(value);
          }
          if (failed) break;
        }
        for (const value of accepted.slice(stopped))
          if (value.release(false)) retry.push(value);
        if (retry.length !== 0) this.retryFrames(retry);
        if (failed && !applied) throw failure;
        return applied;
      });
      const settled = result.finally(() => {
        release();
        void admitted.then(
          (values) => {
            for (const value of values) value.release(false);
          },
          () => {},
        );
      });
      this.tail = settled.then(
        () => {},
        () => {},
      );
      return settled;
    } catch (error) {
      release();
      return Promise.reject(error);
    }
  }

  private materialFor(
    context: GroupSecurityDocumentContext,
  ): Promise<GroupDocumentEncryptionMaterial> {
    return this.crypto.materialFor(context);
  }

  private frameKey() {
    return this.crypto.frameKey();
  }

  private resealOwn(
    frame: OwnFrame,
    authorityHead: Uint8Array,
    material: GroupDocumentEncryptionMaterial,
    aad: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    return this.crypto.resealOwn(frame, authorityHead, material, aad);
  }

  private retryFrames(frames: readonly AdmittedFrame[]): void {
    const { fitting, release } = this.buffers.reserveRetryFrames(frames);
    if (fitting === 0) return;
    const turns = frames.slice(0, fitting);
    const local = bytesToHex(this.options.coordinator.localMemberId);
    let own = turns.filter((value) => value.author === local).length;
    this.buffers.ownFramesPending += own;
    const getReceiptsState = () => ({
      receipts: this.receipts,
      receiptsAt: (context: GroupSecurityDocumentContext) =>
        this.receiptsAt(context),
    });
    const result = this.tail
      .then(async () => {
        const delivered = this.buffers.deliveryCheck(
          turns[0].context,
          getReceiptsState,
        );
        for (const value of turns) {
          await this.serveLocal();
          this.assertUsable();
          try {
            if (!delivered(value)) await this.receiveOwned(value.frame, value);
          } catch {
            // Its later frames are still tried and may be held as gaps.
          } finally {
            if (value.author === local) {
              own--;
              this.buffers.ownFramesPending--;
            }
          }
        }
      })
      .finally(() => {
        this.buffers.ownFramesPending -= own;
        release();
      });
    this.tail = result.then(
      () => {},
      () => {},
    );
  }

  private async receiveOwned(
    frame: Uint8Array,
    decrypted?: AdmittedFrame,
  ): Promise<boolean> {
    try {
      if ((await this.apply(frame, undefined, '', decrypted)).length === 0)
        return false;
    } catch (error) {
      if (!(error instanceof HeldDocumentFrame)) throw error;
      this.buffers.hold(frame, error, () => this.assertUsable());
      return false;
    }
    this.buffers.appliedFrames++;
    await this.releaseHeld();
    return true;
  }

  private releaseHeld(): Promise<void> {
    return this.buffers.releaseHeld(
      () => this.options.coordinator.documentContext,
      (context) => this.receiptsAt(context),
      (frame) => this.apply(frame),
    );
  }

  /** Increases each time a frame starts waiting for its predecessors. */
  get heldGeneration(): number {
    return this.buffers.heldGeneration;
  }

  hasHeldFrames(): boolean {
    return this.buffers.hasHeldFrames();
  }

  /** Whether received frames or requests are waiting to be processed. */
  hasReceivedBacklog(): boolean {
    return this.buffers.hasReceivedBacklog();
  }

  private async runSealed<Value>(
    input: Uint8Array,
    prepare: (stage: SealedStage, input: Uint8Array) => Promise<Value>,
  ): Promise<Value> {
    let value!: Value;
    let preparation: Promise<PreparedGroupDocumentOperation> | undefined;
    try {
      await this.options.coordinator.runDocumentOperation(
        this.options.coordinator.documentContext,
        input,
        (captured, owned, signal, work) => {
          preparation = (async () => {
            const lease = this.authority(captured);
            const roster = this.options.requireGroupRosterMatch
              ? await this.prepareGroupRoster(captured, lease, work)
              : undefined;
            this.assertCurrentGroupRoster(roster);
            const staged = await prepare(
              {
                binding: {
                  documentId: this.documentId,
                  genesisId: this.genesisId,
                  authorityHead: lease.headId,
                  context: captured,
                },
                lease,
                material: await this.crypto.key(captured, work),
                work,
              },
              owned,
            );
            return {
              isAuthorizationCurrent: () =>
                !signal.aborted &&
                !this.closed &&
                !this.failed &&
                lease.isCurrent(),
              commit: () => {
                value = staged;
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

  /** Seal this member's accepted heads for peers to resend what it lacks. */
  createRedeliveryRequest(requesterPeer: string): Promise<Uint8Array> {
    return this.enqueue(
      0,
      () => async () => {
        this.assertActivated();
        return this.runSealed(new Uint8Array(), (stage) =>
          this.redeliveryManager.buildRedeliveryRequest(stage, requesterPeer),
        );
      },
      false,
      true,
    );
  }

  answerRedelivery(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<CoordinatedRedeliveryAnswer> {
    return this.redeliveryManager.answerRedelivery(frame, from);
  }

  unansweredRedeliveries(answer: CoordinatedRedeliveryAnswer): Uint8Array[] {
    return this.redeliveryManager.unansweredRedeliveries(answer);
  }

  get staleRedeliveryRequests(): number {
    return this.redeliveryManager.staleRedeliveryRequests;
  }

  createCatchUpRequest(): Promise<Uint8Array> {
    return this.catchUpManager.createCatchUpRequest();
  }

  createCatchUpCheckpoint(request: Uint8Array): Promise<Uint8Array> {
    return this.catchUpManager.createCatchUpCheckpoint(request);
  }

  applyCatchUpCheckpoint(checkpoint: Uint8Array): Promise<void> {
    return this.catchUpManager.applyCatchUpCheckpoint(checkpoint);
  }

  needsJoinCatchUp(): boolean {
    return this.catchUpManager.needsJoinCatchUp(
      this.activated && !this.closed && !this.failed && !this.diverged,
    );
  }

  canRequestCatchUp(): boolean {
    return this.catchUpManager.canRequestCatchUp(
      this.activated && !this.closed && !this.failed && !this.diverged,
    );
  }

  resumeCatchUp(): void {
    this.catchUpManager.resumeCatchUp();
  }

  get topicCatchUpEnabled(): boolean {
    return this.catchUpManager.topicCatchUpEnabled;
  }

  get heldProgress(): number {
    return this.buffers.heldProgress;
  }

  get staleCatchUpRequests(): number {
    return this.catchUpManager.staleCatchUpRequests;
  }

  createTopicCatchUpRequest(requesterPeer: string): Promise<Uint8Array> {
    return this.catchUpManager.createTopicCatchUpRequest(requesterPeer);
  }

  answerTopicCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<Uint8Array | undefined> {
    return this.catchUpManager.answerTopicCatchUp(frame, from);
  }

  receiveTopicCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<boolean> {
    return this.catchUpManager.receiveTopicCatchUp(frame, from);
  }

  receiveTopicCatchUpRefusal(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<boolean> {
    return this.catchUpManager.receiveTopicCatchUpRefusal(frame, from);
  }

  private sortedReceipts(
    context: GroupSecurityDocumentContext,
  ): Map<string, Receipt> {
    return new Map(
      [...this.receiptsAt(context)].sort(([a], [b]) =>
        a < b ? -1 : a === b ? 0 : 1,
      ),
    );
  }

  private receiptsAt(
    context: GroupSecurityDocumentContext,
  ): Map<string, Receipt> {
    return this.receiptsContext &&
      documentContextsMatch(this.receiptsContext, context)
      ? this.receipts
      : new Map();
  }

  private authority(context: GroupSecurityDocumentContext) {
    return captureDocumentAuthorityLease(
      this.options.authority.capture(context),
      bytesToHex(this.options.coordinator.localMemberId),
    );
  }

  private async apply(
    input?: Uint8Array,
    change?: Change,
    message = '',
    decrypted?: AdmittedFrame,
    resend?: OwnFrame,
  ): Promise<Uint8Array> {
    const context = this.options.coordinator.documentContext;
    const receipts = this.receiptsAt(context);
    let journal: PreparedDocumentJournal | undefined;
    let commitAttempted = false;
    let acceptedAuthorityLease: (() => boolean) | undefined;
    let plan: PreparedDocumentChange<Changes> | undefined;
    let preparation: Promise<unknown> | undefined;
    let tail: OutboxTail | undefined,
      rows: number | undefined;
    const maxRows =
      this.options.journal && !resend ? MAX_PUBLICATIONS - 1 : MAX_PUBLICATIONS;
    if (input === undefined && this.options.joinPublications) {
      if (this.ledger.outboxTail === undefined)
        await this.ledger.loadOutboxTail();
      tail = this.ledger.outboxTail ?? undefined;
      rows = tail?.rows ?? 0;
      if (!tail && rows >= maxRows) throw new DocumentPublicationBacklogError();
    }
    let outbound: Uint8Array | undefined,
      merged = false;
    let committed = false,
      replay = false;
    let held: HeldReason | undefined;
    let ownChanges: Uint8Array | undefined,
      ownPaths: DocumentWritePaths | undefined;
    let dependenciesReady: (() => boolean) | undefined;
    let result: Uint8Array = new Uint8Array();
    try {
      await this.options.coordinator.runDocumentOperation(
        context,
        input ?? new Uint8Array(),
        (captured, owned, signal, work) => {
          const task = async () => {
            const lease = this.authority(captured);
            const roster = this.options.requireGroupRosterMatch
              ? await this.prepareGroupRoster(captured, lease, work)
              : undefined;
            const material = await this.crypto.key(captured, work);
            const aad = documentContentAAD(
              this.documentId,
              captured,
              lease.headId,
            );
            let unsigned: Uint8Array,
              signedContent: Uint8Array,
              memberId: Uint8Array,
              sequence: number,
              parent: Uint8Array;
            let member: CapturedDocumentMember;
            if (input !== undefined) {
              const envelope = decodeEncryptedDocumentContent(owned);
              if (!equalBytes(envelope.epochTag, material.epochTag))
                throw new Error('Document epoch is unavailable');
              const plaintext =
                decrypted &&
                documentContextsMatch(decrypted.context, captured) &&
                equalBytes(decrypted.aad, aad)
                  ? decrypted.plaintext
                  : new Uint8Array(
                      (
                        await work.observe<ArrayBuffer>(
                          (async () =>
                            crypto.subtle.decrypt(
                              {
                                name: 'AES-GCM',
                                iv: envelope.nonce as Uint8Array<ArrayBuffer>,
                                additionalData: aad as Uint8Array<ArrayBuffer>,
                              },
                              material.key,
                              envelope.ciphertext as Uint8Array<ArrayBuffer>,
                            ))(),
                        )
                      ).value,
                    );
              signedContent = plaintext;
              const signed = decodeSignedDocumentContent(signedContent);
              unsigned = signed.unsigned;
              const frame = decodeDocumentContent(unsigned);
              if (
                frame.documentId !== this.documentId ||
                !equalBytes(frame.genesisId, this.genesisId) ||
                !equalBytes(frame.authorityHead, lease.headId) ||
                !documentContextsMatch(frame.context, captured)
              )
                throw new Error('Document content context mismatch');
              memberId = frame.memberId;
              sequence = frame.sequence;
              parent = frame.parent;
              const found = lease.members.get(bytesToHex(memberId));
              if (
                !found ||
                !contentRolePermits(found.role, frame.kind === 'snapshot')
              )
                throw new Error('Document writer is unauthorized');
              member = found;
              const { value: key } = await work.observe<PublicKey>(
                this.auth.deserializePublicKey(member.publicKey),
              );
              const { value: canonical } = await work.observe<string>(
                this.auth.serializePublicKey(key),
              );
              if (canonical !== member.publicKey)
                throw new Error('Noncanonical document signer');
              const { value: verified } = await work.observe<boolean>(
                this.auth.verify(
                  unsigned.slice(),
                  key,
                  signed.signature.slice(),
                ),
              );
              if (verified !== true)
                throw new Error('Invalid document content signature');
              if (frame.kind !== 'change')
                throw new Error(
                  'Unsolicited document snapshots are not accepted',
                );
              const accepted = receipts.get(bytesToHex(memberId));
              const admission = admitContentSequence(
                sequence,
                accepted?.sequence ?? 0,
                equalBytes(parent, accepted?.hash ?? ZERO_HASH),
              );
              if (admission === 'replay') replay = true;
              else if (admission === 'gap') held = 'gap';
              else if (admission !== 'apply')
                throw new Error('Document causal prefix is missing or forked');
              if (!replay && !held) {
                this.assertCurrentGroupRoster(roster);
                try {
                  plan = this.session.prepareRemote(
                    this.serializer.deserializeChanges(frame.changes),
                    {
                      inspectOperations:
                        lease.writePaths.get(member.id) !== undefined,
                    },
                  );
                } catch (error) {
                  if (!(error instanceof DocumentCausalDependencyError))
                    throw error;
                  held = 'dependency';
                  dependenciesReady = error.ready;
                }
              }
            } else {
              memberId = this.options.coordinator.localMemberId;
              const found = lease.members.get(bytesToHex(memberId));
              if (!found || !contentRolePermits(found.role, false)) {
                if (resend) throw new ResendDeniedError();
                throw new Error('Local document member cannot write');
              }
              member = found;
              const { value: ownKey } = await work.observe<string>(
                this.auth.serializePublicKey(this.publicKey),
              );
              if (ownKey !== member.publicKey)
                throw new Error('Document signing identity mismatch');
              const accepted = receipts.get(bytesToHex(memberId));
              if (accepted?.sequence === Number.MAX_SAFE_INTEGER)
                throw new Error('Document sequence is exhausted');
              sequence = nextContentSequence(accepted?.sequence ?? 0);
              parent = accepted?.hash ?? ZERO_HASH;
              this.assertCurrentGroupRoster(roster);
              const scope = lease.writePaths.get(member.id);
              if (resend === undefined) {
                plan = this.session.prepareLocal(message, change!, {
                  inspectOperations: scope === undefined ? 'record' : true,
                });
                assertDocumentOperationsAllowed(plan, scope);
                ownPaths = plan.operationPaths
                  ? this.ledger.sharedPaths(
                      recordDocumentOperationPaths(plan.operationPaths()),
                    )
                  : WHOLE_DOCUMENT;
              } else {
                if (scope !== undefined) {
                  if (uninspected(resend.paths)) throw new ResendDeniedError();
                  try {
                    assertDocumentOperationsAllowed(
                      {
                        operationPaths: () => resend.paths,
                      } as PreparedDocumentChange<Changes>,
                      scope,
                    );
                  } catch {
                    throw new ResendDeniedError();
                  }
                }
                ownPaths = resend.paths;
              }
              const changes = copyUnsharedUint8Array(
                resend?.changes ??
                  this.serializer.serializeChanges(plan!.changes),
                0,
                MAX_DOCUMENT_CONTENT_BYTES,
                'document delta',
              );
              ownChanges = changes;
              unsigned = encodeDocumentContent({
                documentId: this.documentId,
                genesisId: this.genesisId,
                authorityHead: lease.headId,
                context: captured,
                memberId,
                sequence,
                parent,
                kind: 'change',
                changes,
              });
              const { value: rawSignature } = await work.observe<Uint8Array>(
                this.auth.sign(unsigned.slice(), this.privateKey),
              );
              const signature = copyUnsharedUint8Array(
                rawSignature,
                1,
                1024,
                'document signature',
              );
              const { value: verified } = await work.observe<boolean>(
                this.auth.verify(
                  unsigned.slice(),
                  this.publicKey,
                  signature.slice(),
                ),
              );
              if (verified !== true)
                throw new Error(
                  'Local document signature does not match its authority',
                );
              const signed = encodeSignedDocumentContent(unsigned, signature),
                nonce = crypto.getRandomValues(new Uint8Array(12));
              signedContent = signed;
              const { value: ciphertext } = await work.observe<ArrayBuffer>(
                (async () =>
                  crypto.subtle.encrypt(
                    {
                      name: 'AES-GCM',
                      iv: nonce,
                      additionalData: aad as Uint8Array<ArrayBuffer>,
                    },
                    material.key,
                    signed as Uint8Array<ArrayBuffer>,
                  ))(),
              );
              result = encodeEncryptedDocumentContent(
                material.epochTag,
                nonce,
                new Uint8Array(ciphertext),
              );
              if (this.options.persistPublications) {
                merged =
                  !!this.options.joinPublications &&
                  tail !== undefined &&
                  tail.frames < MAX_DOCUMENT_PUBLICATION_FRAMES &&
                  tail.bytes.length + result.length <=
                    MAX_JOINED_PUBLICATION_BYTES &&
                  equalBytes(tail.aad, aad) &&
                  equalBytes(
                    documentFrameEpochTag(tail.bytes),
                    material.epochTag,
                  ) &&
                  (!!this.options.journal ||
                    (this.ledger.publications.length !== 0 &&
                      equalBytes(
                        this.ledger.publications.at(-1)!,
                        tail.bytes,
                      )));
                outbound = merged ? concatFrames(tail!.bytes, result) : result;
                if (!merged && rows !== undefined && rows >= maxRows)
                  throw new DocumentPublicationBacklogError();
                if (
                  this.options.journal &&
                  !resend &&
                  this.ledger.unsentPathBytes +
                    this.ledger.addedPathBytes(ownPaths!, new Set()) >
                    MAX_CARRIED_PATH_BYTES
                )
                  throw new DocumentPublicationBacklogError();
                if (!resend)
                  this.ledger.assertControllerBacklog(
                    captured,
                    ownPaths!,
                    changes.length,
                  );
                if (!this.options.journal) {
                  const queued = this.ledger.publications.reduce(
                    (sum, frame) => sum + frame.length,
                    0,
                  );
                  if (
                    (!merged &&
                      this.ledger.publications.length >= MAX_PUBLICATIONS) ||
                    queued -
                      (merged ? tail!.bytes.length : 0) +
                      outbound.length >
                      MAX_PUBLICATION_BYTES
                  )
                    throw new DocumentPublicationBacklogError();
                }
              }
            }
            if (!replay && !held && input !== undefined)
              assertDocumentOperationsAllowed(
                plan!,
                lease.writePaths.get(member.id),
              );
            const { value: digest } = await work.observe<ArrayBuffer>(
              (async () =>
                crypto.subtle.digest(
                  'SHA-256',
                  unsigned as Uint8Array<ArrayBuffer>,
                ))(),
            );
            const hash = new Uint8Array(digest);
            if (held)
              throw new HeldDocumentFrame(
                held,
                captured,
                bytesToHex(memberId),
                sequence,
                hash,
                dependenciesReady,
              );
            const accepted = receipts.get(bytesToHex(memberId));
            if (
              replay &&
              accepted?.sequence === sequence &&
              !equalBytes(accepted.hash, hash)
            )
              throw new Error('Document author equivocated');
            if (!replay && this.options.journal) {
              const checkpoint = this.options.journal.needsCheckpoint;
              const snapshot = plan
                ? plan.snapshot
                : this.crdt.getSnapshot &&
                  (() => this.crdt.getSnapshot!(this.session.document));
              if (checkpoint && !snapshot)
                throw new Error(
                  'CRDT provider cannot checkpoint accepted state',
                );
              const changes = checkpoint
                ? this.serializer.serializeChanges(snapshot!())
                : input === undefined
                  ? ownChanges!
                  : this.serializer.serializeChanges(plan!.changes);
              const nextReceipts = new Map(receipts);
              nextReceipts.set(bytesToHex(memberId), { sequence, hash });
              const persistedReceipts = checkpoint
                ? receiptEntries(nextReceipts)
                : [{ memberId, sequence, hash }];
              const carriedFrames = checkpoint
                ? (
                    await work.observe<DocumentJournalCarriedFrame[]>(
                      this.ledger.checkpointCarry(
                        input === undefined
                          ? {
                              context: captured,
                              sequence,
                              nonce: documentFrameNonce(result),
                              changes: ownChanges!,
                              operationPaths: ownPaths!,
                              authorityHead: lease.headId,
                              parent,
                              hash,
                            }
                          : undefined,
                      ),
                    )
                  ).value
                : undefined;
              const { value } = await work.observe<PreparedDocumentJournal>(
                this.options.journal.prepare({
                  checkpoint,
                  context: captured,
                  changes,
                  receipts: persistedReceipts,
                  authorityHead: lease.headId,
                  authorityRecords:
                    checkpoint || this.persistedAuthorityLease?.() !== true
                      ? (this.options.authority.exportRecords?.() ?? [])
                      : [],
                  ...(checkpoint
                    ? carriedFrames?.length
                      ? { carriedFrames }
                      : {}
                    : {
                        operationPaths: input === undefined ? ownPaths! : [],
                        ...(input === undefined
                          ? { frameNonce: documentFrameNonce(result) }
                          : {}),
                      }),
                  ...(outbound ? { outboundFrame: outbound } : {}),
                  ...(merged ? { replacesPublication: tail!.bytes } : {}),
                }),
              );
              journal = value;
              acceptedAuthorityLease = lease.isCurrent;
            }
            if (signal.aborted) throw new Error('Document preparation aborted');
            return {
              isAuthorizationCurrent: () =>
                !this.closed &&
                !this.failed &&
                lease.isCurrent() &&
                (replay || resend !== undefined || plan!.isCurrent()),
              commit: () => {
                this.rosterBinding = roster;
                if (replay) {
                  this.buffers.observeRetained(
                    captured,
                    bytesToHex(memberId),
                    sequence,
                  );
                  return;
                }
                commitAttempted = true;
                plan?.commit();
                this.holdsContent = true;
                this.contentVersion++;
                this.receipts = receipts;
                this.receiptsContext = captured;
                this.receipts.set(bytesToHex(memberId), {
                  sequence,
                  hash,
                });
                this.buffers.retain(captured, bytesToHex(memberId), {
                  sequence,
                  hash,
                  signed: signedContent,
                  frame: input === undefined ? result.slice() : owned,
                });
                if (input !== undefined) {
                  this.ledger.markRemote(captured);
                  this.buffers.noteRemoteFrameApplied(bytesToHex(memberId));
                }
                if (input === undefined) {
                  const nonce = documentFrameNonce(result);
                  if (outbound)
                    this.ledger.markUnsent(
                      nonce,
                      ownPaths!,
                      ownChanges!.length,
                    );
                  this.ledger.recordOwn({
                    context: captured,
                    order: resend?.order ?? ++this.ledger.ownOrder,
                    sequence,
                    changes: ownChanges!,
                    paths: ownPaths!,
                    nonce,
                    authorityHead: lease.headId,
                    parent,
                    hash,
                  });
                }
                committed = true;
                if (outbound) {
                  if (!this.options.journal) {
                    if (merged) this.ledger.publications.pop();
                    this.ledger.publications.push(outbound.slice());
                  }
                  this.ledger.outboxTail = {
                    bytes: outbound,
                    frames: merged ? tail!.frames + 1 : 1,
                    aad,
                    rows: merged ? rows! : (rows ?? 0) + 1,
                  };
                }
                if (input !== undefined) result = hash;
              },
            };
          };
          preparation = task();
          return preparation as Promise<PreparedGroupDocumentOperation>;
        },
      );
      if (committed) {
        await journal?.commit();
        if (journal) this.persistedAuthorityLease = acceptedAuthorityLease;
      }
      return result;
    } catch (error) {
      if (commitAttempted) this.failed = true;
      else if (
        outbound &&
        error instanceof DocumentJournalCapacityError &&
        !(error instanceof DocumentPublicationBacklogError) &&
        (await this.ledger.outboxIsFull(outbound.length))
      )
        throw new DocumentPublicationBacklogError();
      throw error;
    } finally {
      await preparation?.then(
        () => {},
        () => {},
      );
      plan?.discard();
      try {
        await journal?.discard();
      } catch {
        this.failed = true;
        throw new Error('Document journal cleanup failed; reopen is required');
      }
    }
  }

  private async recover(): Promise<void> {
    if (this.recovered) return;
    try {
      const records = (await this.options.journal?.restore()) ?? [];
      if (this.options.journal?.diverged) {
        this.diverged = true;
        throw new DocumentDivergedError();
      }
      for (const record of records) {
        if (this.options.authority.extendsHead(record.authorityHead) !== true)
          throw new Error(
            'Configured authority forks the accepted document history',
          );
      }
      const queued =
        this.options.persistPublications && this.options.journal
          ? await this.ledger.queuedFrames()
          : undefined;
      const retired: OwnContextFrames[] = [];
      const shared = new Map<DocumentWritePaths, DocumentWritePaths>(),
        byContent = new Map<string, DocumentWritePaths>();
      const restoreOwn = (restored: Omit<OwnFrame, 'order'>) => {
        let paths = shared.get(restored.paths);
        if (paths === undefined) {
          const key = JSON.stringify(restored.paths);
          paths = byContent.get(key) ?? restored.paths;
          byContent.set(key, paths);
          shared.set(restored.paths, paths);
        }
        const frame = { ...restored, paths };
        if (queued && outboxHolds(queued, frame.nonce))
          this.ledger.markUnsent(
            frame.nonce!,
            frame.paths,
            frame.changes.length,
          );
        const replaced = this.ledger.recordOwn({
          ...frame,
          order: ++this.ledger.ownOrder,
        });
        if (replaced) retired.push(replaced);
      };
      for (const record of records) {
        if (record.receipts.length !== 0) this.holdsContent = true;
        this.contentVersion++;
        for (const frame of record.carriedFrames ?? [])
          restoreOwn({
            context: frame.context,
            sequence: frame.sequence,
            changes: frame.changes,
            paths: frame.operationPaths,
            nonce: frame.nonce,
            authorityHead: frame.authorityHead,
            parent: frame.parent,
            hash: frame.hash,
          });
        const changes = this.serializer.deserializeChanges(record.changes);
        if (record.checkpoint && !this.session.prepareSnapshot)
          throw new Error('CRDT provider cannot restore a checkpoint');
        const plan = record.checkpoint
          ? this.session.prepareSnapshot!(changes)
          : this.session.prepareRemote(changes);
        try {
          const same =
            this.receiptsContext &&
            documentContextsMatch(this.receiptsContext, record.context);
          const receipts =
            record.checkpoint || !same
              ? new Map<string, Receipt>()
              : new Map(this.receipts);
          for (const receipt of record.receipts) {
            const id = bytesToHex(receipt.memberId);
            const parent = receipts.get(id)?.hash ?? ZERO_HASH;
            if (
              !record.checkpoint &&
              admitContentSequence(
                receipt.sequence,
                receipts.get(id)?.sequence ?? 0,
                true,
              ) !== 'apply'
            )
              throw new Error('Journal replay prefix is invalid');
            receipts.set(id, {
              sequence: receipt.sequence,
              hash: receipt.hash,
            });
            if (
              !record.checkpoint &&
              id !== bytesToHex(this.options.coordinator.localMemberId)
            )
              this.ledger.markRemote(record.context);
            if (
              !record.checkpoint &&
              id === bytesToHex(this.options.coordinator.localMemberId)
            )
              restoreOwn({
                context: record.context,
                sequence: receipt.sequence,
                changes: record.changes,
                paths: record.operationPaths!,
                ...(record.frameNonce ? { nonce: record.frameNonce } : {}),
                authorityHead: record.authorityHead,
                parent,
                hash: receipt.hash,
              });
          }
          if (receipts.size > 256)
            throw new Error('Journal receipt bound exceeded');
          plan.commit();
          this.receipts = receipts;
          this.receiptsContext = record.context;
        } finally {
          plan.discard();
        }
      }
      const moved =
        this.ledger.own &&
        !documentContextsMatch(
          this.ledger.own.context,
          this.options.coordinator.documentContext,
        );
      if ((retired.length !== 0 || moved) && queued) {
        for (const own of retired) this.ledger.queueRetired(own, queued, true);
        if (moved) this.ledger.queueRetired(this.ledger.own, queued);
      }
      this.recovered = true;
    } catch (error) {
      this.failed = true;
      throw error;
    }
  }

  async applyAuthorityUpdate(
    encoded: Uint8Array,
  ): Promise<CoordinatedAuthorityUpdateResult> {
    return (
      (await this.queueAuthorityUpdate(encoded, false)) ?? {
        resent: 0,
        waiting: this.ledger.resendQueue.length,
        skipped: 0,
        dropped: 0,
        diverged: false,
      }
    );
  }

  async applyAuthorityUpdateBeforeOpen(encoded: Uint8Array): Promise<void> {
    await this.queueAuthorityUpdate(encoded, true);
  }

  private queueAuthorityUpdate(
    encoded: Uint8Array,
    beforeOpen: boolean,
  ): Promise<CoordinatedAuthorityUpdateResult | undefined> {
    try {
      const length = unsharedUint8ArrayByteLength(
        encoded,
        1,
        MAX_DOCUMENT_SECURITY_FRAME_BYTES,
        'authority update',
      );
      return this.enqueue(length, () => {
        const owned = copyUnsharedUint8Array(
          encoded,
          length,
          length,
          'authority update',
        );
        return async () => {
          if (beforeOpen) {
            if (!this.options.requireGroupRosterMatch || this.activated)
              throw new Error(
                'Only an unopened strict document can recover authority',
              );
            await this.recover();
          } else {
            this.assertActivated();
          }
          const retired = beforeOpen ? undefined : this.ledger.own;
          const authority = this.options.authority;
          if (this.options.requireGroupRosterMatch) {
            if (!(authority instanceof DocumentAuthorityLog)) {
              throw new Error(
                'Strict group roster matching requires a signed document authority log',
              );
            }
            const before = beforeOpen ? this.ledger.own : undefined;
            await this.applyStrictAuthorityUpdate(authority, owned);
            if (!beforeOpen && !this.holdsContent)
              this.catchUpManager.joining = !this.catchUpManager.controlsCatchUp(
                this.authority(this.options.coordinator.documentContext),
              );
            if (beforeOpen) {
              this.ledger.queueRetired(
                before,
                await this.ledger.queuedFrames(),
              );
              return undefined;
            }
            return this.resendRetired(retired);
          }
          if (!authority.applyUpdate)
            throw new Error(
              'Document authority does not support signed transitions',
            );
          await authority.applyUpdate(this.options.coordinator, owned);
          if (this.options.journal) {
            try {
              await this.checkpointAuthority(
                this.options.coordinator.documentContext,
              );
            } catch (error) {
              this.failed = true;
              throw error;
            }
          }
          return this.resendRetired(retired);
        };
      });
    } catch (error) {
      return Promise.reject(error);
    }
  }

  private async applyStrictAuthorityUpdate(
    authority: DocumentAuthorityLog<PrivateKey, PublicKey, DocumentKey>,
    encoded: Uint8Array,
  ): Promise<void> {
    const proposal = await authority.prepareRosterUpdate(
      this.options.coordinator,
      encoded,
      {
        readLocalPublicKey: () => this.auth.serializePublicKey(this.publicKey),
        isCurrent: () => !this.closed && !this.failed,
      },
    );
    const binding: DocumentGroupRosterBinding = {
      context: proposal.context,
      authorityHead: proposal.authorityHead,
      isCurrent: proposal.isInstalled,
    };
    try {
      if (this.options.journal)
        await this.checkpointAuthority(proposal.context, proposal);

      this.assertUsable();
      if (
        !proposal.isReserved() ||
        !documentContextsMatch(
          proposal.context,
          this.options.coordinator.documentContext,
        )
      ) {
        throw new Error('Document authority changed before live installation');
      }
      proposal.commit();
      this.rosterBinding = binding;
    } catch (error) {
      this.failed = true;
      throw error;
    } finally {
      proposal.discard();
    }
  }

  private async checkpointAuthority(
    context: GroupSecurityDocumentContext,
    proposal?: PreparedDocumentRosterUpdate,
  ): Promise<void> {
    let prepared: PreparedDocumentJournal | undefined;
    let authorityLease: (() => boolean) | undefined;
    let preparation: Promise<unknown> | undefined;
    try {
      await this.options.coordinator.runDocumentOperation(
        context,
        new Uint8Array(),
        (captured, _input, _signal, work) => {
          preparation = (async () => {
            const lease = proposal ? undefined : this.authority(captured);
            authorityLease = proposal?.isInstalled ?? lease!.isCurrent;
            const isAuthorizationCurrent =
              proposal?.isReserved ?? lease!.isCurrent;
            if (!this.crdt.getSnapshot)
              throw new Error(
                'CRDT provider cannot checkpoint role transitions',
              );
            const changes = this.serializer.serializeChanges(
              this.crdt.getSnapshot(this.session.document),
            );
            const { value: carried } = await work.observe<
              DocumentJournalCarriedFrame[]
            >(this.ledger.checkpointCarry());
            const { value } = await work.observe<PreparedDocumentJournal>(
              this.options.journal!.prepare({
                checkpoint: true,
                context: captured,
                changes,
                receipts: [],
                authorityHead: proposal?.authorityHead ?? lease!.headId,
                authorityRecords:
                  proposal?.authorityRecords ??
                  this.options.authority.exportRecords?.() ??
                  [],
                ...(carried.length ? { carriedFrames: carried } : {}),
              }),
            );
            prepared = value;
            return {
              isAuthorizationCurrent: () =>
                !this.closed && !this.failed && isAuthorizationCurrent(),
              commit: () => {
                this.receipts = new Map();
                this.receiptsContext = captured;
                this.buffers.dropRetained();
              },
            };
          })();
          return preparation as Promise<PreparedGroupDocumentOperation>;
        },
      );
      await prepared!.commit();
      this.persistedAuthorityLease = authorityLease;
    } finally {
      await preparation?.then(
        () => {},
        () => {},
      );
      await prepared?.discard();
    }
  }

  private resendRetired(
    retired: OwnContextFrames | undefined,
  ): Promise<CoordinatedAuthorityUpdateResult> {
    return this.ledger.resendRetired(
      retired,
      async (entry) => {
        await this.apply(undefined, undefined, '', undefined, entry);
      },
      () => {
        this.diverged = true;
      },
      () => {
        this.failed = true;
      },
    );
  }

  private drainResend(): Promise<CoordinatedAuthorityUpdateResult> {
    return this.ledger.drainResend(
      async (entry) => {
        await this.apply(undefined, undefined, '', undefined, entry);
      },
      () => {
        this.diverged = true;
      },
      () => {
        this.failed = true;
      },
    );
  }

  continueResend(): Promise<boolean> {
    if (this.ledger.resendQueue.length === 0) return Promise.resolve(false);
    return this.enqueue(
      0,
      () => async () => {
        this.assertActivated();
        try {
          return (await this.drainResend()).resent > 0;
        } catch {
          return false;
        }
      },
      false,
      true,
    );
  }

  assertPublicationDispatchAllowed(
    binding = this.rosterBinding,
    draining = true,
  ): void {
    if (!this.options.requireGroupRosterMatch) return;
    this.assertUsable(draining);
    this.assertActivated();
    this.assertCurrentGroupRoster(binding);
  }

  captureStrictNotificationGuard(): (() => boolean) | undefined {
    if (!this.options.requireGroupRosterMatch) return undefined;
    const binding = this.rosterBinding;
    return () => {
      if (!binding || this.rosterBinding !== binding) return false;
      try {
        this.assertPublicationDispatchAllowed(binding, false);
        return true;
      } catch {
        return false;
      }
    };
  }

  pendingPublications(): Promise<ReadonlyArray<Uint8Array>> {
    return this.enqueue(
      0,
      () => async () => {
        this.assertActivated();
        const binding = this.rosterBinding;
        return this.ledger.pendingPublicationsBody(() =>
          this.assertPublicationDispatchAllowed(binding),
        );
      },
      true,
    );
  }

  publicationDispatched(
    row: Uint8Array,
    sent: Uint8Array,
    recipients: readonly string[] | undefined,
  ): Promise<boolean> {
    try {
      const length = unsharedUint8ArrayByteLength(
        row,
        1,
        MAX_DOCUMENT_SECURITY_FRAME_BYTES,
        'published document frame',
      );
      return this.enqueue(
        length,
        () => {
          const owned = copyUnsharedUint8Array(
            row,
            length,
            length,
            'published document frame',
          );
          const ids = splitDocumentPublication(sent).map((frame) =>
            bytesToHex(documentFrameNonce(frame)),
          );
          const peers = recipients?.map(String);
          return async () => {
            this.assertActivated();
            return this.ledger.publicationDispatchedBody(owned, ids, peers);
          };
        },
        true,
        true,
      );
    } catch (error) {
      return Promise.reject(error);
    }
  }

  dispatchablePublications(): Promise<{
    readonly publications: ReadonlyArray<{
      readonly row: Uint8Array;
      readonly send: Uint8Array;
    }>;
    readonly dropped: number;
    readonly waiting: boolean;
    readonly undelivered: boolean;
  }> {
    return this.enqueue(
      0,
      () => async () => {
        this.assertActivated();
        const binding = this.rosterBinding;
        return this.ledger.dispatchablePublicationsBody(() =>
          this.assertPublicationDispatchAllowed(binding),
        );
      },
      true,
      true,
    );
  }

  hasQueuedPublications(): Promise<boolean | undefined> {
    return this.enqueue(
      0,
      () => async () => {
        this.assertActivated();
        return this.ledger.hasQueuedPublicationsValue();
      },
      true,
      true,
    );
  }

  close(): Promise<void> {
    this.closed = true;
    this.activated = false;
    this.buffers.close();
    this.rosterBinding = undefined;
    this.catchUpManager.clear();
    this.crypto.clear();
    return this.tail.then(() => {
      this.buffers.clearHeld();
      this.session.close();
    });
  }
}
