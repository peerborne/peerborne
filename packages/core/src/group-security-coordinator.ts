import { isWellFormedUtf16 } from './internal/canonical-encoding.js';
import {
  GroupDocumentOperationGate,
  GroupDocumentOperationError,
  GroupDocumentOperationBudget,
  type GroupDocumentOperationOptions,
  type PreparedGroupDocumentOperation,
  type GroupDocumentPreparationWork,
} from './group-document-operation.js';
import {
  CreateGroupCommitInput,
  CreateGroupInput,
  EncryptedGroupState,
  EncryptedKeyPackageState,
  GroupSecurityRemovedApplyResult,
  GroupSecurityCommit,
  GroupKeyPackage,
  GroupSecurityProvider,
  GroupSecurityPublicState,
  GroupStateProtector,
  GroupWelcome,
  JoinGroupInput,
  appliedGroupMembershipDeltaHash,
} from './group-security-provider.js';
import {
  DurableGroupStateStore,
  GroupStateOutboxEntry,
  GroupStateReplayEntry,
  GroupStateStoreKey,
  GroupStateStoreSnapshot,
} from './group-state-store.js';
import {
  DurableGroupSecurityRollbackAnchor,
  GroupSecurityRollbackAnchorValue,
  cloneGroupSecurityRollbackAnchor,
  groupSecurityRollbackAnchorsEqual,
} from './group-security-rollback-anchor.js';
import { GroupSecurityDurableAcceptance } from './group-security-durable-acceptance.js';
import { groupSecurityStoreSnapshotCommitment } from './group-security-store-commitment.js';
import {
  MEMBERSHIP_CONTROL_VERSION,
  MembershipControlAuthorizer,
  MembershipControlRecord,
  MembershipControlSigner,
  UnsignedMembershipControlRecord,
  serializeMembershipControlRecord,
  signMembershipControlRecord,
} from './membership-control-record.js';
import { bytesToHex } from './internal/hex.js';
import {
  concatBytes,
  equalBytes,
  optionalEqualBytes,
} from './internal/bytes.js';
import { lengthPrefixed16 } from './internal/big-endian.js';
import { sameProtocol } from './internal/protocol-identifier.js';
import {
  AmbiguousStoreFailure,
  CoordinatorView,
  CreatePendingKeyPackageInput,
  DEFAULT_GROUP_SECURITY_MAX_OUTBOX_ENTRIES,
  DEFAULT_GROUP_SECURITY_MAX_REPLAY_ENTRIES,
  DEFAULT_GROUP_SECURITY_OUTBOX_DELIVERY_TIMEOUT_MS,
  DEFAULT_GROUP_SECURITY_REPLAY_WINDOW_EPOCHS,
  GroupDocumentEncryptionMaterial,
  GroupSecurityBootstrapControlInput,
  GroupSecurityControlInput,
  GroupSecurityCoordinatorConfig,
  GroupSecurityCoordinatorError,
  GroupSecurityDelivery,
  GroupSecurityDocumentContext,
  GroupSecurityDocumentPreparation,
  GroupSecurityFlushResult,
  GroupSecurityJoinInvitation,
  GroupSecurityStateCommitment,
  GroupSecurityTransitionResult,
  MAX_IDENTITY_BYTES,
  TrackControlWork,
  fail,
  normalizeFailure,
} from './group-security-coordinator-types.js';
import {
  assertEnvelopeMatchesKey,
  assertPublicStateMatchesKey,
  assertSamePublicState,
  captureCommitInput,
  captureControlInput,
  captureWelcomeInputs,
  cloneBootstrapControlInput,
  cloneCommit,
  cloneControlRecord,
  cloneCreateGroupCommitInput,
  cloneCreateGroupInput,
  cloneCreateKeyPackageInput,
  cloneCreatePendingKeyPackageInput,
  cloneGroupSecurityApplyResult,
  cloneGroupSecurityCommitResult,
  cloneGroupSecurityControlInput,
  cloneJoinInvitation,
  cloneKeyPackage,
  clonePublicState,
  cloneStoreKey,
  cloneWelcome,
  copyControlRecordBytes,
  documentContextsEqual,
  exactOwnDataValues,
  fromHex,
  requireSingleAppliedMembershipChange,
  sameKeyPackage,
  snapshotControlRecord,
  snapshotCoordinatorConfig,
  snapshotDocumentContext,
  snapshotEncryptedGroupState,
  snapshotExactArray,
  validateControlInput,
  validateEncryptedKeyPackage,
  validateFixedId,
  validateIdentity,
  validateKeyPackage,
  validateOutboxEntry,
  validateReplayEntry,
  validateRequestedMembershipIntent,
  validateWelcomes,
} from './group-security-snapshots.js';
import {
  canonicalGroupSecurityControlPayload,
  canonicalGroupSecurityState,
  groupStateTransactionCommitment,
  makeForkEvidence,
  pendingKeyPackageRequestCommitment,
  pruneReplayTransaction,
  replayIdsToPrune,
  requestDigestFromControlRecord,
  rollbackAnchorValue,
} from './group-security-control-binding.js';
import {
  GroupSecurityProviderLifecycle,
  withProviderLifecycle,
} from './group-security-provider-lifecycle.js';
import { GroupSecurityAnchoredStore } from './group-security-anchored-store.js';
import { GroupSecurityControlVerifier } from './group-security-control-verifier.js';
import { GroupSecurityOutboxFlusher } from './group-security-outbox-flusher.js';

export {
  GROUP_SECURITY_OUTBOX_KIND,
  DEFAULT_GROUP_SECURITY_MAX_OUTBOX_ENTRIES,
  DEFAULT_GROUP_SECURITY_MAX_REPLAY_ENTRIES,
  DEFAULT_GROUP_SECURITY_REPLAY_WINDOW_EPOCHS,
  DEFAULT_GROUP_SECURITY_OUTBOX_DELIVERY_TIMEOUT_MS,
  GroupSecurityCoordinatorError,
} from './group-security-coordinator-types.js';
export type {
  GroupSecurityDelivery,
  GroupSecurityOutboxCodec,
  GroupSecurityCoordinatorConfig,
  GroupSecurityDocumentContext,
  GroupDocumentEncryptionMaterial,
  GroupSecurityDocumentPreparation,
  GroupSecurityControlInput,
  GroupSecurityBootstrapControlInput,
  CreatePendingKeyPackageInput,
  GroupSecurityJoinInvitation,
  GroupSecurityTransitionResult,
  GroupSecurityFlushResult,
  GroupSecurityCoordinatorFailure,
} from './group-security-coordinator-types.js';
export {
  canonicalGroupSecurityCommit,
  canonicalGroupSecurityControlPayload,
  canonicalGroupSecurityState,
} from './group-security-control-binding.js';

const sharedControlBudget = new GroupDocumentOperationBudget(
  64,
  64 * 1024 * 1024,
);

/**
 * Serializes one group's state transitions and enforces bounded durable
 * outbox/replay retention. The injected store is otherwise intentionally
 * unbounded.
 */
export class GroupSecurityCoordinator {
  private mutationTail: Promise<unknown> = Promise.resolve();
  private outboxFlushTail: Promise<unknown> = Promise.resolve();
  private view!: CoordinatorView;

  private readonly provider: GroupSecurityProvider;
  private readonly store: DurableGroupStateStore;
  private readonly storeKey: GroupStateStoreKey;
  private readonly rollbackAnchor: DurableGroupSecurityRollbackAnchor;
  private readonly protector: GroupStateProtector;
  private readonly actorId: Uint8Array;
  private readonly signControlRecord: MembershipControlSigner;
  private readonly authorizeControl: MembershipControlAuthorizer;
  private readonly maxOutboxEntries: number;
  private readonly maxReplayEntries: number;
  private readonly replayWindowEpochs: bigint;
  private readonly documentOperations: GroupDocumentOperationGate;
  private readonly pendingControls: GroupDocumentOperationBudget;
  private readonly authenticatedControlRecords =
    new WeakSet<MembershipControlRecord>();
  private controlIngress: Promise<void> = Promise.resolve();

  private readonly providerLifecycle: GroupSecurityProviderLifecycle;
  private readonly anchoredStore: GroupSecurityAnchoredStore;
  private readonly controlVerifier: GroupSecurityControlVerifier;
  private readonly outboxFlusher: GroupSecurityOutboxFlusher;

  private constructor(config: GroupSecurityCoordinatorConfig) {
    const snapshot = snapshotCoordinatorConfig(config);
    this.provider = snapshot.provider;
    this.store = snapshot.store;
    this.storeKey = snapshot.storeKey;
    this.rollbackAnchor = snapshot.rollbackAnchor;
    this.protector = snapshot.protector;
    this.actorId = snapshot.actorId;
    this.signControlRecord = snapshot.signControlRecord;
    this.authorizeControl = snapshot.authorizeControl;
    this.maxOutboxEntries =
      snapshot.maxOutboxEntries ?? DEFAULT_GROUP_SECURITY_MAX_OUTBOX_ENTRIES;
    this.maxReplayEntries =
      snapshot.maxReplayEntries ?? DEFAULT_GROUP_SECURITY_MAX_REPLAY_ENTRIES;
    this.replayWindowEpochs =
      snapshot.replayWindowEpochs ??
      DEFAULT_GROUP_SECURITY_REPLAY_WINDOW_EPOCHS;
    const outboxDeliveryTimeoutMs =
      snapshot.outboxDeliveryTimeoutMs ??
      DEFAULT_GROUP_SECURITY_OUTBOX_DELIVERY_TIMEOUT_MS;
    const now = snapshot.now ?? Date.now;
    this.documentOperations = new GroupDocumentOperationGate(
      snapshot.maxDocumentOperations,
      snapshot.maxDocumentOperationBytes,
      snapshot.documentOperationTimeoutMs,
      undefined,
      snapshot.maxDocumentOperationInputBytes,
    );
    this.pendingControls = new GroupDocumentOperationBudget(
      snapshot.maxPendingControlOperations ?? 16,
      snapshot.maxPendingControlBytes ?? 16 * 1024 * 1024,
    );
    this.providerLifecycle = new GroupSecurityProviderLifecycle(
      this.provider,
      this.protector,
      this.storeKey,
    );
    this.anchoredStore = new GroupSecurityAnchoredStore({
      store: this.store,
      storeKey: this.storeKey,
      rollbackAnchor: this.rollbackAnchor,
      actorId: this.actorId,
      maxOutboxEntries: this.maxOutboxEntries,
      maxReplayEntries: this.maxReplayEntries,
      buildVerifiedView: (publicState, replay, outbox, recheck) =>
        this.controlVerifier.buildVerifiedView(
          publicState,
          replay,
          outbox,
          recheck,
        ),
    });
    this.controlVerifier = new GroupSecurityControlVerifier({
      storeKey: this.storeKey,
      actorId: this.actorId,
      replayWindowEpochs: this.replayWindowEpochs,
      verifyControlSignature: snapshot.verifyControlSignature,
      authorizeControl: this.authorizeControl,
      providerLifecycle: this.providerLifecycle,
      anchoredStore: this.anchoredStore,
    });
    this.outboxFlusher = new GroupSecurityOutboxFlusher({
      store: this.store,
      storeKey: this.storeKey,
      outboxCodec: snapshot.outboxCodec,
      outboxDeliveryTimeoutMs,
      replayWindowEpochs: this.replayWindowEpochs,
      now,
      anchoredStore: this.anchoredStore,
      controlVerifier: this.controlVerifier,
    });
  }

  /** Claims exclusive ownership of `config.provider` after a successful restore. */
  static async restore(
    config: GroupSecurityCoordinatorConfig,
  ): Promise<GroupSecurityCoordinator> {
    const coordinator = new GroupSecurityCoordinator(config);
    return withProviderLifecycle(coordinator.provider, true, async () => {
      await coordinator.restoreInternal();
      return coordinator;
    });
  }

  /** Claims exclusive ownership of `config.provider` after bootstrap. */
  static async bootstrap(
    config: GroupSecurityCoordinatorConfig,
    groupInput: CreateGroupInput,
    control: GroupSecurityBootstrapControlInput,
  ): Promise<GroupSecurityCoordinator> {
    const coordinator = new GroupSecurityCoordinator(config);
    const groupInputSnapshot = cloneCreateGroupInput(
      groupInput,
      coordinator.storeKey,
    );
    const controlSnapshot = cloneBootstrapControlInput(control);
    return withProviderLifecycle(coordinator.provider, true, async () => {
      await coordinator.bootstrapInternal(groupInputSnapshot, controlSnapshot);
      return coordinator;
    });
  }

  /** Serializes transient KeyPackage mutation without claiming the provider. */
  static async createPendingKeyPackage(
    config: GroupSecurityCoordinatorConfig,
    input: CreatePendingKeyPackageInput,
  ): Promise<GroupKeyPackage> {
    const coordinator = new GroupSecurityCoordinator(config);
    const inputSnapshot = cloneCreatePendingKeyPackageInput(
      input,
      coordinator.storeKey,
    );
    return withProviderLifecycle(coordinator.provider, false, () =>
      coordinator.createPendingKeyPackageInternal(inputSnapshot),
    );
  }

  /** Claims exclusive ownership of a fresh `config.provider` after joining. */
  static async joinFromInvitation(
    config: GroupSecurityCoordinatorConfig,
    invitation: GroupSecurityJoinInvitation,
  ): Promise<GroupSecurityCoordinator> {
    const coordinator = new GroupSecurityCoordinator(config);
    const invitationSnapshot = cloneJoinInvitation(
      invitation,
      coordinator.maxReplayEntries,
    );
    return withProviderLifecycle(coordinator.provider, true, async () => {
      await coordinator.joinFromInvitationInternal(invitationSnapshot);
      return coordinator;
    });
  }

  get publicState(): GroupSecurityPublicState {
    this.assertUsable();
    return clonePublicState(this.view.publicState);
  }

  /** Optimistic context. Admission independently checks the protected anchor. */
  get documentContext(): GroupSecurityDocumentContext {
    this.assertUsable();
    return {
      state: clonePublicState(this.view.publicState),
      controlHead: new Uint8Array(this.view.headRecordId),
    };
  }

  usesControlAuthorizer(authorizer: MembershipControlAuthorizer): boolean {
    return this.authorizeControl === authorizer;
  }

  /** Whether the provider reports its authenticated decrypting members. */
  get reportsAuthenticatedMembers(): boolean {
    return typeof this.provider.getAuthenticatedMemberIds === 'function';
  }

  get localMemberId(): Uint8Array {
    this.assertUsable();
    return new Uint8Array(this.actorId);
  }

  get currentControlRecord(): MembershipControlRecord {
    this.assertUsable();
    return cloneControlRecord(this.view.lastControlRecord);
  }

  get pendingDocumentOperations(): Readonly<{
    operations: number;
    bytes: number;
  }> {
    return this.documentOperations.budget.usage;
  }

  get pendingControlOperations(): Readonly<{
    operations: number;
    bytes: number;
  }> {
    return this.pendingControls.usage;
  }

  /**
   * Stage an authenticated, causally authorized document operation outside the
   * membership queue, then finalize synchronously against the same anchored
   * state. `prepare` is trusted: it must reject unauthenticated/unauthorized
   * input, avoid observable mutation, and return a pure synchronous current-
   * authorization guard and a nonthrowing synchronous finalizer. Its promise
   * must be safely observable native work and cover all work retaining the
   * input. Custom thenables fail closed. A throwing,
   * asynchronous, or non-void finalizer poisons this coordinator.
   * All visible mutation must finish synchronously; finalizers must not schedule
   * later mutation. Arbitrary callback correctness is a trusted boundary.
   *
   * CoordinatedDocument supplies the production content format, role policy
   * and replay journal. Other consumers must bind document identity, causal
   * parents and signing authority in their own preparation.
   */
  runDocumentOperation(
    expected: GroupSecurityDocumentContext,
    input: Uint8Array,
    prepare: (
      context: GroupSecurityDocumentContext,
      input: Uint8Array,
      signal: AbortSignal,
      work: GroupSecurityDocumentPreparation,
    ) => Promise<PreparedGroupDocumentOperation>,
    options?: GroupDocumentOperationOptions,
  ): Promise<void> {
    let expectedSnapshot: GroupSecurityDocumentContext;
    try {
      this.assertUsable();
      expectedSnapshot = snapshotDocumentContext(expected);
      if (typeof prepare !== 'function')
        throw new GroupDocumentOperationError('invalid-preparation');
    } catch (error) {
      return Promise.reject(error);
    }
    return this.documentOperations.run(
      input,
      {
        capture: (signal) =>
          this.runExclusive(async () => {
            if (signal.aborted)
              throw new GroupDocumentOperationError('aborted');
            const current = await this.anchoredDocumentContext();
            if (!documentContextsEqual(current, expectedSnapshot))
              throw new GroupDocumentOperationError('stale-context');
            return current;
          }),
        prepare: (captured, payload, signal, work) =>
          prepare(snapshotDocumentContext(captured), payload, signal, {
            observe: <T,>(value: unknown) => work.observe<T>(value),
            readAuthenticatedMemberIds: async () => {
              if (!work.isActive())
                throw new GroupDocumentOperationError('invalid-preparation');
              const pending = this.readAuthenticatedMemberIds(captured, work);
              return (await work.observe<readonly string[]>(pending)).value;
            },
            deriveEncryptionMaterial: (documentId) => {
              if (!work.isActive())
                return Promise.reject(
                  new GroupDocumentOperationError('invalid-preparation'),
                );
              const pending = this.deriveDocumentEncryptionMaterial(
                captured,
                documentId,
                work,
              );
              return work
                .observe<GroupDocumentEncryptionMaterial>(pending)
                .then(({ value }) => value);
            },
          }),
        commit: (captured, finish, signal) =>
          this.runExclusive(async () => {
            if (signal.aborted)
              throw new GroupDocumentOperationError('aborted');
            const current = await this.anchoredDocumentContext();
            finish(documentContextsEqual(current, captured));
          }),
        poison: () => {
          this.anchoredStore.poisonedReason = new Error(
            'document finalizer violated its contract',
          );
        },
      },
      options,
    );
  }

  private async anchoredDocumentContext(): Promise<GroupSecurityDocumentContext> {
    this.assertUsable();
    const expected = this.anchoredStore.requireCurrentRollbackAnchor();
    const actual = await this.anchoredStore.loadRollbackAnchor();
    this.anchoredStore.rejectRollbackTerminalState(actual);
    this.assertUsable();
    if (!groupSecurityRollbackAnchorsEqual(actual, expected))
      fail('rollback-detected', 'document operation anchor is not current');
    return this.documentContext;
  }

  private async readAuthenticatedMemberIds(
    expected: GroupSecurityDocumentContext,
    work: GroupDocumentPreparationWork,
  ): Promise<readonly string[]> {
    return this.runExclusive(async () => {
      const assertActive = () => {
        if (!work.isActive())
          throw new GroupDocumentOperationError('invalid-preparation');
      };
      assertActive();
      const anchored = await this.anchoredDocumentContext();
      assertActive();
      if (!documentContextsEqual(anchored, expected))
        throw new GroupDocumentOperationError('stale-context');
      const getMemberIds = this.provider.getAuthenticatedMemberIds;
      if (typeof getMemberIds !== 'function')
        throw new Error('Group provider cannot authenticate the document roster');
      const checkState = async () => {
        const { value } = await work.observe<GroupSecurityPublicState>(
          this.providerLifecycle.providerPublicStateSnapshot(),
        );
        assertActive();
        assertSamePublicState(value, expected.state);
      };
      await checkState();
      assertActive();
      const { value } = await work.observe<readonly Uint8Array[]>(
        getMemberIds.call(this.provider),
      );
      assertActive();
      const ids = snapshotExactArray(value, 'authenticated group members', 1, 256)
        .map((id) =>
          bytesToHex(
            copyControlRecordBytes(
              id as Uint8Array,
              'authenticated document member',
              32,
              32,
            ),
          ),
        )
        .sort();
      await checkState();
      assertActive();
      return ids;
    });
  }

  private async deriveDocumentEncryptionMaterial(
    expected: GroupSecurityDocumentContext,
    documentId: string,
    work: GroupDocumentPreparationWork,
  ): Promise<GroupDocumentEncryptionMaterial> {
    if (
      !work.isActive() ||
      typeof documentId !== 'string' ||
      documentId.length === 0 ||
      documentId.length > 4096 ||
      !isWellFormedUtf16(documentId)
    )
      throw new GroupDocumentOperationError('invalid-preparation');
    const path = new TextEncoder().encode(documentId);
    const context = concatBytes([
      new TextEncoder().encode('peerborne/document-key-context/v1\0'),
      lengthPrefixed16(path),
      canonicalGroupSecurityState(expected.state),
      expected.controlHead,
    ]);
    const secrets = await this.runExclusive(async () => {
      if (
        !work.isActive() ||
        !documentContextsEqual(await this.anchoredDocumentContext(), expected)
      )
        throw new GroupDocumentOperationError('stale-context');
      const exportBytes = async (label: string) => {
        if (!work.isActive())
          throw new GroupDocumentOperationError('invalid-preparation');
        const { value } = await work.observe<Uint8Array>(
          this.provider.exportSecret({
            label,
            context: new Uint8Array(context),
            length: 32,
          }),
        );
        const owned = copyControlRecordBytes(
          value,
          'document exporter',
          32,
          32,
        );
        if (!work.isActive()) {
          owned.fill(0);
          throw new GroupDocumentOperationError('invalid-preparation');
        }
        return owned;
      };
      const secret = await exportBytes(
        'peerborne/document-content-encryption/v1',
      );
      try {
        const tag = await exportBytes('peerborne/document-epoch-routing/v1');
        return { secret, tag };
      } catch (error) {
        secret.fill(0);
        throw error;
      }
    });
    try {
      if (!work.isActive())
        throw new GroupDocumentOperationError('invalid-preparation');
      const { value: key } = await work.observe<CryptoKey>(
        (async () =>
          crypto.subtle.importKey(
            'raw',
            secrets.secret as Uint8Array<ArrayBuffer>,
            'AES-GCM',
            false,
            ['encrypt', 'decrypt'],
          ))(),
      );
      if (!work.isActive())
        throw new GroupDocumentOperationError('invalid-preparation');
      return { key, epochTag: secrets.tag.slice(0, 16) };
    } finally {
      secrets.secret.fill(0);
      secrets.tag.fill(0);
    }
  }

  pendingOutboxCount(): Promise<number> {
    return this.runExclusive(async () => {
      const snapshot = await this.anchoredStore.verifyCurrentStoreSnapshot();
      await this.controlVerifier.rejectPersistedFork(snapshot, this.view);
      this.anchoredStore.assertOutboxBound(snapshot.outbox.length);
      return snapshot.outbox.length;
    });
  }

  createCommit(
    input: CreateGroupCommitInput,
    control: GroupSecurityControlInput,
  ): Promise<GroupSecurityTransitionResult> {
    try {
      this.assertUsable();
      const inputSnapshot = cloneCreateGroupCommitInput(input, this.storeKey);
      const controlSnapshot = cloneGroupSecurityControlInput(control);
      validateControlInput(controlSnapshot);
      return this.runExclusive(() =>
        this.createCommitInternal(inputSnapshot, controlSnapshot),
      );
    } catch (error) {
      return Promise.reject(error);
    }
  }

  applyCommit(
    commit: GroupSecurityCommit,
    controlRecord: MembershipControlRecord,
    welcomes: ReadonlyArray<GroupWelcome> = [],
  ): Promise<GroupSecurityTransitionResult> {
    try {
      this.assertUsable();
    } catch (error) {
      return Promise.reject(error);
    }
    let releaseLocal: (() => void) | undefined;
    let releaseShared: (() => void) | undefined;
    try {
      const capturedControl = captureControlInput(controlRecord);
      let attachmentBytes = 0;
      let capturedCommit: GroupSecurityCommit | undefined;
      let capturedWelcomes: GroupWelcome[] | undefined;
      let attachmentPreflightError: unknown;
      try {
        const commitInput = captureCommitInput(commit);
        const welcomeInput = captureWelcomeInputs(welcomes);
        capturedCommit = commitInput.value;
        capturedWelcomes = welcomeInput.value;
        attachmentBytes = commitInput.bytes + welcomeInput.bytes;
      } catch (error) {
        attachmentPreflightError = error;
      }
      try {
        releaseShared = sharedControlBudget.reserve(
          capturedControl.bytes + attachmentBytes,
        );
        releaseLocal = this.pendingControls.reserve(
          capturedControl.bytes + attachmentBytes,
        );
      } catch {
        releaseShared?.();
        fail(
          'admission-capacity',
          'pending control delivery capacity is exhausted',
        );
      }
      const controlSnapshot = snapshotControlRecord(
        capturedControl.value,
        'incoming control record',
      );
      serializeMembershipControlRecord(controlSnapshot);
      if (!sameProtocol(controlSnapshot.protocol, this.storeKey.protocol))
        fail('protocol-mismatch', 'control protocol does not match group');
      if (!equalBytes(controlSnapshot.groupId, this.storeKey.groupId))
        fail('group-mismatch', 'control group does not match');
      let commitSnapshot: GroupSecurityCommit | undefined;
      let welcomeSnapshots: GroupWelcome[] | undefined;
      let attachmentError: unknown = attachmentPreflightError;
      try {
        if (attachmentPreflightError !== undefined)
          throw attachmentPreflightError;
        commitSnapshot = cloneCommit(capturedCommit!);
        welcomeSnapshots = validateWelcomes(capturedWelcomes!, commitSnapshot);
      } catch (error) {
        attachmentError = error;
      }
      const retainedWork = new Set<Promise<void>>();
      let rejectUnobservable!: (error: GroupSecurityCoordinatorError) => void;
      const unobservable = new Promise<never>((_, reject) => {
        rejectUnobservable = reject;
      });
      const track: TrackControlWork = (
        settlement,
        observable,
        failure = 'bad-signature',
      ) => {
        retainedWork.add(settlement);
        void settlement.then(() => {
          retainedWork.delete(settlement);
        });
        if (!observable)
          rejectUnobservable(
            new GroupSecurityCoordinatorError(
              failure,
              'control admission work cannot be safely observed',
            ),
          );
      };
      const predecessor = this.controlIngress;
      let finishPosition!: () => void;
      this.controlIngress = new Promise<void>((resolve) => {
        finishPosition = resolve;
      });
      const authenticated = this.controlVerifier
        .verifyControlAuthenticity(controlSnapshot, track)
        .then(
          () => ({ accepted: true as const }),
          (error: unknown) => ({ accepted: false as const, error }),
        );
      const adoption = predecessor.then(async () => {
        const authentication = await authenticated;
        if (!authentication.accepted) throw authentication.error;
        this.authenticatedControlRecords.add(controlSnapshot);
        return this.runExclusive(() =>
          this.controlVerifier.withActiveControlWork(track, () =>
            this.applyCommitInternal(
              commitSnapshot,
              controlSnapshot,
              welcomeSnapshots,
              attachmentError,
              track,
            ),
          ),
        );
      });
      void adoption.then(finishPosition, finishPosition);
      const work = adoption.finally(async () => {
        await Promise.all(retainedWork);
        releaseLocal!();
        releaseShared!();
      });
      return Promise.race([work, unobservable]);
    } catch (error) {
      releaseLocal?.();
      releaseShared?.();
      return Promise.reject(
        error instanceof GroupSecurityCoordinatorError
          ? error
          : new GroupSecurityCoordinatorError(
              'control-mismatch',
              'commit delivery is malformed',
              { cause: error },
            ),
      );
    }
  }

  /**
   * Deliver pending transitions in order. Flushes run one at a time, and the
   * application's `send` runs outside the coordinator's state lock so document
   * operations and new transitions are not blocked by a slow recipient.
   */
  flushOutbox(
    send: (
      delivery: GroupSecurityDelivery,
      signal: AbortSignal,
    ) => Promise<GroupSecurityDurableAcceptance>,
  ): Promise<GroupSecurityFlushResult> {
    const flush = this.outboxFlushTail.then(
      () =>
        this.outboxFlusher.flushOutbox(
          send,
          (task) => this.runExclusive(task),
          () => this.view,
          (view) => {
            this.view = view;
          },
        ),
      () =>
        this.outboxFlusher.flushOutbox(
          send,
          (task) => this.runExclusive(task),
          () => this.view,
          (view) => {
            this.view = view;
          },
        ),
    );
    this.outboxFlushTail = flush.then(
      () => undefined,
      () => undefined,
    );
    return flush;
  }

  private async createPendingKeyPackageInternal(
    input: CreatePendingKeyPackageInput,
  ): Promise<GroupKeyPackage> {
    const snapshot = await this.anchoredStore.loadValidatedStoreSnapshot();
    const baseRevision = this.anchoredStore.requireAbsentGroupRevision(snapshot);
    await this.anchoredStore.requireAbsentRollbackAnchor();
    const requestCommitment = await pendingKeyPackageRequestCommitment(
      input,
      this.storeKey,
    );
    const durableRequest = snapshot?.pendingKeyPackageRequests.find((request) =>
      equalBytes(request.operationId, input.operationId),
    );
    if (durableRequest !== undefined) {
      if (
        !equalBytes(durableRequest.requestCommitment, requestCommitment)
      ) {
        fail(
          'operation-conflict',
          'pending KeyPackage operationId was reused with a different request',
        );
      }
      const pending = snapshot!.pendingKeyPackages.find((state) =>
        equalBytes(
          validateEncryptedKeyPackage(state, undefined, this.storeKey)
            .keyPackage.reference,
          durableRequest.keyPackageReference,
        ),
      );
      if (pending === undefined) {
        fail(
          'malformed-state',
          'pending KeyPackage request has no matching encrypted state',
        );
      }
      const pendingSnapshot = validateEncryptedKeyPackage(
        pending,
        undefined,
        this.storeKey,
      );
      await this.providerLifecycle.requireAuthenticatedKeyPackageMember(
        pendingSnapshot.keyPackage,
        input.memberId,
        'durably pending KeyPackage',
      );
      await this.providerLifecycle.requireAuthenticatedKeyPackageRequestCommitment(
        pendingSnapshot.keyPackage,
        requestCommitment,
        'durably pending KeyPackage',
      );
      const requireCurrentPair = (
        current: GroupStateStoreSnapshot | undefined,
      ): EncryptedKeyPackageState => {
        if (
          current === undefined ||
          current.revision !== baseRevision ||
          current.encryptedState !== undefined
        ) {
          fail(
            'store-conflict',
            'durably pending KeyPackage changed during retry authentication',
          );
        }
        const currentRequest = current.pendingKeyPackageRequests.find(
          (request) => equalBytes(request.operationId, input.operationId),
        );
        const currentPending = current.pendingKeyPackages.find((state) =>
          equalBytes(
            state.keyPackage.reference,
            durableRequest.keyPackageReference,
          ),
        );
        if (
          currentRequest === undefined ||
          currentPending === undefined ||
          !equalBytes(
            currentRequest.requestCommitment,
            requestCommitment,
          ) ||
          !equalBytes(
            currentRequest.keyPackageReference,
            durableRequest.keyPackageReference,
          ) ||
          !equalBytes(
            currentPending.serialize(),
            pendingSnapshot.serialize(),
          )
        ) {
          fail(
            'store-conflict',
            'durably pending KeyPackage request pair changed during retry authentication',
          );
        }
        return currentPending;
      };
      await this.anchoredStore.requireAbsentRollbackAnchor();
      requireCurrentPair(await this.anchoredStore.loadValidatedStoreSnapshot());
      await this.anchoredStore.requireAbsentRollbackAnchor();
      const currentPending = requireCurrentPair(
        await this.anchoredStore.loadValidatedStoreSnapshot(),
      );
      return cloneKeyPackage(currentPending.keyPackage);
    }
    if (await this.providerLifecycle.providerHasActiveGroup()) {
      fail(
        'already-initialized',
        'pending KeyPackage creation requires a provider with no active group',
      );
    }

    let keyPackage: GroupKeyPackage | undefined;
    let keyPackageCreationAttempted = false;
    try {
      keyPackageCreationAttempted = true;
      keyPackage = cloneKeyPackage(
        await this.provider.createKeyPackage({
          ...cloneCreateKeyPackageInput(input, this.storeKey),
          requestCommitment: new Uint8Array(requestCommitment),
        }),
      );
      validateKeyPackage(keyPackage, this.storeKey);
      await this.providerLifecycle.requireAuthenticatedKeyPackageMember(
        keyPackage,
        input.memberId,
        'created KeyPackage',
      );
      await this.providerLifecycle.requireAuthenticatedKeyPackageRequestCommitment(
        keyPackage,
        requestCommitment,
        'created KeyPackage',
      );
      const encrypted = validateEncryptedKeyPackage(
        await this.provider.exportEncryptedKeyPackage(
          new Uint8Array(keyPackage.reference),
          this.protector,
        ),
        keyPackage,
        this.storeKey,
      );
      const expectedRequest = {
        operationId: new Uint8Array(input.operationId),
        requestCommitment: new Uint8Array(requestCommitment),
        keyPackageReference: new Uint8Array(keyPackage.reference),
      };
      const expectedPendingCommitment =
        await groupSecurityStoreSnapshotCommitment(
          {
            revision: baseRevision + 1,
            encryptedState: undefined,
            pendingKeyPackages: [
              ...(snapshot?.pendingKeyPackages ?? []),
              encrypted,
            ],
            pendingKeyPackageRequests: [
              ...(snapshot?.pendingKeyPackageRequests ?? []),
              expectedRequest,
            ],
            consumedKeyPackageRefs: snapshot?.consumedKeyPackageRefs ?? [],
            outbox: snapshot?.outbox ?? [],
            replay: snapshot?.replay ?? [],
            forkEvidence: snapshot?.forkEvidence,
          },
          this.storeKey,
        );
      let transactionInvoked = false;
      let intendedStoreCommitment: Uint8Array | undefined;
      await this.store.transaction(this.storeKey, async (transaction) => {
        if (transactionInvoked) {
          fail(
            'store-conflict',
            'pending KeyPackage transaction was invoked more than once',
          );
        }
        transactionInvoked = true;
        if (
          transaction.baseRevision !== baseRevision ||
          transaction.encryptedState !== undefined
        ) {
          fail(
            'store-conflict',
            'group state changed while persisting a pending KeyPackage',
          );
        }
        if (transaction.forkEvidence !== undefined) {
          fail(
            'malformed-state',
            'fork evidence exists without encrypted group state',
          );
        }
        const racedRequest = transaction.getPendingKeyPackageRequest(
          input.operationId,
        );
        if (racedRequest !== undefined) {
          if (
            !equalBytes(racedRequest.requestCommitment, requestCommitment)
          ) {
            fail(
              'operation-conflict',
              'pending KeyPackage operationId raced with a different request',
            );
          }
          fail(
            'store-conflict',
            'pending KeyPackage request appeared during persistence; retry it',
          );
        }
        if (transaction.putPendingKeyPackage(encrypted) !== true) {
          fail(
            'store-conflict',
            'pending KeyPackage appeared during persistence',
          );
        }
        if (
          transaction.bindPendingKeyPackageRequest({
            operationId: input.operationId,
            requestCommitment,
            keyPackageReference: keyPackage!.reference,
          }) !== true
        ) {
          fail(
            'store-conflict',
            'pending KeyPackage request appeared during persistence',
          );
        }
        const transactionCommitment = await groupStateTransactionCommitment(
          transaction,
          this.storeKey,
        );
        if (!equalBytes(transactionCommitment, expectedPendingCommitment)) {
          fail(
            'store-conflict',
            'pending KeyPackage transaction produced an unexpected durable delta',
          );
        }
        intendedStoreCommitment = new Uint8Array(expectedPendingCommitment);
      });
      if (intendedStoreCommitment === undefined) {
        fail(
          'store-conflict',
          'durable store did not invoke the pending KeyPackage transaction',
        );
      }
      const committedSnapshot =
        await this.anchoredStore.loadValidatedStoreSnapshot();
      if (
        committedSnapshot === undefined ||
        committedSnapshot.revision !== baseRevision + 1 ||
        committedSnapshot.encryptedState !== undefined
      ) {
        fail(
          'store-conflict',
          'pending KeyPackage post-commit snapshot has an unexpected revision or group state',
        );
      }
      const committedCommitment = await groupSecurityStoreSnapshotCommitment(
        committedSnapshot,
        this.storeKey,
      );
      if (!equalBytes(committedCommitment, intendedStoreCommitment)) {
        fail(
          'store-conflict',
          'pending KeyPackage post-commit snapshot differs from the intended transaction',
        );
      }
      const committedRequest =
        committedSnapshot.pendingKeyPackageRequests.find((request) =>
          equalBytes(request.operationId, expectedRequest.operationId),
        );
      const committedPending = committedSnapshot.pendingKeyPackages.find(
        (state) =>
          equalBytes(
            state.keyPackage.reference,
            expectedRequest.keyPackageReference,
          ),
      );
      if (
        committedRequest === undefined ||
        committedPending === undefined ||
        !equalBytes(
          committedRequest.requestCommitment,
          expectedRequest.requestCommitment,
        ) ||
        !equalBytes(
          committedRequest.keyPackageReference,
          expectedRequest.keyPackageReference,
        ) ||
        !equalBytes(committedPending.serialize(), encrypted.serialize())
      ) {
        fail(
          'store-conflict',
          'pending KeyPackage post-commit state does not contain the intended request pair',
        );
      }
      return cloneKeyPackage(committedPending.keyPackage);
    } catch (error) {
      if (keyPackage === undefined) {
        if (keyPackageCreationAttempted) {
          throw new GroupSecurityCoordinatorError(
            'rollback-unavailable',
            'pending KeyPackage creation failed before a trustworthy reference was available; discard this provider instance',
            { cause: error },
          );
        }
        throw error;
      }
      await this.providerLifecycle.rollbackPendingKeyPackage(
        keyPackage.reference,
        error,
      );
      throw error;
    }
  }

  private async joinFromInvitationInternal(
    invitation: GroupSecurityJoinInvitation,
  ): Promise<void> {
    const snapshot = await this.anchoredStore.loadValidatedStoreSnapshot();
    if (
      snapshot?.consumedKeyPackageRefs.some((reference) =>
        equalBytes(reference, invitation.keyPackageRef),
      )
    ) {
      fail('stale-replay', 'recipient KeyPackage has already been consumed');
    }
    const baseRevision = this.anchoredStore.requireAbsentGroupRevision(snapshot);
    await this.anchoredStore.requireAbsentRollbackAnchor();
    const pendingSnapshot = snapshot?.pendingKeyPackages
      .map((state) =>
        validateEncryptedKeyPackage(state, undefined, this.storeKey),
      )
      .find((state) =>
        equalBytes(state.keyPackage.reference, invitation.keyPackageRef),
      );
    if (pendingSnapshot === undefined) {
      fail(
        'control-mismatch',
        'invitation does not address a durably pending KeyPackage',
      );
    }
    const pendingRequest = snapshot!.pendingKeyPackageRequests.find((request) =>
      equalBytes(request.keyPackageReference, invitation.keyPackageRef),
    );
    if (pendingRequest === undefined) {
      fail(
        'malformed-state',
        'invitation pending KeyPackage has no request binding',
      );
    }
    await this.providerLifecycle.requireAuthenticatedKeyPackageRequestCommitment(
      pendingSnapshot.keyPackage,
      pendingRequest.requestCommitment,
      'invitation pending KeyPackage',
    );
    const verified = await this.controlVerifier.verifyJoinInvitation(
      invitation,
      pendingSnapshot.keyPackage,
    );
    if (await this.providerLifecycle.providerHasActiveGroup()) {
      fail(
        'already-initialized',
        'recipient join requires a fresh provider with no active group',
      );
    }

    let providerTouched = false;
    let joinAttempted = false;
    let storeCommitted = false;
    try {
      providerTouched = true;
      const importedPackage = cloneKeyPackage(
        await this.provider.importEncryptedKeyPackage(
          EncryptedKeyPackageState.deserialize(pendingSnapshot.serialize()),
          this.protector,
        ),
      );
      if (!sameKeyPackage(importedPackage, pendingSnapshot.keyPackage)) {
        fail(
          'control-mismatch',
          'provider restored a different pending KeyPackage',
        );
      }

      const joinInput: JoinGroupInput = {
        welcome: cloneWelcome(invitation.welcome),
        keyPackageRef: new Uint8Array(invitation.keyPackageRef),
        authenticatedData:
          invitation.authenticatedData === undefined
            ? undefined
            : new Uint8Array(invitation.authenticatedData),
      };
      joinAttempted = true;
      const joinedState = clonePublicState(
        await this.provider.joinGroup(joinInput),
      );
      this.controlVerifier.validateJoinedState(joinedState, verified);
      assertSamePublicState(
        await this.providerLifecycle.providerPublicStateSnapshot(),
        joinedState,
      );
      const encryptedState =
        await this.providerLifecycle.exportAndValidateState(joinedState);
      const unprunedJoinReplay: GroupStateReplayEntry[] = verified.records.map(
        (record, index) => ({
          recordId: new Uint8Array(verified.recordIds[index]),
          operationId: new Uint8Array(record.operationId),
          epoch: record.epoch,
          controlRecord: serializeMembershipControlRecord(record),
        }),
      );
      const joinPruneSet = new Set(
        replayIdsToPrune(
          unprunedJoinReplay,
          snapshot?.outbox ?? [],
          joinedState.epoch,
          this.replayWindowEpochs,
        ).map(bytesToHex),
      );
      const expectedJoinSnapshot: GroupStateStoreSnapshot = {
        revision: baseRevision + 1,
        encryptedState,
        pendingKeyPackages: (snapshot?.pendingKeyPackages ?? []).filter(
          (state) =>
            !equalBytes(state.keyPackage.reference, invitation.keyPackageRef),
        ),
        pendingKeyPackageRequests: (
          snapshot?.pendingKeyPackageRequests ?? []
        ).filter(
          (request) =>
            !equalBytes(request.keyPackageReference, invitation.keyPackageRef),
        ),
        consumedKeyPackageRefs: [
          ...(snapshot?.consumedKeyPackageRefs ?? []),
          new Uint8Array(invitation.keyPackageRef),
        ],
        outbox: snapshot?.outbox ?? [],
        replay: unprunedJoinReplay.filter(
          (entry) => !joinPruneSet.has(bytesToHex(entry.recordId)),
        ),
        forkEvidence: snapshot?.forkEvidence,
      };
      const expectedJoinCommitment = await groupSecurityStoreSnapshotCommitment(
        expectedJoinSnapshot,
        this.storeKey,
      );
      const revision = baseRevision + 1;
      const anchorValue = rollbackAnchorValue(
        revision,
        joinedState,
        verified.finalRecordId,
        expectedJoinCommitment,
      );
      await this.anchoredStore.recordRollbackIntent(
        undefined,
        anchorValue,
        snapshot,
      );

      let transactionInvoked = false;
      let intendedStoreCommitment: Uint8Array | undefined;
      let ambiguousStoreFailure: AmbiguousStoreFailure | undefined;
      try {
        await this.store.transaction(this.storeKey, async (transaction) => {
          if (transactionInvoked) {
            fail(
              'store-conflict',
              'recipient join transaction was invoked more than once',
            );
          }
          transactionInvoked = true;
          if (
            transaction.baseRevision !== baseRevision ||
            transaction.encryptedState !== undefined
          ) {
            fail('store-conflict', 'group state changed during recipient join');
          }
          if (transaction.forkEvidence !== undefined) {
            fail(
              'malformed-state',
              'fork evidence exists without encrypted group state',
            );
          }
          const durablePending = transaction.getPendingKeyPackage(
            invitation.keyPackageRef,
          );
          if (
            durablePending === undefined ||
            !equalBytes(durablePending.serialize(), pendingSnapshot.serialize())
          ) {
            fail(
              'store-conflict',
              'pending KeyPackage changed during recipient join',
            );
          }
          const consumed = transaction.consumePendingKeyPackage(
            invitation.keyPackageRef,
          );
          if (!equalBytes(consumed.serialize(), pendingSnapshot.serialize())) {
            fail(
              'malformed-state',
              'consumed KeyPackage differs from the verified pending package',
            );
          }
          transaction.setEncryptedState(encryptedState);
          for (let index = 0; index < verified.records.length; index++) {
            const record = verified.records[index];
            if (
              transaction.markReplay({
                recordId: verified.recordIds[index],
                operationId: record.operationId,
                epoch: record.epoch,
                controlRecord: serializeMembershipControlRecord(record),
              }) !== true
            ) {
              fail(
                'store-conflict',
                'recipient control prefix already exists in replay metadata',
              );
            }
          }
          pruneReplayTransaction(
            transaction,
            joinedState.epoch,
            this.replayWindowEpochs,
          );
          this.anchoredStore.assertReplayBound(transaction.replay.length);
          this.anchoredStore.assertOutboxBound(transaction.outbox.length);
          await this.controlVerifier.buildVerifiedView(
            joinedState,
            transaction.replay,
            transaction.outbox,
          );
          const transactionCommitment = await groupStateTransactionCommitment(
            transaction,
            this.storeKey,
          );
          if (!equalBytes(transactionCommitment, expectedJoinCommitment)) {
            fail(
              'store-conflict',
              'recipient join transaction produced an unexpected durable delta',
            );
          }
          intendedStoreCommitment = new Uint8Array(expectedJoinCommitment);
        });
        storeCommitted = true;
      } catch (error) {
        ambiguousStoreFailure = { cause: error };
      }
      const committed = await this.anchoredStore.loadCommittedCoordinatorView(
        revision,
        joinedState,
        verified.finalRecordId,
        intendedStoreCommitment,
        'recipient join',
        ambiguousStoreFailure,
      );
      storeCommitted = true;
      await this.anchoredStore.advanceRollbackAnchor(undefined, anchorValue);
      this.view = committed.view;
      this.anchoredStore.setCommittedAnchor(revision, anchorValue);
    } catch (error) {
      if (this.anchoredStore.poisonedReason !== undefined) throw error;
      if (storeCommitted) {
        const reason = normalizeFailure(
          error,
          'recipient join publication failed with a non-Error value',
        );
        this.anchoredStore.poisonedReason = reason;
        throw new GroupSecurityCoordinatorError(
          'rollback-failed',
          'recipient join committed but publication failed; coordinator is poisoned',
          { cause: reason },
        );
      }
      let reconciliationError: unknown;
      try {
        await this.reconcileControlFork(verified.records, verified.recordIds);
      } catch (forkError) {
        reconciliationError = forkError;
      }
      if (providerTouched) {
        await this.providerLifecycle.rollbackJoinProvider(
          invitation.keyPackageRef,
          joinAttempted,
          error,
        );
      }
      if (reconciliationError !== undefined) throw reconciliationError;
      throw error;
    }
  }

  private async restoreInternal(): Promise<void> {
    const loadedAnchor = await this.anchoredStore.loadRollbackAnchor();
    this.anchoredStore.rejectRollbackTerminalState(loadedAnchor);
    await this.anchoredStore.resolveRollbackIntents(loadedAnchor);
    const snapshot = await this.anchoredStore.requireSnapshot();
    if (snapshot.encryptedState === undefined) {
      fail('malformed-state', 'stored group has no encrypted provider state');
    }
    const encryptedState = snapshotEncryptedGroupState(snapshot.encryptedState);
    assertEnvelopeMatchesKey(encryptedState, this.storeKey);
    let anchorValue = await this.anchoredStore.loadAndVerifyRollbackSnapshot(
      snapshot,
      encryptedState.state,
    );
    this.anchoredStore.assertOutboxBound(snapshot.outbox.length);
    this.anchoredStore.assertReplayBound(snapshot.replay.length);
    for (const entry of snapshot.outbox) validateOutboxEntry(entry);
    for (const entry of snapshot.replay) validateReplayEntry(entry);

    const pruneIds = replayIdsToPrune(
      snapshot.replay,
      snapshot.outbox,
      encryptedState.state.epoch,
      this.replayWindowEpochs,
    );
    const pruneSet = new Set(pruneIds.map(bytesToHex));
    const projectedReplay = snapshot.replay.filter(
      (entry) => !pruneSet.has(bytesToHex(entry.recordId)),
    );
    let effectiveView = await this.controlVerifier.buildVerifiedView(
      encryptedState.state,
      projectedReplay,
      snapshot.outbox,
      'authorization',
    );
    if (!equalBytes(effectiveView.headRecordId, anchorValue.controlHead)) {
      fail(
        'rollback-detected',
        'durable control head does not match its rollback anchor',
      );
    }
    if (snapshot.forkEvidence !== undefined) {
      await this.controlVerifier.validatePersistedForkEvidence(
        snapshot.forkEvidence,
        effectiveView,
      );
      const error = new GroupSecurityCoordinatorError(
        'fork-detected',
        'durable group state contains a same-parent control fork',
      );
      this.anchoredStore.forkReason = error;
      throw error;
    }

    let revision = snapshot.revision;
    if (pruneIds.length > 0) {
      const expectedPrunedCommitment =
        await groupSecurityStoreSnapshotCommitment(
          {
            revision: snapshot.revision + 1,
            encryptedState: snapshot.encryptedState,
            pendingKeyPackages: snapshot.pendingKeyPackages,
            pendingKeyPackageRequests: snapshot.pendingKeyPackageRequests,
            consumedKeyPackageRefs: snapshot.consumedKeyPackageRefs,
            outbox: snapshot.outbox,
            replay: projectedReplay,
            forkEvidence: snapshot.forkEvidence,
          },
          this.storeKey,
        );
      revision += 1;
      const nextAnchor = rollbackAnchorValue(
        revision,
        encryptedState.state,
        effectiveView.headRecordId,
        expectedPrunedCommitment,
      );
      await this.anchoredStore.recordRollbackIntent(anchorValue, nextAnchor);
      let transactionInvoked = false;
      let intendedStoreCommitment: Uint8Array | undefined;
      let ambiguousStoreFailure: AmbiguousStoreFailure | undefined;
      try {
        await this.store.transaction(this.storeKey, async (transaction) => {
          if (transactionInvoked) {
            fail(
              'store-conflict',
              'restore pruning transaction was invoked more than once',
            );
          }
          transactionInvoked = true;
          await this.anchoredStore.verifyTransactionSnapshotAgainstRollbackAnchor(
            transaction,
            anchorValue,
          );
          if (transaction.baseRevision !== snapshot.revision) {
            fail('store-conflict', 'group state changed during restore');
          }
          for (const recordId of pruneIds) {
            if (transaction.removeReplay(recordId) !== true) {
              fail(
                'store-conflict',
                'replay record disappeared during restore pruning',
              );
            }
          }
          this.anchoredStore.assertReplayBound(transaction.replay.length);
          await this.controlVerifier.buildVerifiedView(
            encryptedState.state,
            transaction.replay,
            transaction.outbox,
          );
          const transactionCommitment = await groupStateTransactionCommitment(
            transaction,
            this.storeKey,
          );
          if (!equalBytes(transactionCommitment, expectedPrunedCommitment)) {
            fail(
              'store-conflict',
              'restore pruning transaction produced an unexpected durable delta',
            );
          }
          intendedStoreCommitment = new Uint8Array(expectedPrunedCommitment);
        });
      } catch (error) {
        ambiguousStoreFailure = { cause: error };
      }
      const committed = await this.anchoredStore.loadCommittedCoordinatorView(
        revision,
        encryptedState.state,
        effectiveView.headRecordId,
        intendedStoreCommitment,
        'restore pruning',
        ambiguousStoreFailure,
      );
      effectiveView = committed.view;
      await this.anchoredStore.advanceRollbackAnchor(anchorValue, nextAnchor);
      anchorValue = nextAnchor;
    }
    const restoreEnvelope = snapshotEncryptedGroupState(encryptedState);
    const restoreExpected = clonePublicState(restoreEnvelope.state);
    const checkpoint = await this.providerLifecycle.providerCheckpoint();
    let providerImportVerified = false;
    try {
      const imported = clonePublicState(
        await this.provider.importEncryptedState(
          restoreEnvelope,
          this.protector,
        ),
      );
      assertPublicStateMatchesKey(imported, this.storeKey);
      assertSamePublicState(imported, restoreExpected);
      assertSamePublicState(
        await this.providerLifecycle.providerPublicStateSnapshot(),
        restoreExpected,
      );
      providerImportVerified = true;
      await this.anchoredStore.verifyRestoreSnapshotStillCurrent(
        anchorValue,
        effectiveView,
      );
    } catch (error) {
      await this.providerLifecycle.rollbackInitialization(
        checkpoint,
        error,
        'restore',
      );
      if (providerImportVerified) {
        const reason = normalizeFailure(
          error,
          'restore final verification failed with a non-Error value',
        );
        this.anchoredStore.poisonedReason = reason;
        throw new GroupSecurityCoordinatorError(
          'rollback-failed',
          'restore state changed after provider import; provider lifecycle is permanently retired',
          { cause: reason },
        );
      }
      throw error;
    }
    this.view = effectiveView;
    this.anchoredStore.setCommittedAnchor(revision, anchorValue);
  }

  private async bootstrapInternal(
    groupInput: CreateGroupInput,
    control: GroupSecurityBootstrapControlInput,
  ): Promise<void> {
    const existing = await this.anchoredStore.loadValidatedStoreSnapshot();
    const baseRevision = this.anchoredStore.requireAbsentGroupRevision(existing);
    if ((await this.anchoredStore.loadRollbackAnchor()) !== undefined) {
      fail(
        'rollback-detected',
        'rollback anchor exists while durable group state is absent',
      );
    }
    validateFixedId(control.operationId, 'operationId');
    validateIdentity(control.subjectId, 'subjectId');
    if (!equalBytes(groupInput.creatorMemberId, control.subjectId)) {
      fail(
        'control-mismatch',
        'bootstrap control subject does not match the intended creator member',
      );
    }
    if (await this.providerLifecycle.providerHasActiveGroup()) {
      fail(
        'already-initialized',
        'group bootstrap requires a fresh provider with no active group',
      );
    }
    try {
      await this.bootstrapProviderAndPersist(
        groupInput,
        control,
        baseRevision,
        existing,
      );
    } catch (error) {
      if (this.anchoredStore.poisonedReason !== undefined) throw error;
      await this.providerLifecycle.rollbackInitialization(
        undefined,
        error,
        'bootstrap',
      );
      throw error;
    }
  }

  private async bootstrapProviderAndPersist(
    groupInput: CreateGroupInput,
    control: GroupSecurityBootstrapControlInput,
    baseRevision: number,
    existing: GroupStateStoreSnapshot | undefined,
  ): Promise<void> {
    const created = exactOwnDataValues(
      await this.provider.createGroup(groupInput),
      ['state', 'authenticatedCreatorMemberId'],
      'provider create-group result',
      [],
      true,
    );
    const state = clonePublicState(created.state as GroupSecurityPublicState);
    const authenticatedCreatorMemberId = copyControlRecordBytes(
      created.authenticatedCreatorMemberId,
      'provider authenticated creator memberId',
      1,
      MAX_IDENTITY_BYTES,
    );
    if (
      !equalBytes(
        authenticatedCreatorMemberId,
        groupInput.creatorMemberId,
      ) ||
      !equalBytes(authenticatedCreatorMemberId, control.subjectId)
    ) {
      fail(
        'control-mismatch',
        'provider creator credential is authenticated for a different member',
      );
    }
    assertPublicStateMatchesKey(state, this.storeKey);
    assertSamePublicState(
      await this.providerLifecycle.providerPublicStateSnapshot(),
      state,
    );
    if (state.epoch !== 0n) {
      fail('epoch-mismatch', 'new groups must begin at epoch zero');
    }
    const unsigned: UnsignedMembershipControlRecord = {
      version: MEMBERSHIP_CONTROL_VERSION,
      protocol: { ...state.protocol },
      groupId: new Uint8Array(state.groupId),
      epoch: state.epoch,
      operationId: new Uint8Array(control.operationId),
      action: 'create',
      actorId: new Uint8Array(this.actorId),
      subjectId: new Uint8Array(control.subjectId),
      controlPayload: canonicalGroupSecurityState(state),
    };
    const record = await signMembershipControlRecord(
      unsigned,
      this.signControlRecord,
    );
    const recordId = await this.controlVerifier.verifyGenesisControl(
      record,
      state,
    );
    const encryptedState =
      await this.providerLifecycle.exportAndValidateState(state);
    const outbox = await this.outboxFlusher.makeOutboxEntry({
      controlRecord: record,
      welcomes: [],
    });
    const serializedRecord = serializeMembershipControlRecord(record);
    const expectedBootstrapCommitment =
      await groupSecurityStoreSnapshotCommitment(
        {
          revision: baseRevision + 1,
          encryptedState,
          pendingKeyPackages: existing?.pendingKeyPackages ?? [],
          pendingKeyPackageRequests:
            existing?.pendingKeyPackageRequests ?? [],
          consumedKeyPackageRefs: existing?.consumedKeyPackageRefs ?? [],
          outbox: [...(existing?.outbox ?? []), outbox],
          replay: [
            ...(existing?.replay ?? []),
            {
              recordId: new Uint8Array(recordId),
              operationId: new Uint8Array(record.operationId),
              epoch: record.epoch,
              controlRecord: new Uint8Array(serializedRecord),
            },
          ],
          forkEvidence: existing?.forkEvidence,
        },
        this.storeKey,
      );
    const revision = baseRevision + 1;
    const anchorValue = rollbackAnchorValue(
      revision,
      state,
      recordId,
      expectedBootstrapCommitment,
    );
    await this.anchoredStore.recordRollbackIntent(
      undefined,
      anchorValue,
      existing,
    );

    try {
      let transactionInvoked = false;
      let intendedStoreCommitment: Uint8Array | undefined;
      let ambiguousStoreFailure: AmbiguousStoreFailure | undefined;
      try {
        await this.store.transaction(this.storeKey, async (transaction) => {
          if (transactionInvoked) {
            fail(
              'store-conflict',
              'bootstrap transaction was invoked more than once',
            );
          }
          transactionInvoked = true;
          if (
            transaction.baseRevision !== baseRevision ||
            transaction.encryptedState !== undefined
          ) {
            fail('store-conflict', 'group state appeared during bootstrap');
          }
          transaction.setEncryptedState(encryptedState);
          if (
            transaction.markReplay({
              recordId,
              operationId: record.operationId,
              epoch: record.epoch,
              controlRecord: serializedRecord,
            }) !== true
          ) {
            fail('store-conflict', 'genesis replay record already exists');
          }
          this.anchoredStore.enqueueBounded(transaction, outbox);
          this.anchoredStore.assertReplayBound(transaction.replay.length);
          await this.controlVerifier.buildVerifiedView(
            state,
            transaction.replay,
            transaction.outbox,
          );
          const transactionCommitment = await groupStateTransactionCommitment(
            transaction,
            this.storeKey,
          );
          if (!equalBytes(transactionCommitment, expectedBootstrapCommitment)) {
            fail(
              'store-conflict',
              'bootstrap transaction produced an unexpected durable delta',
            );
          }
          intendedStoreCommitment = new Uint8Array(expectedBootstrapCommitment);
        });
      } catch (error) {
        ambiguousStoreFailure = { cause: error };
      }
      const committed = await this.anchoredStore.loadCommittedCoordinatorView(
        revision,
        state,
        recordId,
        intendedStoreCommitment,
        'bootstrap',
        ambiguousStoreFailure,
      );
      await this.anchoredStore.advanceRollbackAnchor(undefined, anchorValue);
      this.view = committed.view;
      this.anchoredStore.setCommittedAnchor(revision, anchorValue);
    } catch (error) {
      await this.reconcileControlFork([record], [recordId]);
      throw error;
    }
  }

  private async createCommitInternal(
    inputValue: CreateGroupCommitInput,
    controlValue: GroupSecurityControlInput,
  ): Promise<GroupSecurityTransitionResult> {
    await this.anchoredStore.verifyCurrentStoreSnapshot();
    validateControlInput(controlValue);
    const control = cloneGroupSecurityControlInput(controlValue);
    const existingRecordHex = this.view.operationToRecord.get(
      bytesToHex(control.operationId),
    );
    if (existingRecordHex !== undefined) {
      const existing = this.view.recordsById.get(existingRecordHex);
      if (existing === undefined) {
        fail('malformed-state', 'operation replay record is missing');
      }
      const existingDigest = requestDigestFromControlRecord(existing);
      if (
        existing.action !== control.action ||
        !equalBytes(existing.subjectId, control.subjectId) ||
        !equalBytes(existing.actorId, this.actorId) ||
        !equalBytes(existingDigest, control.requestDigest)
      ) {
        fail(
          'operation-conflict',
          'operationId retry does not match its original action, subject, or request digest',
        );
      }
      return {
        status: 'duplicate',
        recordId: fromHex(existingRecordHex),
      };
    }
    const requestedMembership = validateRequestedMembershipIntent(
      inputValue,
      control,
      this.storeKey,
      this.actorId,
    );
    const input = cloneCreateGroupCommitInput(inputValue, this.storeKey);
    const requestedChange = input.changes[0];
    if (
      requestedChange &&
      (requestedChange.kind === 'add' || requestedChange.kind === 'update')
    ) {
      await this.providerLifecycle.requireAuthenticatedKeyPackageMember(
        requestedChange.keyPackage,
        requestedChange.memberId,
        `requested ${requestedChange.kind} KeyPackage`,
      );
    }

    const priorState = clonePublicState(this.view.publicState);
    const checkpoint =
      await this.providerLifecycle.exportProviderStateSnapshot();
    assertSamePublicState(checkpoint.state, priorState);
    return this.withProviderRollback(checkpoint, priorState, async () => {
      const result = cloneGroupSecurityCommitResult(
        await this.provider.createCommit(input),
      );
      await this.controlVerifier.validateCommitResult(
        result,
        priorState,
        requestedMembership,
        control,
      );
      const unsigned: UnsignedMembershipControlRecord = {
        version: MEMBERSHIP_CONTROL_VERSION,
        protocol: { ...result.commit.protocol },
        groupId: new Uint8Array(result.commit.groupId),
        epoch: result.commit.epoch,
        parentRecordId: new Uint8Array(this.view.headRecordId),
        operationId: new Uint8Array(control.operationId),
        action: control.action,
        actorId: new Uint8Array(this.actorId),
        subjectId: new Uint8Array(control.subjectId),
        controlPayload: await canonicalGroupSecurityControlPayload(
          result.commit,
          control.requestDigest,
          result.state,
          result.appliedMembership,
          result.welcomes,
        ),
      };
      const record = await signMembershipControlRecord(
        unsigned,
        this.signControlRecord,
      );
      const validated = await this.controlVerifier.verifyControl(
        this.view,
        record,
        result.commit,
        result.welcomes,
      );
      if (validated.status !== 'new') {
        fail('operation-conflict', 'new local commit matched an existing record');
      }
      const encryptedState =
        await this.providerLifecycle.exportAndValidateState(result.state);
      const outbox = await this.outboxFlusher.makeOutboxEntry({
        controlRecord: record,
        commit: result.commit,
        welcomes: result.welcomes,
      });
      try {
        await this.persistTransition(
          encryptedState,
          outbox,
          record,
          validated.recordId,
          result.state,
        );
      } catch (error) {
        await this.reconcileControlFork([record], [validated.recordId]);
        throw error;
      }
      return {
        status: 'committed',
        recordId: new Uint8Array(validated.recordId),
        controlRecord: cloneControlRecord(record),
        state: clonePublicState(result.state),
      };
    });
  }

  private async applyCommitInternal(
    commitValue: GroupSecurityCommit | undefined,
    controlRecordValue: MembershipControlRecord,
    welcomeValues: ReadonlyArray<GroupWelcome> | undefined,
    attachmentError?: unknown,
    track?: TrackControlWork,
  ): Promise<GroupSecurityTransitionResult> {
    if (!this.authenticatedControlRecords.delete(controlRecordValue))
      fail(
        'bad-signature',
        'control delivery has no owned authentication proof',
      );
    await this.anchoredStore.verifyCurrentStoreSnapshot();
    const controlRecord = cloneControlRecord(controlRecordValue);
    const validated = await this.controlVerifier.verifyControl(
      this.view,
      controlRecord,
      commitValue,
      welcomeValues,
      attachmentError,
      track,
    );
    if (commitValue === undefined || welcomeValues === undefined) {
      fail('control-mismatch', 'commit delivery is malformed', attachmentError);
    }
    const commit = cloneCommit(commitValue);
    const welcomes = welcomeValues.map(cloneWelcome);
    if (validated.status === 'duplicate') {
      return {
        status: 'duplicate',
        recordId: new Uint8Array(validated.recordId),
      };
    }
    const priorState = clonePublicState(this.view.publicState);
    const checkpoint =
      await this.providerLifecycle.exportProviderStateSnapshot();
    assertSamePublicState(checkpoint.state, priorState);
    return this.withProviderRollback(checkpoint, priorState, async () => {
      const applied = cloneGroupSecurityApplyResult(
        await this.provider.applyCommit(cloneCommit(commit)),
      );
      if (applied.status === 'removed') {
        await this.acceptLocalRemoval(
          applied,
          commit,
          controlRecord,
          validated.recordId,
          validated.stateCommitment,
          welcomes,
        );
        return {
          status: 'removed',
          recordId: new Uint8Array(validated.recordId),
          controlRecord: cloneControlRecord(controlRecord),
        };
      }
      if (applied.status !== 'applied') {
        fail('control-mismatch', 'provider rejected a new authenticated record');
      }
      if (
        controlRecord.action === 'remove' &&
        equalBytes(controlRecord.subjectId, this.actorId)
      ) {
        fail(
          'control-mismatch',
          'provider reported an active result for the local member removal',
        );
      }
      await this.controlVerifier.validateApplyResult(
        applied,
        commit,
        controlRecord,
        validated.stateCommitment,
        welcomes,
        priorState,
      );
      const encryptedState =
        await this.providerLifecycle.exportAndValidateState(applied.state);
      const outbox = await this.outboxFlusher.makeOutboxEntry({
        controlRecord,
        commit,
        welcomes,
      });
      try {
        await this.persistTransition(
          encryptedState,
          outbox,
          controlRecord,
          validated.recordId,
          applied.state,
        );
      } catch (error) {
        await this.reconcileControlFork([controlRecord], [validated.recordId]);
        throw error;
      }
      return {
        status: 'committed',
        recordId: new Uint8Array(validated.recordId),
        controlRecord: cloneControlRecord(controlRecord),
        state: clonePublicState(applied.state),
      };
    });
  }

  private async acceptLocalRemoval(
    result: GroupSecurityRemovedApplyResult,
    commit: GroupSecurityCommit,
    record: MembershipControlRecord,
    recordId: Uint8Array,
    expected: GroupSecurityStateCommitment,
    welcomes: ReadonlyArray<GroupWelcome>,
  ): Promise<void> {
    const change = requireSingleAppliedMembershipChange(
      result.appliedMembership,
    );
    if (
      record.action !== 'remove' ||
      change.kind !== 'remove' ||
      !equalBytes(record.subjectId, this.actorId) ||
      !equalBytes(result.memberId, this.actorId) ||
      !equalBytes(change.memberId, this.actorId) ||
      welcomes.length !== 0 ||
      !equalBytes(
        await appliedGroupMembershipDeltaHash(result.appliedMembership),
        expected.appliedMembershipDeltaHash,
      )
    ) {
      fail(
        'control-mismatch',
        'removed result must authenticate the exact local-member removal',
      );
    }
    if (await this.providerLifecycle.providerHasActiveGroup()) {
      fail(
        'control-mismatch',
        'removed provider must erase its active private group state',
      );
    }
    const prior = this.anchoredStore.requireCurrentRollbackAnchor();
    const removal = {
      epoch: commit.epoch,
      parentRecordId: new Uint8Array(prior.controlHead),
      recordId: new Uint8Array(recordId),
      memberId: new Uint8Array(this.actorId),
    };
    this.anchoredStore.removalReason = new GroupSecurityCoordinatorError(
      'removed-from-group',
      'local membership is irreversibly removed',
    );
    try {
      const accepted = await this.rollbackAnchor.retire(
        cloneStoreKey(this.storeKey),
        cloneGroupSecurityRollbackAnchor(prior),
        removal,
      );
      if (accepted !== true) {
        await this.reconcileControlFork([record], [recordId]);
        throw new Error('removal anchor compare-and-set failed');
      }
      const actual = await this.anchoredStore.loadRollbackAnchor();
      if (!groupSecurityRollbackAnchorsEqual(actual, { ...prior, removal })) {
        throw new Error(
          'removal anchor did not retain its exact terminal marker',
        );
      }
      this.anchoredStore.rollbackAnchorValue = actual;
    } catch (error) {
      fail(
        'rollback-failed',
        'authenticated removal could not be durably anchored; discard this coordinator',
        error,
      );
    }
  }

  private async persistTransition(
    encryptedState: EncryptedGroupState,
    outbox: GroupStateOutboxEntry,
    record: MembershipControlRecord,
    recordId: Uint8Array,
    publicState: GroupSecurityPublicState,
  ): Promise<void> {
    const serializedRecord = serializeMembershipControlRecord(record);
    const baseSnapshot = await this.anchoredStore.verifyCurrentStoreSnapshot();
    await this.controlVerifier.rejectPersistedFork(baseSnapshot, this.view);
    if (baseSnapshot.encryptedState === undefined) {
      fail('malformed-state', 'encrypted state disappeared before transition');
    }
    const expectedOutbox = [...baseSnapshot.outbox, outbox];
    const addedReplay: GroupStateReplayEntry = {
      recordId: new Uint8Array(recordId),
      operationId: new Uint8Array(record.operationId),
      epoch: record.epoch,
      controlRecord: new Uint8Array(serializedRecord),
    };
    const unprunedReplay = [...baseSnapshot.replay, addedReplay];
    const expectedPruneSet = new Set(
      replayIdsToPrune(
        unprunedReplay,
        expectedOutbox,
        publicState.epoch,
        this.replayWindowEpochs,
      ).map(bytesToHex),
    );
    const revision = this.anchoredStore.storeRevision + 1;
    const expectedTransitionCommitment =
      await groupSecurityStoreSnapshotCommitment(
        {
          revision,
          encryptedState,
          pendingKeyPackages: baseSnapshot.pendingKeyPackages,
          pendingKeyPackageRequests: baseSnapshot.pendingKeyPackageRequests,
          consumedKeyPackageRefs: baseSnapshot.consumedKeyPackageRefs,
          outbox: expectedOutbox,
          replay: unprunedReplay.filter(
            (entry) => !expectedPruneSet.has(bytesToHex(entry.recordId)),
          ),
          forkEvidence: baseSnapshot.forkEvidence,
        },
        this.storeKey,
      );
    const priorAnchor = this.anchoredStore.requireCurrentRollbackAnchor();
    const anchorValue = rollbackAnchorValue(
      revision,
      publicState,
      recordId,
      expectedTransitionCommitment,
    );
    await this.anchoredStore.recordRollbackIntent(priorAnchor, anchorValue);
    let transactionInvoked = false;
    let intendedStoreCommitment: Uint8Array | undefined;
    let ambiguousStoreFailure: AmbiguousStoreFailure | undefined;
    try {
      await this.store.transaction(this.storeKey, async (transaction) => {
        if (transactionInvoked) {
          fail(
            'store-conflict',
            'group transition transaction was invoked more than once',
          );
        }
        transactionInvoked = true;
        await this.anchoredStore.assertTransactionBase(
          transaction,
          this.view.publicState,
        );
        transaction.setEncryptedState(encryptedState);
        if (
          transaction.markReplay({
            recordId,
            operationId: record.operationId,
            epoch: record.epoch,
            controlRecord: serializedRecord,
          }) !== true
        ) {
          fail('store-conflict', 'replay record already exists');
        }
        this.anchoredStore.enqueueBounded(transaction, outbox);
        pruneReplayTransaction(
          transaction,
          publicState.epoch,
          this.replayWindowEpochs,
        );
        this.anchoredStore.assertReplayBound(transaction.replay.length);
        await this.controlVerifier.buildVerifiedView(
          publicState,
          transaction.replay,
          transaction.outbox,
        );
        const transactionCommitment = await groupStateTransactionCommitment(
          transaction,
          this.storeKey,
        );
        if (!equalBytes(transactionCommitment, expectedTransitionCommitment)) {
          fail(
            'store-conflict',
            'group transition transaction produced an unexpected durable delta',
          );
        }
        intendedStoreCommitment = new Uint8Array(expectedTransitionCommitment);
      });
    } catch (error) {
      ambiguousStoreFailure = { cause: error };
    }
    const committed = await this.anchoredStore.loadCommittedCoordinatorView(
      revision,
      publicState,
      recordId,
      intendedStoreCommitment,
      'group transition',
      ambiguousStoreFailure,
    );
    await this.anchoredStore.advanceRollbackAnchor(priorAnchor, anchorValue);
    this.view = committed.view;
    this.anchoredStore.setCommittedAnchor(revision, anchorValue);
  }

  private async reconcileControlFork(
    candidates: ReadonlyArray<MembershipControlRecord>,
    candidateIds: ReadonlyArray<Uint8Array>,
  ): Promise<void> {
    if (
      candidates.length === 0 ||
      candidates.length !== candidateIds.length
    ) {
      const reason = new Error('fork reconciliation candidate set is invalid');
      this.anchoredStore.poisonedReason = reason;
      throw new GroupSecurityCoordinatorError(
        'rollback-failed',
        'authenticated control reconciliation could not be completed',
        { cause: reason },
      );
    }
    let snapshot: GroupStateStoreSnapshot | undefined;
    try {
      snapshot = await this.anchoredStore.loadValidatedStoreSnapshot();
    } catch (error) {
      return this.stopUnreconciledCandidate(error);
    }
    if (snapshot?.encryptedState === undefined) {
      return this.stopUnreconciledCandidate(
        new Error('durable winner snapshot is unavailable'),
      );
    }
    let winnerView: CoordinatorView;
    let initial: GroupSecurityRollbackAnchorValue;
    try {
      winnerView = await this.controlVerifier.buildVerifiedView(
        snapshot.encryptedState.state,
        snapshot.replay,
        snapshot.outbox,
        'authorization',
      );
      initial = rollbackAnchorValue(
        snapshot.revision,
        winnerView.publicState,
        winnerView.headRecordId,
        await groupSecurityStoreSnapshotCommitment(snapshot, this.storeKey),
      );
    } catch (error) {
      return this.stopUnreconciledCandidate(error);
    }
    for (let index = 0; index < candidates.length; index++) {
      const candidate = candidates[index];
      const candidateId = candidateIds[index];
      const acceptedEntry = winnerView.replay.find(
        (entry) => entry.epoch === candidate.epoch,
      );
      if (
        acceptedEntry === undefined ||
        equalBytes(acceptedEntry.recordId, candidateId)
      ) {
        continue;
      }
      const accepted = winnerView.recordsById.get(
        bytesToHex(acceptedEntry.recordId),
      );
      if (
        accepted === undefined ||
        !optionalEqualBytes(accepted.parentRecordId, candidate.parentRecordId)
      ) {
        continue;
      }
      const evidence = makeForkEvidence(
        accepted,
        acceptedEntry.recordId,
        candidate,
        candidateId,
      );
      await this.anchoredStore.persistRollbackForkPoison(evidence, initial);
      const error = new GroupSecurityCoordinatorError(
        'fork-detected',
        'same-parent control fork was irreversibly recorded after a concurrent store conflict',
      );
      this.anchoredStore.forkReason = error;
      throw error;
    }
  }

  private stopUnreconciledCandidate(reconciliationError: unknown): never {
    const reason = normalizeFailure(
      reconciliationError,
      'authenticated control reconciliation failed with a non-Error value',
    );
    this.anchoredStore.poisonedReason = reason;
    throw new GroupSecurityCoordinatorError(
      'rollback-failed',
      'authenticated control reconciliation could not verify durable state; coordinator is poisoned and restore resolves the recorded rollback intents',
      { cause: reason },
    );
  }

  private async withProviderRollback<T>(
    checkpoint: EncryptedGroupState,
    priorState: GroupSecurityPublicState,
    operation: () => Promise<T>,
  ): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (
        this.anchoredStore.poisonedReason !== undefined ||
        this.anchoredStore.removalReason !== undefined
      ) {
        throw error;
      }
      try {
        await this.providerLifecycle.restoreCheckpoint(checkpoint, priorState);
      } catch (rollbackError) {
        this.anchoredStore.poisonedReason = normalizeFailure(
          rollbackError,
          'provider rollback failed with a non-Error value',
        );
        throw new GroupSecurityCoordinatorError(
          'rollback-failed',
          'provider rollback failed; coordinator is poisoned',
          { cause: rollbackError },
        );
      }
      throw error;
    }
  }

  private runExclusive<T>(task: () => Promise<T>): Promise<T> {
    const next = this.mutationTail.then(
      () => {
        this.assertUsable();
        return task();
      },
      () => {
        this.assertUsable();
        return task();
      },
    );
    this.mutationTail = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private assertUsable(): void {
    this.anchoredStore.assertUsable(this.view !== undefined);
  }
}
