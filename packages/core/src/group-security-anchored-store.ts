import {
  coordinatorAdmission,
  failedCommitRecovery,
} from './policy/commit-lifecycle.js';
import { GroupSecurityPublicState } from './group-security-provider.js';
import {
  DurableGroupStateStore,
  GroupStateForkEvidence,
  GroupStateOutboxEntry,
  GroupStateReplayEntry,
  GroupStateStoreKey,
  GroupStateStoreSnapshot,
  GroupStateStoreTransaction,
} from './group-state-store.js';
import {
  DurableGroupSecurityRollbackAnchor,
  GroupSecurityRollbackAnchorValue,
  GroupSecurityRollbackIntent,
  cloneGroupSecurityRollbackAnchor,
  cloneGroupSecurityRollbackIntent,
  cloneGroupSecurityRollbackIntents,
  groupSecurityRollbackAnchorsEqual,
  groupSecurityRollbackIntentExtends,
} from './group-security-rollback-anchor.js';
import {
  groupSecurityStoreSnapshotCommitment,
  validateAndCloneGroupStateStoreSnapshot,
} from './group-security-store-commitment.js';
import { MembershipControlRecord } from './membership-control-record.js';
import { equalBytes } from './internal/bytes.js';
import {
  AmbiguousStoreFailure,
  ControlRecheck,
  CoordinatorView,
  GroupSecurityCoordinatorError,
  fail,
  normalizeFailure,
} from './group-security-coordinator-types.js';
import {
  assertSamePublicState,
  cloneStoreKey,
} from './group-security-snapshots.js';
import {
  groupStateTransactionSnapshot,
  makeForkEvidence,
  rollbackForkPoison,
} from './group-security-control-binding.js';

export type BuildVerifiedView = (
  publicState: GroupSecurityPublicState,
  replay: ReadonlyArray<GroupStateReplayEntry>,
  outbox: ReadonlyArray<GroupStateOutboxEntry>,
  recheck?: ControlRecheck,
) => Promise<CoordinatorView>;

export interface GroupSecurityAnchoredStoreOptions {
  readonly store: DurableGroupStateStore;
  readonly storeKey: GroupStateStoreKey;
  readonly rollbackAnchor: DurableGroupSecurityRollbackAnchor;
  readonly actorId: Uint8Array;
  readonly maxOutboxEntries: number;
  readonly maxReplayEntries: number;
  readonly buildVerifiedView: BuildVerifiedView;
}

export class GroupSecurityAnchoredStore {
  storeRevision = 0;
  rollbackAnchorValue?: GroupSecurityRollbackAnchorValue;
  poisonedReason?: Error;
  forkReason?: GroupSecurityCoordinatorError;
  removalReason?: GroupSecurityCoordinatorError;

  private readonly store: DurableGroupStateStore;
  private readonly storeKey: GroupStateStoreKey;
  private readonly rollbackAnchor: DurableGroupSecurityRollbackAnchor;
  private readonly actorId: Uint8Array;
  private readonly maxOutboxEntries: number;
  private readonly maxReplayEntries: number;
  private readonly buildVerifiedView: BuildVerifiedView;

  constructor(options: GroupSecurityAnchoredStoreOptions) {
    this.store = options.store;
    this.storeKey = options.storeKey;
    this.rollbackAnchor = options.rollbackAnchor;
    this.actorId = options.actorId;
    this.maxOutboxEntries = options.maxOutboxEntries;
    this.maxReplayEntries = options.maxReplayEntries;
    this.buildVerifiedView = options.buildVerifiedView;
  }

  assertUsable(isViewInitialized: boolean): void {
    if (this.removalReason !== undefined) throw this.removalReason;
    const admission = coordinatorAdmission(
      this.forkReason !== undefined,
      this.poisonedReason !== undefined,
      isViewInitialized,
    );
    if (admission === 'forked') throw this.forkReason;
    if (admission === 'poisoned') {
      throw new GroupSecurityCoordinatorError(
        'poisoned',
        'coordinator is poisoned after rollback failure',
        { cause: this.poisonedReason },
      );
    }
    if (admission === 'uninitialized') {
      fail('not-initialized', 'group security coordinator is not initialized');
    }
  }

  setCommittedAnchor(
    revision: number,
    anchorValue: GroupSecurityRollbackAnchorValue,
  ): void {
    this.storeRevision = revision;
    this.rollbackAnchorValue = cloneGroupSecurityRollbackAnchor(anchorValue);
  }

  enqueueBounded(
    transaction: GroupStateStoreTransaction,
    outbox: GroupStateOutboxEntry,
  ): void {
    if (transaction.outbox.length >= this.maxOutboxEntries) {
      fail('outbox-overflow', 'durable outbox capacity reached');
    }
    if (transaction.enqueueOutbox(outbox) !== true) {
      fail('store-conflict', 'outbox record already exists');
    }
    this.assertOutboxBound(transaction.outbox.length);
  }

  assertOutboxBound(length: number): void {
    if (length > this.maxOutboxEntries) {
      fail('outbox-overflow', 'durable outbox exceeds configured capacity');
    }
  }

  assertReplayBound(length: number): void {
    if (length > this.maxReplayEntries) {
      fail('replay-overflow', 'durable replay set exceeds configured capacity');
    }
  }

  async assertTransactionBase(
    transaction: GroupStateStoreTransaction,
    expected: GroupSecurityPublicState,
  ): Promise<void> {
    const snapshot =
      await this.verifyTransactionSnapshotAgainstRollbackAnchor(
        transaction,
        this.requireCurrentRollbackAnchor(),
      );
    if (snapshot.forkEvidence !== undefined) {
      const error = new GroupSecurityCoordinatorError(
        'fork-detected',
        'durable group state is stopped after a same-parent control fork',
      );
      this.forkReason = error;
      throw error;
    }
    const current = snapshot.encryptedState;
    if (current === undefined) {
      fail('malformed-state', 'durable encrypted state is missing');
    }
    assertSamePublicState(current.state, expected);
  }

  async verifyTransactionSnapshotAgainstRollbackAnchor(
    transaction: GroupStateStoreTransaction,
    expected: GroupSecurityRollbackAnchorValue,
  ): Promise<GroupStateStoreSnapshot> {
    const baseRevision = transaction.baseRevision;
    if (baseRevision !== expected.revision) {
      fail('store-conflict', 'durable group-state revision changed');
    }
    let snapshot: GroupStateStoreSnapshot;
    try {
      snapshot = groupStateTransactionSnapshot(transaction, baseRevision);
    } catch (error) {
      fail(
        'rollback-detected',
        'durable group-state transaction base cannot be verified',
        error,
      );
    }
    await this.verifySnapshotAgainstRollbackAnchor(snapshot, expected);
    return snapshot;
  }

  requireAbsentGroupRevision(
    snapshot: GroupStateStoreSnapshot | undefined,
  ): number {
    if (snapshot === undefined) return 0;
    if (!Number.isSafeInteger(snapshot.revision) || snapshot.revision < 1) {
      fail('malformed-state', 'pending group-state revision is invalid');
    }
    if (snapshot.encryptedState !== undefined) {
      fail('already-initialized', 'group security state already exists');
    }
    if (
      snapshot.outbox.length !== 0 ||
      snapshot.replay.length !== 0 ||
      snapshot.consumedKeyPackageRefs.length !== 0 ||
      snapshot.forkEvidence !== undefined
    ) {
      fail(
        'malformed-state',
        'active-group metadata exists without encrypted group state',
      );
    }
    return snapshot.revision;
  }

  async requireAbsentRollbackAnchor(): Promise<void> {
    if ((await this.loadRollbackAnchor()) !== undefined) {
      fail(
        'rollback-detected',
        'rollback anchor exists while durable group state is absent',
      );
    }
  }

  async loadRollbackAnchor(): Promise<
    GroupSecurityRollbackAnchorValue | undefined
  > {
    let value: GroupSecurityRollbackAnchorValue | undefined;
    try {
      value = await this.rollbackAnchor.load(cloneStoreKey(this.storeKey));
    } catch (error) {
      fail('rollback-failed', 'rollback anchor could not be loaded', error);
    }
    if (value === undefined) return undefined;
    try {
      return cloneGroupSecurityRollbackAnchor(value);
    } catch (error) {
      fail('rollback-detected', 'rollback anchor is malformed', error);
    }
  }

  rejectRollbackTerminalState(
    value: GroupSecurityRollbackAnchorValue | undefined,
  ): void {
    if (value?.removal !== undefined) {
      if (!equalBytes(value.removal.memberId, this.actorId)) {
        fail(
          'rollback-detected',
          'removal anchor belongs to another local member',
        );
      }
      this.removalReason = new GroupSecurityCoordinatorError(
        'removed-from-group',
        'local membership is irreversibly removed',
      );
      throw this.removalReason;
    }
    if (value?.forkPoison === undefined) return;
    const error = new GroupSecurityCoordinatorError(
      'fork-detected',
      'rollback anchor is irreversibly poisoned by an authenticated control fork',
    );
    this.forkReason = error;
    throw error;
  }

  async loadAndVerifyRollbackSnapshot(
    snapshot: GroupStateStoreSnapshot,
    state: GroupSecurityPublicState,
  ): Promise<GroupSecurityRollbackAnchorValue> {
    let storeCommitment: Uint8Array;
    try {
      storeCommitment = await groupSecurityStoreSnapshotCommitment(
        snapshot,
        this.storeKey,
      );
    } catch (error) {
      fail(
        'rollback-detected',
        'durable group-state snapshot cannot be bound to its rollback anchor',
        error,
      );
    }
    const actual = await this.loadRollbackAnchor();
    this.rejectRollbackTerminalState(actual);
    if (
      actual === undefined ||
      actual.revision !== snapshot.revision ||
      actual.epoch !== state.epoch ||
      !equalBytes(actual.storeCommitment, storeCommitment)
    ) {
      fail(
        'rollback-detected',
        actual === undefined
          ? 'rollback anchor is missing for durable group state'
          : 'durable group state does not match its rollback anchor',
      );
    }
    return cloneGroupSecurityRollbackAnchor(actual);
  }

  async loadRollbackIntents(): Promise<GroupSecurityRollbackIntent[]> {
    let value: ReadonlyArray<GroupSecurityRollbackIntent>;
    try {
      value = await this.rollbackAnchor.loadIntents(
        cloneStoreKey(this.storeKey),
      );
    } catch (error) {
      fail(
        'rollback-failed',
        'rollback anchor intents could not be loaded',
        error,
      );
    }
    try {
      return cloneGroupSecurityRollbackIntents(value);
    } catch (error) {
      fail('rollback-detected', 'rollback anchor intents are malformed', error);
    }
  }

  async recordRollbackIntent(
    expected: GroupSecurityRollbackAnchorValue | undefined,
    next: GroupSecurityRollbackAnchorValue,
    firstAnchorBase?: GroupStateStoreSnapshot,
  ): Promise<void> {
    const intent = cloneGroupSecurityRollbackIntent(
      expected !== undefined
        ? {
            baseRevision: expected.revision,
            baseStoreCommitment: new Uint8Array(expected.storeCommitment),
            next,
          }
        : {
            baseRevision: firstAnchorBase?.revision ?? 0,
            baseStoreCommitment:
              firstAnchorBase === undefined
                ? undefined
                : await groupSecurityStoreSnapshotCommitment(
                    firstAnchorBase,
                    this.storeKey,
                  ),
            next,
          },
    );
    let recorded: unknown = false;
    try {
      recorded = await this.rollbackAnchor.prepare(
        cloneStoreKey(this.storeKey),
        expected === undefined
          ? undefined
          : cloneGroupSecurityRollbackAnchor(expected),
        intent,
      );
    } catch (error) {
      fail(
        'rollback-failed',
        'rollback anchor intent could not be recorded before the durable commit',
        error,
      );
    }
    if (recorded !== true) {
      fail(
        'store-conflict',
        'rollback anchor changed before the durable commit intent was recorded',
      );
    }
  }

  async resolveRollbackIntents(
    active: GroupSecurityRollbackAnchorValue | undefined,
  ): Promise<void> {
    const intents = await this.loadRollbackIntents();
    if (intents.length === 0) return;
    if (
      intents.some(
        (intent) => !groupSecurityRollbackIntentExtends(active, intent),
      )
    ) {
      fail(
        'rollback-detected',
        'rollback anchor intent does not extend its active value',
      );
    }
    const snapshot = await this.loadValidatedStoreSnapshot();
    if (snapshot === undefined) return;
    let storeCommitment: Uint8Array;
    try {
      storeCommitment = await groupSecurityStoreSnapshotCommitment(
        snapshot,
        this.storeKey,
      );
    } catch (error) {
      fail(
        'rollback-detected',
        'durable group-state snapshot cannot be bound to its rollback intents',
        error,
      );
    }
    const completed = intents.find(
      (intent) =>
        snapshot.revision === intent.next.revision &&
        equalBytes(storeCommitment, intent.next.storeCommitment),
    );
    if (completed === undefined) return;
    let advanced: unknown = false;
    try {
      advanced = await this.rollbackAnchor.advance(
        cloneStoreKey(this.storeKey),
        active === undefined
          ? undefined
          : cloneGroupSecurityRollbackAnchor(active),
        cloneGroupSecurityRollbackAnchor(completed.next),
      );
    } catch (error) {
      fail(
        'rollback-failed',
        'rollback anchor intent could not be completed',
        error,
      );
    }
    if (advanced !== true) {
      fail(
        'rollback-detected',
        'rollback anchor changed while its intent was being completed',
      );
    }
  }

  async advanceRollbackAnchor(
    expected: GroupSecurityRollbackAnchorValue | undefined,
    next: GroupSecurityRollbackAnchorValue,
  ): Promise<void> {
    const expectedSnapshot =
      expected === undefined
        ? undefined
        : cloneGroupSecurityRollbackAnchor(expected);
    const nextSnapshot = cloneGroupSecurityRollbackAnchor(next);
    await this.verifyCommittedStoreSnapshot(nextSnapshot);
    let advanced: unknown = false;
    let cause: unknown;
    try {
      advanced = await this.rollbackAnchor.advance(
        cloneStoreKey(this.storeKey),
        expectedSnapshot,
        nextSnapshot,
      );
      if (advanced !== true) {
        cause = new Error('rollback anchor compare-and-set was rejected');
      }
    } catch (error) {
      cause = error;
    }
    if (cause === undefined && advanced === true) return;
    const reason = normalizeFailure(
      cause,
      'rollback anchor advance failed with a non-Error value',
    );
    this.poisonedReason = reason;
    throw new GroupSecurityCoordinatorError(
      'rollback-failed',
      'durable group state committed but its rollback anchor did not advance; coordinator is poisoned',
      { cause: reason },
    );
  }

  requireCurrentRollbackAnchor(): GroupSecurityRollbackAnchorValue {
    if (this.rollbackAnchorValue !== undefined) {
      return cloneGroupSecurityRollbackAnchor(this.rollbackAnchorValue);
    }
    const reason = new Error('coordinator has no verified rollback anchor');
    this.poisonedReason = reason;
    throw new GroupSecurityCoordinatorError(
      'rollback-failed',
      'coordinator has no verified rollback anchor and is poisoned',
      { cause: reason },
    );
  }

  async verifyCurrentStoreSnapshot(): Promise<GroupStateStoreSnapshot> {
    const snapshot = await this.requireSnapshot();
    await this.verifySnapshotAgainstRollbackAnchor(
      snapshot,
      this.requireCurrentRollbackAnchor(),
    );
    return snapshot;
  }

  async verifySnapshotAgainstRollbackAnchor(
    snapshot: GroupStateStoreSnapshot,
    expected: GroupSecurityRollbackAnchorValue,
  ): Promise<void> {
    if (snapshot.revision !== expected.revision) {
      fail('store-conflict', 'durable group-state revision changed');
    }
    let storeCommitment: Uint8Array;
    try {
      storeCommitment = await groupSecurityStoreSnapshotCommitment(
        snapshot,
        this.storeKey,
      );
    } catch (error) {
      fail(
        'rollback-detected',
        'durable group-state snapshot cannot be verified against its rollback anchor',
        error,
      );
    }
    const actual = await this.loadRollbackAnchor();
    this.rejectRollbackTerminalState(actual);
    const observed = cloneGroupSecurityRollbackAnchor({
      revision: snapshot.revision,
      epoch: expected.epoch,
      controlHead: expected.controlHead,
      storeCommitment,
      forkPoison: undefined,
      removal: undefined,
    });
    if (
      !groupSecurityRollbackAnchorsEqual(actual, expected) ||
      !groupSecurityRollbackAnchorsEqual(observed, expected)
    ) {
      fail(
        'rollback-detected',
        'durable group state does not match its current rollback anchor',
      );
    }
  }

  async verifyCommittedStoreSnapshot(
    expected: GroupSecurityRollbackAnchorValue,
  ): Promise<void> {
    let cause: unknown;
    try {
      const snapshot = await this.loadValidatedStoreSnapshot();
      if (
        snapshot === undefined ||
        snapshot.revision !== expected.revision ||
        snapshot.encryptedState === undefined ||
        snapshot.encryptedState.state.epoch !== expected.epoch
      ) {
        throw new Error(
          'committed group-state snapshot revision or epoch is inconsistent',
        );
      }
      const storeCommitment = await groupSecurityStoreSnapshotCommitment(
        snapshot,
        this.storeKey,
      );
      if (!equalBytes(storeCommitment, expected.storeCommitment)) {
        throw new Error(
          'committed group-state snapshot has a different commitment',
        );
      }
    } catch (error) {
      cause = error;
    }
    if (cause === undefined) return;
    const reason = normalizeFailure(
      cause,
      'committed store verification failed with a non-Error value',
    );
    this.poisonedReason = reason;
    throw new GroupSecurityCoordinatorError(
      'rollback-failed',
      'durable group state committed but could not be verified before its rollback anchor advanced; coordinator is poisoned',
      { cause: reason },
    );
  }

  async loadCommittedCoordinatorView(
    expectedRevision: number,
    expectedState: GroupSecurityPublicState,
    expectedHeadRecordId: Uint8Array,
    intendedStoreCommitment: Uint8Array | undefined,
    operation: string,
    ambiguousStoreFailure?: AmbiguousStoreFailure,
  ): Promise<{ view: CoordinatorView; storeCommitment: Uint8Array }> {
    let cause: unknown;
    try {
      if (intendedStoreCommitment === undefined) {
        throw new Error('durable store did not invoke its transaction callback');
      }
      const snapshot = await this.loadValidatedStoreSnapshot();
      if (
        snapshot === undefined ||
        snapshot.revision !== expectedRevision ||
        snapshot.encryptedState === undefined
      ) {
        throw new Error(
          'committed group-state snapshot has an unexpected revision or no encrypted state',
        );
      }
      assertSamePublicState(snapshot.encryptedState.state, expectedState);
      const actualStoreCommitment = await groupSecurityStoreSnapshotCommitment(
        snapshot,
        this.storeKey,
      );
      if (!equalBytes(actualStoreCommitment, intendedStoreCommitment)) {
        throw new Error(
          'committed group-state snapshot differs from the intended transaction',
        );
      }
      const view = await this.buildVerifiedView(
        snapshot.encryptedState.state,
        snapshot.replay,
        snapshot.outbox,
        'none',
      );
      assertSamePublicState(view.publicState, expectedState);
      if (!equalBytes(view.headRecordId, expectedHeadRecordId)) {
        throw new Error(
          'committed group-state snapshot has an unexpected control head',
        );
      }
      return {
        view,
        storeCommitment: new Uint8Array(actualStoreCommitment),
      };
    } catch (error) {
      cause = error;
    }
    if (
      failedCommitRecovery(ambiguousStoreFailure !== undefined) === 'propagate'
    ) {
      throw ambiguousStoreFailure!.cause;
    }
    const reason = normalizeFailure(
      cause,
      'post-commit view verification failed with a non-Error value',
    );
    this.poisonedReason = reason;
    throw new GroupSecurityCoordinatorError(
      'rollback-failed',
      `${operation} committed but its canonical post-commit view could not be verified; coordinator is poisoned`,
      { cause: reason },
    );
  }

  async verifyRestoreSnapshotStillCurrent(
    expectedAnchor: GroupSecurityRollbackAnchorValue,
    expectedView: CoordinatorView,
  ): Promise<void> {
    const actualAnchor = await this.loadRollbackAnchor();
    this.rejectRollbackTerminalState(actualAnchor);
    if (
      !groupSecurityRollbackAnchorsEqual(actualAnchor, expectedAnchor) ||
      !equalBytes(expectedAnchor.controlHead, expectedView.headRecordId)
    ) {
      fail(
        'rollback-detected',
        'rollback anchor changed while provider state was being restored',
      );
    }
    const snapshot = await this.requireSnapshot();
    if (
      snapshot.revision !== expectedAnchor.revision ||
      snapshot.encryptedState === undefined ||
      snapshot.encryptedState.state.epoch !== expectedAnchor.epoch
    ) {
      fail(
        'rollback-detected',
        'durable group state changed while provider state was being restored',
      );
    }
    assertSamePublicState(
      snapshot.encryptedState.state,
      expectedView.publicState,
    );
    const commitment = await groupSecurityStoreSnapshotCommitment(
      snapshot,
      this.storeKey,
    );
    if (!equalBytes(commitment, expectedAnchor.storeCommitment)) {
      fail(
        'rollback-detected',
        'durable group state commitment changed while provider state was being restored',
      );
    }
    const finalAnchor = await this.loadRollbackAnchor();
    this.rejectRollbackTerminalState(finalAnchor);
    if (!groupSecurityRollbackAnchorsEqual(finalAnchor, expectedAnchor)) {
      fail(
        'rollback-detected',
        'rollback anchor changed while the restored store snapshot was being verified',
      );
    }
  }

  async requireSnapshot(): Promise<GroupStateStoreSnapshot> {
    const snapshot = await this.loadValidatedStoreSnapshot();
    if (snapshot === undefined) {
      fail('not-initialized', 'group security state is not initialized');
    }
    if (!Number.isSafeInteger(snapshot.revision) || snapshot.revision < 1) {
      fail('malformed-state', 'store revision is invalid');
    }
    return snapshot;
  }

  async loadValidatedStoreSnapshot(): Promise<
    GroupStateStoreSnapshot | undefined
  > {
    const loaded = await this.store.load(this.storeKey);
    if (loaded === undefined) return undefined;
    try {
      return validateAndCloneGroupStateStoreSnapshot(loaded, this.storeKey);
    } catch (error) {
      fail(
        'malformed-state',
        'durable group-state snapshot is malformed or exceeds its bound',
        error,
      );
    }
  }

  async persistForkEvidence(
    acceptedRecord: MembershipControlRecord,
    acceptedRecordId: Uint8Array,
    conflictingRecord: MembershipControlRecord,
    conflictingRecordId: Uint8Array,
    expectedPublicState: GroupSecurityPublicState,
  ): Promise<never> {
    const evidence = makeForkEvidence(
      acceptedRecord,
      acceptedRecordId,
      conflictingRecord,
      conflictingRecordId,
    );
    const poisonedAnchor = await this.persistRollbackForkPoison(evidence);
    this.forkReason = new GroupSecurityCoordinatorError(
      'fork-detected',
      'same-parent control fork is terminally recorded in the rollback anchor',
    );
    let cause: unknown;
    try {
      await this.store.transaction(
        this.storeKey,
        async (transaction) => {
          if (transaction.baseRevision !== poisonedAnchor.revision) {
            fail('store-conflict', 'group state changed before fork audit');
          }
          const baseSnapshot = groupStateTransactionSnapshot(
            transaction,
            transaction.baseRevision,
          );
          const baseCommitment = await groupSecurityStoreSnapshotCommitment(
            baseSnapshot,
            this.storeKey,
          );
          if (!equalBytes(baseCommitment, poisonedAnchor.storeCommitment)) {
            fail(
              'rollback-detected',
              'fork audit transaction base does not match the poisoned rollback anchor',
            );
          }
          const encryptedState = baseSnapshot.encryptedState;
          if (encryptedState === undefined) {
            fail('malformed-state', 'durable encrypted state is missing');
          }
          assertSamePublicState(encryptedState.state, expectedPublicState);
          if (transaction.hasReplayRecord(acceptedRecordId) !== true) {
            fail(
              'malformed-state',
              'accepted fork record is not durably retained',
            );
          }
          if (transaction.markFork(evidence) !== true) {
            fail('store-conflict', 'fork audit evidence was not durably marked');
          }
        },
      );
    } catch (error) {
      cause = error;
    }
    const forkError = new GroupSecurityCoordinatorError(
      'fork-detected',
      cause === undefined
        ? 'same-parent control fork: two authorized records share one epoch'
        : 'same-parent control fork detected but durable evidence failed to commit',
      cause === undefined ? undefined : { cause },
    );
    this.forkReason = forkError;
    throw forkError;
  }

  async persistRollbackForkPoison(
    evidence: GroupStateForkEvidence,
    initial?: GroupSecurityRollbackAnchorValue,
  ): Promise<GroupSecurityRollbackAnchorValue> {
    const forkPoison = await rollbackForkPoison(evidence);
    try {
      const poisoned = cloneGroupSecurityRollbackAnchor(
        await this.rollbackAnchor.poison(
          cloneStoreKey(this.storeKey),
          forkPoison,
          initial,
        ),
      );
      if (poisoned.forkPoison === undefined) {
        throw new Error('rollback anchor poison did not return a terminal value');
      }
      this.rollbackAnchorValue = cloneGroupSecurityRollbackAnchor(poisoned);
      return poisoned;
    } catch (error) {
      const reason = normalizeFailure(
        error,
        'fork poison failed with a non-Error value',
      );
      this.poisonedReason = reason;
      throw new GroupSecurityCoordinatorError(
        'rollback-failed',
        'authenticated fork could not be durably recorded in the rollback anchor; coordinator is poisoned',
        { cause: reason },
      );
    }
  }
}
