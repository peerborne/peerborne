import {
  DurableGroupStateStore,
  GroupStateOutboxEntry,
  GroupStateStoreKey,
} from './group-state-store.js';
import {
  GroupSecurityDurableAcceptance,
  validateGroupSecurityDurableAcceptance,
} from './group-security-durable-acceptance.js';
import { groupSecurityStoreSnapshotCommitment } from './group-security-store-commitment.js';
import {
  membershipControlRecordId,
  serializeMembershipControlRecord,
} from './membership-control-record.js';
import { bytesToHex } from './internal/hex.js';
import { equalBytes } from './internal/bytes.js';
import { sameProtocol } from './internal/protocol-identifier.js';
import {
  AmbiguousStoreFailure,
  CoordinatorView,
  GROUP_SECURITY_OUTBOX_KIND,
  GroupSecurityCoordinatorError,
  GroupSecurityDelivery,
  GroupSecurityFlushResult,
  GroupSecurityOutboxCodec,
  MAX_OUTBOX_PAYLOAD_BYTES,
  fail,
} from './group-security-coordinator-types.js';
import {
  cloneDelivery,
  compareOutboxEntries,
  copyControlRecordBytes,
  sameDelivery,
  validateCommit,
  validateWelcomes,
} from './group-security-snapshots.js';
import {
  groupStateTransactionCommitment,
  parseControlBinding,
  pruneReplayTransaction,
  replayIdsToPrune,
  rollbackAnchorValue,
  welcomeSetHash,
} from './group-security-control-binding.js';
import type { GroupSecurityAnchoredStore } from './group-security-anchored-store.js';
import type { GroupSecurityControlVerifier } from './group-security-control-verifier.js';

export interface GroupSecurityOutboxFlusherOptions {
  readonly store: DurableGroupStateStore;
  readonly storeKey: GroupStateStoreKey;
  readonly outboxCodec: GroupSecurityOutboxCodec;
  readonly outboxDeliveryTimeoutMs: number;
  readonly replayWindowEpochs: bigint;
  readonly now: () => number;
  readonly anchoredStore: GroupSecurityAnchoredStore;
  readonly controlVerifier: GroupSecurityControlVerifier;
}

export class GroupSecurityOutboxFlusher {
  private readonly store: DurableGroupStateStore;
  private readonly storeKey: GroupStateStoreKey;
  private readonly outboxCodec: GroupSecurityOutboxCodec;
  private readonly outboxDeliveryTimeoutMs: number;
  private readonly replayWindowEpochs: bigint;
  private readonly now: () => number;
  private readonly anchoredStore: GroupSecurityAnchoredStore;
  private readonly controlVerifier: GroupSecurityControlVerifier;

  constructor(options: GroupSecurityOutboxFlusherOptions) {
    this.store = options.store;
    this.storeKey = options.storeKey;
    this.outboxCodec = options.outboxCodec;
    this.outboxDeliveryTimeoutMs = options.outboxDeliveryTimeoutMs;
    this.replayWindowEpochs = options.replayWindowEpochs;
    this.now = options.now;
    this.anchoredStore = options.anchoredStore;
    this.controlVerifier = options.controlVerifier;
  }

  async makeOutboxEntry(
    delivery: GroupSecurityDelivery,
  ): Promise<GroupStateOutboxEntry> {
    const expectedDelivery = cloneDelivery(delivery);
    const recordId = await membershipControlRecordId(
      expectedDelivery.controlRecord,
    );
    let payload: Uint8Array;
    try {
      payload = copyControlRecordBytes(
        this.outboxCodec.encode(cloneDelivery(expectedDelivery)),
        'outbox payload',
        1,
        MAX_OUTBOX_PAYLOAD_BYTES,
      );
    } catch (error) {
      fail('control-mismatch', 'outbox codec failed to encode', error);
    }
    const createdAt = this.now();
    if (!Number.isSafeInteger(createdAt) || createdAt < 0) {
      fail('control-mismatch', 'outbox timestamp is invalid');
    }
    const entry: GroupStateOutboxEntry = {
      id: recordId,
      kind: GROUP_SECURITY_OUTBOX_KIND,
      epoch: expectedDelivery.controlRecord.epoch,
      payload: new Uint8Array(payload),
      createdAt,
    };
    try {
      const first = await this.validateDelivery(
        entry,
        this.outboxCodec.decode(new Uint8Array(payload)),
      );
      const second = await this.validateDelivery(
        entry,
        this.outboxCodec.decode(new Uint8Array(payload)),
      );
      await this.controlVerifier.verifyControlAuthenticity(first.controlRecord);
      if (
        !sameDelivery(first, expectedDelivery) ||
        !sameDelivery(second, expectedDelivery)
      ) {
        throw new Error('outbox codec does not round-trip exactly');
      }
    } catch (error) {
      fail('control-mismatch', 'outbox codec round-trip failed', error);
    }
    return entry;
  }

  async validateDelivery(
    entry: GroupStateOutboxEntry,
    deliveryValue: GroupSecurityDelivery,
  ): Promise<GroupSecurityDelivery> {
    const delivery = cloneDelivery(deliveryValue);
    if (entry.kind !== GROUP_SECURITY_OUTBOX_KIND) {
      throw new Error('unexpected outbox kind');
    }
    serializeMembershipControlRecord(delivery.controlRecord);
    const recordId = await membershipControlRecordId(delivery.controlRecord);
    if (
      !equalBytes(recordId, entry.id) ||
      delivery.controlRecord.epoch !== entry.epoch ||
      !sameProtocol(delivery.controlRecord.protocol, this.storeKey.protocol) ||
      !equalBytes(delivery.controlRecord.groupId, this.storeKey.groupId)
    ) {
      throw new Error('outbox metadata does not match control record');
    }
    if (!Array.isArray(delivery.welcomes)) {
      throw new Error('outbox welcomes must be an array');
    }
    if (delivery.commit === undefined) {
      if (
        delivery.controlRecord.action !== 'create' ||
        delivery.welcomes.length !== 0
      ) {
        throw new Error('only genesis without Welcomes may omit a commit');
      }
      return delivery;
    }
    validateCommit(delivery.commit);
    const binding = parseControlBinding(
      delivery.controlRecord,
      delivery.commit,
    );
    if (
      delivery.controlRecord.action === 'create' ||
      delivery.controlRecord.epoch !== delivery.commit.epoch ||
      !sameProtocol(
        delivery.controlRecord.protocol,
        delivery.commit.protocol,
      ) ||
      !equalBytes(delivery.controlRecord.groupId, delivery.commit.groupId)
    ) {
      throw new Error('outbox control does not bind commit');
    }
    validateWelcomes(delivery.welcomes, delivery.commit);
    if (
      !equalBytes(
        binding.welcomeSetHash,
        await welcomeSetHash(delivery.welcomes, delivery.commit),
      )
    ) {
      throw new Error('outbox Welcome set does not match signed commitment');
    }
    return delivery;
  }

  async flushOutbox(
    send: (
      delivery: GroupSecurityDelivery,
      signal: AbortSignal,
    ) => Promise<GroupSecurityDurableAcceptance>,
    runExclusive: <T>(task: () => Promise<T>) => Promise<T>,
    getView: () => CoordinatorView,
    setView: (view: CoordinatorView) => void,
  ): Promise<GroupSecurityFlushResult> {
    const entries = await runExclusive(async () => {
      const snapshot = await this.anchoredStore.verifyCurrentStoreSnapshot();
      await this.controlVerifier.rejectPersistedFork(snapshot, getView());
      this.anchoredStore.assertOutboxBound(snapshot.outbox.length);
      return [...snapshot.outbox].sort(compareOutboxEntries);
    });
    let delivered = 0;
    let remaining = entries.length;

    for (const entry of entries) {
      const delivery = await runExclusive(() =>
        this.validatedOutboxDelivery(entry, getView()),
      );
      try {
        const acceptance = await this.sendOutboxDeliveryWithDeadline(
          send,
          delivery,
        );
        await validateGroupSecurityDurableAcceptance(acceptance, delivery);
      } catch (error) {
        throw new GroupSecurityCoordinatorError(
          'delivery-failed',
          `delivery was not durably accepted for outbox entry ${bytesToHex(entry.id)}`,
          { cause: error },
        );
      }
      await runExclusive(() =>
        this.acknowledgeOutboxEntry(entry, getView, setView),
      );
      delivered += 1;
      remaining -= 1;
    }

    return { delivered, remaining };
  }

  private async validatedOutboxDelivery(
    entry: GroupStateOutboxEntry,
    view: CoordinatorView,
  ): Promise<GroupSecurityDelivery> {
    let delivery: GroupSecurityDelivery;
    try {
      delivery = await this.validateDelivery(
        entry,
        this.outboxCodec.decode(new Uint8Array(entry.payload)),
      );
      await this.controlVerifier.verifyControlAuthenticity(
        delivery.controlRecord,
      );
      const accepted = view.recordsById.get(bytesToHex(entry.id));
      if (
        accepted === undefined ||
        !equalBytes(
          serializeMembershipControlRecord(accepted),
          serializeMembershipControlRecord(delivery.controlRecord),
        )
      ) {
        throw new Error(
          'outbox control record is not the accepted replay record',
        );
      }
    } catch (error) {
      fail(
        'malformed-state',
        `durable outbox entry ${bytesToHex(entry.id)} is malformed`,
        error,
      );
    }
    return delivery;
  }

  private async acknowledgeOutboxEntry(
    entry: GroupStateOutboxEntry,
    getView: () => CoordinatorView,
    setView: (view: CoordinatorView) => void,
  ): Promise<void> {
    const view = getView();
    const ackBaseSnapshot =
      await this.anchoredStore.verifyCurrentStoreSnapshot();
    await this.controlVerifier.rejectPersistedFork(ackBaseSnapshot, view);
    const ackEncryptedState = ackBaseSnapshot.encryptedState;
    if (ackEncryptedState === undefined) {
      fail('malformed-state', 'encrypted state disappeared before ACK');
    }
    const expectedAckOutbox = ackBaseSnapshot.outbox.filter(
      (candidate) => !equalBytes(candidate.id, entry.id),
    );
    if (expectedAckOutbox.length + 1 !== ackBaseSnapshot.outbox.length) {
      fail('store-conflict', 'outbox entry disappeared before ACK');
    }
    const expectedAckPruneSet = new Set(
      replayIdsToPrune(
        ackBaseSnapshot.replay,
        expectedAckOutbox,
        ackEncryptedState.state.epoch,
        this.replayWindowEpochs,
      ).map(bytesToHex),
    );
    const revision = this.anchoredStore.storeRevision + 1;
    const expectedAckCommitment = await groupSecurityStoreSnapshotCommitment(
      {
        revision,
        encryptedState: ackEncryptedState,
        pendingKeyPackages: ackBaseSnapshot.pendingKeyPackages,
        pendingKeyPackageRequests: ackBaseSnapshot.pendingKeyPackageRequests,
        consumedKeyPackageRefs: ackBaseSnapshot.consumedKeyPackageRefs,
        outbox: expectedAckOutbox,
        replay: ackBaseSnapshot.replay.filter(
          (candidate) =>
            !expectedAckPruneSet.has(bytesToHex(candidate.recordId)),
        ),
        forkEvidence: ackBaseSnapshot.forkEvidence,
      },
      this.storeKey,
    );
    const priorAnchor = this.anchoredStore.requireCurrentRollbackAnchor();
    const anchorValue = rollbackAnchorValue(
      revision,
      view.publicState,
      view.headRecordId,
      expectedAckCommitment,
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
            'outbox ACK transaction was invoked more than once',
          );
        }
        transactionInvoked = true;
        await this.anchoredStore.assertTransactionBase(
          transaction,
          view.publicState,
        );
        if (transaction.removeOutbox(entry.id) !== true) {
          fail('store-conflict', 'outbox entry disappeared before ACK');
        }
        const encryptedState = transaction.encryptedState;
        if (encryptedState === undefined) {
          fail('malformed-state', 'encrypted state disappeared during ACK');
        }
        pruneReplayTransaction(
          transaction,
          encryptedState.state.epoch,
          this.replayWindowEpochs,
        );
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
        if (!equalBytes(transactionCommitment, expectedAckCommitment)) {
          fail(
            'store-conflict',
            'outbox ACK transaction produced an unexpected durable delta',
          );
        }
        intendedStoreCommitment = new Uint8Array(expectedAckCommitment);
      });
    } catch (error) {
      ambiguousStoreFailure = { cause: error };
    }
    const committed = await this.anchoredStore.loadCommittedCoordinatorView(
      revision,
      view.publicState,
      view.headRecordId,
      intendedStoreCommitment,
      'outbox ACK',
      ambiguousStoreFailure,
    );
    await this.anchoredStore.advanceRollbackAnchor(priorAnchor, anchorValue);
    setView(committed.view);
    this.anchoredStore.setCommittedAnchor(revision, anchorValue);
  }

  private async sendOutboxDeliveryWithDeadline(
    send: (
      delivery: GroupSecurityDelivery,
      signal: AbortSignal,
    ) => Promise<GroupSecurityDurableAcceptance>,
    delivery: GroupSecurityDelivery,
  ): Promise<GroupSecurityDurableAcceptance> {
    const controller = new AbortController();
    let timeout: ReturnType<typeof setTimeout> | undefined;
    const deliveryResult = Promise.resolve().then(() =>
      send(cloneDelivery(delivery), controller.signal),
    );
    const deadline = new Promise<never>((_resolve, reject) => {
      timeout = setTimeout(() => {
        reject(new Error('group-security outbox delivery timed out'));
        controller.abort();
      }, this.outboxDeliveryTimeoutMs);
    });
    try {
      return await Promise.race([deliveryResult, deadline]);
    } finally {
      if (timeout !== undefined) clearTimeout(timeout);
    }
  }
}
