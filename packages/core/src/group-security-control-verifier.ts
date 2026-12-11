import { isSelfUpdateTransitionAllowed } from './policy/control-chain.js';
import {
  authorizationAnchorFloor,
  firstMissingRetainedEpoch,
  replayWindowFloor,
} from './policy/replay-window.js';
import { observeAdmissionWork } from './internal/admission-work.js';
import {
  AppliedGroupMembershipChange,
  AppliedGroupMembershipDelta,
  GroupKeyPackage,
  GroupSecurityActiveApplyResult,
  GroupSecurityCommit,
  GroupSecurityCommitResult,
  GroupSecurityPublicState,
  GroupWelcome,
  appliedGroupMembershipDeltaHash,
} from './group-security-provider.js';
import {
  GroupStateForkEvidence,
  GroupStateOutboxEntry,
  GroupStateReplayEntry,
  GroupStateStoreKey,
  GroupStateStoreSnapshot,
  MAX_GROUP_STATE_STORE_COMMITTED_BYTES,
} from './group-state-store.js';
import {
  MembershipControlAuthorizationContext,
  MembershipControlAuthorizer,
  MembershipControlChain,
  MembershipControlRecord,
  MembershipControlSignatureVerifier,
  canonicalMembershipControlPayload,
  deserializeMembershipControlRecord,
  membershipControlRecordId,
  serializeMembershipControlRecord,
} from './membership-control-record.js';
import { bytesToHex } from './internal/hex.js';
import {
  equalBytes,
  optionalEqualBytes,
  unsharedUint8ArrayByteLength,
} from './internal/bytes.js';
import { requireU64 } from './internal/big-endian.js';
import { sameProtocol } from './internal/protocol-identifier.js';
import {
  ControlRecheck,
  CoordinatorView,
  FIXED_ID_LENGTH,
  GENESIS_FORK_PARENT_ID,
  GroupSecurityControlInput,
  GroupSecurityCoordinatorError,
  GroupSecurityJoinInvitation,
  GroupSecurityStateCommitment,
  MAX_IDENTITY_BYTES,
  TrackControlWork,
  ValidatedControl,
  VerifiedJoinInvitation,
  fail,
} from './group-security-coordinator-types.js';
import {
  assertPublicStateMatchesKey,
  assertSamePublicState,
  assertSamePublicStateShape,
  cloneControlRecord,
  clonePublicState,
  cloneReplayEntry,
  compareReplayEntries,
  incrementEpoch,
  validateCommit,
  validateFixedId,
  validateIdentity,
  validateKeyPackage,
  validateOutboxEntry,
  validateProviderMembershipAgainstControl,
  validateProviderMembershipAgainstRequest,
  validateReplayEntry,
  validateWelcomes,
} from './group-security-snapshots.js';
import {
  canonicalGroupSecurityState,
  parseControlBinding,
  validateGenesisControlPayload,
  welcomeSetHash,
} from './group-security-control-binding.js';
import type { GroupSecurityProviderLifecycle } from './group-security-provider-lifecycle.js';
import type { GroupSecurityAnchoredStore } from './group-security-anchored-store.js';

export interface GroupSecurityControlVerifierOptions {
  readonly storeKey: GroupStateStoreKey;
  readonly actorId: Uint8Array;
  readonly replayWindowEpochs: bigint;
  readonly verifyControlSignature: MembershipControlSignatureVerifier;
  readonly authorizeControl: MembershipControlAuthorizer;
  readonly providerLifecycle: GroupSecurityProviderLifecycle;
  readonly anchoredStore: GroupSecurityAnchoredStore;
}

export class GroupSecurityControlVerifier {
  private readonly storeKey: GroupStateStoreKey;
  private readonly actorId: Uint8Array;
  private readonly replayWindowEpochs: bigint;
  private readonly verifyControlSignature: MembershipControlSignatureVerifier;
  private readonly authorizeControl: MembershipControlAuthorizer;
  private readonly providerLifecycle: GroupSecurityProviderLifecycle;
  private readonly anchoredStore: GroupSecurityAnchoredStore;

  private activeControlWork: TrackControlWork | undefined;
  private emptySelfUpdateHashes?: Promise<readonly [Uint8Array, Uint8Array]>;

  constructor(options: GroupSecurityControlVerifierOptions) {
    this.storeKey = options.storeKey;
    this.actorId = options.actorId;
    this.replayWindowEpochs = options.replayWindowEpochs;
    this.verifyControlSignature = options.verifyControlSignature;
    this.authorizeControl = options.authorizeControl;
    this.providerLifecycle = options.providerLifecycle;
    this.anchoredStore = options.anchoredStore;
  }

  async withActiveControlWork<T>(
    track: TrackControlWork,
    fn: () => Promise<T>,
  ): Promise<T> {
    this.activeControlWork = track;
    try {
      return await fn();
    } finally {
      this.activeControlWork = undefined;
    }
  }

  async verifyJoinInvitation(
    invitation: GroupSecurityJoinInvitation,
    pendingPackage: GroupKeyPackage,
  ): Promise<VerifiedJoinInvitation> {
    validateKeyPackage(pendingPackage, this.storeKey);
    validateIdentity(invitation.subjectId, 'invitation subjectId');
    unsharedUint8ArrayByteLength(
      invitation.keyPackageRef,
      1,
      MAX_IDENTITY_BYTES,
      'invitation keyPackageRef',
    );
    if (!equalBytes(invitation.keyPackageRef, pendingPackage.reference)) {
      fail(
        'control-mismatch',
        'invitation KeyPackage reference does not match pending state',
      );
    }

    const chain = new MembershipControlChain({
      protocol: this.storeKey.protocol,
      groupId: this.storeKey.groupId,
      verifySignature: (payload, signature, actor) =>
        this.verifySignature(payload, signature, actor),
      authorize: this.authorizeControl,
    });
    for (const record of invitation.controlPrefix) {
      const result = await chain.ingest(record);
      if (result.status === 'accepted') continue;
      if (result.status === 'duplicate') {
        fail(
          'operation-conflict',
          'invitation control prefix contains a duplicate record',
        );
      }
      switch (result.reason) {
        case 'bad-signature':
          fail('bad-signature', result.message);
        case 'unauthorized-actor':
          fail('unauthorized-control', result.message);
        case 'protocol-mismatch':
          fail('protocol-mismatch', result.message);
        case 'group-mismatch':
          fail('group-mismatch', result.message);
        case 'operation-id-conflict':
          fail('operation-conflict', result.message);
        case 'fork-detected':
          fail('fork-detected', result.message);
        default:
          fail('control-mismatch', result.message);
      }
    }
    const records = chain.records();
    if (records.length < 2) {
      fail(
        'control-mismatch',
        'recipient invitation must contain genesis through an Add record',
      );
    }
    validateGenesisControlPayload(records[0], this.storeKey);
    for (let index = 1; index < records.length - 1; index++) {
      try {
        parseControlBinding(records[index]);
      } catch (error) {
        fail(
          'control-mismatch',
          `invitation control at epoch ${records[index].epoch} has an invalid binding`,
          error,
        );
      }
    }

    const finalRecord = records.at(-1)!;
    if (
      finalRecord.action !== 'add' ||
      !equalBytes(finalRecord.subjectId, invitation.subjectId)
    ) {
      fail(
        'control-mismatch',
        'terminal invitation control is not an Add for the expected subject',
      );
    }
    let stateCommitment: GroupSecurityStateCommitment;
    try {
      validateCommit(invitation.commit);
      validateWelcomes([invitation.welcome], invitation.commit);
      stateCommitment = parseControlBinding(finalRecord, invitation.commit);
    } catch (error) {
      fail(
        'control-mismatch',
        'terminal invitation control does not bind its Commit and Welcome',
        error,
      );
    }
    if (
      !sameProtocol(invitation.commit.protocol, this.storeKey.protocol) ||
      !sameProtocol(invitation.welcome.protocol, this.storeKey.protocol)
    ) {
      fail('protocol-mismatch', 'invitation protocol does not match group');
    }
    if (
      !equalBytes(invitation.commit.groupId, this.storeKey.groupId) ||
      !equalBytes(invitation.welcome.groupId, this.storeKey.groupId)
    ) {
      fail('group-mismatch', 'invitation is bound to another group');
    }
    if (
      finalRecord.epoch === 0n ||
      invitation.commit.priorEpoch !== finalRecord.epoch - 1n ||
      invitation.commit.epoch !== finalRecord.epoch ||
      invitation.welcome.epoch !== finalRecord.epoch
    ) {
      fail(
        'epoch-mismatch',
        'invitation Commit and Welcome do not match the terminal Add epoch',
      );
    }
    if (
      !equalBytes(
        invitation.welcome.recipientKeyPackageRef,
        invitation.keyPackageRef,
      )
    ) {
      fail(
        'control-mismatch',
        'invitation Welcome addresses another KeyPackage',
      );
    }
    const expectedMembership: AppliedGroupMembershipDelta = {
      changes: [
        {
          kind: 'add',
          memberId: new Uint8Array(invitation.subjectId),
          keyPackageRef: new Uint8Array(invitation.keyPackageRef),
        },
      ],
    };
    if (
      !equalBytes(
        stateCommitment.appliedMembershipDeltaHash,
        await appliedGroupMembershipDeltaHash(expectedMembership),
      ) ||
      !equalBytes(
        stateCommitment.welcomeSetHash,
        await welcomeSetHash([invitation.welcome], invitation.commit),
      )
    ) {
      fail(
        'control-mismatch',
        'terminal Add does not bind the expected subject, KeyPackage, or Welcome',
      );
    }
    await this.providerLifecycle.requireAuthenticatedKeyPackageMember(
      pendingPackage,
      invitation.subjectId,
      'invitation KeyPackage',
    );
    const recordIds = await Promise.all(
      records.map((record) => membershipControlRecordId(record)),
    );
    const finalRecordId = recordIds.at(-1)!;
    if (!equalBytes(chain.headRecordId!, finalRecordId)) {
      fail('control-mismatch', 'invitation control head is inconsistent');
    }
    return {
      records,
      recordIds,
      finalRecord,
      finalRecordId,
      stateCommitment,
    };
  }

  validateJoinedState(
    state: GroupSecurityPublicState,
    verified: VerifiedJoinInvitation,
  ): void {
    assertPublicStateMatchesKey(state, this.storeKey);
    if (
      state.epoch !== verified.finalRecord.epoch ||
      !equalBytes(
        state.confirmedTranscriptHash,
        verified.stateCommitment.confirmedTranscriptHash,
      ) ||
      !equalBytes(state.treeHash, verified.stateCommitment.treeHash)
    ) {
      fail(
        'control-mismatch',
        'joined provider state does not match the signed terminal Add',
      );
    }
  }

  async verifyGenesisControl(
    record: MembershipControlRecord,
    state: GroupSecurityPublicState,
  ): Promise<Uint8Array> {
    serializeMembershipControlRecord(record);
    if (record.action !== 'create' || record.parentRecordId !== undefined) {
      fail('control-mismatch', 'genesis control has invalid linkage');
    }
    if (
      !sameProtocol(record.protocol, state.protocol) ||
      !equalBytes(record.groupId, state.groupId) ||
      record.epoch !== 0n ||
      !equalBytes(record.controlPayload, canonicalGroupSecurityState(state))
    ) {
      fail('control-mismatch', 'genesis control does not bind group state');
    }
    await this.verifyControlAuthenticity(record);
    const recordId = await membershipControlRecordId(record);
    await this.authorizeControlRecord(record, recordId, undefined, undefined);
    return recordId;
  }

  async verifyControl(
    view: CoordinatorView,
    record: MembershipControlRecord,
    commit: GroupSecurityCommit | undefined,
    welcomes: ReadonlyArray<GroupWelcome> | undefined,
    attachmentError?: unknown,
    track?: TrackControlWork,
  ): Promise<ValidatedControl> {
    try {
      serializeMembershipControlRecord(record);
    } catch (error) {
      fail('control-mismatch', 'control record is malformed', error);
    }
    if (!sameProtocol(record.protocol, this.storeKey.protocol)) {
      fail('protocol-mismatch', 'control protocol does not match group');
    }
    if (!equalBytes(record.groupId, this.storeKey.groupId)) {
      fail('group-mismatch', 'control group does not match');
    }
    const recordId = await membershipControlRecordId(record);
    await this.verifyControlAuthenticity(record, track);
    try {
      if (record.action === 'create') {
        validateGenesisControlPayload(record, this.storeKey);
      } else {
        parseControlBinding(record);
      }
    } catch (error) {
      if (error instanceof GroupSecurityCoordinatorError) throw error;
      fail('control-mismatch', 'signed control semantics are malformed', error);
    }
    const recordHex = bytesToHex(recordId);
    const acceptedAtEpoch = view.replay.find(
      (entry) => entry.epoch === record.epoch,
    );
    if (acceptedAtEpoch !== undefined) {
      const acceptedRecord = view.recordsById.get(
        bytesToHex(acceptedAtEpoch.recordId),
      );
      if (
        acceptedRecord !== undefined &&
        !equalBytes(acceptedAtEpoch.recordId, recordId) &&
        optionalEqualBytes(
          acceptedRecord.parentRecordId,
          record.parentRecordId,
        )
      ) {
        const parentId = record.parentRecordId;
        const parentRecord =
          parentId === undefined
            ? undefined
            : view.recordsById.get(bytesToHex(parentId));
        if (parentId !== undefined && parentRecord === undefined) {
          fail(
            'malformed-state',
            'retained fork candidate has no authorization parent',
          );
        }
        await this.authorizeControlRecord(
          record,
          recordId,
          parentRecord,
          parentId,
        );
        await this.anchoredStore.persistForkEvidence(
          acceptedRecord,
          acceptedAtEpoch.recordId,
          record,
          recordId,
          view.publicState,
        );
      }
    }
    if (
      attachmentError !== undefined ||
      commit === undefined ||
      welcomes === undefined
    ) {
      fail('control-mismatch', 'commit delivery is malformed', attachmentError);
    }
    let binding: GroupSecurityStateCommitment;
    try {
      validateCommit(commit);
      if (!sameProtocol(commit.protocol, this.storeKey.protocol)) {
        fail('protocol-mismatch', 'commit protocol does not match group');
      }
      if (!equalBytes(commit.groupId, this.storeKey.groupId)) {
        fail('group-mismatch', 'commit group does not match');
      }
      binding = parseControlBinding(record, commit);
      validateWelcomes(welcomes, commit);
      if (
        !equalBytes(
          binding.welcomeSetHash,
          await welcomeSetHash(welcomes, commit),
        )
      ) {
        throw new Error('Welcome set does not match signed commitment');
      }
    } catch (error) {
      if (error instanceof GroupSecurityCoordinatorError) throw error;
      fail('control-mismatch', 'control record does not bind the commit', error);
    }
    if (record.action === 'create' || record.epoch !== commit.epoch) {
      fail('control-mismatch', 'control record does not bind the commit');
    }
    if (view.recordIds.has(recordHex)) {
      if (
        view.operationToRecord.get(bytesToHex(record.operationId)) !== recordHex
      ) {
        fail('operation-conflict', 'duplicate has inconsistent operationId');
      }
      return {
        status: 'duplicate',
        recordId,
        stateCommitment: binding,
      };
    }
    if (view.operationToRecord.has(bytesToHex(record.operationId))) {
      fail('operation-conflict', 'operationId belongs to another record');
    }
    const expectedEpoch = incrementEpoch(view.publicState.epoch);
    if (record.epoch < expectedEpoch) {
      fail('stale-replay', 'control record is outside replay retention');
    }
    if (
      record.epoch !== expectedEpoch ||
      commit.priorEpoch !== view.publicState.epoch ||
      commit.epoch !== expectedEpoch
    ) {
      fail('epoch-mismatch', 'commit/control does not advance one epoch');
    }
    if (
      record.parentRecordId === undefined ||
      !equalBytes(record.parentRecordId, view.headRecordId)
    ) {
      fail('control-mismatch', 'control parent is not the current head');
    }
    await this.authorizeControlRecord(
      record,
      recordId,
      view.lastControlRecord,
      view.headRecordId,
    );
    return { status: 'new', recordId, stateCommitment: binding };
  }

  async verifyControlAuthenticity(
    record: MembershipControlRecord,
    track?: TrackControlWork,
  ): Promise<void> {
    const canonical = canonicalMembershipControlPayload(record);
    let valid: unknown = false;
    try {
      valid = await this.verifySignature(
        new Uint8Array(canonical),
        new Uint8Array(record.signature),
        new Uint8Array(record.actorId),
        track,
      );
    } catch (error) {
      fail('bad-signature', 'control signature verifier failed', error);
    }
    if (valid !== true) fail('bad-signature', 'control signature is invalid');
    await this.verifySelfUpdateBinding(record);
  }

  async verifySelfUpdateBinding(
    record: MembershipControlRecord,
  ): Promise<void> {
    if (record.action !== 'create') {
      const binding = parseControlBinding(record);
      const [emptyMembershipHash, emptyWelcomesHash] =
        await this.selfUpdateBindingHashes();
      if (
        equalBytes(binding.appliedMembershipDeltaHash, emptyMembershipHash) &&
        (record.action !== 'update' ||
          !equalBytes(record.actorId, record.subjectId) ||
          !equalBytes(binding.welcomeSetHash, emptyWelcomesHash))
      ) {
        fail(
          'control-mismatch',
          'signed self-update must bind its actor and an empty Welcome set',
        );
      }
    }
  }

  async verifySignature(
    payload: Uint8Array,
    signature: Uint8Array,
    actor: Uint8Array,
    track?: TrackControlWork,
  ): Promise<boolean> {
    const work = observeAdmissionWork<boolean>(
      this.verifyControlSignature(payload, signature, actor),
    );
    (track ?? this.activeControlWork)?.(work.settlement, work.observable);
    if (!work.observable)
      fail('bad-signature', 'control signature work cannot be safely observed');
    const value = (await work.result).value;
    if (typeof value !== 'boolean')
      fail('bad-signature', 'control signature verifier must return a boolean');
    return value;
  }

  private selfUpdateBindingHashes(): Promise<
    readonly [Uint8Array, Uint8Array]
  > {
    if (this.emptySelfUpdateHashes === undefined) {
      this.emptySelfUpdateHashes = Promise.all([
        appliedGroupMembershipDeltaHash({ changes: [] }),
        welcomeSetHash([]),
      ]).catch((error) => {
        this.emptySelfUpdateHashes = undefined;
        throw error;
      });
    }
    return this.emptySelfUpdateHashes;
  }

  async authorizeControlRecord(
    record: MembershipControlRecord,
    recordId: Uint8Array,
    previousRecord: MembershipControlRecord | undefined,
    previousRecordId: Uint8Array | undefined,
  ): Promise<void> {
    const context: MembershipControlAuthorizationContext = {
      record: cloneControlRecord(record),
      recordId: new Uint8Array(recordId),
      previousRecord:
        previousRecord === undefined
          ? undefined
          : cloneControlRecord(previousRecord),
      previousRecordId:
        previousRecordId === undefined
          ? undefined
          : new Uint8Array(previousRecordId),
    };
    let authorized: unknown = false;
    try {
      const work = observeAdmissionWork<boolean>(
        this.authorizeControl(context),
      );
      this.activeControlWork?.(
        work.settlement,
        work.observable,
        'unauthorized-control',
      );
      if (!work.observable)
        fail(
          'unauthorized-control',
          'control authorization work cannot be safely observed',
        );
      authorized = (await work.result).value;
    } catch (error) {
      fail('unauthorized-control', 'control authorizer failed', error);
    }
    if (authorized !== true) {
      fail('unauthorized-control', 'control is unauthorized');
    }
  }

  async buildVerifiedView(
    publicState: GroupSecurityPublicState,
    replayInput: ReadonlyArray<GroupStateReplayEntry>,
    outbox: ReadonlyArray<GroupStateOutboxEntry>,
    recheck: ControlRecheck = 'signatures',
  ): Promise<CoordinatorView> {
    assertPublicStateMatchesKey(publicState, this.storeKey);
    this.anchoredStore.assertReplayBound(replayInput.length);
    this.anchoredStore.assertOutboxBound(outbox.length);
    for (const entry of outbox) validateOutboxEntry(entry);
    if (replayInput.length === 0) {
      fail('malformed-state', 'durable replay metadata is empty');
    }
    const replay: GroupStateReplayEntry[] = [];
    const replayRecordIds = new Set<string>();
    const replayOperationIds = new Set<string>();
    const replayEpochs = new Set<string>();
    let replayBytes = 0;
    for (const entry of replayInput) {
      validateReplayEntry(entry);
      replayBytes +=
        FIXED_ID_LENGTH +
        FIXED_ID_LENGTH +
        8 +
        4 +
        entry.controlRecord.byteLength;
      if (
        !Number.isSafeInteger(replayBytes) ||
        replayBytes > MAX_GROUP_STATE_STORE_COMMITTED_BYTES
      ) {
        fail(
          'malformed-state',
          'durable replay metadata exceeds its aggregate byte bound',
        );
      }
      const recordId = bytesToHex(entry.recordId);
      const operationId = bytesToHex(entry.operationId!);
      const epoch = entry.epoch.toString();
      if (
        replayRecordIds.has(recordId) ||
        replayOperationIds.has(operationId) ||
        replayEpochs.has(epoch)
      ) {
        fail('malformed-state', 'duplicate durable replay identity or epoch');
      }
      replayRecordIds.add(recordId);
      replayOperationIds.add(operationId);
      replayEpochs.add(epoch);
      replay.push(cloneReplayEntry(entry));
    }
    replay.sort(compareReplayEntries);
    const operationToRecord = new Map<string, string>();
    const recordsById = new Map<string, MembershipControlRecord>();
    const commitmentsById = new Map<string, GroupSecurityStateCommitment>();
    const recordIds = new Set<string>();
    const byEpoch = new Map<bigint, GroupStateReplayEntry>();
    const pending = new Set(outbox.map((entry) => bytesToHex(entry.id)));

    for (const entry of replay) {
      validateReplayEntry(entry);
      let record: MembershipControlRecord;
      try {
        record = deserializeMembershipControlRecord(entry.controlRecord);
        if (
          !equalBytes(
            serializeMembershipControlRecord(record),
            entry.controlRecord,
          )
        ) {
          throw new Error('control record is not canonical');
        }
      } catch (error) {
        fail('malformed-state', 'persisted control record is malformed', error);
      }
      const computedId = await membershipControlRecordId(record);
      if (
        !equalBytes(computedId, entry.recordId) ||
        !equalBytes(record.operationId, entry.operationId ?? new Uint8Array()) ||
        record.epoch !== entry.epoch
      ) {
        fail('malformed-state', 'replay metadata does not match control record');
      }
      if (
        !sameProtocol(record.protocol, this.storeKey.protocol) ||
        !equalBytes(record.groupId, this.storeKey.groupId)
      ) {
        fail('malformed-state', 'persisted control record belongs elsewhere');
      }
      try {
        if (record.action === 'create') {
          validateGenesisControlPayload(record, this.storeKey);
        } else {
          commitmentsById.set(
            bytesToHex(entry.recordId),
            parseControlBinding(record),
          );
        }
      } catch (error) {
        fail(
          'malformed-state',
          'persisted control semantics are malformed',
          error,
        );
      }
      if (recheck === 'none') await this.verifySelfUpdateBinding(record);
      else await this.verifyControlAuthenticity(record);

      const recordHex = bytesToHex(entry.recordId);
      const operationHex = bytesToHex(record.operationId);
      const epochKey = entry.epoch;
      if (
        recordIds.has(recordHex) ||
        operationToRecord.has(operationHex) ||
        byEpoch.has(epochKey)
      ) {
        fail('malformed-state', 'duplicate durable replay identity or epoch');
      }
      recordIds.add(recordHex);
      operationToRecord.set(operationHex, recordHex);
      recordsById.set(recordHex, cloneControlRecord(record));
      byEpoch.set(epochKey, entry);
    }

    const authorizationFloor = replayWindowFloor(
      publicState.epoch,
      this.replayWindowEpochs,
    );
    const retainedFloor = authorizationAnchorFloor(
      publicState.epoch,
      this.replayWindowEpochs,
    );
    const missingEpoch = firstMissingRetainedEpoch(
      byEpoch,
      publicState.epoch,
      this.replayWindowEpochs,
    );
    if (missingEpoch !== -1n)
      fail(
        'malformed-state',
        `missing replay metadata for epoch ${missingEpoch}`,
      );
    for (const entry of replay) {
      if (entry.epoch > publicState.epoch) {
        fail('malformed-state', 'replay metadata is newer than provider state');
      }
      if (
        entry.epoch < retainedFloor &&
        !pending.has(bytesToHex(entry.recordId))
      ) {
        fail('malformed-state', 'stale replay metadata was not pruned');
      }
    }

    for (let index = 0; index < replay.length; index++) {
      const entry = replay[index];
      const record = recordsById.get(bytesToHex(entry.recordId))!;
      if (record.action === 'create') {
        if (record.epoch !== 0n || record.parentRecordId !== undefined) {
          fail('malformed-state', 'persisted genesis linkage is invalid');
        }
      } else if (record.parentRecordId === undefined) {
        fail('malformed-state', 'non-genesis control has no parent');
      }
      const previous = replay[index - 1];
      if (
        previous !== undefined &&
        previous.epoch + 1n === entry.epoch &&
        !equalBytes(record.parentRecordId!, previous.recordId)
      ) {
        fail('malformed-state', 'persisted control chain linkage is broken');
      }
    }

    if (recheck === 'authorization') {
      for (const entry of replay) {
        if (entry.epoch < authorizationFloor) continue;
        const record = recordsById.get(bytesToHex(entry.recordId))!;
        if (record.action === 'create') {
          await this.authorizeControlRecord(
            record,
            entry.recordId,
            undefined,
            undefined,
          );
          continue;
        }
        const previousEntry = byEpoch.get(entry.epoch - 1n);
        if (previousEntry === undefined) {
          fail(
            'malformed-state',
            'authorization window is missing its previous-record anchor',
          );
        }
        const previousRecord = recordsById.get(
          bytesToHex(previousEntry.recordId),
        );
        if (previousRecord === undefined) {
          fail('malformed-state', 'authorization anchor record is missing');
        }
        await this.authorizeControlRecord(
          record,
          entry.recordId,
          previousRecord,
          previousEntry.recordId,
        );
      }
    }

    const head = byEpoch.get(publicState.epoch);
    if (head === undefined) {
      fail('malformed-state', 'replay metadata has no current head');
    }
    const lastControlRecord = recordsById.get(bytesToHex(head.recordId));
    if (lastControlRecord === undefined) {
      fail('malformed-state', 'current control record is unavailable');
    }
    if (lastControlRecord.action === 'create') {
      if (
        !equalBytes(
          lastControlRecord.controlPayload,
          canonicalGroupSecurityState(publicState),
        )
      ) {
        fail('malformed-state', 'genesis does not bind restored public state');
      }
    } else {
      const commitment = commitmentsById.get(bytesToHex(head.recordId));
      if (
        commitment === undefined ||
        !equalBytes(
          commitment.confirmedTranscriptHash,
          publicState.confirmedTranscriptHash,
        ) ||
        !equalBytes(commitment.treeHash, publicState.treeHash)
      ) {
        fail(
          'malformed-state',
          'control head does not bind restored public state',
        );
      }
    }
    return {
      publicState: clonePublicState(publicState),
      replay,
      operationToRecord,
      recordsById,
      recordIds,
      headRecordId: new Uint8Array(head.recordId),
      lastControlRecord: cloneControlRecord(lastControlRecord),
    };
  }

  async validateCommitResult(
    result: GroupSecurityCommitResult,
    prior: GroupSecurityPublicState,
    requestedMembership: AppliedGroupMembershipChange | undefined,
    control: GroupSecurityControlInput,
  ): Promise<void> {
    validateCommit(result.commit);
    const expectedEpoch = incrementEpoch(prior.epoch);
    if (
      !sameProtocol(result.commit.protocol, prior.protocol) ||
      !equalBytes(result.commit.groupId, prior.groupId) ||
      result.commit.priorEpoch !== prior.epoch ||
      result.commit.epoch !== expectedEpoch
    ) {
      fail('epoch-mismatch', 'provider commit does not advance current epoch');
    }
    assertSamePublicStateShape(
      result.state,
      result.commit.protocol,
      result.commit.groupId,
    );
    if (result.state.epoch !== result.commit.epoch) {
      fail('epoch-mismatch', 'provider state does not match commit epoch');
    }
    validateWelcomes(result.welcomes, result.commit);
    validateProviderMembershipAgainstRequest(
      result.appliedMembership,
      requestedMembership,
      result.welcomes,
    );
    if (
      requestedMembership === undefined &&
      !isSelfUpdateTransitionAllowed(
        control.action === 'update',
        equalBytes(this.actorId, control.subjectId),
        result.welcomes.length === 0,
        prior.epoch,
        result.state.epoch,
        !equalBytes(prior.treeHash, result.state.treeHash),
        !equalBytes(
          prior.confirmedTranscriptHash,
          result.state.confirmedTranscriptHash,
        ),
      )
    ) {
      fail(
        'control-mismatch',
        'self-update must advance epoch and both public commitments',
      );
    }
    assertSamePublicState(
      await this.providerLifecycle.providerPublicStateSnapshot(),
      result.state,
    );
  }

  async validateApplyResult(
    result: GroupSecurityActiveApplyResult,
    commit: GroupSecurityCommit,
    controlRecord: MembershipControlRecord,
    expected: GroupSecurityStateCommitment,
    welcomes: ReadonlyArray<GroupWelcome>,
    prior: GroupSecurityPublicState,
  ): Promise<void> {
    assertSamePublicStateShape(result.state, commit.protocol, commit.groupId);
    if (result.state.epoch !== commit.epoch) {
      fail('epoch-mismatch', 'applied state does not match commit epoch');
    }
    if (
      !equalBytes(
        result.state.confirmedTranscriptHash,
        expected.confirmedTranscriptHash,
      ) ||
      !equalBytes(result.state.treeHash, expected.treeHash)
    ) {
      fail(
        'control-mismatch',
        'applied provider state does not match signed state commitment',
      );
    }
    validateProviderMembershipAgainstControl(
      result.appliedMembership,
      controlRecord,
      welcomes,
    );
    if (
      result.appliedMembership.changes.length === 0 &&
      !isSelfUpdateTransitionAllowed(
        controlRecord.action === 'update',
        equalBytes(controlRecord.actorId, controlRecord.subjectId),
        welcomes.length === 0,
        prior.epoch,
        result.state.epoch,
        !equalBytes(prior.treeHash, result.state.treeHash),
        !equalBytes(
          prior.confirmedTranscriptHash,
          result.state.confirmedTranscriptHash,
        ),
      )
    ) {
      fail(
        'control-mismatch',
        'applied self-update must advance epoch and both public commitments',
      );
    }
    if (
      !equalBytes(
        await appliedGroupMembershipDeltaHash(result.appliedMembership),
        expected.appliedMembershipDeltaHash,
      )
    ) {
      fail(
        'control-mismatch',
        'provider-applied membership delta does not match signed commitment',
      );
    }
    assertSamePublicState(
      await this.providerLifecycle.providerPublicStateSnapshot(),
      result.state,
    );
  }

  async rejectPersistedFork(
    snapshot: GroupStateStoreSnapshot,
    view: CoordinatorView,
  ): Promise<void> {
    if (snapshot.forkEvidence === undefined) return;
    await this.validatePersistedForkEvidence(snapshot.forkEvidence, view);
    const error = new GroupSecurityCoordinatorError(
      'fork-detected',
      'durable group state is stopped after a same-parent control fork',
    );
    this.anchoredStore.forkReason = error;
    throw error;
  }

  async validatePersistedForkEvidence(
    evidence: GroupStateForkEvidence,
    view: CoordinatorView,
  ): Promise<void> {
    try {
      requireU64(evidence.epoch, 'fork epoch');
      validateFixedId(evidence.parentRecordId, 'fork parentRecordId');
      validateFixedId(evidence.firstRecordId, 'fork firstRecordId');
      validateFixedId(evidence.secondRecordId, 'fork secondRecordId');
      if (equalBytes(evidence.firstRecordId, evidence.secondRecordId)) {
        throw new Error('fork evidence record IDs are invalid');
      }
      const first = deserializeMembershipControlRecord(
        evidence.firstControlRecord,
      );
      const second = deserializeMembershipControlRecord(
        evidence.secondControlRecord,
      );
      const genesisFork =
        first.action === 'create' &&
        second.action === 'create' &&
        first.epoch === 0n &&
        second.epoch === 0n &&
        first.parentRecordId === undefined &&
        second.parentRecordId === undefined &&
        equalBytes(evidence.parentRecordId, GENESIS_FORK_PARENT_ID);
      const ordinaryFork =
        first.action !== 'create' &&
        second.action !== 'create' &&
        first.parentRecordId !== undefined &&
        second.parentRecordId !== undefined &&
        equalBytes(first.parentRecordId, evidence.parentRecordId) &&
        equalBytes(second.parentRecordId, evidence.parentRecordId);
      if (
        !equalBytes(
          serializeMembershipControlRecord(first),
          evidence.firstControlRecord,
        ) ||
        !equalBytes(
          serializeMembershipControlRecord(second),
          evidence.secondControlRecord,
        ) ||
        !equalBytes(
          await membershipControlRecordId(first),
          evidence.firstRecordId,
        ) ||
        !equalBytes(
          await membershipControlRecordId(second),
          evidence.secondRecordId,
        ) ||
        first.epoch !== evidence.epoch ||
        second.epoch !== evidence.epoch ||
        (!genesisFork && !ordinaryFork) ||
        !sameProtocol(first.protocol, this.storeKey.protocol) ||
        !sameProtocol(second.protocol, this.storeKey.protocol) ||
        !equalBytes(first.groupId, this.storeKey.groupId) ||
        !equalBytes(second.groupId, this.storeKey.groupId)
      ) {
        throw new Error('fork evidence does not contain canonical siblings');
      }
      if (genesisFork) {
        validateGenesisControlPayload(first, this.storeKey);
        validateGenesisControlPayload(second, this.storeKey);
      } else {
        parseControlBinding(first);
        parseControlBinding(second);
      }
      await this.verifyControlAuthenticity(first);
      await this.verifyControlAuthenticity(second);

      const acceptedEntry = view.replay.find(
        (entry) => entry.epoch === evidence.epoch,
      );
      if (acceptedEntry === undefined) {
        throw new Error('fork evidence has no retained accepted record');
      }
      const acceptedIsFirst = equalBytes(
        acceptedEntry.recordId,
        evidence.firstRecordId,
      );
      const acceptedIsSecond = equalBytes(
        acceptedEntry.recordId,
        evidence.secondRecordId,
      );
      if (acceptedIsFirst === acceptedIsSecond) {
        throw new Error('fork evidence does not include the accepted record');
      }
      const conflicting = acceptedIsFirst ? second : first;
      const conflictingId = acceptedIsFirst
        ? evidence.secondRecordId
        : evidence.firstRecordId;
      const parent = genesisFork
        ? undefined
        : view.recordsById.get(bytesToHex(evidence.parentRecordId));
      if (!genesisFork && parent === undefined) {
        throw new Error('fork evidence authorization parent is unavailable');
      }
      await this.authorizeControlRecord(
        conflicting,
        conflictingId,
        parent,
        genesisFork ? undefined : evidence.parentRecordId,
      );
    } catch (error) {
      if (error instanceof GroupSecurityCoordinatorError) throw error;
      fail(
        'malformed-state',
        'durable same-parent fork evidence is malformed',
        error,
      );
    }
  }
}
