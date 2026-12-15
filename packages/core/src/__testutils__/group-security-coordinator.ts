import {
  GroupSecurityCoordinator,
  GroupSecurityCoordinatorConfig,
  GroupSecurityDelivery,
  GroupSecurityJoinInvitation,
} from '../group-security-coordinator.js';
import { createGroupSecurityDurableAcceptance } from '../group-security-durable-acceptance.js';
import {
  CreateGroupCommitInput,
  GroupKeyPackage,
  GroupSecurityCommit,
  GroupSecurityPublicState,
  GroupStateProtector,
} from '../group-security-provider.js';
import {
  DurableGroupSecurityRollbackAnchor,
  InMemoryGroupSecurityRollbackAnchor,
} from '../group-security-rollback-anchor.js';
import { groupSecurityStoreSnapshotCommitment } from '../group-security-store-commitment.js';
import {
  DurableGroupStateStore,
  GroupStateStoreSnapshot,
  InMemoryGroupStateStore,
} from '../group-state-store.js';
import {
  MembershipControlRecord,
  UnsignedMembershipControlRecord,
  deserializeMembershipControlRecord,
  membershipControlRecordId,
  serializeMembershipControlRecord,
  signMembershipControlRecord,
} from '../membership-control-record.js';
import { WebCryptoGroupStateProtector } from '../webcrypto-group-state-protector.js';
import {
  ContractTestProvider,
  cloneKeyPackage,
  commitPayload,
  createGroupInput,
  deltaFromInput,
  groupId,
  id,
  privateBytes,
  protocol,
  storeKey,
  toHex,
} from './group-security-contract-provider.js';
import {
  AuthorizationPolicy,
  JsonTestCodec,
  StaticRollbackAnchor,
  StaticSnapshotStore,
  TestIdentities,
} from './group-security-test-stores.js';

export * from './group-security-contract-provider.js';
export * from './group-security-test-stores.js';

export interface TestContext {
  provider: ContractTestProvider;
  store: DurableGroupStateStore;
  rollbackAnchor: DurableGroupSecurityRollbackAnchor;
  protector: GroupStateProtector;
  identities: TestIdentities;
  authorization: AuthorizationPolicy;
  codec: JsonTestCodec;
}

export async function context(
  store: DurableGroupStateStore = new InMemoryGroupStateStore(),
): Promise<TestContext> {
  const identities = await TestIdentities.create();
  return {
    provider: new ContractTestProvider(),
    store,
    rollbackAnchor: new InMemoryGroupSecurityRollbackAnchor(),
    protector: await WebCryptoGroupStateProtector.generate('coordinator-key'),
    identities,
    authorization: new AuthorizationPolicy(identities.actorId),
    codec: new JsonTestCodec(),
  };
}

export type RetentionOptions = Pick<
  GroupSecurityCoordinatorConfig,
  | 'maxOutboxEntries'
  | 'maxReplayEntries'
  | 'replayWindowEpochs'
  | 'outboxDeliveryTimeoutMs'
>;

export function config(
  value: TestContext,
  options: Partial<RetentionOptions> = {},
): GroupSecurityCoordinatorConfig {
  return {
    provider: value.provider,
    store: value.store,
    storeKey,
    rollbackAnchor: value.rollbackAnchor,
    protector: value.protector,
    actorId: value.identities.actorId,
    signControlRecord: value.identities.sign,
    verifyControlSignature: value.identities.verify,
    authorizeControl: value.authorization.authorize,
    outboxCodec: value.codec,
    maxOutboxEntries: options.maxOutboxEntries ?? 8,
    maxReplayEntries: options.maxReplayEntries ?? 8,
    replayWindowEpochs: options.replayWindowEpochs ?? 4n,
    outboxDeliveryTimeoutMs: options.outboxDeliveryTimeoutMs,
    now: () => 1_700_000_000_000,
  };
}

export async function bootstrap(
  value: TestContext,
  options?: Partial<RetentionOptions>,
): Promise<GroupSecurityCoordinator> {
  return GroupSecurityCoordinator.bootstrap(
    config(value, options),
    createGroupInput,
    { operationId: id(1), subjectId: value.identities.actorId },
  );
}

export function control(
  operation: number,
  action: 'add' | 'remove' | 'update' = 'update',
  subjectId: Uint8Array = id(0xc1),
  digest: Uint8Array = id(operation + 0x20),
): {
  operationId: Uint8Array;
  requestDigest: Uint8Array;
  action: 'add' | 'remove' | 'update';
  subjectId: Uint8Array;
} {
  return {
    operationId: id(operation),
    requestDigest: digest,
    action,
    subjectId,
  };
}

export function transitionInput(
  value: ReturnType<typeof control>,
): CreateGroupCommitInput {
  if (value.action === 'remove') {
    return {
      changes: [{ kind: 'remove', memberId: new Uint8Array(value.subjectId) }],
    };
  }
  return {
    changes: [
      {
        kind: value.action,
        memberId: new Uint8Array(value.subjectId),
        keyPackage: {
          protocol,
          groupId: new Uint8Array(groupId),
          reference: id(value.operationId[0] ^ 0x5a),
          payload: new Uint8Array(value.subjectId),
        },
      },
    ],
  };
}

export function createTransition(
  coordinator: GroupSecurityCoordinator,
  value: ReturnType<typeof control>,
) {
  return coordinator.createCommit(transitionInput(value), value);
}

export async function flushAndCollect(
  coordinator: GroupSecurityCoordinator,
): Promise<GroupSecurityDelivery[]> {
  const values: GroupSecurityDelivery[] = [];
  await coordinator.flushOutbox(async (delivery) => {
    values.push(delivery);
    return createGroupSecurityDurableAcceptance(delivery);
  });
  return values;
}

export function cloneContextWithProvider(
  value: TestContext,
  provider = new ContractTestProvider(),
): TestContext {
  return { ...value, provider };
}

export async function createInvitation(
  recipient: TestContext,
  keyPackage: GroupKeyPackage,
  subjectId: Uint8Array = recipient.identities.actorId,
  sourceProvider = new ContractTestProvider(),
  addOperation = 0x22,
): Promise<GroupSecurityJoinInvitation> {
  const source: TestContext = {
    provider: sourceProvider,
    store: new InMemoryGroupStateStore(),
    rollbackAnchor: new InMemoryGroupSecurityRollbackAnchor(),
    protector: recipient.protector,
    identities: recipient.identities,
    authorization: new AuthorizationPolicy(recipient.identities.actorId),
    codec: recipient.codec,
  };
  const sourceCoordinator = await bootstrap(source);
  const [genesis] = await flushAndCollect(sourceCoordinator);
  const addControl = control(
    addOperation,
    'add',
    subjectId,
    id(addOperation + 0x40),
  );
  await sourceCoordinator.createCommit(
    {
      changes: [
        {
          kind: 'add',
          memberId: new Uint8Array(subjectId),
          keyPackage: cloneKeyPackage(keyPackage),
        },
      ],
    },
    addControl,
  );
  const [delivery] = await flushAndCollect(sourceCoordinator);
  return {
    subjectId: new Uint8Array(subjectId),
    keyPackageRef: new Uint8Array(keyPackage.reference),
    controlPrefix: [genesis.controlRecord, delivery.controlRecord],
    commit: delivery.commit!,
    welcome: delivery.welcomes[0],
    authenticatedData: new Uint8Array([0x71, 0x72]),
  };
}

export function cloneInvitation(
  invitation: GroupSecurityJoinInvitation,
): GroupSecurityJoinInvitation {
  return {
    subjectId: new Uint8Array(invitation.subjectId),
    keyPackageRef: new Uint8Array(invitation.keyPackageRef),
    controlPrefix: invitation.controlPrefix.map((record) =>
      deserializeMembershipControlRecord(
        serializeMembershipControlRecord(record),
      ),
    ),
    commit: {
      protocol: { ...invitation.commit.protocol },
      groupId: new Uint8Array(invitation.commit.groupId),
      priorEpoch: invitation.commit.priorEpoch,
      epoch: invitation.commit.epoch,
      payload: new Uint8Array(invitation.commit.payload),
    },
    welcome: {
      protocol: { ...invitation.welcome.protocol },
      groupId: new Uint8Array(invitation.welcome.groupId),
      epoch: invitation.welcome.epoch,
      recipientKeyPackageRef: new Uint8Array(
        invitation.welcome.recipientKeyPackageRef,
      ),
      payload: new Uint8Array(invitation.welcome.payload),
    },
    authenticatedData:
      invitation.authenticatedData === undefined
        ? undefined
        : new Uint8Array(invitation.authenticatedData),
  };
}

export async function mutateOnlyOutbox(
  value: TestContext,
  mutate: (delivery: GroupSecurityDelivery) => GroupSecurityDelivery,
): Promise<void> {
  await value.store.transaction(storeKey, (transaction) => {
    const [entry] = transaction.outbox;
    const delivery = value.codec.decode(entry.payload);
    transaction.removeOutbox(entry.id);
    transaction.enqueueOutbox({
      ...entry,
      payload: value.codec.encode(mutate(delivery)),
    });
  });
  await advanceAnchorForUnchangedSecurityHead(value);
}

export async function advanceAnchorForUnchangedSecurityHead(
  value: TestContext,
): Promise<void> {
  const snapshot = await value.store.load(storeKey);
  const current = await value.rollbackAnchor.load(storeKey);
  if (
    snapshot?.encryptedState === undefined ||
    current === undefined ||
    snapshot.revision !== current.revision + 1 ||
    snapshot.encryptedState.state.epoch !== current.epoch
  ) {
    throw new Error(
      'test fixture cannot advance the unchanged rollback anchor',
    );
  }
  if (
    !(await value.rollbackAnchor.advance(storeKey, current, {
      revision: snapshot.revision,
      epoch: current.epoch,
      controlHead: current.controlHead,
      storeCommitment: await groupSecurityStoreSnapshotCommitment(
        snapshot,
        storeKey,
      ),
      forkPoison: undefined,
      removal: undefined,
    }))
  ) {
    throw new Error('test fixture rollback anchor CAS failed');
  }
}

export async function replaceReplayHead(
  value: TestContext,
  mutate: (record: MembershipControlRecord) => Promise<MembershipControlRecord>,
): Promise<void> {
  await value.store.transaction(storeKey, async (transaction) => {
    const head = [...transaction.replay]
      .sort((a, b) => (a.epoch < b.epoch ? -1 : a.epoch > b.epoch ? 1 : 0))
      .at(-1)!;
    const changed = await mutate(
      deserializeMembershipControlRecord(head.controlRecord),
    );
    const changedId = await membershipControlRecordId(changed);
    transaction.removeReplay(head.recordId);
    transaction.markReplay({
      recordId: changedId,
      operationId: changed.operationId,
      epoch: changed.epoch,
      controlRecord: serializeMembershipControlRecord(changed),
    });
  });
}

export interface RewrittenSignedSnapshot {
  readonly snapshot: GroupStateStoreSnapshot;
  readonly headRecordId: Uint8Array;
}

export async function rewriteSignedReplayChain(
  snapshot: GroupStateStoreSnapshot,
  identities: TestIdentities,
  mutate: (
    record: UnsignedMembershipControlRecord,
  ) => UnsignedMembershipControlRecord,
): Promise<RewrittenSignedSnapshot> {
  const ordered = [...snapshot.replay].sort((left, right) =>
    left.epoch < right.epoch ? -1 : left.epoch > right.epoch ? 1 : 0,
  );
  const replay: GroupStateStoreSnapshot['replay'][number][] = [];
  let parentRecordId: Uint8Array | undefined;
  for (const entry of ordered) {
    const persisted = deserializeMembershipControlRecord(entry.controlRecord);
    const { signature: _signature, ...unsigned } = persisted;
    const relinked = mutate({
      ...unsigned,
      parentRecordId:
        persisted.action === 'create'
          ? undefined
          : new Uint8Array(parentRecordId!),
    });
    const record = await signMembershipControlRecord(relinked, identities.sign);
    const recordId = await membershipControlRecordId(record);
    replay.push({
      recordId,
      operationId: new Uint8Array(record.operationId),
      epoch: record.epoch,
      controlRecord: serializeMembershipControlRecord(record),
    });
    parentRecordId = recordId;
  }
  if (parentRecordId === undefined) {
    throw new Error('test replay rewrite requires at least one record');
  }
  return {
    snapshot: { ...snapshot, replay },
    headRecordId: new Uint8Array(parentRecordId),
  };
}

export async function restoreFromSignedSnapshot(
  value: TestContext,
  provider: ContractTestProvider,
  rewritten: RewrittenSignedSnapshot,
): Promise<GroupSecurityCoordinator> {
  const encryptedState = rewritten.snapshot.encryptedState;
  if (encryptedState === undefined) {
    throw new Error('test restore snapshot requires encrypted state');
  }
  const rollbackAnchor = new StaticRollbackAnchor({
    revision: rewritten.snapshot.revision,
    epoch: encryptedState.state.epoch,
    controlHead: rewritten.headRecordId,
    storeCommitment: await groupSecurityStoreSnapshotCommitment(
      rewritten.snapshot,
      storeKey,
    ),
    forkPoison: undefined,
    removal: undefined,
  });
  return GroupSecurityCoordinator.restore(
    config({
      ...value,
      provider,
      store: new StaticSnapshotStore(rewritten.snapshot),
      rollbackAnchor,
    }),
  );
}
