import {
  GroupSecurityDelivery,
  GroupSecurityOutboxCodec,
} from '../group-security-coordinator.js';
import {
  DurableGroupSecurityRollbackAnchor,
  GroupSecurityRollbackAnchorValue,
  GroupSecurityRollbackForkPoison,
  GroupSecurityRollbackIntent,
  GroupSecurityRollbackRemoval,
  InMemoryGroupSecurityRollbackAnchor,
} from '../group-security-rollback-anchor.js';
import {
  DurableGroupStateStore,
  GroupStateStoreKey,
  GroupStateStoreSnapshot,
  GroupStateStoreTransaction,
  InMemoryGroupStateStore,
} from '../group-state-store.js';
import {
  MembershipControlAuthorizationContext,
  MembershipControlAuthorizer,
  MembershipControlSignatureVerifier,
  MembershipControlSigner,
  deserializeMembershipControlRecord,
  serializeMembershipControlRecord,
} from '../membership-control-record.js';
import {
  decoder,
  encoder,
  equalBytes,
  fromHex,
  id,
  toHex,
} from './group-security-contract-provider.js';

export class TestIdentities {
  readonly actorId = id(0xa1);
  readonly attackerId = id(0xb2);
  failNextSign = false;
  rejectSignatures = false;
  verifyFailure?: Error;
  verifyCalls = 0;
  private readonly keys = new Map<string, CryptoKey>();

  static async create(): Promise<TestIdentities> {
    const value = new TestIdentities();
    value.keys.set(toHex(value.actorId), await generateHmacKey());
    value.keys.set(toHex(value.attackerId), await generateHmacKey());
    return value;
  }

  readonly sign: MembershipControlSigner = async (payload, actorId) => {
    if (this.failNextSign) {
      this.failNextSign = false;
      throw new Error('injected signer failure');
    }
    return this.signAs(actorId, payload);
  };

  readonly verify: MembershipControlSignatureVerifier = async (
    payload,
    signature,
    actorId,
  ) => {
    this.verifyCalls += 1;
    if (this.verifyFailure !== undefined) throw this.verifyFailure;
    if (this.rejectSignatures) return false;
    const key = this.keys.get(toHex(actorId));
    return (
      key !== undefined &&
      crypto.subtle.verify(
        'HMAC',
        key,
        signature as BufferSource,
        payload as BufferSource,
      )
    );
  };

  async signAs(actorId: Uint8Array, payload: Uint8Array): Promise<Uint8Array> {
    const key = this.keys.get(toHex(actorId));
    if (key === undefined) throw new Error('unknown test actor');
    return new Uint8Array(
      await crypto.subtle.sign('HMAC', key, payload as BufferSource),
    );
  }
}

export async function generateHmacKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
    'verify',
  ]);
}

export class AuthorizationPolicy {
  allowed = true;
  requirePrevious = false;
  failure?: Error;
  calls: MembershipControlAuthorizationContext[] = [];

  constructor(private readonly allowedActor: Uint8Array) {}

  readonly authorize: MembershipControlAuthorizer = async (context) => {
    this.calls.push(context);
    if (this.failure !== undefined) throw this.failure;
    if (
      !this.allowed ||
      !equalBytes(context.record.actorId, this.allowedActor)
    ) {
      return false;
    }
    if (context.record.action === 'create') {
      return context.previousRecord === undefined;
    }
    if (!this.requirePrevious) return true;
    return (
      context.previousRecord !== undefined &&
      context.previousRecordId !== undefined &&
      context.record.parentRecordId !== undefined &&
      equalBytes(context.previousRecordId, context.record.parentRecordId) &&
      context.previousRecord.epoch + 1n === context.record.epoch
    );
  };
}

export interface EncodedDelivery {
  controlRecord: number[];
  commit?: {
    protocol: { id: string; version: number };
    groupId: number[];
    priorEpoch: string;
    epoch: string;
    payload: number[];
  };
  welcomes: Array<{
    protocol: { id: string; version: number };
    groupId: number[];
    epoch: string;
    recipientKeyPackageRef: number[];
    payload: number[];
  }>;
}

export class JsonTestCodec implements GroupSecurityOutboxCodec {
  failDecode = false;

  encode(delivery: GroupSecurityDelivery): Uint8Array {
    const encoded: EncodedDelivery = {
      controlRecord: Array.from(
        serializeMembershipControlRecord(delivery.controlRecord),
      ),
      commit:
        delivery.commit === undefined
          ? undefined
          : {
              protocol: { ...delivery.commit.protocol },
              groupId: Array.from(delivery.commit.groupId),
              priorEpoch: delivery.commit.priorEpoch.toString(),
              epoch: delivery.commit.epoch.toString(),
              payload: Array.from(delivery.commit.payload),
            },
      welcomes: delivery.welcomes.map((welcome) => ({
        protocol: { ...welcome.protocol },
        groupId: Array.from(welcome.groupId),
        epoch: welcome.epoch.toString(),
        recipientKeyPackageRef: Array.from(welcome.recipientKeyPackageRef),
        payload: Array.from(welcome.payload),
      })),
    };
    return encoder.encode(JSON.stringify(encoded));
  }

  decode(payload: Uint8Array): GroupSecurityDelivery {
    if (this.failDecode) throw new Error('injected codec decode failure');
    const encoded = JSON.parse(decoder.decode(payload)) as EncodedDelivery;
    return {
      controlRecord: deserializeMembershipControlRecord(
        new Uint8Array(encoded.controlRecord),
      ),
      commit:
        encoded.commit === undefined
          ? undefined
          : {
              protocol: { ...encoded.commit.protocol },
              groupId: new Uint8Array(encoded.commit.groupId),
              priorEpoch: BigInt(encoded.commit.priorEpoch),
              epoch: BigInt(encoded.commit.epoch),
              payload: new Uint8Array(encoded.commit.payload),
            },
      welcomes: encoded.welcomes.map((welcome) => ({
        protocol: { ...welcome.protocol },
        groupId: new Uint8Array(welcome.groupId),
        epoch: BigInt(welcome.epoch),
        recipientKeyPackageRef: new Uint8Array(welcome.recipientKeyPackageRef),
        payload: new Uint8Array(welcome.payload),
      })),
    };
  }
}

export class FailOnceStore implements DurableGroupStateStore {
  failNextTransaction = false;

  constructor(readonly delegate: InMemoryGroupStateStore) {}

  load(key: GroupStateStoreKey): Promise<GroupStateStoreSnapshot | undefined> {
    return this.delegate.load(key);
  }

  transaction<T>(
    key: GroupStateStoreKey,
    operation: (transaction: GroupStateStoreTransaction) => T | Promise<T>,
  ): Promise<T> {
    if (!this.failNextTransaction)
      return this.delegate.transaction(key, operation);
    this.failNextTransaction = false;
    return this.delegate.transaction(key, async (transaction) => {
      await operation(transaction);
      throw new Error('injected durable commit failure');
    });
  }
}

export class AdversarialStore implements DurableGroupStateStore {
  mutateLoads?: (snapshot: GroupStateStoreSnapshot) => GroupStateStoreSnapshot;
  mutateNextTransaction?: (transaction: GroupStateStoreTransaction) => void;
  mutateNextLoadAfterTransaction?: (
    snapshot: GroupStateStoreSnapshot,
  ) => GroupStateStoreSnapshot;
  mutateNextTransactionResult?: (result: unknown) => unknown;
  skipNextTransactionCallback = false;
  beforeNextTransaction?: () => Promise<void>;
  throwAfterNextTransaction = false;
  private mutateNextLoad?: (
    snapshot: GroupStateStoreSnapshot,
  ) => GroupStateStoreSnapshot;

  constructor(readonly delegate: InMemoryGroupStateStore) {}

  async load(
    key: GroupStateStoreKey,
  ): Promise<GroupStateStoreSnapshot | undefined> {
    const snapshot = await this.delegate.load(key);
    if (snapshot === undefined) return undefined;
    const mutate = this.mutateNextLoad ?? this.mutateLoads;
    this.mutateNextLoad = undefined;
    return mutate === undefined ? snapshot : mutate(snapshot);
  }

  async transaction<T>(
    key: GroupStateStoreKey,
    operation: (transaction: GroupStateStoreTransaction) => T | Promise<T>,
  ): Promise<T> {
    if (this.skipNextTransactionCallback) {
      this.skipNextTransactionCallback = false;
      return undefined as T;
    }
    const mutateTransaction = this.mutateNextTransaction;
    this.mutateNextTransaction = undefined;
    const beforeTransaction = this.beforeNextTransaction;
    this.beforeNextTransaction = undefined;
    await beforeTransaction?.();
    const result = await this.delegate.transaction(key, async (transaction) => {
      mutateTransaction?.(transaction);
      return operation(transaction);
    });
    if (this.throwAfterNextTransaction) {
      this.throwAfterNextTransaction = false;
      throw new Error('injected timeout after durable commit');
    }
    this.mutateNextLoad = this.mutateNextLoadAfterTransaction;
    this.mutateNextLoadAfterTransaction = undefined;
    const mutateResult = this.mutateNextTransactionResult;
    this.mutateNextTransactionResult = undefined;
    return (mutateResult === undefined ? result : mutateResult(result)) as T;
  }
}

export class StaticSnapshotStore implements DurableGroupStateStore {
  constructor(private readonly snapshot: GroupStateStoreSnapshot) {}

  async load(): Promise<GroupStateStoreSnapshot> {
    return this.snapshot;
  }

  async transaction<T>(): Promise<T> {
    throw new Error('unexpected transaction against static snapshot');
  }
}

export class StaticRollbackAnchor
  implements DurableGroupSecurityRollbackAnchor
{
  constructor(private readonly value: GroupSecurityRollbackAnchorValue) {}

  async load(): Promise<GroupSecurityRollbackAnchorValue> {
    return this.value;
  }

  async loadIntents(): Promise<GroupSecurityRollbackIntent[]> {
    return [];
  }

  async prepare(): Promise<boolean> {
    throw new Error('unexpected intent against static rollback anchor');
  }

  async advance(): Promise<boolean> {
    throw new Error('unexpected advance against static rollback anchor');
  }

  async poison(): Promise<GroupSecurityRollbackAnchorValue> {
    throw new Error('unexpected poison against static rollback anchor');
  }

  async retire(): Promise<boolean> {
    throw new Error('unexpected retirement against static rollback anchor');
  }
}

export class ReconciliationLoadFailureStore implements DurableGroupStateStore {
  private remainingFailedLoads = 0;
  private releaseTransaction!: () => void;
  readonly transactionEntered: Promise<void>;
  private readonly transactionRelease: Promise<void>;

  constructor(
    readonly delegate: InMemoryGroupStateStore,
    private readonly failedLoadsAfterConflict = 2,
  ) {
    let entered!: () => void;
    this.transactionEntered = new Promise<void>((resolve) => {
      entered = resolve;
    });
    this.transactionRelease = new Promise<void>((resolve) => {
      this.releaseTransaction = resolve;
    });
    this.entered = entered;
  }

  private readonly entered: () => void;

  release(): void {
    this.releaseTransaction();
  }

  async load(
    key: GroupStateStoreKey,
  ): Promise<GroupStateStoreSnapshot | undefined> {
    if (this.remainingFailedLoads > 0) {
      this.remainingFailedLoads -= 1;
      throw new Error('injected reconciliation load failure');
    }
    return this.delegate.load(key);
  }

  async transaction<T>(
    key: GroupStateStoreKey,
    operation: (transaction: GroupStateStoreTransaction) => T | Promise<T>,
  ): Promise<T> {
    this.entered();
    await this.transactionRelease;
    try {
      return await this.delegate.transaction(key, operation);
    } catch (error) {
      this.remainingFailedLoads = this.failedLoadsAfterConflict;
      throw error;
    }
  }
}

export class ControlledRollbackAnchor
  implements DurableGroupSecurityRollbackAnchor
{
  failNextAdvance = false;
  failNextAdvanceAfterWrite = false;
  rejectNextAdvance = false;
  failNextPrepare = false;
  failNextPrepareAfterWrite = false;
  rejectNextPrepare = false;
  noOpNextPoison = false;
  failNextRetire = false;
  rejectNextRetire = false;
  noOpNextRetire = false;
  malformedNextAdvance?: unknown;
  malformedNextIntents?: unknown;
  prepared: GroupSecurityRollbackIntent[] = [];
  readonly delegate = new InMemoryGroupSecurityRollbackAnchor();

  load(
    key: GroupStateStoreKey,
  ): Promise<GroupSecurityRollbackAnchorValue | undefined> {
    return this.delegate.load(key);
  }

  loadIntents(
    key: GroupStateStoreKey,
  ): Promise<ReadonlyArray<GroupSecurityRollbackIntent>> {
    if (this.malformedNextIntents !== undefined) {
      const result = this.malformedNextIntents;
      this.malformedNextIntents = undefined;
      return Promise.resolve(result as GroupSecurityRollbackIntent[]);
    }
    return this.delegate.loadIntents(key);
  }

  async prepare(
    key: GroupStateStoreKey,
    expected: GroupSecurityRollbackAnchorValue | undefined,
    intent: GroupSecurityRollbackIntent,
  ): Promise<boolean> {
    if (this.failNextPrepare) {
      this.failNextPrepare = false;
      throw new Error('injected rollback intent failure');
    }
    if (this.rejectNextPrepare) {
      this.rejectNextPrepare = false;
      return false;
    }
    const prepared = await this.delegate.prepare(key, expected, intent);
    if (prepared) this.prepared.push(intent);
    if (this.failNextPrepareAfterWrite) {
      this.failNextPrepareAfterWrite = false;
      throw new Error('injected rollback intent failure after write');
    }
    return prepared;
  }

  retire(
    key: GroupStateStoreKey,
    expected: GroupSecurityRollbackAnchorValue,
    removal: GroupSecurityRollbackRemoval,
  ): Promise<boolean> {
    if (this.failNextRetire) {
      this.failNextRetire = false;
      return Promise.reject(new Error('injected retirement failure'));
    }
    if (this.noOpNextRetire) {
      this.noOpNextRetire = false;
      return Promise.resolve(true);
    }
    if (this.rejectNextRetire) {
      this.rejectNextRetire = false;
      return Promise.resolve(false);
    }
    return this.delegate.retire(key, expected, removal);
  }

  async advance(
    key: GroupStateStoreKey,
    expected: GroupSecurityRollbackAnchorValue | undefined,
    next: GroupSecurityRollbackAnchorValue,
  ): Promise<boolean> {
    if (this.malformedNextAdvance !== undefined) {
      const result = this.malformedNextAdvance;
      this.malformedNextAdvance = undefined;
      return result as boolean;
    }
    if (this.failNextAdvance) {
      this.failNextAdvance = false;
      throw new Error('injected rollback anchor failure');
    }
    if (this.rejectNextAdvance) {
      this.rejectNextAdvance = false;
      return false;
    }
    const advanced = await this.delegate.advance(key, expected, next);
    if (this.failNextAdvanceAfterWrite) {
      this.failNextAdvanceAfterWrite = false;
      throw new Error('injected rollback anchor failure after write');
    }
    return advanced;
  }

  async poison(
    key: GroupStateStoreKey,
    forkPoison: GroupSecurityRollbackForkPoison,
    initial?: GroupSecurityRollbackAnchorValue,
  ): Promise<GroupSecurityRollbackAnchorValue> {
    if (this.noOpNextPoison) {
      this.noOpNextPoison = false;
      const current = await this.delegate.load(key);
      if (current !== undefined) return current;
      if (initial !== undefined) return initial;
      throw new Error('test no-op poison has no active anchor');
    }
    return this.delegate.poison(key, forkPoison, initial);
  }
}
