import {
  AppliedGroupMembershipDelta,
  CreateGroupCommitInput,
  CreateGroupInput,
  CreateKeyPackageInput,
  EncryptedGroupState,
  EncryptedKeyPackageState,
  ExportGroupSecretInput,
  GroupKeyPackage,
  GroupSecurityActiveApplyResult,
  GroupSecurityCommit,
  GroupSecurityCommitResult,
  GroupSecurityCreateResult,
  GroupSecurityProvider,
  GroupSecurityPublicState,
  GroupStateProtector,
  GroupWelcome,
  JoinGroupInput,
} from '../group-security-provider.js';
import { GroupStateStoreKey } from '../group-state-store.js';

export const encoder = new TextEncoder();
export const decoder = new TextDecoder();

export const protocol = { id: 'coordinator.contract.test', version: 1 };

export const groupId = new Uint8Array([0x10, 0x20, 0x30, 0x40]);

export const storeKey: GroupStateStoreKey = { protocol, groupId };

export const createGroupInput: CreateGroupInput = {
  groupId,
  creatorMemberId: id(0xa1),
  credential: id(0xa1),
};

export function id(value: number): Uint8Array {
  return new Uint8Array(32).fill(value);
}

export function publicState(
  epoch: bigint,
  selectedGroupId: Uint8Array = groupId,
): GroupSecurityPublicState {
  return {
    protocol,
    groupId: new Uint8Array(selectedGroupId),
    epoch,
    confirmedTranscriptHash: new Uint8Array(32).fill(
      Number((epoch + 0x31n) & 0xffn),
    ),
    treeHash: new Uint8Array(32).fill(Number((epoch + 0x71n) & 0xffn)),
  };
}

export function cloneState(
  state: GroupSecurityPublicState,
): GroupSecurityPublicState {
  return {
    protocol: { ...state.protocol },
    groupId: new Uint8Array(state.groupId),
    epoch: state.epoch,
    confirmedTranscriptHash: new Uint8Array(state.confirmedTranscriptHash),
    treeHash: new Uint8Array(state.treeHash),
  };
}

export function commitPayload(
  prior: bigint,
  epoch: bigint,
  appliedMembership: AppliedGroupMembershipDelta,
): Uint8Array {
  const [change] = appliedMembership.changes;
  if (change === undefined)
    return encoder.encode(
      JSON.stringify({
        prior: prior.toString(),
        epoch: epoch.toString(),
        kind: 'self-update',
      }),
    );
  return encoder.encode(
    JSON.stringify({
      prior: prior.toString(),
      epoch: epoch.toString(),
      kind: change.kind,
      memberId: toHex(change.memberId),
      keyPackageRef:
        change.kind === 'remove' ? undefined : toHex(change.keyPackageRef),
    }),
  );
}

export function deltaFromCommitPayload(
  payload: Uint8Array,
): AppliedGroupMembershipDelta {
  const decoded = JSON.parse(decoder.decode(payload)) as
    | { kind: 'self-update' }
    | {
        kind: 'add' | 'remove' | 'update';
        memberId: string;
        keyPackageRef?: string;
      };
  if (decoded.kind === 'self-update') return { changes: [] };
  const memberId = fromHex(decoded.memberId);
  if (decoded.kind === 'remove') {
    return { changes: [{ kind: 'remove', memberId }] };
  }
  if (decoded.keyPackageRef === undefined) {
    throw new Error('test commit lacks key-package reference');
  }
  return {
    changes: [
      {
        kind: decoded.kind,
        memberId,
        keyPackageRef: fromHex(decoded.keyPackageRef),
      },
    ],
  };
}

export function deltaFromInput(
  input: CreateGroupCommitInput,
): AppliedGroupMembershipDelta {
  const [change] = input.changes;
  if (change === undefined) return { changes: [] };
  if (change.kind === 'remove') {
    return {
      changes: [{ kind: 'remove', memberId: new Uint8Array(change.memberId) }],
    };
  }
  return {
    changes: [
      {
        kind: change.kind,
        memberId: new Uint8Array(change.memberId),
        keyPackageRef: new Uint8Array(change.keyPackage.reference),
      },
    ],
  };
}

export function cloneDelta(
  delta: AppliedGroupMembershipDelta,
): AppliedGroupMembershipDelta {
  return {
    changes: delta.changes.map((change) =>
      change.kind === 'remove'
        ? { kind: 'remove', memberId: new Uint8Array(change.memberId) }
        : {
            kind: change.kind,
            memberId: new Uint8Array(change.memberId),
            keyPackageRef: new Uint8Array(change.keyPackageRef),
          },
    ),
  };
}

export class ContractTestProvider implements GroupSecurityProvider {
  readonly protocol = protocol;
  createKeyPackageCalls = 0;
  hasActiveGroupCalls = 0;
  authenticateKeyPackageCalls = 0;
  authenticateKeyPackageRequestCalls = 0;
  exportKeyPackageCalls = 0;
  importKeyPackageCalls = 0;
  clearKeyPackageCalls = 0;
  joinGroupCalls = 0;
  createGroupCalls = 0;
  createCommitCalls = 0;
  applyCommitCalls = 0;
  importCalls = 0;
  exportStateCalls = 0;
  clearCalls = 0;
  failNextImportAfterMutation = false;
  failNextCreateCommitAfterRetainedCheckpointMutation = false;
  failStateExports = false;
  createGroupBarrier?: () => Promise<void>;
  createCommitBarrier?: () => Promise<void>;
  applyCommitBarrier?: () => Promise<void>;
  joinGroupBarrier?: () => Promise<void>;
  importEncryptedStateBarrier?: () => Promise<void>;
  authenticateKeyPackageRequestBarrier?: () => Promise<void>;
  getPublicStateOverrideOnce?: GroupSecurityPublicState;
  activeTransitions = 0;
  maxActiveTransitions = 0;
  createDeltaOverride?: AppliedGroupMembershipDelta;
  applyDeltaOverride?: AppliedGroupMembershipDelta;
  welcomeRecipientOverride?: Uint8Array;
  authenticatedMemberIdOverride?: Uint8Array;
  authenticatedRequestCommitmentOverride?: Uint8Array;
  authenticatedCreatorMemberIdOverride?: Uint8Array;
  initialTranscriptHash?: Uint8Array;
  importedStateOverrideAfterOpen?: GroupSecurityPublicState;
  lastExportedKeyPackageState?: EncryptedKeyPackageState;
  lastExportedGroupState?: EncryptedGroupState;
  private current?: GroupSecurityPublicState;
  private readonly keyPackages = new Map<string, GroupKeyPackage>();
  private readonly encryptedKeyPackages = new Map<
    string,
    Promise<EncryptedKeyPackageState>
  >();

  async hasActiveGroup(): Promise<boolean> {
    this.hasActiveGroupCalls += 1;
    return this.current !== undefined;
  }

  async createKeyPackage(
    input: CreateKeyPackageInput,
  ): Promise<GroupKeyPackage> {
    this.createKeyPackageCalls += 1;
    if (!equalBytes(input.credential, input.memberId)) {
      throw new Error(
        'test credential does not authenticate the requested member',
      );
    }
    if (input.requestCommitment.byteLength !== 32) {
      throw new Error('test request commitment is malformed');
    }
    let reference: Uint8Array;
    do {
      reference = crypto.getRandomValues(new Uint8Array(32));
    } while (this.keyPackages.has(toHex(reference)));
    const keyPackage = {
      protocol,
      groupId: new Uint8Array(input.groupId),
      reference,
      payload: (() => {
        const payload = new Uint8Array(64);
        payload.set(input.credential, 0);
        payload.set(input.requestCommitment, 32);
        return payload;
      })(),
    };
    this.keyPackages.set(
      toHex(keyPackage.reference),
      cloneKeyPackage(keyPackage),
    );
    return cloneKeyPackage(keyPackage);
  }

  async authenticateKeyPackageMember(
    keyPackage: GroupKeyPackage,
  ): Promise<Uint8Array> {
    this.authenticateKeyPackageCalls += 1;
    if (
      keyPackage.payload.byteLength !== 32 &&
      keyPackage.payload.byteLength !== 64
    ) {
      throw new Error('test KeyPackage credential is malformed');
    }
    return new Uint8Array(
      this.authenticatedMemberIdOverride ?? keyPackage.payload.subarray(0, 32),
    );
  }

  async authenticateKeyPackageRequestCommitment(
    keyPackage: GroupKeyPackage,
  ): Promise<Uint8Array> {
    this.authenticateKeyPackageRequestCalls += 1;
    await this.authenticateKeyPackageRequestBarrier?.();
    if (keyPackage.payload.byteLength !== 64) {
      throw new Error('test KeyPackage request binding is malformed');
    }
    return new Uint8Array(
      this.authenticatedRequestCommitmentOverride ??
        keyPackage.payload.subarray(32),
    );
  }

  async exportEncryptedKeyPackage(
    reference: Uint8Array,
    protector: GroupStateProtector,
  ): Promise<EncryptedKeyPackageState> {
    this.exportKeyPackageCalls += 1;
    const keyPackage = this.keyPackages.get(toHex(reference));
    if (keyPackage === undefined) throw new Error('unknown test KeyPackage');
    const encodedReference = toHex(reference);
    let pending = this.encryptedKeyPackages.get(encodedReference);
    if (pending === undefined) {
      pending = EncryptedKeyPackageState.seal(
        keyPackage,
        privateKeyPackageBytes(keyPackage),
        protector,
      );
      this.encryptedKeyPackages.set(encodedReference, pending);
    }
    const exported = EncryptedKeyPackageState.deserialize(
      (await pending).serialize(),
    );
    this.lastExportedKeyPackageState = exported;
    return exported;
  }

  async importEncryptedKeyPackage(
    envelope: EncryptedKeyPackageState,
    protector: GroupStateProtector,
  ): Promise<GroupKeyPackage> {
    this.importKeyPackageCalls += 1;
    const keyPackage = envelope.keyPackage;
    if (
      !equalBytes(
        await envelope.open(protector),
        privateKeyPackageBytes(keyPackage),
      )
    ) {
      throw new Error('private KeyPackage state does not match public package');
    }
    this.keyPackages.set(
      toHex(keyPackage.reference),
      cloneKeyPackage(keyPackage),
    );
    this.encryptedKeyPackages.set(
      toHex(keyPackage.reference),
      Promise.resolve(
        EncryptedKeyPackageState.deserialize(envelope.serialize()),
      ),
    );
    return cloneKeyPackage(keyPackage);
  }

  async clearKeyPackageState(reference: Uint8Array): Promise<void> {
    this.clearKeyPackageCalls += 1;
    const encodedReference = toHex(reference);
    this.keyPackages.delete(encodedReference);
    this.encryptedKeyPackages.delete(encodedReference);
  }

  async createGroup(
    input: CreateGroupInput,
  ): Promise<GroupSecurityCreateResult> {
    this.createGroupCalls += 1;
    await this.createGroupBarrier?.();
    if (!equalBytes(input.credential, input.creatorMemberId)) {
      throw new Error(
        'test creator credential does not authenticate the member',
      );
    }
    this.current = publicState(0n, input.groupId);
    if (this.initialTranscriptHash !== undefined) {
      this.current = {
        ...this.current,
        confirmedTranscriptHash: this.initialTranscriptHash.slice(),
      };
    }
    return {
      state: cloneState(this.current),
      authenticatedCreatorMemberId: new Uint8Array(
        this.authenticatedCreatorMemberIdOverride ?? input.credential,
      ),
    };
  }

  async joinGroup(input: JoinGroupInput): Promise<GroupSecurityPublicState> {
    this.joinGroupCalls += 1;
    await this.joinGroupBarrier?.();
    const reference = toHex(input.keyPackageRef);
    const pending = this.keyPackages.get(reference);
    if (pending === undefined) {
      throw new Error('test KeyPackage is not pending');
    }
    if (
      !equalBytes(input.welcome.recipientKeyPackageRef, input.keyPackageRef)
    ) {
      throw new Error('test Welcome does not address the pending KeyPackage');
    }
    if (!equalBytes(input.welcome.groupId, pending.groupId)) {
      throw new Error(
        'test Welcome does not match the KeyPackage group binding',
      );
    }
    this.keyPackages.delete(reference);
    this.encryptedKeyPackages.delete(reference);
    this.current = publicState(input.welcome.epoch, input.welcome.groupId);
    return cloneState(this.current);
  }

  hasPendingKeyPackage(reference: Uint8Array): boolean {
    return this.keyPackages.has(toHex(reference));
  }

  async createCommit(
    input: CreateGroupCommitInput,
  ): Promise<GroupSecurityCommitResult> {
    const prior = this.requireState();
    this.createCommitCalls += 1;
    await this.createCommitBarrier?.();
    if (this.failNextCreateCommitAfterRetainedCheckpointMutation) {
      this.failNextCreateCommitAfterRetainedCheckpointMutation = false;
      overrideEnvelopeAlgorithm(this.lastExportedGroupState!);
      throw new Error(
        'injected commit failure after retained checkpoint mutation',
      );
    }
    this.activeTransitions += 1;
    this.maxActiveTransitions = Math.max(
      this.maxActiveTransitions,
      this.activeTransitions,
    );
    try {
      await Promise.resolve();
      const epoch = prior.epoch + 1n;
      const appliedMembership = deltaFromInput(input);
      const commit: GroupSecurityCommit = {
        protocol,
        groupId: new Uint8Array(prior.groupId),
        priorEpoch: prior.epoch,
        epoch,
        payload: commitPayload(prior.epoch, epoch, appliedMembership),
      };
      this.current = publicState(epoch, prior.groupId);
      const [change] = appliedMembership.changes;
      const welcomes: GroupWelcome[] =
        change?.kind === 'add'
          ? [
              {
                protocol,
                groupId: new Uint8Array(prior.groupId),
                epoch,
                recipientKeyPackageRef: new Uint8Array(
                  this.welcomeRecipientOverride ?? change.keyPackageRef,
                ),
                payload: new Uint8Array([0x55, Number(epoch)]),
              },
            ]
          : [];
      return {
        commit,
        welcomes,
        state: cloneState(this.current),
        appliedMembership: cloneDelta(
          this.createDeltaOverride ?? appliedMembership,
        ),
      };
    } finally {
      this.activeTransitions -= 1;
    }
  }

  async applyCommit(
    commit: GroupSecurityCommit,
  ): Promise<GroupSecurityActiveApplyResult> {
    const prior = this.requireState();
    this.applyCommitCalls += 1;
    const appliedMembership = deltaFromCommitPayload(commit.payload);
    if (commit.epoch === prior.epoch) {
      return {
        status: 'duplicate',
        state: cloneState(prior),
        appliedMembership: cloneDelta(
          this.applyDeltaOverride ?? appliedMembership,
        ),
      };
    }
    if (
      commit.priorEpoch !== prior.epoch ||
      commit.epoch !== prior.epoch + 1n ||
      appliedMembership.changes.length > 1
    ) {
      throw new Error('contract provider rejected commit');
    }
    await this.applyCommitBarrier?.();
    this.current = publicState(commit.epoch, prior.groupId);
    return {
      status: 'applied',
      state: cloneState(this.current),
      appliedMembership: cloneDelta(
        this.applyDeltaOverride ?? appliedMembership,
      ),
    };
  }

  async exportSecret(input: ExportGroupSecretInput): Promise<Uint8Array> {
    this.requireState();
    return new Uint8Array(input.length).fill(input.context[0] ?? 0);
  }

  async getPublicState(): Promise<GroupSecurityPublicState> {
    if (this.getPublicStateOverrideOnce !== undefined) {
      const override = this.getPublicStateOverrideOnce;
      this.getPublicStateOverrideOnce = undefined;
      return cloneState(override);
    }
    return cloneState(this.requireState());
  }

  async exportEncryptedState(
    protector: GroupStateProtector,
  ): Promise<EncryptedGroupState> {
    this.exportStateCalls += 1;
    if (this.failStateExports) {
      throw new Error('injected encrypted-state export failure');
    }
    const state = this.requireState();
    const exported = await EncryptedGroupState.seal(
      state,
      privateBytes(state.epoch),
      protector,
    );
    this.lastExportedGroupState = exported;
    return exported;
  }

  async importEncryptedState(
    envelope: EncryptedGroupState,
    protector: GroupStateProtector,
  ): Promise<GroupSecurityPublicState> {
    this.importCalls += 1;
    if (
      !equalBytes(
        await envelope.open(protector),
        privateBytes(envelope.state.epoch),
      )
    ) {
      throw new Error('private state does not match public epoch');
    }
    if (this.importedStateOverrideAfterOpen !== undefined) {
      Object.defineProperty(envelope, 'state', {
        value: cloneState(this.importedStateOverrideAfterOpen),
        configurable: true,
      });
      this.importedStateOverrideAfterOpen = undefined;
    }
    this.current = cloneState(envelope.state);
    await this.importEncryptedStateBarrier?.();
    if (this.failNextImportAfterMutation) {
      this.failNextImportAfterMutation = false;
      throw new Error('injected import failure after mutation');
    }
    return cloneState(this.current);
  }

  async clearGroupState(): Promise<void> {
    this.clearCalls += 1;
    this.current = undefined;
  }

  private requireState(): GroupSecurityPublicState {
    if (this.current === undefined)
      throw new Error('provider is not initialized');
    return this.current;
  }
}

export function privateBytes(epoch: bigint): Uint8Array {
  return encoder.encode(`private-contract-state:${epoch}`);
}

export function privateKeyPackageBytes(
  keyPackage: GroupKeyPackage,
): Uint8Array {
  return encoder.encode(
    `private-key-package:${toHex(keyPackage.groupId)}:${toHex(keyPackage.reference)}:${toHex(keyPackage.payload)}`,
  );
}

export function cloneKeyPackage(keyPackage: GroupKeyPackage): GroupKeyPackage {
  return {
    protocol: { ...keyPackage.protocol },
    groupId: new Uint8Array(keyPackage.groupId),
    reference: new Uint8Array(keyPackage.reference),
    payload: new Uint8Array(keyPackage.payload),
  };
}

export function overrideEnvelopeAlgorithm(envelope: object): void {
  Object.defineProperty(envelope, 'algorithm', {
    value: 'retained-provider-mutation',
    enumerable: true,
    configurable: true,
  });
}


export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let index = 0; index < a.byteLength; index++) {
    if (a[index] !== b[index]) return false;
  }
  return true;
}

export function toHex(bytes: Uint8Array): string {
  let value = '';
  for (let index = 0; index < bytes.byteLength; index++) {
    value += bytes[index].toString(16).padStart(2, '0');
  }
  return value;
}

export function fromHex(value: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/.test(value)) {
    throw new Error('invalid test hex');
  }
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}
