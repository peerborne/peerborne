import {
  EncryptedGroupState,
  GroupKeyPackage,
  GroupSecurityProvider,
  GroupSecurityPublicState,
  GroupStateProtector,
} from './group-security-provider.js';
import { GroupStateStoreKey } from './group-state-store.js';
import { equalBytes } from './internal/bytes.js';
import {
  FIXED_ID_LENGTH,
  GroupSecurityCoordinatorError,
  MAX_IDENTITY_BYTES,
  fail,
} from './group-security-coordinator-types.js';
import {
  assertEnvelopeMatchesKey,
  assertSamePublicState,
  cloneKeyPackage,
  clonePublicState,
  copyControlRecordBytes,
  snapshotEncryptedGroupState,
} from './group-security-snapshots.js';

const providerLifecycleTails = new WeakMap<object, Promise<void>>();
const permanentlyOwnedProviders = new WeakSet<object>();
const observedProviderLifecycleIdentities = new WeakMap<
  GroupSecurityProvider,
  object
>();

export async function withProviderLifecycle<T>(
  provider: GroupSecurityProvider,
  claimOnSuccess: boolean,
  operation: () => Promise<T>,
): Promise<T> {
  const lifecycleIdentity = providerLifecycleIdentity(provider);
  const previous =
    providerLifecycleTails.get(lifecycleIdentity) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  providerLifecycleTails.set(
    lifecycleIdentity,
    previous.then(() => current),
  );
  await previous;
  try {
    if (permanentlyOwnedProviders.has(lifecycleIdentity)) {
      fail(
        'already-initialized',
        'group security provider is already owned or permanently retired',
      );
    }
    try {
      const result = await operation();
      if (claimOnSuccess) {
        permanentlyOwnedProviders.add(lifecycleIdentity);
      }
      return result;
    } catch (error) {
      if (
        error instanceof GroupSecurityCoordinatorError &&
        (error.code === 'rollback-unavailable' ||
          error.code === 'rollback-failed' ||
          error.code === 'poisoned')
      ) {
        permanentlyOwnedProviders.add(lifecycleIdentity);
      }
      throw error;
    }
  } finally {
    release();
  }
}

export function providerLifecycleIdentity(
  provider: GroupSecurityProvider,
): object {
  let identity: unknown;
  try {
    identity = provider.lifecycleIdentity ?? provider;
  } catch (error) {
    fail(
      'malformed-state',
      'group security provider lifecycle identity is unavailable',
      error,
    );
  }
  if (
    (typeof identity !== 'object' || identity === null) &&
    typeof identity !== 'function'
  ) {
    fail(
      'malformed-state',
      'group security provider lifecycle identity must be an object',
    );
  }
  const stableIdentity = identity as object;
  const observed = observedProviderLifecycleIdentities.get(provider);
  if (observed !== undefined && observed !== stableIdentity) {
    fail(
      'malformed-state',
      'group security provider lifecycle identity changed',
    );
  }
  observedProviderLifecycleIdentities.set(provider, stableIdentity);
  return stableIdentity;
}

export class GroupSecurityProviderLifecycle {
  constructor(
    private readonly provider: GroupSecurityProvider,
    private readonly protector: GroupStateProtector,
    private readonly storeKey: GroupStateStoreKey,
  ) {}

  async exportAndValidateState(
    expected: GroupSecurityPublicState,
  ): Promise<EncryptedGroupState> {
    const snapshot = await this.exportProviderStateSnapshot();
    assertEnvelopeMatchesKey(snapshot, this.storeKey);
    assertSamePublicState(snapshot.state, expected);
    return snapshot;
  }

  async exportProviderStateSnapshot(): Promise<EncryptedGroupState> {
    return snapshotEncryptedGroupState(
      await this.provider.exportEncryptedState(this.protector),
    );
  }

  async requireAuthenticatedKeyPackageMember(
    keyPackage: GroupKeyPackage,
    expectedMemberId: Uint8Array,
    context: string,
  ): Promise<void> {
    let authenticatedMemberId: Uint8Array;
    try {
      authenticatedMemberId = copyControlRecordBytes(
        await this.provider.authenticateKeyPackageMember(
          cloneKeyPackage(keyPackage),
        ),
        `${context} authenticated memberId`,
        1,
        MAX_IDENTITY_BYTES,
      );
    } catch (error) {
      fail(
        'control-mismatch',
        `${context} credential-to-member binding is invalid`,
        error,
      );
    }
    if (!equalBytes(authenticatedMemberId, expectedMemberId)) {
      fail(
        'control-mismatch',
        `${context} is authenticated for a different member`,
      );
    }
  }

  async requireAuthenticatedKeyPackageRequestCommitment(
    keyPackage: GroupKeyPackage,
    expectedCommitment: Uint8Array,
    context: string,
  ): Promise<void> {
    let authenticatedCommitment: Uint8Array;
    try {
      authenticatedCommitment = copyControlRecordBytes(
        await this.provider.authenticateKeyPackageRequestCommitment(
          cloneKeyPackage(keyPackage),
        ),
        `${context} authenticated request commitment`,
        FIXED_ID_LENGTH,
        FIXED_ID_LENGTH,
      );
    } catch (error) {
      fail(
        'control-mismatch',
        `${context} request binding is invalid`,
        error,
      );
    }
    if (!equalBytes(authenticatedCommitment, expectedCommitment)) {
      fail(
        'operation-conflict',
        `${context} is authenticated for a different pending request`,
      );
    }
  }

  async rollbackPendingKeyPackage(
    reference: Uint8Array,
    originalError: unknown,
  ): Promise<void> {
    if (this.provider.clearKeyPackageState === undefined) {
      throw new GroupSecurityCoordinatorError(
        'rollback-unavailable',
        'pending KeyPackage persistence failed; discard this provider instance',
        { cause: originalError },
      );
    }
    try {
      await this.provider.clearKeyPackageState(new Uint8Array(reference));
    } catch (error) {
      throw new GroupSecurityCoordinatorError(
        'rollback-failed',
        'pending KeyPackage cleanup failed; discard this provider instance',
        { cause: error },
      );
    }
  }

  async rollbackJoinProvider(
    reference: Uint8Array,
    joinAttempted: boolean,
    originalError: unknown,
  ): Promise<void> {
    let unavailable = false;
    try {
      if (joinAttempted) {
        if (this.provider.clearGroupState === undefined) {
          unavailable = true;
        } else {
          await this.provider.clearGroupState();
          if (await this.providerHasActiveGroup()) {
            throw new Error(
              'recipient join cleanup left the provider group active',
            );
          }
        }
      }
      if (this.provider.clearKeyPackageState === undefined) {
        unavailable = true;
      } else {
        await this.provider.clearKeyPackageState(new Uint8Array(reference));
      }
    } catch (error) {
      throw new GroupSecurityCoordinatorError(
        'rollback-failed',
        'recipient join cleanup failed; discard this provider instance',
        { cause: error },
      );
    }
    if (unavailable) {
      throw new GroupSecurityCoordinatorError(
        'rollback-unavailable',
        'recipient join failed after provider mutation; discard this provider instance',
        { cause: originalError },
      );
    }
  }

  async providerHasActiveGroup(): Promise<boolean> {
    let active: boolean;
    try {
      active = await this.provider.hasActiveGroup();
    } catch (error) {
      fail(
        'malformed-state',
        'provider active-group lifecycle status is unavailable',
        error,
      );
    }
    if (typeof active !== 'boolean') {
      fail(
        'malformed-state',
        'provider returned an invalid active-group lifecycle status',
      );
    }
    return active;
  }

  async providerPublicStateSnapshot(): Promise<GroupSecurityPublicState> {
    return clonePublicState(await this.provider.getPublicState());
  }

  async providerCheckpoint(): Promise<EncryptedGroupState | undefined> {
    if (!(await this.providerHasActiveGroup())) return undefined;
    const checkpoint = await this.exportProviderStateSnapshot();
    assertSamePublicState(
      await this.providerPublicStateSnapshot(),
      checkpoint.state,
    );
    return checkpoint;
  }

  async rollbackInitialization(
    checkpoint: EncryptedGroupState | undefined,
    originalError: unknown,
    phase: 'bootstrap' | 'restore',
  ): Promise<void> {
    if (
      checkpoint === undefined &&
      this.provider.clearGroupState === undefined
    ) {
      throw new GroupSecurityCoordinatorError(
        'rollback-unavailable',
        `${phase} failed after provider mutation; discard this provider instance`,
        { cause: originalError },
      );
    }
    try {
      if (checkpoint !== undefined) {
        await this.restoreCheckpoint(
          checkpoint,
          clonePublicState(checkpoint.state),
        );
      } else {
        await this.provider.clearGroupState!();
        if (await this.providerHasActiveGroup()) {
          throw new Error(`${phase} cleanup left the provider group active`);
        }
      }
    } catch (rollbackError) {
      throw new GroupSecurityCoordinatorError(
        'rollback-failed',
        `${phase} provider rollback failed; discard this provider instance`,
        { cause: rollbackError },
      );
    }
  }

  async restoreCheckpoint(
    checkpoint: EncryptedGroupState,
    priorState: GroupSecurityPublicState,
  ): Promise<void> {
    const rollbackEnvelope = snapshotEncryptedGroupState(checkpoint);
    const restored = clonePublicState(
      await this.provider.importEncryptedState(
        rollbackEnvelope,
        this.protector,
      ),
    );
    assertSamePublicState(restored, priorState);
    assertSamePublicState(
      await this.providerPublicStateSnapshot(),
      priorState,
    );
  }
}
