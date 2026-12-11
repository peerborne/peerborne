/**
 * Protocol-neutral group-security contracts.
 *
 * Implementations may wrap a reviewed group-security protocol. These types do
 * not implement or claim interoperability with any particular protocol.
 */
import type {
  EncryptedGroupState,
  EncryptedKeyPackageState,
} from './group-security-encrypted-envelopes.js';

export const ENCRYPTED_GROUP_STATE_VERSION = 1;
export const ENCRYPTED_KEY_PACKAGE_STATE_VERSION = 1;

export interface GroupSecurityProtocol {
  readonly id: string;
  readonly version: number;
}

export interface GroupSecurityPublicState {
  readonly protocol: GroupSecurityProtocol;
  readonly groupId: Uint8Array;
  readonly epoch: bigint;
  /** RFC 9420 starts with an empty confirmed transcript at epoch zero. */
  readonly confirmedTranscriptHash: Uint8Array;
  readonly treeHash: Uint8Array;
}

export interface GroupKeyPackage {
  readonly protocol: GroupSecurityProtocol;
  /** Document group this one-time package is exclusively authorized to join. */
  readonly groupId: Uint8Array;
  readonly reference: Uint8Array;
  readonly payload: Uint8Array;
}

export interface GroupSecurityCommit {
  readonly protocol: GroupSecurityProtocol;
  readonly groupId: Uint8Array;
  readonly priorEpoch: bigint;
  readonly epoch: bigint;
  readonly payload: Uint8Array;
}

export interface GroupWelcome {
  readonly protocol: GroupSecurityProtocol;
  readonly groupId: Uint8Array;
  readonly epoch: bigint;
  readonly recipientKeyPackageRef: Uint8Array;
  readonly payload: Uint8Array;
}

/**
 * A cryptographic group-membership transition. An `update` rotates or replaces
 * the named member's key package; role-only authorization changes with no
 * provider membership effect belong in a separate control path.
 */
export type GroupMembershipChange =
  | {
      readonly kind: 'add';
      readonly memberId: Uint8Array;
      readonly keyPackage: GroupKeyPackage;
    }
  | { readonly kind: 'remove'; readonly memberId: Uint8Array }
  | {
      readonly kind: 'update';
      readonly memberId: Uint8Array;
      readonly keyPackage: GroupKeyPackage;
    };

/** Provider-reported membership effect of an applied protocol commit. */
export type AppliedGroupMembershipChange =
  | {
      readonly kind: 'add';
      readonly memberId: Uint8Array;
      readonly keyPackageRef: Uint8Array;
    }
  | { readonly kind: 'remove'; readonly memberId: Uint8Array }
  | {
      readonly kind: 'update';
      readonly memberId: Uint8Array;
      readonly keyPackageRef: Uint8Array;
    };

export interface AppliedGroupMembershipDelta {
  readonly changes: ReadonlyArray<AppliedGroupMembershipChange>;
}

export interface GroupSecurityCommitResult {
  readonly commit: GroupSecurityCommit;
  readonly welcomes: ReadonlyArray<GroupWelcome>;
  readonly state: GroupSecurityPublicState;
  readonly appliedMembership: AppliedGroupMembershipDelta;
}

export interface GroupSecurityActiveApplyResult {
  readonly status: 'applied' | 'duplicate';
  readonly state: GroupSecurityPublicState;
  readonly appliedMembership: AppliedGroupMembershipDelta;
}

/** A removed member authenticates removal but cannot derive the next epoch state. */
export interface GroupSecurityRemovedApplyResult {
  readonly status: 'removed';
  /** Identity authenticated from the removed local protocol leaf. */
  readonly memberId: Uint8Array;
  readonly appliedMembership: AppliedGroupMembershipDelta;
}

export type GroupSecurityApplyResult =
  | GroupSecurityActiveApplyResult
  | GroupSecurityRemovedApplyResult;

export interface GroupStateCiphertext {
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
}

/** Authenticated-encryption boundary for private provider state. */
export interface GroupStateProtector {
  readonly algorithm: string;
  readonly keyId: string;
  seal(
    plaintext: Uint8Array,
    associatedData: Uint8Array,
  ): Promise<GroupStateCiphertext>;
  open(
    sealed: GroupStateCiphertext,
    associatedData: Uint8Array,
  ): Promise<Uint8Array>;
}

export interface CreateGroupInput {
  readonly groupId: Uint8Array;
  /** Application identity expected for the protocol group's creator leaf. */
  readonly creatorMemberId: Uint8Array;
  /** Provider-specific creator credential; it is not itself a member ID. */
  readonly credential: Uint8Array;
  readonly authenticatedData?: Uint8Array;
}

export interface GroupSecurityCreateResult {
  readonly state: GroupSecurityPublicState;
  /** Identity authenticated from the protocol creator credential/leaf. */
  readonly authenticatedCreatorMemberId: Uint8Array;
}

export interface CreateKeyPackageInput {
  /** Document group this one-time KeyPackage is exclusively bound to. */
  readonly groupId: Uint8Array;
  /** Application member identity the provider must authenticate and bind. */
  readonly memberId: Uint8Array;
  /** Provider-specific credential material; it is not itself a member ID. */
  readonly credential: Uint8Array;
  /** Caller-stable request commitment authenticated by the public package. */
  readonly requestCommitment: Uint8Array;
  readonly extensions?: ReadonlyMap<number, Uint8Array>;
}

export interface JoinGroupInput {
  readonly welcome: GroupWelcome;
  readonly keyPackageRef: Uint8Array;
  readonly authenticatedData?: Uint8Array;
}

export interface CreateGroupCommitInput {
  /** Empty changes request a cryptographic self-update without a roster change. */
  readonly changes: ReadonlyArray<GroupMembershipChange>;
  readonly authenticatedData?: Uint8Array;
}

export interface ExportGroupSecretInput {
  readonly label: string;
  readonly context: Uint8Array;
  readonly length: number;
}

/**
 * Stateful protocol adapter. A provider owns at most one active group and
 * crosses the persistence boundary only through encrypted export/import.
 * Returned records must expose finite own data properties, and returned byte
 * fields must be genuine unshared `Uint8Array` snapshots; coordinators detach
 * them before authentication, comparison, or persistence.
 */
export interface GroupSecurityProvider {
  readonly protocol: GroupSecurityProtocol;
  /**
   * Stable lifecycle identity shared by every forwarding wrapper over the
   * same mutable provider. When omitted, the provider object itself is used.
   * The token must never change for one provider instance.
   */
  readonly lifecycleIdentity?: object;
  /**
   * Report whether this provider currently owns an active group. This check
   * must be authoritative: lifecycle uncertainty or storage failure must
   * reject rather than report `false`.
   */
  hasActiveGroup(): Promise<boolean>;
  /**
   * Create a globally one-time reference bound irreversibly to `input.groupId`.
   * The same private package must never be exported or consumed for another
   * group, including after provider restart.
   */
  createKeyPackage(input: CreateKeyPackageInput): Promise<GroupKeyPackage>;
  /**
   * Validate the protocol credential carried by a public KeyPackage and derive
   * its authenticated application member identity. This operation must be
   * read-only and must derive the result from provider-validated package
   * contents, never from unauthenticated caller metadata.
   */
  authenticateKeyPackageMember(
    keyPackage: GroupKeyPackage,
  ): Promise<Uint8Array>;
  /** Derive the request commitment authenticated by the public KeyPackage. */
  authenticateKeyPackageRequestCommitment(
    keyPackage: GroupKeyPackage,
  ): Promise<Uint8Array>;
  /**
   * Export the one-time private state for a previously created KeyPackage.
   * Repeated exports of an unconsumed reference must return a byte-identical
   * envelope, allowing an ambiguous durable-write retry to compare safely.
   */
  exportEncryptedKeyPackage(
    reference: Uint8Array,
    protector: GroupStateProtector,
  ): Promise<EncryptedKeyPackageState>;
  /** Restore a pending, not-yet-consumed KeyPackage after restart. */
  importEncryptedKeyPackage(
    state: EncryptedKeyPackageState,
    protector: GroupStateProtector,
  ): Promise<GroupKeyPackage>;
  /**
   * Optionally and securely discard one pending KeyPackage after a failed
   * persistence attempt. Without it, callers must discard the provider.
   */
  clearKeyPackageState?(reference: Uint8Array): Promise<void>;
  /** Create a group and report the credential-authenticated creator identity. */
  createGroup(input: CreateGroupInput): Promise<GroupSecurityCreateResult>;
  joinGroup(input: JoinGroupInput): Promise<GroupSecurityPublicState>;
  /** Add/Update packages must authenticate to their matching `memberId`. */
  createCommit(
    input: CreateGroupCommitInput,
  ): Promise<GroupSecurityCommitResult>;
  /**
   * Authenticate received protocol messages and Add/Update credentials before
   * applying. A removed result must erase active private group state and must
   * not claim next-epoch state the removed member cannot derive.
   */
  applyCommit(commit: GroupSecurityCommit): Promise<GroupSecurityApplyResult>;
  exportSecret(input: ExportGroupSecretInput): Promise<Uint8Array>;
  getPublicState(): Promise<GroupSecurityPublicState>;
  /**
   * Return every live member ID from protocol-authenticated credentials in
   * the current decrypting group. The same provider exclusively serves the
   * coordinator so this read describes the state reported by getPublicState.
   * Strict coordinated documents require this read-only capability, and a
   * coordinated document with a signed authority log is strict by default
   * when its provider implements it.
   */
  getAuthenticatedMemberIds?(): Promise<readonly Uint8Array[]>;
  exportEncryptedState(
    protector: GroupStateProtector,
  ): Promise<EncryptedGroupState>;
  importEncryptedState(
    state: EncryptedGroupState,
    protector: GroupStateProtector,
  ): Promise<GroupSecurityPublicState>;
  /**
   * Optionally and securely discards an active or partially-created group.
   * Coordinators use this when a fresh provider cannot be checkpointed before
   * bootstrap/restore. Without it, callers must discard that provider instance
   * after an initialization failure.
   */
  clearGroupState?(): Promise<void>;
}
