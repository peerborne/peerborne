import type {
  CreateKeyPackageInput,
  GroupSecurityCommit,
  GroupSecurityProvider,
  GroupSecurityPublicState,
  GroupStateProtector,
  GroupWelcome,
} from './group-security-provider.js';
import type {
  DurableGroupStateStore,
  GroupStateReplayEntry,
  GroupStateStoreKey,
} from './group-state-store.js';
import { MAX_GROUP_STATE_STORE_COMMITTED_BYTES } from './group-state-store.js';
import type { DurableGroupSecurityRollbackAnchor } from './group-security-rollback-anchor.js';
import type {
  MembershipControlAction,
  MembershipControlAuthorizer,
  MembershipControlRecord,
  MembershipControlSignatureVerifier,
  MembershipControlSigner,
} from './membership-control-record.js';
import { asciiBytes } from './internal/big-endian.js';

export const COMMIT_DOMAIN = asciiBytes(
  'peerborne/group-security-commit/v1\0',
);
export const CONTROL_BINDING_DOMAIN = asciiBytes(
  'peerborne/group-security-control-binding/v2\0',
);
export const GENESIS_DOMAIN = asciiBytes(
  'peerborne/group-security-genesis/v1\0',
);
export const WELCOME_SET_DOMAIN = asciiBytes(
  'peerborne/group-security-welcome-set/v1\0',
);
export const KEY_PACKAGE_REQUEST_DOMAIN = asciiBytes(
  'peerborne/group-security-key-package-request/v1\0',
);
export const FORK_POISON_DOMAIN = asciiBytes(
  'peerborne/group-security-fork-poison/v1\0',
);

export const GROUP_SECURITY_OUTBOX_KIND = 'group-security.transition.v1';
export const DEFAULT_GROUP_SECURITY_MAX_OUTBOX_ENTRIES = 256;
export const DEFAULT_GROUP_SECURITY_MAX_REPLAY_ENTRIES = 2048;
export const DEFAULT_GROUP_SECURITY_REPLAY_WINDOW_EPOCHS = 1024n;
export const DEFAULT_GROUP_SECURITY_OUTBOX_DELIVERY_TIMEOUT_MS = 30_000;

export const MAX_CONFIGURED_ENTRIES = 65_536;
export const MAX_OUTBOX_DELIVERY_TIMEOUT_MS = 10 * 60 * 1000;
export const MAX_GROUP_ID_BYTES = 1024;
export const MAX_IDENTITY_BYTES = 512;
export const MAX_PROTOCOL_PAYLOAD_BYTES = 1024 * 1024;
export const MAX_CONTROL_PAYLOAD_BYTES = 2 * 1024 * 1024;
export const MAX_CONTROL_SIGNATURE_BYTES = 4096;
export const MAX_OUTBOX_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_WELCOMES = 4096;
export const MAX_MEMBERSHIP_CHANGES = 4096;
export const MAX_CANONICAL_WELCOME_SET_BYTES = 1024 * 1024;
export const MAX_CONTROL_PREFIX_BYTES = MAX_GROUP_STATE_STORE_COMMITTED_BYTES;
export const FIXED_ID_LENGTH = 32;
export const GENESIS_FORK_PARENT_ID = new Uint8Array(FIXED_ID_LENGTH);

export type TrackControlWork = (
  settlement: Promise<void>,
  observable: boolean,
  failure?: 'bad-signature' | 'unauthorized-control',
) => void;

export type ControlRecheck = 'none' | 'signatures' | 'authorization';

export interface GroupSecurityDelivery {
  readonly controlRecord: MembershipControlRecord;
  readonly commit?: GroupSecurityCommit;
  readonly welcomes: ReadonlyArray<GroupWelcome>;
}

/** Injected durable/network encoding; the coordinator defines no wire format. */
export interface GroupSecurityOutboxCodec {
  encode(delivery: GroupSecurityDelivery): Uint8Array;
  decode(payload: Uint8Array): GroupSecurityDelivery;
}

export interface GroupSecurityCoordinatorConfig {
  readonly provider: GroupSecurityProvider;
  readonly store: DurableGroupStateStore;
  readonly storeKey: GroupStateStoreKey;
  readonly rollbackAnchor: DurableGroupSecurityRollbackAnchor;
  readonly protector: GroupStateProtector;
  readonly actorId: Uint8Array;
  readonly signControlRecord: MembershipControlSigner;
  readonly verifyControlSignature: MembershipControlSignatureVerifier;
  readonly authorizeControl: MembershipControlAuthorizer;
  readonly outboxCodec: GroupSecurityOutboxCodec;
  readonly maxOutboxEntries?: number;
  readonly maxReplayEntries?: number;
  readonly replayWindowEpochs?: bigint;
  readonly outboxDeliveryTimeoutMs?: number;
  readonly now?: () => number;
  /** Maximum pending document preparations for this coordinator. Default: 16. */
  readonly maxDocumentOperations?: number;
  /** Aggregate pending document input bytes. Default: 16 MiB. */
  readonly maxDocumentOperationBytes?: number;
  /** Maximum document input before copying. Default: 1 MiB. */
  readonly maxDocumentOperationInputBytes?: number;
  /** Caller waiting deadline; unsettled work retains its credits. Default: 10 s. */
  readonly documentOperationTimeoutMs?: number;
  /** Pending incoming control deliveries, separate from document work. Default: 16. */
  readonly maxPendingControlOperations?: number;
  /** Control input bytes plus fixed metadata charges. Default: 16 MiB. */
  readonly maxPendingControlBytes?: number;
}

/** Captured authenticated group state; it contains no secret key material. */
export interface GroupSecurityDocumentContext {
  readonly state: GroupSecurityPublicState;
  readonly controlHead: Uint8Array;
}

export interface GroupDocumentEncryptionMaterial {
  readonly key: CryptoKey;
  readonly epochTag: Uint8Array;
}

export interface GroupSecurityDocumentPreparation {
  observe<T>(work: unknown): Promise<{ readonly value: T }>;
  deriveEncryptionMaterial(
    documentId: string,
  ): Promise<GroupDocumentEncryptionMaterial>;
  /** Read bounded canonical member IDs at the captured authenticated group head. */
  readAuthenticatedMemberIds(): Promise<readonly string[]>;
}

/**
 * Metadata for one add/remove/package-update, or a cryptographic self-update
 * with an empty change set whose subject is the authenticated actor.
 */
export interface GroupSecurityControlInput {
  readonly operationId: Uint8Array;
  /** Caller-computed digest of the exact opaque commit request/intent. */
  readonly requestDigest: Uint8Array;
  readonly action: Exclude<MembershipControlAction, 'create'>;
  readonly subjectId: Uint8Array;
}

export interface GroupSecurityBootstrapControlInput {
  readonly operationId: Uint8Array;
  readonly subjectId: Uint8Array;
}

/** Caller-stable request used to resume an ambiguous KeyPackage write. */
export interface CreatePendingKeyPackageInput
  extends Omit<CreateKeyPackageInput, 'requestCommitment'> {
  readonly operationId: Uint8Array;
}

/** Authenticated material required for a one-time recipient join. */
export interface GroupSecurityJoinInvitation {
  readonly subjectId: Uint8Array;
  readonly keyPackageRef: Uint8Array;
  readonly controlPrefix: ReadonlyArray<MembershipControlRecord>;
  readonly commit: GroupSecurityCommit;
  readonly welcome: GroupWelcome;
  readonly authenticatedData?: Uint8Array;
}

export type GroupSecurityTransitionResult =
  | {
      readonly status: 'committed';
      readonly recordId: Uint8Array;
      readonly controlRecord: MembershipControlRecord;
      readonly state: GroupSecurityPublicState;
    }
  | { readonly status: 'duplicate'; readonly recordId: Uint8Array }
  | {
      readonly status: 'removed';
      readonly recordId: Uint8Array;
      readonly controlRecord: MembershipControlRecord;
    };

export interface GroupSecurityFlushResult {
  readonly delivered: number;
  readonly remaining: number;
}

export type GroupSecurityCoordinatorFailure =
  | 'not-initialized'
  | 'already-initialized'
  | 'protocol-mismatch'
  | 'group-mismatch'
  | 'epoch-mismatch'
  | 'control-mismatch'
  | 'bad-signature'
  | 'unauthorized-control'
  | 'operation-conflict'
  | 'stale-replay'
  | 'fork-detected'
  | 'removed-from-group'
  | 'outbox-overflow'
  | 'replay-overflow'
  | 'admission-capacity'
  | 'store-conflict'
  | 'malformed-state'
  | 'delivery-failed'
  | 'rollback-detected'
  | 'rollback-unavailable'
  | 'rollback-failed'
  | 'poisoned';

export class GroupSecurityCoordinatorError extends Error {
  constructor(
    readonly code: GroupSecurityCoordinatorFailure,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = 'GroupSecurityCoordinatorError';
  }
}

export interface CoordinatorView {
  publicState: GroupSecurityPublicState;
  replay: GroupStateReplayEntry[];
  operationToRecord: Map<string, string>;
  recordsById: Map<string, MembershipControlRecord>;
  recordIds: Set<string>;
  headRecordId: Uint8Array;
  lastControlRecord: MembershipControlRecord;
}

export interface ValidatedControl {
  status: 'new' | 'duplicate';
  recordId: Uint8Array;
  stateCommitment: GroupSecurityStateCommitment;
}

export interface GroupSecurityStateCommitment {
  confirmedTranscriptHash: Uint8Array;
  treeHash: Uint8Array;
  appliedMembershipDeltaHash: Uint8Array;
  welcomeSetHash: Uint8Array;
}

export interface VerifiedJoinInvitation {
  readonly records: ReadonlyArray<MembershipControlRecord>;
  readonly recordIds: ReadonlyArray<Uint8Array>;
  readonly finalRecord: MembershipControlRecord;
  readonly finalRecordId: Uint8Array;
  readonly stateCommitment: GroupSecurityStateCommitment;
}

export interface AmbiguousStoreFailure {
  readonly cause: unknown;
}

export function fail(
  code: GroupSecurityCoordinatorFailure,
  message: string,
  cause?: unknown,
): never {
  throw new GroupSecurityCoordinatorError(code, message, { cause });
}

export function normalizeFailure(value: unknown, fallback: string): Error {
  return value instanceof Error ? value : new Error(fallback);
}
