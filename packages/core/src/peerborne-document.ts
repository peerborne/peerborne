import {
  CoordinatedDocument,
  type CoordinatedAuthorityUpdateResult,
  type CoordinatedDocumentOptions,
} from './coordinated-document.js';
import { MAX_DOCUMENT_SECURITY_FRAME_BYTES } from './document-security-wire.js';
import { isDocumentRedeliveryFrame } from './document-redelivery-wire.js';
import {
  isDocumentCatchUpCheckpointFrame,
  isDocumentCatchUpRefusalFrame,
  isDocumentCatchUpRequestFrame,
} from './document-catch-up-wire.js';
import {
  AntiEntropy,
  antiEntropyBudgetFor,
  disabledAntiEntropyStatus,
  resolveAntiEntropyConfig,
  type AntiEntropyEvent,
  type AntiEntropyHandler,
  type AntiEntropyRequestOutcome,
  type AntiEntropyStatus,
  type SoleWriterAdvertisement,
} from './anti-entropy.js';
import {
  DocumentBlockReadLimitError,
  listUnixFSFileBlocks,
  MAX_DOCUMENT_BLOCK_BYTES,
  readDocumentBlock,
  type DocumentBlockReadOptions,
} from './document-block-reader.js';
import {
  readWithin,
  RemoteBlockFetches,
  type RemoteBlockFetchScope,
} from './remote-block-fetch.js';
import { shouldPruneDocumentChildren } from "./policy/graph-reachability.js";
import { shouldCompact } from './policy/maintenance.js';
import {
  MAX_SNAPSHOT_INCLUDES,
  buildSnapshotSignaturePayload,
  snapshotIdentity,
} from './snapshot-signature-payload.js';
import { canRetainGcCandidate, gcLeaseIsCurrent } from './policy/retention.js';
import type {
  InitialLoadSession,
  InitialLoadSessionBase,
} from './internal/initial-load-session.js';
import {
  decodeSyncRequest, encodeSyncRequest, isSyncRequest, isSyncRequestFresh,
  syncRequestSigningPayload, syncSnapshotHint, type SyncRequest,
} from './sync-request.js';
import {
  decodeLoadNotice,
  encodeLoadNotice,
  isLoadNotice,
  loadNoticeSigningPayload,
  MAX_LOAD_NOTICE_VERSION_BYTES,
  type LoadNotice,
} from './load-notice.js';
import {
  advanceSyncRequestClock,
  pruneSyncRequestReplays,
  classifySyncRequestReplay,
  rememberSyncRequest,
  syncResponseAllowed,
} from './policy/sync-request.js';
import {
  assertCheckpointChangeHistory,
  assertCheckpointStorageKey,
  captureDocumentCheckpoint,
  captureEncryptedDocumentCheckpoint,
  checkpointChanges,
  checkpointChangesByteLength,
  decodeCheckpointState,
  digestDocumentCheckpointPayload,
  encodeCheckpointState,
  isSnapshotBoundary,
  openSealedDocumentCheckpoint,
  restoreCheckpointChanges,
  sealDocumentCheckpoint,
  type CheckpointChanges,
  type CheckpointDocumentForm,
  type DocumentCheckpoint,
  type DocumentCheckpointState,
} from './document-checkpoint.js';
import { canCommitBeeKEMPathUpdate, checkpointCommitmentPermitsRestore } from './policy/beekem-transition.js';
import { serializeBeeKEMWelcomeV2ForWire, deserializeBeeKEMWelcomeV2FromWire, serializeBeeKEMLocalRecovery, deserializeBeeKEMLocalRecovery } from './beekem-welcome-wire.js';
import { captureTrustedLoadSecurityCommitments, loadSecurityCommitmentsEqual, type LoadSecurityCommitments } from './load-security-state.js';
import { captureInitialLoadSignerAuthorities, createInitialLoadSignerLookup, validateInitialLoadSignerAuthority } from './initial-load-trust.js';
import {
  identifyInitialLoadSigner,
  verifyInitialLoadAuthentication,
  InitialLoadAuthenticationBudget,
  MAX_INITIAL_LOAD_AUTHENTICATION_PAYLOAD_BYTES,
  MAX_INITIAL_LOAD_AUTHENTICATION_SIGNATURE_BYTES,
} from './initial-load-auth.js';
import { createInitialLoadChallenge, cloneInitialLoadChallenge, initialLoadChallengeEquals, initialLoadRequestSignaturePayload, validateInitialLoadResponder } from './initial-load-challenge.js';
import { loadAdvertisementHash } from './load-advertisement-hash.js';
import {
  ADVERTISED_LOAD_RESPONSE_TTL_MS,
  AdvertisedLoadResponses,
  advertisedLoadResponseBudget,
  estimateLoadResponseBytes,
  loadResponseValueBytes,
  type AdvertisedLoadResponse,
} from './advertised-load-responses.js';
import { InvitationBootstrapRetention } from './invitation-bootstrap-retention.js';
import {
  MAX_LOAD_RESPONSE_MANIFEST_PAYLOAD_BYTES,
  loadResponseManifestHash,
} from './load-response-manifest.js';
import type { SignerAttributedLoadQuorumVote } from './load-quorum-orchestrator.js';
import { assertPositiveSafeByteLimit } from './internal/byte-limits.js';
import {
  loadPeerTransferBudgetMs,
  TransferDeadline,
} from './internal/transfer-deadline.js';
import {
  findMemberSignatureKey,
  verifyMemberSignature,
} from './internal/signature-verification.js';
import {
  GossipReceiveAdmission,
  type SkippedFrameKind,
} from './gossip-receive-admission.js';
import {
  GossipFrameLimitError,
  MAX_CHANGE_FRAME_BYTES,
  MAX_GOSSIP_SYNC_MESSAGE_BYTES,
  RETAINED_TREE_HIGH_BYTES,
  RETAINED_TREE_KEEP_BYTES,
} from './gossip-frame.js';
import {
  MemberPeers,
  NoDeliveryPeersError,
  publicationRecipients,
  syncMessageReferences,
} from './delivery-evidence.js';
import { snapshotInvitationBootstrapBundle } from './internal/invitation-bootstrap.js';
import {
  canSafelyObserveNativePromise,
  observeInvalidNativePromiseReturn,
  observeNativePromiseSettlement,
  readDataProperty,
} from './internal/native-promise-observation.js';
/**
 * Document  is just for opening documents right now
 * @remarks
 *   A document is part of a Swarm.
 *   Document keys are attached to a single document.
 */

import { pipe } from 'it-pipe';
import { Libp2p } from 'libp2p';
import type { CreateInvitationOptions, Peerborne } from './peerborne.js';
import { randomHex, shuffleArray } from './internal/random.js';
import { bytesToHex } from './internal/hex.js';
import { sha256 } from './internal/digest.js';
import { snapshotEnumerableOwnDataObject } from './internal/data-snapshot.js';
import { readUint8Iterable } from './internal/stream-read.js';
import {
  assertSharedProtocolRequestSize,
  MAX_DOCUMENT_PATH_LENGTH,
  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
} from './shared-protocol-request.js';
import {
  concatBytes,
  copyUnsharedUint8Array,
  equalBytes,
} from './internal/bytes.js';
import type { Connection, Stream } from '@libp2p/interface';
import type { Identify } from '@libp2p/identify';
import { writeStream, type ProtocolWriteStream } from './stream-write.js';
import { CRDTProvider, PartialLocalChangeError } from './crdt-provider.js';
import {
  CRDTActorBindingError,
  CRDTActorBindings,
  MAX_CRDT_ACTOR_BINDINGS,
  aclChangeAuthorPayload,
  createCRDTActorNonce,
  crdtActorRegistrationPayload,
  crdtChangeAuthorPayload,
  deriveACLActorDigest,
  decodeCRDTActorManifest,
  decodeCRDTChangeAuthor,
  deriveCRDTActorDigest,
  encodeCRDTActorManifest,
  encodeCRDTChangeAuthor,
  sameCRDTActorRegistration,
  type CRDTActorBinding,
  type CRDTSignedActorRegistration,
} from './crdt-actor-binding.js';
import {
  AuthProvider,
  requireDeserializePublicKey,
  requireSerializePublicKey,
} from './auth-provider.js';
import {
  documentPayloadAAD,
  type DocumentPayloadKind,
} from './document-payload-aad.js';
import { isWellFormedUtf16 } from './internal/canonical-encoding.js';
import {
  CRDTChangeNode,
  crdtChangeNodeDeferred,
  CRDTChangeNodeKind,
  crdtDocumentChangeNode,
  crdtReaderChangeNode,
  crdtWriterChangeNode,
} from './crdt-change-node.js';
import {
  CHANGE_TREE_COMPACTION_DEPTH,
  CHANGE_TREE_COMPACTION_KEEP,
  MAX_CHANGE_TREE_NODES,
  changeTreeDepth,
  collectBoundedChangeTree,
  snapshotBoundedChangeTree,
  type BoundedChangeTreeEntry,
} from './change-tree-walk.js';
import {
  carryRemoteSubtree,
  citedWithoutChanges,
  collectCoveredBySnapshot,
  collectReferencedAncestors,
  computeServedFrontier,
  describedCids,
  findInlineNodes,
  inlineCitedChanges,
  stripInlineChanges,
  MAX_CROSS_LINKS,
  MAX_RECENT_TIPS,
  mergeRemoteSyncTree,
  rankAncestorsFirst,
  RecentTip,
  reorderByRank,
  selectAncestryClosedNodes,
  selectCrossLinks,
  trackTipInList,
  treeContainsCid,
  validateRemoteSyncTreeAliases,
} from './merkle-cross-links.js';
import {
  knownChangesNeedTrim,
  retainedKnownChanges,
  trimKnownChanges,
} from './known-changes.js';
import {
  CRDTSyncMessage,
  type OrdinarySyncMessage,
} from './crdt-sync-message.js';
import { ChangesSerializer } from './changes-serializer.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import {
  snapshotSyncMessageForContext,
  syncMessageMatchesSnapshot,
  type SyncMessageContext,
} from './sync-message-context.js';
import { evaluateBeeKEMWelcome } from './beekem-welcome-handler.js';
import {
  PendingWelcomeBuffer,
  PendingWelcomeBodyLimitError,
  PENDING_WELCOME_MAX_BODY_BYTES,
} from './pending-welcome-buffer.js';
import {
  snapshotKemKeyPair,
  validateAndExportKemKeyPair,
} from './kem-key-pair.js';
import {
  eciesSeal,
  eciesOpen,
  importEciesPublicKey,
  ECIES_P256_PUBLIC_KEY_LENGTH,
} from './ecies.js';
import {
  beekemPathUpdateV2,
  beekemWelcomeV2,
  documentLoadV4,
  snapshotLoadV4,
  invitationCatchUpV1,
  securityAdvertiseV1,
} from './wire-protocols.js';
import { BeeKEM, BeeKEMCompetingEpochError } from './beekem/beekem.js';
import { BeeKEMForkQuarantine } from './beekem-fork-quarantine.js';
import { BeeKEMWelcomeV2, PathUpdateV2 } from './beekem/types.js';
import {
  deserializePathUpdateV2FromWire,
  serializePathUpdateV2ForWire,
} from './path-update-wire.js';
import {
  assertWelcomeSealedPlaintextSize,
  decodeWelcomeSealedPayloadV2,
  encodeWelcomeSealedPayloadV2,
  welcomeKeychainEnvelopeBytes,
} from './welcome-sealed-payload.js';
import {
  deriveDocumentKeyFromRootSecret,
  deriveEpochIdFromRootSecret,
} from './derive-doc-key.js';
import { EPOCH_ID_LENGTH } from './epoch.js';
import { TIPS_HASH_LENGTH } from './tips-hash.js';
import {
  constantTimeHexEquals,
  DEFAULT_LOAD_QUORUM_K,
  dedupePeersByPeerId,
  LOAD_QUORUM_TIMEOUT_MS_MAX,
  LoadQuorumFailedError,
} from './load-quorum.js';
import { runLoadQuorum } from './load-quorum-orchestrator.js';
import { CRDTSnapshotNode } from './snapshot-node.js';
import type { CompactionConfig } from './compaction-config.js';
import { mergeCompactionConfig } from './compaction-config.js';
import {
  collectLiveBlocks,
  describeGcFailure,
  filterDeletableCIDs,
  loadChangeBlock as lazyLoadChangeBlock,
  rememberOwnBlock,
} from './blockstore-gc.js';
import {
  DEFAULT_COORDINATED_TOPIC_PREFIX,
  documentTopic,
} from './document-topic.js';
import { ACLProvider } from './acl-provider.js';
import {
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMergeRejectedError,
  ACLOperationInProgressError,
  mergeACLChanges,
  retryACLConflict,
  type ACL,
  type ACLActorBinding,
} from './acl.js';
import { HeldACLChanges, type HeldACLKind } from './held-acl-changes.js';
import { KeychainProvider } from './keychain-provider.js';
import {
  MAX_KEYCHAIN_EPOCHS,
  type Keychain,
} from './keychain.js';
import { LoadMessageSerializer } from './load-request-serializer.js';
import { CRDTLoadRequest } from './crdt-load-request.js';
import { Base64 } from 'js-base64';
import { Uint8ArrayList } from 'uint8arraylist';
import { CID } from 'multiformats';
import { UnixFS, unixfs } from '@helia/unixfs';
// libp2p v3 moved the `PubSubBaseProtocol` shim out of `@libp2p/pubsub` (the
// package has been removed). Use the concrete `GossipSub` service interface
// from `@libp2p/gossipsub` instead -- it is what `helia` actually wires up via
// `services.pubsub` and exposes the same publish/subscribe/event surface we
// rely on. `Message` (the pubsub message shape) likewise moved here.
import { TopicValidatorResult } from '@libp2p/gossipsub';
import type {
  GossipSub,
  Message,
  SubscriptionChangeData,
  TopicValidatorFn,
} from '@libp2p/gossipsub';
import { EventHandler, PeerId } from '@libp2p/interface';
import { multiaddr } from '@multiformats/multiaddr';
import {
  collectInvitationCidsToInstall,
  syncInvitationMessageCompletely,
  withIssuerPinnedInvitationStream,
} from './invitation-catch-up.js';
import {
  MAX_INVITATION_MESSAGE_BYTES,
  assertInvitationBootstrapEpochBinding,
  type InvitationOfferV1,
} from './invitation-wire.js';
import {
  assertInitialInvitationBeeKEMCapacity,
  assertInitialInvitationBeeKEMWelcomeShape,
  assertInitialInvitationCapacityProfile,
  assertInvitationOpaquePayloadCapacity,
  assertProjectedInitialInvitationBootstrapCapacity,
  assertProjectedInitialInvitationWelcomeCapacity,
  INITIAL_INVITATION_MAX_ENCRYPTED_BOOTSTRAP_OVERHEAD_BYTES,
  INITIAL_INVITATION_MAX_MEMBERSHIP_GROWTH_BYTES,
  INITIAL_INVITATION_MAX_SEALED_WELCOME_GROWTH_BYTES,
  INITIAL_INVITATION_MAX_SIGNATURE_BYTES,
  projectInitialInvitationBootstrapCapacity,
} from './invitation-capacity.js';
import {
  assertInitialInvitationHistoryVisibility,
  INVITATION_STREAM_TIMEOUT_MS,
  type HistoryVisibility,
} from './invitation-policy.js';
import {
  assertAcceptedInvitationMembershipTopology,
  createInvitationMutationAdmission,
  InvitationMembershipQueue,
  prepareInitialInvitationMembership,
  type InitialInvitationMembershipState,
} from './invitation-membership.js';
import {
  isSharedProtocolHandlerActive,
  runSharedProtocolMutation,
  type SharedProtocolHandlerAdmission,
} from './shared-protocol-admission.js';
export type { HistoryVisibility } from './invitation-policy.js';

/** Authenticated libp2p PeerIds of connected load candidates, by address. */
const loadCandidateResponders = new WeakMap<object, string>();

// Stand-ins of the largest sizes a CID and a signature take in a frame.
const FRAME_CID_PLACEHOLDER = `bafy${'a'.repeat(60)}`;
const FRAME_SIGNATURE_PLACEHOLDER = 'A'.repeat(1024);

/** Above the 2 s a responder waits between answers to one member. */
const REDELIVERY_MIN_SPACING_MS = 2_500;
/** One subscribing peer triggers at most one request in this interval. */
const REDELIVERY_PEER_DEBOUNCE_MS = 30_000;
const REDELIVERY_SETTLE_MS = [200, 800] as const;
/** A request soon after a frame applies shows its author the new heads. */
const REDELIVERY_ACKNOWLEDGE_MS = [1_000, 2_000] as const;
/**
 * An automatic request waits up to this long for received frames to be
 * processed, so answers do not repeat frames already on their way.
 */
const REDELIVERY_BACKLOG_WAIT_MS = 5_000;
const REDELIVERY_BACKLOG_POLL_MS = 250;
const REDELIVERY_PERIOD_MS = [30_000, 60_000] as const;
/** Non-authors answer in roster order, one step apart, so the first answer suppresses the rest. */
const REDELIVERY_RESPONSE_STEP_MS = 200;
const REDELIVERY_RESPONSE_MAX_RANK = 8;
const REDELIVERY_RESPONSE_JITTER_MS = [100, 200] as const;
/** A joining member asks for a checkpoint shortly after its first redelivery request. */
const CATCH_UP_SETTLE_MS = [1_000, 1_500] as const;
/** Answers to a redelivery request arrive within this, or it made no progress. */
const CATCH_UP_REDELIVERY_WAIT_MS = 3_000;
/** While no checkpoint arrives, requests back off from 5 s to 2 min. */
const CATCH_UP_MIN_RETRY_MS = 5_000;
const CATCH_UP_MAX_RETRY_MS = 120_000;
/** Subscribing peers bring a joining member's next request forward at most this often. */
const CATCH_UP_PULL_INTERVAL_MS = 30_000;

function jitter([low, high]: readonly [number, number]): number {
  return low + Math.random() * (high - low);
}

function unrefTimer(timer: ReturnType<typeof setTimeout>): void {
  (timer as { unref?: () => void }).unref?.();
}

/** GossipSub publisher of a message, for per-sender receive admission. */
function gossipSender(message: Message): string {
  return message.type === 'signed' ? message.from.toString() : '';
}

/** Outcome of one coordinated publication pass. */
export interface SecurityPublicationReport {
  /** Publications handed to at least one topic peer in this pass. */
  readonly sent: number;
  /**
   * Whether publications stay queued: until a peer that proved it serves a
   * member receives them, or a member's signed request shows it holds them,
   * or until their frames are re-signed into the current group context.
   */
  readonly pending: boolean;
  /** Frames removed because they were sealed for an earlier context or authority. */
  readonly dropped: number;
}

/** A publish allowed with zero topic peers reports an empty recipient list. */
function securityPublicationReachedPeers(result: unknown): boolean {
  if (typeof result !== 'object' || result === null) return true;
  const recipients: unknown = Reflect.get(result, 'recipients');
  return !Array.isArray(recipients) || recipients.length > 0;
}

function throwIfLoadAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  throw signal.reason instanceof Error
    ? signal.reason
    : new Error('Document load was aborted');
}

async function awaitLoadWork<T>(
  work: T | PromiseLike<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (!signal) return await work;
  let onAbort!: () => void;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => {
      try {
        throwIfLoadAborted(signal);
      } catch (error) {
        reject(error);
      }
    };
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    return await Promise.race([work, aborted]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

async function retryLoadACLConflict<T>(
  operation: () => T | PromiseLike<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (!signal) return retryACLConflict(operation);
  for (;;) {
    throwIfLoadAborted(signal);
    try {
      return await awaitLoadWork(operation(), signal);
    } catch (error) {
      throwIfLoadAborted(signal);
      if (!(error instanceof ACLOperationInProgressError)) throw error;
      await awaitLoadWork(error.waitForSettlement(), signal);
    }
  }
}

interface DocumentChangeFetchBudget {
  readonly maxBytes: number;
  consumedBytes: number;
}

function consumeDocumentChangeFetchBytes(
  budget: DocumentChangeFetchBudget,
  byteLength: number,
): void {
  const nextTotal = budget.consumedBytes + byteLength;
  if (!Number.isSafeInteger(nextTotal) || nextTotal > budget.maxBytes) {
    throw new DocumentBlockReadLimitError(
      'Missing change block byte budget exceeded',
    );
  }
  budget.consumedBytes = nextTotal;
}

/** Opaque, recipient-bound material returned by the invitation join handler. */
export interface InvitationBootstrapBundle {
  welcomeEpochId: Uint8Array;
  sealedWelcome: Uint8Array;
  encryptedBootstrap: Uint8Array;
}

/** @internal How long an invitation bootstrap's cited blocks stay stored. */
export interface InvitationBootstrapBlockRetention {
  /** The join request the bootstrap answers. */
  readonly request: string;
  readonly untilMs: number;
}

const documentReflectApply = Reflect.apply;
const documentGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const documentGetPrototypeOf = Object.getPrototypeOf;
const documentObjectConstructor = Object;
const documentObjectPrototype = Object.prototype;
const emptyCommitArguments: never[] = [];
const documentPromisePrototype = Promise.prototype;

interface CapturedDataMethod {
  readonly receiver: object;
  readonly method: (...args: unknown[]) => unknown;
}

interface CapturedCommitFinalizer {
  readonly receiver: object;
  readonly finalize: (...args: unknown[]) => unknown;
}

interface CapturedPreparedKeychainMerge {
  readonly keyIds: readonly Uint8Array[];
  readonly currentKeyId: Uint8Array;
  readonly hydrateKeys: CapturedDataMethod;
  readonly getKey: CapturedDataMethod;
  readonly claimCommit: CapturedDataMethod;
}

type BeeKEMWelcomeApplicationOutcome = 'applied' | 'terminal' | 'retry';

function preparedDataProperty(
  value: unknown,
  property: PropertyKey,
  label: string,
): { readonly found: boolean; readonly value?: unknown } {
  if (
    (typeof value !== 'object' || value === null) &&
    typeof value !== 'function'
  ) {
    throw new TypeError(`${label} must be provided by an object`);
  }
  return readDataProperty(value as object, property, label);
}

function capturePreparedDataMethod(
  value: unknown,
  property: PropertyKey,
  label: string,
): CapturedDataMethod {
  const captured = preparedDataProperty(value, property, label);
  if (!captured.found || typeof captured.value !== 'function') {
    throw new TypeError(`${label} must be a function`);
  }
  return {
    receiver: value as object,
    method: captured.value as (...args: unknown[]) => unknown,
  };
}

function boundedPreparedArrayLength(
  value: unknown,
  minimumLength: number,
  maximumLength: number,
  label: string,
): number {
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be an array`);
  }
  const lengthDescriptor = documentReflectApply(
    documentGetOwnPropertyDescriptor,
    documentObjectConstructor,
    [value, 'length'],
  ) as PropertyDescriptor | undefined;
  if (
    lengthDescriptor === undefined ||
    !('value' in lengthDescriptor) ||
    !Number.isSafeInteger(lengthDescriptor.value) ||
    lengthDescriptor.value < minimumLength ||
    lengthDescriptor.value > maximumLength
  ) {
    throw new TypeError(`${label} has an invalid length`);
  }
  return lengthDescriptor.value as number;
}

function preparedArrayDataEntry(
  value: readonly unknown[],
  index: number,
  label: string,
): unknown {
  const descriptor = documentReflectApply(
    documentGetOwnPropertyDescriptor,
    documentObjectConstructor,
    [value, String(index)],
  ) as PropertyDescriptor | undefined;
  if (descriptor === undefined || !('value' in descriptor)) {
    throw new TypeError(`${label} must be a data property`);
  }
  return descriptor.value;
}

function capturePreparedKeychainMerge(
  prepared: unknown,
): CapturedPreparedKeychainMerge {
  const hydrateKeys = capturePreparedDataMethod(
    prepared,
    'hydrateKeys',
    'Prepared Welcome keychain hydrateKeys',
  );
  const getKey = capturePreparedDataMethod(
    prepared,
    'getKey',
    'Prepared Welcome keychain getKey',
  );
  const claimCommit = capturePreparedDataMethod(
    prepared,
    'claimCommit',
    'Prepared Welcome keychain claimCommit',
  );
  const currentKeyIdProperty = preparedDataProperty(
    prepared,
    'currentKeyId',
    'Prepared Welcome keychain currentKeyId',
  );
  if (!currentKeyIdProperty.found) {
    throw new TypeError(
      'Prepared Welcome keychain must provide currentKeyId',
    );
  }
  const currentKeyId = copyUnsharedUint8Array(
    currentKeyIdProperty.value,
    EPOCH_ID_LENGTH,
    EPOCH_ID_LENGTH,
    'Prepared Welcome keychain currentKeyId',
  );
  const keyIdsProperty = preparedDataProperty(
    prepared,
    'keyIds',
    'Prepared Welcome keychain keyIds',
  );
  if (!keyIdsProperty.found) {
    throw new TypeError('Prepared Welcome keychain must provide keyIds');
  }
  const keyCount = boundedPreparedArrayLength(
    keyIdsProperty.value,
    1,
    MAX_KEYCHAIN_EPOCHS,
    'Prepared Welcome keychain keyIds',
  );
  const rawKeyIds = keyIdsProperty.value as readonly unknown[];
  const keyIds: Uint8Array[] = [];
  const seenKeyIds = new Set<string>();
  for (let index = 0; index < keyCount; index++) {
    const keyId = copyUnsharedUint8Array(
      preparedArrayDataEntry(
        rawKeyIds,
        index,
        `Prepared Welcome keychain keyIds[${index}]`,
      ),
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
      `Prepared Welcome keychain keyIds[${index}]`,
    );
    const encodedKeyId = bytesToHex(keyId);
    if (seenKeyIds.has(encodedKeyId)) {
      throw new TypeError('Prepared Welcome keychain has duplicate key IDs');
    }
    seenKeyIds.add(encodedKeyId);
    keyIds.push(keyId);
  }
  if (!equalBytes(currentKeyId, keyIds[keyIds.length - 1])) {
    throw new TypeError(
      'Prepared Welcome keychain currentKeyId must be its final key ID',
    );
  }
  return { keyIds, currentKeyId, hydrateKeys, getKey, claimCommit };
}

function hasCompleteHydratedKeychain(
  hydrated: unknown,
  keyIds: readonly Uint8Array[],
): boolean {
  const entryCount = boundedPreparedArrayLength(
    hydrated,
    1,
    MAX_KEYCHAIN_EPOCHS,
    'Prepared Welcome hydrated keys',
  );
  if (entryCount !== keyIds.length) return false;
  const entries = hydrated as readonly unknown[];
  for (let index = 0; index < entryCount; index++) {
    const entry = preparedArrayDataEntry(
      entries,
      index,
      `Prepared Welcome hydrated keys[${index}]`,
    );
    boundedPreparedArrayLength(
      entry,
      2,
      2,
      `Prepared Welcome hydrated keys[${index}]`,
    );
    const hydratedKeyId = copyUnsharedUint8Array(
      preparedArrayDataEntry(
        entry as readonly unknown[],
        0,
        `Prepared Welcome hydrated keys[${index}][0]`,
      ),
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
      `Prepared Welcome hydrated keys[${index}][0]`,
    );
    const key = preparedArrayDataEntry(
      entry as readonly unknown[],
      1,
      `Prepared Welcome hydrated keys[${index}][1]`,
    );
    if (
      key === undefined ||
      !equalBytes(hydratedKeyId, keyIds[index])
    ) {
      return false;
    }
  }
  return true;
}

function invokePreparedCommitClaim(
  claimCommit: CapturedDataMethod,
  label: string,
): CapturedCommitFinalizer {
  const claim = documentReflectApply(
    claimCommit.method,
    claimCommit.receiver,
    emptyCommitArguments,
  );
  if (
    (typeof claim !== 'object' || claim === null) &&
    typeof claim !== 'function'
  ) {
    throw new TypeError(`${label} returned an invalid claim record`);
  }
  let claimPrototype: object | null;
  try {
    claimPrototype = documentReflectApply(
      documentGetPrototypeOf,
      documentObjectConstructor,
      [claim],
    ) as object | null;
  } catch {
    throw new TypeError(`${label} returned an invalid claim record`);
  }
  if (
    claimPrototype !== null &&
    claimPrototype !== documentObjectPrototype &&
    claimPrototype !== documentPromisePrototype
  ) {
    throw new TypeError(
      `${label} returned an invalid asynchronous result: expected a plain claim record`,
    );
  }
  let thenProperty: { readonly found: boolean; readonly value?: unknown };
  try {
    thenProperty = preparedDataProperty(
      claim,
      'then',
      `${label} result then`,
    );
  } catch {
    observeInvalidNativePromiseReturn(
      claim,
      `${label} result`,
    );
    throw new TypeError(`${label} returned an invalid asynchronous result`);
  }
  let observationIsSafe = false;
  try {
    observationIsSafe = canSafelyObserveNativePromise(
      claim as object,
      `${label} result`,
    );
  } catch {
    observeInvalidNativePromiseReturn(
      claim,
      `${label} result`,
    );
    throw new TypeError(`${label} returned an invalid asynchronous result`);
  }
  if (!thenProperty.found && !observationIsSafe) {
    observeInvalidNativePromiseReturn(claim, `${label} result`);
    throw new TypeError(`${label} returned an invalid asynchronous result`);
  }
  const isNativePromise = observationIsSafe
    ? observeNativePromiseSettlement(claim)
    : false;
  if (thenProperty.found || isNativePromise) {
    throw new TypeError(`${label} must complete synchronously`);
  }
  if (claimPrototype === documentPromisePrototype) {
    throw new TypeError(
      `${label} returned an invalid asynchronous result: expected a plain claim record`,
    );
  }
  const capturedFinalize = preparedDataProperty(
    claim,
    'finalize',
    `${label} finalizer`,
  );
  if (
    !capturedFinalize.found ||
    typeof capturedFinalize.value !== 'function'
  ) {
    throw new TypeError(`${label} returned an invalid finalizer`);
  }
  return {
    receiver: claim,
    finalize: capturedFinalize.value as (...args: unknown[]) => unknown,
  };
}

function finalizePreparedCommitClaim(
  claim: CapturedCommitFinalizer,
  label: string,
): void {
  const result = documentReflectApply(
    claim.finalize,
    claim.receiver,
    emptyCommitArguments,
  );
  if (result !== undefined) {
    if (
      (typeof result === 'object' && result !== null) ||
      typeof result === 'function'
    ) {
      observeInvalidNativePromiseReturn(
        result,
        `${label} finalizer result`,
      );
    }
    throw new TypeError(`${label} finalizer must return undefined`);
  }
}


interface InvitationBootstrapCapacityPlan<ChangesType> {
  readonly keychainChanges: ChangesType;
  readonly snapshot?: CRDTSnapshotNode<ChangesType>;
  readonly serializedBootstrapBaselineBytes: number;
  readonly welcomeWithoutBeeKEMBytes: number;
}

interface PostPublishCommit {
  /** User-facing operation name used when reporting a handler failure. */
  readonly operation: string;
  /** Synchronous commit for state whose change was just published. */
  readonly commit: () => void;
}

interface CapturedPreparedReaderChange<ChangesType> {
  readonly changes: ChangesType;
  readonly claimCommit: CapturedDataMethod;
}

interface CapturedPreparedWriterChange<ChangesType> {
  readonly changes: ChangesType;
  readonly commit: CapturedDataMethod;
}

interface LoadResponseState<ChangesType> {
  readonly message?: CRDTSyncMessage<ChangesType>;
  readonly snapshot?: CRDTSnapshotNode<ChangesType>;
  readonly hashes: readonly string[];
  readonly covered?: ReadonlySet<string>;
}

interface PreparedBeeKEMReaderRegistration {
  readonly welcome: BeeKEMWelcomeV2;
  readonly install?: () => void;
}

function copyBeeKEMWelcome(welcome: BeeKEMWelcomeV2): BeeKEMWelcomeV2 {
  const copy: BeeKEMWelcomeV2 = {
    version: 2,
    generation: welcome.generation,
    numLeaves: welcome.numLeaves,
    leafIndex: welcome.leafIndex,
    pathKeys: welcome.pathKeys.map((node) => ({
      nodeIndex: node.nodeIndex,
      publicKey: new Uint8Array(node.publicKey),
      encryptedPrivateKey: new Uint8Array(node.encryptedPrivateKey),
    })),
    treeNodePublicKeys: welcome.treeNodePublicKeys.map((node) => ({
      nodeIndex: node.nodeIndex,
      publicKey:
        node.publicKey === null ? null : new Uint8Array(node.publicKey),
    })),
    treeHash: new Uint8Array(welcome.treeHash),
  };
  return copy;
}

/**
 * Handler type for local-change (changes made on the current computer) and remote-change (changes made by a remote peer) events.
 *
 * Subscribe functions that match this type signature to track local-change/remote-change events.
 */
export type PeerborneDocumentChangeHandler<DocType, PublicKey> = (
  current: DocType,
  readers: PublicKey[],
  writers: PublicKey[],
  hashes: string[],
) => void;

/**
 * A local change that was committed locally, stored and recorded in the
 * retained change tree, but whose frame could not be encrypted or published.
 * The next change's frame carries it inline, and sync and load responses
 * serve it.
 */
export interface ChangeDeliveryFailure {
  /** Path of the document that holds the change. */
  readonly documentPath: string;
  /** CID of the change that was not delivered. */
  readonly changeId: string;
  /** The encryption or publication error. */
  readonly error: unknown;
}

/** Handler for {@link PeerborneDocument.subscribeDeliveryFailures}. */
export type PeerborneDocumentDeliveryFailureHandler = (
  failure: ChangeDeliveryFailure,
) => void;

/** Receives `PeerborneDocument.deliveryFailure` each time it changes. */
export type PeerborneDocumentDeliveryStateHandler = (
  failure: ChangeDeliveryFailure | undefined,
) => void;

/** Options for {@link PeerborneDocument.removeWriter}. */
export interface RemoveWriterOptions {
  /**
   * Reject with {@link LastWriterRemovalError} when no other writer would
   * remain. The check runs inside the serialized membership operation that
   * publishes the removal, so local role changes and remote ACL changes that
   * this instance applies cannot interleave with it. It cannot stop
   * concurrent removals issued by other peers from converging to an empty
   * writer set.
   */
  readonly requireRemainingWriter?: boolean;
}

/** Thrown when an opted-in writer removal would leave no writer. */
export class LastWriterRemovalError extends Error {
  constructor(documentPath: string) {
    super(
      `Cannot remove the last writer from "${documentPath}". ` +
        'Add another writer first.',
    );
    this.name = 'LastWriterRemovalError';
  }
}

/**
 * Thrown by `Peerborne.acceptInvitation()` when the founder's bootstrap and
 * catch-up leave delivered changes waiting for history that neither carried,
 * as when the recipient rejects the snapshot beneath them. The document is
 * not opened. `waiting` counts the distinct waiting or missing changes; it is
 * 0 when only the CRDT reports pending changes. Retry with the same offer
 * and KEM key pair before the offer expires: the founder serves its cached
 * acceptance and a fresh catch-up. With a durable `beekemForkStore`, the
 * refused candidate keeps its fork anchor, so a retry on that store cannot
 * activate the document.
 */
export class InvitationStateIncompleteError extends Error {
  constructor(
    readonly documentPath: string,
    readonly waiting: number,
  ) {
    super(
      `Invitation state for "${documentPath}" is incomplete: delivered ` +
        'changes wait for history the founder did not convey. ' +
        'Retry the invitation.',
    );
    this.name = 'InvitationStateIncompleteError';
  }
}

interface DocumentUpdateNotification<DocType, PublicKey> {
  readonly handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[];
  readonly document: DocType;
  readonly readers: PublicKey[];
  readonly writers: PublicKey[];
  readonly hashes: string[];
  readonly canDispatch?: () => boolean;
}

interface DocumentChangeFetchOptions<DocumentKey> {
  readonly signal?: AbortSignal;
  readonly maxBlockBytes?: number;
  readonly maxAggregateBlockBytes?: number;
  readonly aggregateBudget?: DocumentChangeFetchBudget;
  readonly prefetchedBlocks?: ReadonlyMap<string, Uint8Array>;
  /** Bounds for blocks not prefetched; a sync without one starts its own. */
  readonly remoteFetches?: RemoteBlockFetchScope;
  readonly getKey?: (keyID: Uint8Array) => DocumentKey | undefined;
  readonly assertStillActive?: () => void;
  readonly applySnapshotAfterChanges?: boolean;
  /** Serialized size of the received frame, for size-bound compaction. */
  readonly frameBytes?: number;
  /** Serialized verified signer of the received frame, which ACL changes it holds count against. */
  readonly signer?: string;
}

/** A decrypted GossipSub frame waiting for its `_mutationQueue` slot. */
interface QueuedGossipFrame<ChangesType> {
  readonly message: CRDTSyncMessage<ChangesType>;
  readonly isActive: () => boolean;
  readonly frameBytes?: number;
  readonly frame?: Uint8Array;
  readonly prefetchedBlocks?: ReadonlyMap<string, Uint8Array>;
  readonly remoteFetches?: RemoteBlockFetchScope;
  position?: number;
  settled?: { readonly applied: boolean } | { readonly error: unknown };
  /**
   * What planning verified: the frame signature against the writers of
   * `writers`, and each authored change by node CID.
   */
  verdict?: {
    writers?: number;
    signed?: boolean;
    readonly authored: Map<
      string,
      {
        readonly changes: ChangesType;
        readonly binding?: readonly [string, CRDTSignedActorRegistration];
      }
    >;
  };
}

/** The new inline document changes of a verified frame, by node CID. */
interface PlannedGossipFrame<ChangesType> {
  readonly queued: QueuedGossipFrame<ChangesType>;
  readonly changes: ReadonlyMap<string, ChangesType>;
}

/**
 * The changes of consecutive frames, applied ahead in one step. Each frame
 * still runs through the sync path; its planned changes are already in
 * `document`, and `applied` keeps those the one-by-one document would hold.
 */
interface RemoteChangeBatch<DocType, ChangesType> {
  readonly base: DocType;
  readonly document: DocType;
  readonly frames: readonly ReadonlyMap<string, ChangesType>[];
  readonly applied: Map<string, ChangesType>[];
  /** Changes the current frame applied after the batch ended within it. */
  trailing: ChangesType[];
  current: number;
  active: boolean;
}

/**
 * A peerborne "document" represents a single CRDT document.
 *
 * A new peerborne document undergoes the following process when it is first opened:
 * - Connect to the document pubsub topic
 * - Send a load-document request to any peer (and keep trying with different peers if one fails) (`.load()`)
 * - Use load-document response from peer (if any) to update existing document with any new hashes (`.sync()`)
 *
 * A new local change (made on the current computer) causes the following:
 * - The delta between the current document and the new document is calculated
 * - A sync message is constructed and sent to all peers on the document pubsub topic (`.change(...)`)
 *
 * A new remote change (made on a peer's computer) causes the following:
 * - New change hashes are used to update exising document with any new changes (`.sync()`)
 *
 * Any edits made to the document should go through its corresponding PeerborneDocument's
 * `.change(...)` method:
 *
 * @example Automerge usage
 * ```ts
 * // Open a document (Automerge-based peerborne instance).
 * const doc1 = peerborne.doc("/my-doc1-path");
 * await doc1.open();
 *
 * await doc1.change(doc => {
 *   doc.field1 = "new-value";
 * });
 * ```
 *
 * @example Yjs usage
 * ```ts
 * // Open a document (Yjs-based peerborne instance).
 * const doc2 = peerborneYjs.doc("/my-doc2-path");
 * await doc2.open();
 *
 * await doc2.change(doc => {
 *   doc.getMap('data').set('field1', 'new-value');
 * });
 * ```
 * @typeParam DocType The CRDT document type
 * @typeParam ChangesType A block of CRDT change(s)
 * @typeParam ChangeFnType A function for applying changes to a document
 * @typeParam PrivateKey The type of secret key used to identify a user (for writing)
 * @typeParam PublicKey The type of key used to identify a user publicly
 * @typeParam DocumentKey The type of key used to encrypt/decrypt document changes
 */

/** Bound encrypted advertisements, including escaped identifiers and signatures. */
const MAX_SECURITY_ADVERTISE_RESPONSE_SIZE = 64 * 1024;

const MAX_SNAPSHOT_COMPACTED_COUNT = 0xffffffff;
const snapshotIds = new WeakMap<object, Promise<string>>();
const settledSnapshotIds = new WeakMap<object, string>();
// A replica accepts a load notice only for one of its own recent requests.
const MAX_SENT_SYNC_REQUESTS = 8;
const MAX_LOAD_NOTICES_SEEN = 128;
const MAX_COVERED_LOAD_NOTICES = 64;
const LOAD_NOTICE_INTERVAL_MS = 2_000;
const MAX_LOAD_NOTICES_PER_INTERVAL = 4;
const MAX_LOAD_NOTICE_REQUESTERS = 64;
const LOAD_COVERAGE_INLINE_MS = 1_000;
const LOAD_COVERAGE_START_MARGIN_MS = 2_000;
const LOAD_COVERAGE_MIN_SPACING_MS = 1_000;
const LOAD_COVERAGE_SPACING_FACTOR = 4;

/** Bound ordinary encrypted snapshot/document responses before decoding. */
export const MAX_DOCUMENT_LOAD_RESPONSE_SIZE = 10 * 1024 * 1024;

function assertCanonicalACLIdentity(
  value: unknown,
): asserts value is string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(
      'AuthProvider.serializePublicKey must return a non-empty string',
    );
  }
  if (!isWellFormedUtf16(value)) {
    throw new TypeError(
      'AuthProvider.serializePublicKey must return well-formed UTF-16',
    );
  }
}

/** Detach caller KEM bytes; `_addReaderUnlocked` validates the P-256 point. */
function snapshotReaderKemPublicKey(value: Uint8Array): Uint8Array {
  return copyUnsharedUint8Array(
    value,
    0,
    Number.MAX_SAFE_INTEGER,
    'readerKemPublicKey',
  );
}

/**
 * Time a loader waits for a load response's first bytes, which a responder
 * sends within the same default budget, and then for each further chunk. The
 * whole response may take longer: see `TransferDeadline`.
 */
const DEFAULT_DOCUMENT_LOAD_RESPONSE_TIMEOUT_MS = 5000;

function documentLoadResponseTimeoutMs(configured: unknown): number {
  return typeof configured === 'number' &&
    Number.isSafeInteger(configured) &&
    configured >= 1 &&
    configured <= LOAD_QUORUM_TIMEOUT_MS_MAX
    ? configured
    : DEFAULT_DOCUMENT_LOAD_RESPONSE_TIMEOUT_MS;
}

/**
 * Bound on the number of parallel Helia `blockstore.get(cid)` fetches
 * issued by the quorum-bound load pre-fetch (`_sendLoadRequestAndSync`).
 *
 * A bound is needed because the served `changes` tree can be large
 * under an adversary-shaped response (the agreeing peer voted for the
 * expected frontier but stuffed the tree with many additional CIDs that
 * must still be retrieved to satisfy the post-sync coverage check).
 * Without a cap, the prefetch would issue every fetch in parallel and
 * each fetch holds a libp2p bitswap stream + buffers the retrieved
 * payload via `readUint8Iterable`; for very large responses this can
 * exhaust per-connection stream quotas and pressure memory. The cap is
 * chosen large enough to overlap WAN-latency-bound bitswap fetches and
 * keep the load fast (8 inflight is comfortably more than typical mesh
 * peer counts) but small enough to bound peak resource use on the
 * loader.
 */
const LOAD_PREFETCH_MAX_CONCURRENCY = 8;
const LOAD_PROTOCOL_REFRESH_TIMEOUT_MS = 5_000;
const CRDT_AUTHOR_VERIFICATION_CONCURRENCY = 16;
const MAX_RESERVED_CRDT_ACTORS = 64;
// Frames a replica keeps for writers that reopen without them, together
// within one GossipSub RPC.
const MAX_HELD_FRAMES = 8;
const MAX_HELD_FRAME_BYTES = 4 * 1024 * 1024;
// GossipSub frames one queue slot applies when they wait directly behind it.
const MAX_BATCHED_GOSSIP_FRAMES = 32;
const MAX_BATCHED_GOSSIP_FRAME_BYTES = 4 * 1024 * 1024;

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  map: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const index = next++;
      results[index] = await map(items[index]!);
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, worker),
  );
  return results;
}

// Bounds the delivered changes a document keeps while they wait for a
// dependency, comfortably above the nodes one compacted tree carries. An
// evicted change is applied again if it is delivered again.
export const MAX_WAITING_REMOTE_CHANGES = 4096;

/**
 * Module-private sentinel thrown by `_sendLoadRequestAndSync` when the
 * quorum frontier binding check fails on a single peer's load response
 * (either the responder omitted `tips` or the served `tips` hashed to a
 * value other than the agreed `winningHashHex`). Caught by the `load()`
 * loop, which records the failure against the responsible peer and
 * proceeds to the NEXT peer in the agreeing cohort.
 *
 * Previously `_sendLoadRequestAndSync` threw `LoadQuorumFailedError` on bind
 * mismatch and `load()` re-raised it, aborting the entire load. A
 * single malicious peer in the agreeing cohort could vote for the
 * majority hash (passing quorum) and then serve a mismatched full load
 * (failing the bind check), unilaterally preventing the loader from
 * trying any other honest agreeing peer.
 *
 * Public callers never see this type; `load()` catches it internally
 * and only escalates to `LoadQuorumFailedError(reason:
 * 'bind-check-failed-all-agreeing-peers')` once EVERY peer in the
 * narrowed cohort has bind-failed.
 *
 * The `advertisedHex` field carries the hash the responder's served
 * `tips` actually hashed to (or the sentinel `'(missing tips)'` when the
 * response omitted the `tips` field entirely) so the outer loop can
 * thread it into the final error's `agreeingPeerBindFailures` map.
 */
class _QuorumBindCheckFailedError extends Error {
  public readonly advertisedHex: string;
  constructor(advertisedHex: string, message: string) {
    super(message);
    this.name = '_QuorumBindCheckFailedError';
    this.advertisedHex = advertisedHex;
  }
}

class _LoadWriterVersionConflictError extends Error {
  constructor() {
    super('Writer authorization changed before load application');
    this.name = '_LoadWriterVersionConflictError';
  }
}

const invitationBootstrapContinuationBrand = Symbol(
  'invitation-bootstrap-continuation-brand',
);

interface InvitationBootstrapContinuation {
  readonly [invitationBootstrapContinuationBrand]: true;
}

function createInvitationBootstrapContinuation(): InvitationBootstrapContinuation {
  return Object.freeze({
    [invitationBootstrapContinuationBrand]: true as const,
  });
}

function partialChangeCommitFailure(
  changeError: unknown,
  commitError: unknown,
): AggregateError {
  return new AggregateError(
    [changeError, commitError],
    'Change function failed, and committing its partial edit also failed',
  );
}

/** Delete the entries added to `set` after it held `size` entries. */
function deleteEntriesAfter(set: Set<string>, size: number): void {
  if (set.size <= size) return;
  const added: string[] = [];
  let index = 0;
  for (const entry of set) if (index++ >= size) added.push(entry);
  for (const entry of added) set.delete(entry);
}

export class PeerborneDocument<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  /**
   * CORE STATE ===============================================================
   */

  // Only store/cache the full automerge document.
  private _document: DocType;
  /**
   * The current document. While a batch of remote frames is applied, this is
   * the document from before the batch until every frame in it is settled.
   */
  get document(): DocType {
    this._assertNoIncompleteBootstrapLoad();
    return (
      this._coordinated?.document ?? this._remoteBatch?.base ?? this._document
    );
  }

  /** Generation at which this instance stopped after observing an authenticated competing BeeKEM tree. */
  get competingBeeKEMGeneration(): number | undefined {
    return this._competingBeeKEMGeneration ?? this._beekemForkGuard?.competingGeneration;
  }

  /**
   * Whether this instance was retired and refuses further work: after an
   * oversized edit, a failed change it could not roll back, or a failure that
   * left its authorization state indeterminate. Continue with a fresh
   * instance opened from accepted state, such as the last checkpoint.
   */
  get retired(): boolean {
    return (
      this._oversizedEditClose !== undefined ||
      this._bootstrapLoadApplicationState === 'poisoned'
    );
  }

  private _competingBeeKEMGeneration: number | undefined;
  private readonly _beekemForkGuard?: BeeKEMForkQuarantine;
  private _guardedClose?: Promise<void>;
  private _oversizedEditClose?: Promise<void>;
  // Why a retired instance refuses work, when not for an oversized edit.
  private _retirementReason?: string;

  private readonly _coordinated?: CoordinatedDocument<
    DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey
  >;

  // Document readers ACL.
  private _readers;

  // Document writers ACL.
  private _writers;

  // Cached snapshot of `_writers.users()` for hot-path signature verification.
  // Document-scoped (not per-DAG-node): every signature check needs the current
  // trusted writer set, so a single lazy cache is sufficient. Invalidated by
  // bumping `_writerKeysVersion` whenever `_writers` is mutated via
  // `_mergeWriters` / `_publishPreparedWriterChange`. All ACL mutations must
  // go through those helpers. The version counter is what makes invalidation
  // race-safe: `_getWriterKeys` captures the version before awaiting and only
  // commits the result if the version is still current, so an in-flight fetch
  // that races with an invalidation cannot overwrite the new null state with
  // a stale list (which could otherwise admit signatures from a revoked writer).
  // Typed `ReadonlyArray` so an accidental mutation by an internal caller is
  // a type error rather than a silent cache corruption that would affect
  // later signature verification.
  private _cachedWriterKeys: ReadonlyArray<PublicKey> | null = null;
  private _writerKeysVersion = 0;
  // Counter of in-flight `_writers` mutations. Staged local publications keep
  // it nonzero from before publication through commit and handler delivery;
  // remote merges bracket their synchronous mutation with the same guard.
  // `_getWriterKeys` bypasses the cache throughout either window, so a
  // signature check cannot observe a cached pre-mutation list.
  private _writerMutationsInFlight = 0;
  // A staged writer delta has been prepared and is awaiting its publication
  // commit point. Normal inbound sync is serialized behind this interval by
  // `_mutationQueue`; `_mergeWriters` also rejects any accidental out-of-queue
  // interleaving so a published delta cannot fail its local stale-base commit.
  private _writerPublicationsInFlight = 0;
  // Reader removals use the same publish-before-commit boundary. Supported
  // inbound ACL merges own `_mutationQueue`; reject an accidental direct merge
  // while a detached reader delta is awaiting publication.
  private _readerPublicationsInFlight = 0;
  // Bumped after each reader ACL merge or publication; with the writer
  // version it marks when a load response's authorization went stale.
  private _readerACLVersion = 0;
  private _readerMutationsInFlight = 0;
  // Bumped when the keys a load response distributes change without an ACL
  // change: history visibility, the invitation epoch, or a revocation that
  // rotates the epoch key without removing an ACL row.
  private _loadResponseKeysVersion = 0;
  private _advertisedLoadResponseCache?: AdvertisedLoadResponses;
  // Blocks that produced invitation bootstraps cite without their changes.
  private _invitationBootstrapRetention?: InvitationBootstrapRetention;

  // List of document encryption keys. Lower index numbers mean more recent.
  // Since the document is created from change history, all keys are needed.
  private _keychain;

  // Controls which document-key epochs peers supply during onboarding/load.
  private _historyVisibility: HistoryVisibility = 'current_only';

  // Tracks the epoch at which this node was invited to the document.
  // Used by `since_invited` history visibility (`_keychainChangesForVisibility`)
  // to filter keychain history. Set by `handleBeeKEMWelcomeRequestData` when
  // this node receives a Welcome message from an inviting writer; remains
  // `undefined` for the founding member of a document (who has no
  // invitation epoch).
  private _invitationEpoch: Uint8Array | undefined;

  // Pending BeeKEM Welcomes parked while the recipient is not yet a reader.
  //
  // KNOWN RACE: the inviter publishes
  // the readers-ACL update over pubsub and sends the Welcome over a
  // direct libp2p stream. The Welcome can arrive before the ACL update
  // has been applied on the recipient; without buffering, the
  // `not-in-readers-acl` gate in `evaluateBeeKEMWelcome` would drop the
  // Welcome permanently because `_sendBeeKEMWelcome` is fire-and-forget
  // (no retry / no ack). Buffering closes the race: when a Welcome is
  // dropped solely because the local user is not yet a reader, we park
  // it here keyed by hex(welcomeEpochId), and re-evaluate buffered
  // Welcomes after every readers-ACL `merge` (`_drainPendingWelcomesUnlocked`).
  //
  // Bounding:
  //  - each canonical serialized body may use the 10 MiB shared-protocol
  //    request limit, matching what a sender can emit, and the buffer
  //    retains at most 20 MiB total, so that ceiling cannot be multiplied
  //    by the entry count;
  //  - `PENDING_WELCOMES_MAX_ENTRIES` (16) separately bounds bookkeeping;
  //    only authenticated arrivals may evict authenticated entries;
  //  - `PENDING_WELCOMES_TTL_MS` (5 min): the next drain prunes entries
  //    whose observed age exceeds this limit before copying their bodies.
  //
  // The key is the lower-case hex encoding of `welcomeEpochId` (a
  // `Uint8Array`), chosen so the buffer's identity matches the
  // canonical epoch identifier used elsewhere in the receive path and
  // so duplicate Welcomes (same epoch) coalesce automatically.
  // Cached wire form of `_userPublicKey` for the Welcome recipient fast path.
  private _serializedUserPublicKey: Promise<string> | undefined;

  private _pendingWelcomes = new PendingWelcomeBuffer();

  // Recipient-side ECIES (P-256 ECDH) key pair for opening BeeKEM Welcome
  // sealed payloads. The inviter sends `eciesSealed` -- the keychain delta
  // encrypted to this public key (see `_sendBeeKEMWelcome`); the recipient
  // opens it with the matching private key (see
  // `_evaluateAndApplyBeeKEMWelcome`). When `undefined`, sealed Welcomes
  // addressed to us cannot be opened and are dropped (the recipient needs a
  // fresh Welcome after installing its KEM key pair). The application is
  // responsible for plumbing in a stable KEM key pair via `setKemKeyPair`.
  // An invitation recipient passes its key pair to `acceptInvitation`, which
  // installs it; the founder's pair seeds BeeKEM leaf 0.
  private _kemKeyPair: CryptoKeyPair | undefined;

  // Cached raw SEC1-uncompressed bytes for `_kemKeyPair.publicKey`,
  // populated eagerly inside `setKemKeyPair` so the receive path
  // (`_evaluateAndApplyBeeKEMWelcome`) never has to await an `exportKey`
  // call -- and so a non-exportable public key surfaces as a clear
  // error at installation time rather than as a generic WebCrypto
  // exception inside the Welcome handler.
  private _kemPublicKeyRaw: Uint8Array | undefined;

  /**
   * Install the ECDH (P-256) key pair that seeds the founder's BeeKEM leaf
   * and opens BeeKEM Welcome sealed payloads addressed to this user. The
   * application is responsible for persisting and re-supplying this key pair
   * across sessions. A founder installs it before `createInvitation`; an
   * invitation recipient supplies its pair to `acceptInvitation` instead.
   *
   * Idempotent: calling with the same key pair more than once is
   * fine. Pass `undefined` to clear (subsequent Welcomes will be
   * dropped).
   *
   * Validation: the key pair MUST be an ECDH P-256 pair, and the
   * private key MUST have `'deriveBits'` in its key usages so
   * `eciesOpen` can perform the ECDH step. The public key MUST be
   * raw-exportable (the inviter-side flow ships those bytes as the
   * `welcomeRecipientKemPublicKey` field). Mismatches are rejected
   * here with a descriptive error rather than silently accepted and
   * surfaced as a generic WebCrypto failure later in the Welcome
   * receive path.
   *
   * Async because it eagerly exports the public key to raw bytes via
   * `crypto.subtle.exportKey` and caches them for the receive path.
   */
  public async setKemKeyPair(
    keyPair: CryptoKeyPair | undefined,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    // Snapshot synchronously before queueing. A caller-owned CryptoKeyPair is
    // an ordinary mutable record even though its CryptoKey handles are not.
    const snapshot = keyPair && snapshotKemKeyPair(keyPair);
    return this._runStateMutation(() => this._setKemKeyPairUnlocked(snapshot));
  }

  private async _setKemKeyPairUnlocked(
    keyPair: CryptoKeyPair | undefined,
  ): Promise<void> {
    if (keyPair === undefined) {
      this._kemKeyPair = undefined;
      this._kemPublicKeyRaw = undefined;
      return;
    }

    // Algorithm/curve/usages validation + eager raw-export, kept in
    // a standalone helper so the validation surface can be unit-tested
    // without standing up the full document dependency graph.
    // Throws a clear, install-time error on misconfiguration.
    const rawPublic = await validateAndExportKemKeyPair(keyPair);

    this._kemKeyPair = keyPair;
    // Defensive copy: ensure the cached bytes are isolated from the
    // buffer returned by the helper so callers (and the helper's own
    // internal state) cannot mutate `_kemPublicKeyRaw` after the fact.
    this._kemPublicKeyRaw = new Uint8Array(rawPublic);
  }

  /**
   * Returns the raw SEC1-uncompressed bytes (65 bytes) of the
   * installed ECDH public key, or `undefined` if no key pair has been
   * set via `setKemKeyPair`.
   *
   * The raw bytes are cached on `setKemKeyPair`, so this is a
   * synchronous lookup. A defensive copy of the cached `Uint8Array` is
   * returned so callers cannot accidentally mutate the document's
   * internal state (e.g. `raw[0] = ...`), which would otherwise cause
   * hard-to-debug Welcome drops/mismatches on the receive path.
   */
  public getKemPublicKeyRaw(): Uint8Array | undefined {
    return this._kemPublicKeyRaw && new Uint8Array(this._kemPublicKeyRaw);
  }

  /**
   * Create a signed public offer for an online, distinct-identity join.
   * The offer contains only public metadata and is safe to encode in a URL
   * fragment. The inviter must remain online until the recipient accepts it.
   * The founder can invite again after `removeReader` revokes its only
   * collaborator; each completed `removeReader` invalidates every offer
   * issued before it.
   */
  public async createInvitation(
    options: CreateInvitationOptions,
  ): Promise<InvitationOfferV1> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    this._assertNoIncompleteBootstrapLoad();
    return this.swarm.createInvitationForDocument(this, options);
  }

  /** @internal Validate the deliberately narrow initial membership topology. */
  public async assertCanCreateInitialInvitation(): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    this._assertNoIncompleteBootstrapLoad();
    this._assertInitialInvitationCapacityProfile();
    await this._ensureCurrentUserCanWrite();
    if (!this._createdLocally) {
      throw new Error(
        `Invitation creation for ${this.documentPath} is limited to the ` +
          'founding identity that created or restored the document',
      );
    }
    const [readers, writers] = await Promise.all([
      retryACLConflict(() => this._readers.users()),
      retryACLConflict(() => this._writers.users()),
    ]);
    if (writers.length !== 1) {
      throw new Error(
        `Invitation creation for ${this.documentPath} requires exactly one ` +
          'founder writer before onboarding',
      );
    }
    if (readers.length > 0) {
      throw new Error(
        `Invitation creation for ${this.documentPath} requires an empty ` +
          'reader slot; the initial release supports one active collaborator',
      );
    }
    assertInitialInvitationBeeKEMCapacity(
      this._invitationBeeKEMMemberCount(),
      false,
      this.documentPath,
    );
  }

  /**
   * A founder tree whose every remote leaf has been revoked has no member that
   * depends on it, and each revocation already rotated the document key. The
   * next onboarding replaces it with a fresh founder-plus-one tree.
   */
  private _canReplaceRevokedFounderTree(): boolean {
    return (
      this._createdLocally &&
      this._beekemInitialized &&
      this._beekem !== null &&
      this._beekem.memberCount > 1 &&
      this._beekem.hasOnlyLocalLiveLeaf() &&
      this._readerKemPublicKeys.size === 0 &&
      this._readerLeafIndices.size === 0 &&
      this._beekemWelcomeByLeaf.size === 0
    );
  }

  private _invitationBeeKEMMemberCount(): number | undefined {
    return this._canReplaceRevokedFounderTree() ? 1 : this._beekem?.memberCount;
  }

  /**
   * @internal Number of completed reader revocations. Invitation offers
   * issued before a revocation cannot claim the collaborator slot it frees.
   */
  public get readerRevocationCount(): number {
    return this._readerRevocationCount;
  }

  private _assertInitialInvitationCapacityProfile(): void {
    assertInitialInvitationCapacityProfile({
      crdtProvider: this._crdtProvider,
      aclProvider: this._aclProvider,
      keychainProvider: this._keychainProvider,
      changesSerializer: this._changesSerializer,
      syncMessageSerializer: this._syncMessageSerializer,
      authProvider: this._authProvider,
      privateKey: this._userKey,
      publicKey: this._userPublicKey,
    });
  }

  // BeeKEM ratchet-tree state for cryptographic reader revocation.
  //
  // `removeReader` blanks the removed reader's BeeKEM leaf, re-keys the
  // path, and broadcasts a `PathUpdateV2` over `beekemPathUpdateV2`.
  // Surviving readers feed the update into `processPathUpdate` and
  // re-derive the document encryption key from the fresh root secret
  // (see `derive-doc-key.ts`). The removed reader's leaf is blanked,
  // so they cannot recompute the root secret from the PathUpdate. This
  // is a primitive-level property: PathUpdate delivery is best-effort,
  // BeeKEM state is memory-only, and a surviving reader that misses the
  // update needs a recipient-bound re-invitation or explicit
  // key-recovery flow, which Peerborne does not run automatically.
  //
  // The tree is initialized in one of two ways:
  //
  //  1. **Founder**: the first invitation onboarding, and the first after
  //     every remote leaf has been revoked, prepares a detached tree seeded
  //     at leaf 0 with the local key pair from `setKemKeyPair`, then installs
  //     it at the staged reader-ACL publication boundary.
  //
  //  2. **Joiner**: a peer that receives an `eciesSealed` BeeKEM
  //     Welcome from an inviting writer calls `processWelcome` on a
  //     fresh `BeeKEM` instance, populating their leaf and the path
  //     keys from the inviter's tree state.
  //
  // The PathUpdateV2 receive handler MUST NOT initialize a fresh founder
  // tree on a peer that has not gone through either path: a
  // freshly-initialized tree would produce a different root secret
  // than the writer's, and the epoch-ID mismatch gate would drop the
  // PathUpdateV2 anyway. Surface that as a clean drop-with-warning; recovery
  // requires a valid Welcome or another explicit key-recovery path.
  private _beekem: BeeKEM | null = null;
  // Local membership changes, ACL-bearing remote sync, and invitation
  // bootstrap construction/application share one queue. This keeps the ACL
  // topology, BeeKEM tree, keychain, and signed bootstrap attestation coherent.
  // One FIFO freezes every state writer while an invitation sizes and builds
  // its bootstrap. Internal helpers called from an admitted operation remain
  // unlocked to avoid reentrant waits on the same queue.
  private _mutationQueue = new InvitationMembershipQueue();
  // Frames whose slots wait in `_mutationQueue`, by queue position.
  private _queuedGossipFrames = new Map<
    number,
    QueuedGossipFrame<ChangesType>
  >();
  private _remoteBatch?: RemoteChangeBatch<DocType, ChangesType>;
  // The batch whose frame the sync path applies, also once it has ended.
  private _remoteBatchFrame?: RemoteChangeBatch<DocType, ChangesType>;
  // Remote update notifications held until a batch's document is settled.
  private _deferredRemoteUpdates?: string[][];
  // `true` iff `_beekem` was installed by founder onboarding or a verified
  // `processWelcome`. Distinguishes a legitimate local BeeKEM state
  // from "we have never received a Welcome and we are not the
  // founder", which is the gate `handleBeeKEMPathUpdateRequestData`
  // uses to drop PathUpdates that arrive before bootstrap.
  private _beekemInitialized = false;

  // pubkey (serialized) -> BeeKEM leaf index, populated by `addReader`
  // (writer side) so `removeReader` can look up the leaf to blank.
  // **Fast-path cache only**: `removeReader` falls back to a BeeKEM
  // tree scan (`BeeKEM.findLeafByPublicKey`) on cache miss, so a cache
  // wipe (in-process restart, different replica) does not block
  // revocation as long as the BeeKEM tree itself is initialized and
  // the reader's KEM public key is still known (see
  // `_readerKemPublicKeys`).
  // Joiner-side population requires Welcome plumbing that is out of
  // scope here and tracked alongside the BeeKEM Welcome work.
  private _readerLeafIndices = new Map<string, number>();

  // pubkey (serialized identity) -> raw SEC1-uncompressed P-256 ECDH
  // public key bytes (the reader's KEM public key as passed to
  // `addReader`). Used by `removeReader` as the lookup key when the
  // `_readerLeafIndices` fast-path cache misses: we know the
  // identity but need the KEM key to query the BeeKEM tree via
  // `BeeKEM.findLeafByPublicKey`. Persistence is not implemented, so
  // on restart this map is empty and `removeReader`
  // surfaces the gap with a clear error.
  private _readerKemPublicKeys = new Map<string, Uint8Array>();

  // BeeKEM leaf node index -> the `BeeKEMWelcomeV2` produced when that
  // leaf was first registered via `_prepareBeeKEMReaderRegistration`. Used by
  // `addReader` to re-emit a Welcome when a previous invitation was
  // dropped: re-invoking `addReader(reader, kemPub)` for an existing
  // reader is now a re-send, not a silent no-op.
  //
  // Cleared when the leaf is blanked via `removeReader`, so a
  // recipient that was revoked cannot later re-derive the original
  // Welcome (which would re-deliver the keychain delta at the leaf's
  // original epoch).
  //
  // In-memory only; on writer restart this map is empty and a
  // re-emit attempt will see the cache miss and the no-op early-out
  // in `_prepareBeeKEMReaderRegistration`. Recipients in that state need a new
  // recipient-bound Welcome or another explicit recovery path; a normal load
  // response cannot bootstrap a peer that lacks the current document key.
  private _beekemWelcomeByLeaf = new Map<number, BeeKEMWelcomeV2>();

  private _readerRevocationCount = 0;

  /**
   * Set the history visibility for this document.
   * This filters distributed epoch keys; it does not redact retained CRDT
   * operations or provide a historical-content confidentiality boundary.
   */
  public set historyVisibility(value: HistoryVisibility) {
    this._assertBeeKEMForkSetup();
    this._historyVisibility = value;
    this._loadResponseKeysVersion = (this._loadResponseKeysVersion ?? 0) + 1;
  }

  public get historyVisibility(): HistoryVisibility {
    this._assertBeeKEMForkSetup();
    return this._historyVisibility;
  }

  /**
   * /CORE STATE ==============================================================
   */

  // Last sync message (for populating load requests).
  private _lastSyncMessage?: CRDTSyncMessage<ChangesType>;

  // Insertion-ordered set of known change CIDs, used to skip already-merged
  // changes during sync. `_trimKnownChanges()` keeps it bounded: it keeps the
  // retained tree, snapshot boundary, recent tips, newest 1,024 frontier heads
  // and every CID learned in the current generation, and forgets older CIDs.
  private _hashes = new Set<string>();

  private _actorBindings = new CRDTActorBindings();
  private _localActor?: {
    readonly actor: string;
    readonly registration: CRDTSignedActorRegistration;
  };
  private _localSigner?: Promise<string>;
  private readonly _reservedActors = new Map<
    string,
    CRDTSignedActorRegistration
  >();
  private readonly _changeAuthorKeys = new Map<string, Promise<PublicKey>>();
  private readonly _verifiedRegistrations = new Set<string>();
  private readonly _refusedChanges = new Set<string>();
  // Changes a delivered tree cited without their content whose blocks could
  // not be fetched. They are not held, and a node that references one waits.
  private _missingChanges?: Set<string>;
  // Delivered history of recent tips that the retained tree does not
  // describe, so a tip whose block this replica does not store is
  // cross-linked inline with it. At most one change frame's worth is kept.
  private _tipNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  // Delivered history of document changes waiting for a dependency, so one
  // recorded only once a later message supplies it is still cross-linked
  // inline. At most one change frame's worth is kept, newest first.
  private _waitingNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  // Encrypted frames whose roots are heads here, with their serialized
  // signers, oldest first, for writers that reopen without them.
  private _heldFrames?: Map<
    string,
    { readonly frame: Uint8Array; readonly signer: string }
  >;
  // First-seen actor registrations of each ACL, which derives its actors in
  // its own domain, and the actor this instance writes each ACL under.
  private _aclActorBindings?: Record<HeldACLKind, CRDTActorBindings>;
  private _aclActors?: Map<
    HeldACLKind,
    {
      readonly acl: object;
      readonly actor: string;
      readonly registration: CRDTSignedActorRegistration;
    }
  >;
  // Admission results of ACL changes already verified in this sync, keyed by
  // the delivered change object.
  private _admittedACL?: WeakMap<
    object,
    | { readonly changes: ChangesType; readonly signer: string }
    | { readonly refusal: unknown }
  >;
  private _writerAuthorities?: {
    readonly version: number;
    readonly authorities: Promise<ReadonlySet<string>>;
  };

  // Delivered nodes this replica does not hold yet, oldest first in `order`
  // from `start`: document changes the CRDT keeps while a dependency is
  // missing (with their `changes`), ACL changes the live ACL could not merge
  // (`unmerged`), and nodes that reference such a change in a delivered tree.
  // They stay out of `_hashes`, so checkpoints never claim them and later
  // messages are walked through them. Load completeness checks count them as
  // delivered.
  private _waiting?: {
    readonly entries: Map<
      string,
      {
        readonly kind: CRDTChangeNodeKind;
        readonly changes?: ChangesType;
        readonly unmerged?: true;
      }
    >;
    order: string[];
    start: number;
  };
  // ACL changes delivered before the ACL history they depend on. They wait
  // outside the live ACL, which therefore never depends on missing history,
  // and merge once a later ACL merge supplies that history.
  private _heldACL?: HeldACLChanges<ChangesType>;
  // Held ACL nodes merged and recorded since remote update handlers last ran.
  private _mergedHeldACL?: string[];

  // Fail-closed bootstrap admission state. A bootstrap load can mutate
  // ACL/keychain state before a later CRDT/provider operation throws, without
  // necessarily reaching `_hashes`, `_lastSyncMessage`, or `_latestSnapshot`.
  // `pending` is deliberately durable after any failed application attempt;
  // `complete` is set only after the entire response passes its post-sync
  // checks. `poisoned` is a separate terminal state for failures, such as an
  // opaque ACL commit exception, whose partial effects cannot be ruled out;
  // bootstrap finalization must never clear it. These states prevent a partial
  // ACL mutation from manufacturing authority for a retry or from being
  // consumed by any other public state transition. There is no safe in-place
  // recovery because the pre-failure state is not retained.
  private _bootstrapLoadApplicationState:
    | 'pristine'
    | 'pending'
    | 'complete'
    | 'poisoned' = 'pristine';

  // Monotonic generation for bootstrap state transitions. Response handlers
  // capture this before assembling a payload and require it to remain stable
  // before sending, so a pending -> complete transition cannot masquerade as
  // the same healthy state they admitted against.
  private _bootstrapLoadApplicationRevision = 0;

  // Automatic compaction is unsafe while a bootstrap response is only
  // partially applied. Remember the request and run it during successful
  // bootstrap finalization instead.
  private _bootstrapCompactionDeferred = false;

  // Set of CIDs that have been seen as a `children` key in any sync tree we
  // have processed (locally created or remotely received) -- i.e. every CID
  // some node references as a parent / cross-link target. These are
  // *referenced ancestors*: by definition they are NOT heads of the local
  // DAG, because at least one node points to them as a predecessor.
  //
  // `_currentFrontier()` returns `_hashes \ _referencedAncestors` -- the set
  // of CIDs that no node we've ever seen has referenced. That is the actual
  // "frontier" / "heads" of the merged-changes DAG, which is what the
  // initial-load quorum tip-set advertisement is supposed to attest to.
  //
  // Critically, this set converges across honest peers: two peers with the
  // same logical state but different sync histories (e.g. one loaded from a
  // snapshot, the other has been merging changes since founding) will have
  // *different* `_hashes` cardinality but the same head set, hence the same
  // `_hashes \ _referencedAncestors`. Drawing the quorum probe from
  // `_hashes` alone (the prior buggy implementation) would have made the
  // probe pessimistically diverge on irrelevant sync history.
  //
  // Populated in:
  //   - `_makeChange()`: every newly-attached `changeNode.children` key
  //     is recorded -- the new change references those parents.
  //   - `_syncDocumentChanges()`: every received sync tree is walked once
  //     and its `children` keys are recorded -- the receiver now knows the
  //     same parent relationships the sender did.
  //
  // Snapshot boundaries: when a snapshot is applied, `lastChangeNodeCID` is
  // added to `_hashes` as a sentinel for dedup, but its ancestor chain is
  // pruned -- those ancestors are not added to `_referencedAncestors`,
  // which is correct: the snapshot boundary IS the local "oldest" head
  // from the loader's view of the DAG.
  //
  // Trimmed with `_hashes`: an older entry stays while it names a retained
  // CID or a still-known hash, so trimming leaves the frontier unchanged
  // while it has at most 1,024 heads.
  private _referencedAncestors = new Set<string>();

  // Bounded list of recently-known change CIDs paired with their node kind.
  // Used by `_makeChange()` to attach Merkle-CRDT cross-links (paper §VI.B.e)
  // in addition to the primary parent link. Cross-links improve consistency
  // and availability when peers have partial views of the DAG: a peer that
  // missed an earlier message can still discover and fetch the corresponding
  // block via a later change that references it.
  //
  // Populated by both local changes (in `_makeChange`) and remote-applied
  // changes (in `_syncDocumentChanges`), since cross-linking to a freshly-
  // received remote tip helps third peers that haven't yet received it.
  //
  // Kept small (`MAX_RECENT_TIPS`) to bound per-message overhead. Insertion-
  // ordered so the oldest entry is at index 0 and the newest at the end;
  // eviction uses `Array.prototype.shift()` (O(n) on n=`MAX_RECENT_TIPS`,
  // which is a small constant -- effectively O(1) in practice).
  private _recentTips: RecentTip[] = [];

  // Compaction state.
  private _compactionConfig: CompactionConfig;
  private _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  // The last message snapshot whose state this replica holds.
  private _appliedSnapshotSource?: object;
  // Identities of other snapshots whose state this replica holds, newest
  // first, which its next snapshot lists as included.
  private _includedSnapshots?: string[];
  // A snapshot was applied that the latest one does not include, so a writer
  // snapshots the merged state.
  private _snapshotMergePending = false;
  // Changes the latest snapshot is known to cover: every held change when this
  // replica took it, or the delivered history beneath an adopted one.
  private _snapshotCovered?: Set<string>;
  // Whether the current writers verify the latest snapshot, for the writer
  // list it was checked against.
  private _snapshotServable?: {
    snapshot: object;
    writers: ReadonlyArray<PublicKey>;
    verifies: boolean;
  };
  private _changesSinceSnapshot = 0;
  private _compactionInProgress = false;
  private _gcLifecycle: object = {};
  private _gcClosed = false;
  private _gcInProgress?: Promise<void>;
  private _gcCandidates = new Set<string>();
  private _ownBlocks = new Set<string>();
  private _gcRequested = false;
  private _snapshotUnsupported = false;
  private _lastSnapshotMs?: number;
  // The snapshot that covers what load responses served without: asked for,
  // waiting to start, or queued or running; and when the next may start.
  private _loadCoverageRequestedAt?: number;
  private _loadCoverage?: Promise<void>;
  private _loadCoverageTimer?: ReturnType<typeof setTimeout>;
  private _loadCoverageNotBefore = -Infinity;
  private _loadResponsesInFlight = 0;
  // Counts only document-kind changes (excludes ACL reader/writer changes).
  // Used by _maybeCompact() for the minChangesBeforeSnapshot threshold.
  // Incremented for both local changes (in _makeChange) and remote changes
  // (in _syncDocumentChanges). Compaction triggers from both paths, so relay-only
  // nodes that never make local changes will still compact via remote change processing.
  private _documentChangeCount = 0;

  // Handler for listening for sync messages on the document topic. Is `undefined` until
  // the document is `.open()`-ed.
  private _pubsubHandler: EventHandler<CustomEvent<Message>> | undefined;
  private _securitySubscriptionHandler:
    | EventHandler<CustomEvent<SubscriptionChangeData>>
    | undefined;
  private _redeliveryTimer?: ReturnType<typeof setTimeout>;
  private _redeliveryDue = 0;
  private _redeliverySentAt = -Infinity;
  private _redeliveryBackoff = REDELIVERY_MIN_SPACING_MS;
  private _redeliveryHeldSeen = 0;
  private _redeliveryDeferredUntil?: number;
  private readonly _redeliveryPeers = new Map<string, number>();
  private _securityDisconnectHandler?: EventHandler<CustomEvent<unknown>>;
  private _redeliveryProgressTimer?: ReturnType<typeof setTimeout>;
  private _redeliveryProgressMark = 0;
  private _catchUpTimer?: ReturnType<typeof setTimeout>;
  private _catchUpDue = 0;
  private _catchUpSentAt = -Infinity;
  private _catchUpRetryAt = -Infinity;
  private _catchUpBackoff = CATCH_UP_MIN_RETRY_MS;
  private _catchUpPulledAt = -Infinity;
  // Frames stayed held after a redelivery request made no progress.
  private _catchUpForHeld = false;
  private _gossipReceiveAdmission?: GossipReceiveAdmission;
  private _remoteBlockFetches?: RemoteBlockFetches;

  // Whether this instance has successfully subscribed to the pubsub topic.
  // Used in close() to avoid unsubscribing when open() failed before subscribing,
  // which would break other instances listening on the same topic.
  private _subscribed = false;

  // Exact validator installed by this instance. Cleanup compares by identity
  // so a stale/failed document cannot delete another instance's validator.
  private _topicValidator: TopicValidatorFn | undefined;

  // Set only after a signed invitation bootstrap has been fully verified and
  // applied. The following open() activates handlers without falling through
  // the ambiguous network-load/new-document branch.
  private _invitationBootstrapReady = false;

  // Per-acceptance capability for the only internal path allowed to continue
  // while bootstrap state is pending. Exact identity and prompt clearing keep
  // it from becoming a reusable bypass of the public fail-closed boundary.
  private _activeInvitationBootstrapContinuation:
    | InvitationBootstrapContinuation
    | undefined;

  // Explicit creation provenance for BeeKEM founder initialization. Change
  // count is not a valid proxy because open() replicates the founder-writer
  // ACL before the first invitation is created.
  private _createdLocally = false;

  // Cached pubsub topic string. Initialized in constructor via _computeTopic()
  // so that callers that invoke _makeChange() before open() (e.g. via load())
  // publish to a valid topic. open() recomputes this with the configured prefix.
  private _topic: string;

  // Transaction state for batching multiple changes atomically.
  private _pendingChangeFns: ChangeFnType[] = [];
  private _inTransaction = false;
  private _committing = false;

  private _deliveryFailureHandlers: {
    [id: string]: PeerborneDocumentDeliveryFailureHandler;
  } = {};
  private _deliveryFailure?: ChangeDeliveryFailure;
  private _deliveryStateHandlers: {
    [id: string]: PeerborneDocumentDeliveryStateHandler;
  } = {};
  private _memberPeerLog?: MemberPeers;
  private get _memberPeers(): MemberPeers {
    return (this._memberPeerLog ??= new MemberPeers());
  }

  // Handlers registered by users of `PeerborneDocument` that fire on remote changes.
  private _remoteHandlers: {
    [id: string]: PeerborneDocumentChangeHandler<DocType, PublicKey>;
  } = {};

  // Remote state is committed before its observer audience is resolved. Keep
  // conflicted notifications on a separate FIFO so waiting for an ACL
  // operation never retains the document mutation queue or prevents frontier
  // refresh. Later notifications join the same FIFO to preserve event order.
  private _remoteUpdateNotificationTail?: Promise<void>;

  // A bootstrap response can apply several remote changes before its
  // completeness checks finish. Keep those notifications private until the
  // response is known to be complete so application callbacks can never
  // observe partially-applied bootstrap state.
  private _pendingBootstrapRemoteUpdateHashes = new Set<string>();

  // Handlers registered by users of `PeerborneDocument` that fire on local changes.
  private _localHandlers: {
    [id: string]: PeerborneDocumentChangeHandler<DocType, PublicKey>;
  } = {};

  public get libp2p(): Libp2p {
    return this.swarm.heliaNode.libp2p;
  }

  private heliaFs: UnixFS;

  constructor(
    /**
     * Peerborne swarm that this document belongs to.
     */
    public readonly swarm: Peerborne<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >,

    /**
     * Path of the document.
     */
    public readonly documentPath: string,

    /**
     * Private key identifying the current user.
     */
    private readonly _userKey: PrivateKey,

    /**
     * Private key identifying the current user.
     */
    private readonly _userPublicKey: PublicKey,

    /**
     * CRDTProvider handles reading/writing CRDT document data and metadata.
     */
    private readonly _crdtProvider: CRDTProvider<
      DocType,
      ChangesType,
      ChangeFnType
    >,

    /**
     * AuthProvider handles signing/verification and encryption/decryption.
     */
    private readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >,

    /**
     * ACLProvider handles read/write ACL operations.
     */
    private readonly _aclProvider: ACLProvider<ChangesType, PublicKey>,

    /**
     * KeychainProvider handles read/write ACL operations.
     */
    private readonly _keychainProvider: KeychainProvider<
      ChangesType,
      DocumentKey
    >,

    /**
     * ChangesSerializer is responsible for serializing/deserializing CRDT changes.
     */
    private readonly _changesSerializer: ChangesSerializer<ChangesType>,

    /**
     * SyncMessageSerializer is responsible for serializing/deserializing CRDTSyncMessages.
     */
    private readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>,

    /**
     * LoadMessageSerializer is responsible for serializing/deserializing CRDTLoadMessages.
     */
    private readonly _loadMessageSerializer: LoadMessageSerializer,
    options?: { readonly security: CoordinatedDocumentOptions },
  ) {
    this.heliaFs = unixfs(this.swarm.heliaNode);

    this._document = this._crdtProvider.newDocument();
    this._readers = this._aclProvider.initialize();
    this._writers = this._aclProvider.initialize();
    this._keychain = this._keychainProvider.initialize();
    this._compactionConfig = mergeCompactionConfig(
      this.swarm.config?.compaction,
    );

    // Provide a valid default topic so that _makeChange() works even before
    // open() is called (e.g. when load() triggers a change). open() will
    // recompute this with the configured prefix.
    this._topic = this._computeTopic();
    if (options) {
      this._coordinated = new CoordinatedDocument(
        documentPath, this._document, _crdtProvider, _changesSerializer,
        _authProvider, _userKey, _userPublicKey,
        {
          ...options.security,
          persistPublications: true,
          joinPublications: true,
        },
      );
      this._topic = `${DEFAULT_COORDINATED_TOPIC_PREFIX}${this._coordinated.routingId}`;
    } else if (this.swarm.beekemForkStore) {
      this._beekemForkGuard = new BeeKEMForkQuarantine(
        this.swarm.beekemForkStore,
        documentPath,
        () => requireSerializePublicKey(this._authProvider, 'Durable BeeKEM fork guard')(
          this._userPublicKey,
        ),
      );
    }
  }

  // Helpers ------------------------------------------------------------------

  /**
   * Computes the pubsub topic for this document by applying the configured
   * prefix to the document path. Called once in open() to populate the
   * cached _topic field.
   */
  private _computeTopic(): string {
    const prefix = this.swarm.config?.pubsubDocumentPrefix;
    return prefix !== undefined
      ? documentTopic(this.documentPath, prefix)
      : documentTopic(this.documentPath);
  }

  private async _shuffledPeers(onlyPeer?: string) {
    const openConnections = this.swarm.heliaNode.libp2p.getConnections() ?? [];
    const connections =
      onlyPeer === undefined
        ? openConnections
        : openConnections.filter(
            (connection) =>
              connection.status === 'open' &&
              connection.remotePeer.toString() === onlyPeer,
          );
    const loadable = await Promise.all(
      connections.map((connection) => this._mayServeDocumentLoad(connection)),
    );
    const peers = connections
      .filter((_connection, index) => loadable[index])
      .map((connection) => {
        const responder = connection.remotePeer?.toString();
        if (typeof responder === 'string') {
          loadCandidateResponders.set(connection.remoteAddr, responder);
        }
        return connection.remoteAddr;
      });
    if (peers.length === 0) {
      return peers;
    }

    // Shuffle peer array.
    const shuffledPeers = [...peers];
    shuffleArray(shuffledPeers);
    return shuffledPeers;
  }

  /**
   * Exclude only peers whose completed identify record omits document
   * loading, such as relays. libp2p also records individually negotiated
   * stream protocols, so only identify's version metadata, written after its
   * protocol list, shows that the list is complete. A holder can be identified
   * before it registers its handlers, and identify-push is not configured, so
   * such a peer is identified again before it is excluded.
   */
  private async _mayServeDocumentLoad(
    connection: Pick<Connection, 'remotePeer'>,
  ): Promise<boolean> {
    const libp2p = this.swarm.heliaNode.libp2p;
    const peerStore = libp2p.peerStore;
    const remotePeer = connection.remotePeer as PeerId | undefined;
    if (peerStore === undefined || remotePeer === undefined) return true;
    let peer: Awaited<ReturnType<typeof peerStore.get>>;
    try {
      peer = await peerStore.get(remotePeer);
    } catch {
      return true;
    }
    const identified =
      peer.metadata.has('AgentVersion') || peer.metadata.has('ProtocolVersion');
    if (!identified || peer.protocols.includes(documentLoadV4)) return true;
    const identify = libp2p.services?.identify as
      Pick<Identify, 'identify'> | undefined;
    if (typeof identify?.identify !== 'function') return false;
    try {
      const refreshed = await identify.identify(connection as Connection, {
        signal: AbortSignal.timeout(LOAD_PROTOCOL_REFRESH_TIMEOUT_MS),
        runOnLimitedConnection: true,
      });
      return refreshed.protocols.includes(documentLoadV4);
    } catch {
      return false;
    }
  }

  private _assertDocumentStateNotPoisoned(): void {
    if (this._oversizedEditClose) {
      throw new Error(
        this._retirementReason ??
          `Document ${this.documentPath} was retired after an oversized edit; ` +
            'open a fresh instance from accepted state before continuing',
      );
    }
    if (this._bootstrapLoadApplicationState === 'poisoned') {
      throw new Error(
        `Document ${this.documentPath} has indeterminate authorization state; ` +
          `discard this document instance before continuing`,
      );
    }
  }

  private _assertNoIncompleteBootstrapLoad(allowSetup = false): void {
    if (allowSetup) this._assertBeeKEMForkSetup();
    else this._beekemForkGuard?.assertAcceptsWork();
    this._assertDocumentStateNotPoisoned();
    if (this._activeInvitationBootstrapContinuation !== undefined) {
      throw new Error(
        `Invitation bootstrap validation for ${this.documentPath} is in progress`,
      );
    }
    if (this._bootstrapLoadApplicationState === 'pending') {
      throw new Error(
        `Document load for ${this.documentPath} failed after state application began; ` +
          `discard this document instance before continuing`,
      );
    }
  }

  private _assertBeeKEMForkSetup(): void {
    const guard = this._beekemForkGuard;
    if (guard && !guard.acceptsSetup) guard.assertAcceptsWork();
  }

  /** Explicitly enroll a new local BeeKEM scope before any use of this path. */
  public async provisionBeeKEMForkStore(): Promise<boolean> {
    if (!this._beekemForkGuard) throw new Error('Durable BeeKEM fork store is unavailable');
    return this._beekemForkGuard.provision();
  }

  /** @internal Recheck an invitation response at its dispatch boundary. */
  public assertBeeKEMForkAdmission(): void {
    this._assertDocumentStateNotPoisoned();
    this._beekemForkGuard?.assertAcceptsWork();
  }

  private _markBootstrapStateApplicationPending(): void {
    if (this._bootstrapLoadApplicationState === 'poisoned') return;
    this._bootstrapLoadApplicationState = 'pending';
    this._bootstrapLoadApplicationRevision++;
  }

  private _markDocumentStatePoisoned(): void {
    if (this._bootstrapLoadApplicationState === 'poisoned') return;
    this._bootstrapLoadApplicationState = 'poisoned';
    this._bootstrapLoadApplicationRevision++;
  }

  private _isStateApplicationBlocked(): boolean {
    return (
      this._oversizedEditClose !== undefined ||
      this._bootstrapLoadApplicationState === 'pending' ||
      this._bootstrapLoadApplicationState === 'poisoned' ||
      (this._beekemForkGuard !== undefined && !this._beekemForkGuard.acceptsWork)
    );
  }

  private _markBootstrapStateApplicationComplete(): void {
    if (this._bootstrapLoadApplicationState !== 'pending') {
      throw new Error(
        `Bootstrap completion for ${this.documentPath} requires pending state`,
      );
    }
    this._bootstrapLoadApplicationState = 'complete';
    this._bootstrapLoadApplicationRevision++;
  }

  private _captureBootstrapResponseRevision(): number {
    this._assertNoIncompleteBootstrapLoad();
    return this._bootstrapLoadApplicationRevision;
  }

  private _assertBootstrapResponseRevision(revision: number): void {
    this._assertNoIncompleteBootstrapLoad();
    if (revision !== this._bootstrapLoadApplicationRevision) {
      throw new Error(
        `Document state changed while constructing a response for ${this.documentPath}`,
      );
    }
  }

  private _isActiveInvitationBootstrapContinuation(
    continuation?: InvitationBootstrapContinuation,
  ): boolean {
    return (
      continuation !== undefined &&
      continuation === this._activeInvitationBootstrapContinuation
    );
  }

  /**
   * Serialize a public state transition and recheck bootstrap integrity.
   * With `next`, it runs as soon as the running transition finishes, ahead
   * of those still waiting.
   */
  private _runStateMutation<T>(
    operation: () => Promise<T>,
    next = false,
  ): Promise<T> {
    if (this._coordinated) return Promise.reject(new Error('Legacy document operations are unavailable in coordinated mode'));
    const guarded = () => {
      const guard = this._beekemForkGuard;
      if (guard && !guard.acceptsWork) {
        return guard.acquire().then(() => {
          this._assertNoIncompleteBootstrapLoad();
          return operation();
        });
      }
      this._assertNoIncompleteBootstrapLoad();
      return operation();
    };
    return next
      ? this._mutationQueue.runNext(guarded)
      : this._mutationQueue.run(guarded);
  }

  private _runInvitationBootstrapStateApplication(
    apply: (
      beginStateApplication: () => void,
      signal: AbortSignal,
    ) => Promise<void>,
    assertCanApply?: () => void,
    activate?: (continuation: InvitationBootstrapContinuation) => Promise<void>,
  ): Promise<void> {
    return this._mutationQueue.run(async () => {
      this._beekemForkGuard?.assertAcceptsWork();
      if (
        this._bootstrapLoadApplicationState !== 'pristine' ||
        this._hashes.size > 0 ||
        this._lastSyncMessage !== undefined ||
        this._latestSnapshot !== undefined ||
        this._subscribed ||
        this._createdLocally
      ) {
        throw new Error(
          `Invitation bootstrap for ${this.documentPath} requires a pristine document instance`,
        );
      }
      // This queue slot blocks every public mutation. Bound the provider
      // awaits that validate and apply the initial bootstrap so one that never
      // settles releases the slot, leaving the instance pristine before its
      // first live write and pending afterwards. Activation bounds its
      // catch-up stream and finalization with deadlines of its own.
      const initialDeadline = new AbortController();
      const initialDeadlineTimer = setTimeout(
        () =>
          initialDeadline.abort(
            new Error('Invitation bootstrap deadline exceeded'),
          ),
        INVITATION_STREAM_TIMEOUT_MS,
      );
      let continuation: InvitationBootstrapContinuation | undefined;
      try {
        assertCanApply?.();
        const invitationKeychain = this._keychain;
        const existingKeys = await awaitLoadWork(
          invitationKeychain.keys(),
          initialDeadline.signal,
        );
        assertCanApply?.();
        if (
          this._keychain !== invitationKeychain ||
          !Array.isArray(existingKeys) ||
          existingKeys.length !== 0
        ) {
          throw new Error(
            'Invitation bootstrap requires a pristine, empty keychain',
          );
        }
        let stateApplicationStarted = false;
        const beginStateApplication = (): void => {
          throwIfLoadAborted(initialDeadline.signal);
          if (stateApplicationStarted) return;
          stateApplicationStarted = true;
          // Reserve the instance immediately before the first live write. Any
          // later failure may have partially changed state and therefore
          // remains fail-closed, while purely detached validation can reject
          // a malformed invitation without poisoning this fresh instance.
          this._markBootstrapStateApplicationPending();
        };
        continuation = createInvitationBootstrapContinuation();
        this._activeInvitationBootstrapContinuation = continuation;
        await awaitLoadWork(
          apply(beginStateApplication, initialDeadline.signal),
          initialDeadline.signal,
        );
        clearTimeout(initialDeadlineTimer);
        await activate?.(continuation);
      } finally {
        clearTimeout(initialDeadlineTimer);
        if (
          continuation !== undefined &&
          this._activeInvitationBootstrapContinuation === continuation
        ) {
          this._activeInvitationBootstrapContinuation = undefined;
        }
      }
    });
  }

  /** Finalize a verified bootstrap while holding `_mutationQueue`. */
  private async _completeBootstrapStateApplicationUnlocked(
    beforeComplete?: () => Promise<void>,
    signal?: AbortSignal,
  ): Promise<void> {
    if (this._bootstrapLoadApplicationState !== 'pending') {
      throw new Error(
        `Bootstrap finalization for ${this.documentPath} requires pending state`,
      );
    }
    // Welcome drain, compaction, and notification preparation can await
    // providers that never settle. Racing each against the caller's signal
    // releases `_mutationQueue` on timeout while the instance stays pending;
    // the drain and compaction also recheck it before mutating state, so a
    // provider that settles after the deadline cannot apply late work.
    throwIfLoadAborted(signal);
    if (this._pendingWelcomes.size > 0) {
      await awaitLoadWork(
        this._drainPendingWelcomesUnlocked(true, signal),
        signal,
      );
    }
    if (this._bootstrapCompactionDeferred) {
      this._bootstrapCompactionDeferred = false;
      await awaitLoadWork(this._maybeCompact(signal), signal);
    }
    await awaitLoadWork(beforeComplete?.(), signal);
    const deferredNotification = await awaitLoadWork(
      this._prepareDeferredBootstrapRemoteUpdateNotification(),
      signal,
    );
    // Recheck the deadline immediately before publishing completion; after
    // this point the notification dispatch is deliberately synchronous and
    // cannot escape as late background work after a timed-out load rejected.
    throwIfLoadAborted(signal);
    this._beekemForkGuard?.assertAcceptsWork();
    this._markBootstrapStateApplicationComplete();
    if (deferredNotification) {
      this._pendingBootstrapRemoteUpdateHashes.clear();
      this._dispatchUpdateHandlers(deferredNotification);
    }
  }

  private _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind) {
    return documentPayloadAAD(this.documentPath, keyID, kind);
  }

  private async _decryptBlock(
    blockKeyID: Uint8Array,
    nonce: Uint8Array,
    data: Uint8Array,
    kind: DocumentPayloadKind,
    getKey: (keyID: Uint8Array) => DocumentKey | undefined = (keyID) =>
      this._keychain.getKey(keyID),
  ) {
    // Inbound ciphertext is untrusted, so key misses and authentication
    // failures stay silent here; callers decide whether a failure is reportable.
    try {
      const key = getKey(blockKeyID);
      if (key) {
        return await this._authProvider.decrypt(
          data,
          key,
          nonce,
          this._payloadAAD(blockKeyID, kind),
        );
      }
    } catch {
      return undefined;
    }
    return undefined;
  }

  private async _readBlock(
    hash: CID,
    options?: DocumentBlockReadOptions,
  ): Promise<Uint8Array> {
    throwIfLoadAborted(options?.signal);
    const block = await awaitLoadWork(
      readDocumentBlock(this.swarm.heliaNode.blockstore, hash, options),
      options?.signal,
    );
    throwIfLoadAborted(options?.signal);
    return block;
  }

  private async _decodeBlock(
    hash: CID,
    block: Uint8Array,
    signal?: AbortSignal,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ): Promise<ChangesType> {
    const blockKeyID = block.slice(0, this._keychainProvider.keyIDLength);
    const blockNonce = block.slice(
      this._keychainProvider.keyIDLength,
      this._keychainProvider.keyIDLength + this._authProvider.nonceBytes,
    );
    const blockData = block.slice(
      this._keychainProvider.keyIDLength + this._authProvider.nonceBytes,
    );
    const content = await awaitLoadWork(
      this._decryptBlock(blockKeyID, blockNonce, blockData, 'block', getKey),
      signal,
    );
    throwIfLoadAborted(signal);
    if (!content) {
      throw new Error(`Failed to decrypt block (CID: ${hash})`);
    }
    const changes = this._changesSerializer.deserializeChanges(content);
    throwIfLoadAborted(signal);
    return changes;
  }

  private async _getBlock(
    hash: CID,
    options?: DocumentBlockReadOptions,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ): Promise<ChangesType> {
    return this._decodeBlock(
      hash,
      await this._readBlock(hash, options),
      options?.signal,
      getKey,
    );
  }

  private _blockFetches(): RemoteBlockFetches {
    return (this._remoteBlockFetches ??= new RemoteBlockFetches());
  }

  private async _putBlock(
    block: ChangesType,
    kind?: CRDTChangeNodeKind,
  ): Promise<string> {
    const [documentKeyID, documentKey] = await this._keychain.current();
    if (!documentKey) {
      throw new Error(`Document ${this.documentPath} has an empty keychain!`);
    }
    const content = this._changesSerializer.serializeChanges(block);
    const { nonce, data } = await this._authProvider.encrypt(
      content,
      documentKey,
      this._payloadAAD(documentKeyID, 'block'),
    );
    if (!nonce) {
      throw new Error(`Failed to encrypt change block! Nonce cannot be empty`);
    }
    const encryptedBytes =
      documentKeyID.byteLength + nonce.byteLength + data.byteLength;
    if (encryptedBytes > MAX_DOCUMENT_BLOCK_BYTES) {
      if (kind === crdtDocumentChangeNode) {
        // Legacy providers may already have advanced their live causal state.
        // Fence it before any further edit or checkpoint can retain that gap.
        this._bootstrapLoadApplicationRevision++;
        this._oversizedEditClose = Promise.resolve().then(() =>
          this._closeDocument(),
        );
        void this._oversizedEditClose.catch(() => {});
      }
      throw new DocumentBlockReadLimitError(
        'Encrypted document block exceeds the byte limit',
      );
    }
    const blockData = concatBytes([documentKeyID, nonce, data]);
    const cid = (await this.heliaFs.addBytes(blockData)).toString();
    if (
      kind === crdtDocumentChangeNode &&
      this._compactionConfig.gcAfterPrune &&
      this._compactionConfig.pruneAfterSnapshot
    )
      rememberOwnBlock(this._ownBlocks, this._gcCandidates, cid);
    return cid;
  }

  /**
   * Walk the remote sync tree and return entries that are new relative to
   * `localHashes` / `localRootId`. Delegates to the pure `mergeRemoteSyncTree`
   * helper, which also performs per-message dedup so a cross-link CID that
   * coincides with an inline ancestor in the same sync tree is not applied
   * (or fetched + applied) twice -- see paper §VI.B.e.
   */
  private async _mergeSyncTree(
    remoteRootId: string | undefined,
    remoteRoot: CRDTChangeNode<ChangesType>,

    localRootId: string | undefined,
    localHashes: Set<string>,
  ): Promise<[string, CRDTChangeNodeKind, ChangesType | undefined][]> {
    return mergeRemoteSyncTree<ChangesType>(
      remoteRootId,
      remoteRoot,
      localRootId,
      localHashes,
    );
  }

  private _dispatchUpdateHandlers(
    notification: DocumentUpdateNotification<DocType, PublicKey>,
    onFailure = () =>
      console.error(`Remote update handler failed for ${this.documentPath}`),
  ): void {
    for (const handler of notification.handlers) {
      if (
        this._oversizedEditClose ||
        (this._beekemForkGuard && !this._beekemForkGuard.acceptsWork) ||
        notification.canDispatch?.() === false
      ) {
        return;
      }
      try {
        void Promise.resolve(
          handler(
            notification.document,
            [...notification.readers],
            [...notification.writers],
            [...notification.hashes],
          ) as void | Promise<void>,
        ).catch(onFailure);
      } catch {
        onFailure();
      }
    }
  }

  private async _prepareRemoteUpdateNotification(
    hashes: string[],
    handlers = Object.values(this._remoteHandlers),
  ): Promise<DocumentUpdateNotification<DocType, PublicKey>> {
    if (handlers.length === 0) {
      return {
        handlers,
        document: this._document,
        readers: [],
        writers: [],
        hashes,
      };
    }
    const [readers, writers] = await Promise.all([
      this._readers.users(),
      this._writers.users(),
    ]);
    // ACL implementations may reject overlapping operations, so keep at most
    // one read against the reader ACL in flight.
    const filteredWriters: PublicKey[] = [];
    for (const writer of writers) {
      if ((await this._readers.check(writer)) !== true) {
        filteredWriters.push(writer);
      }
    }
    return {
      handlers,
      document: this._document,
      readers: [...readers, ...filteredWriters],
      writers: [...writers],
      hashes: [...hashes],
    };
  }

  private _appendRemoteUpdateNotificationTask(
    task: () => void | Promise<void>,
  ): void {
    const previous = this._remoteUpdateNotificationTail ?? Promise.resolve();
    let queued!: Promise<void>;
    queued = previous
      .then(task)
      .catch(() => {
        console.error(
          `Failed to prepare remote update notification for ${this.documentPath}`,
        );
      })
      .finally(() => {
        if (this._remoteUpdateNotificationTail === queued) {
          this._remoteUpdateNotificationTail = undefined;
        }
      });
    this._remoteUpdateNotificationTail = queued;
  }

  private _enqueueRemoteUpdateNotification(
    hashes: string[],
    handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[],
    initialConflict?: ACLOperationInProgressError,
  ): void {
    const capturedHashes = [...hashes];
    const capturedHandlers = [...handlers];
    this._appendRemoteUpdateNotificationTask(async () => {
      let conflict = initialConflict;
      for (;;) {
        if (conflict) {
          await conflict.waitForSettlement();
          conflict = undefined;
        }
        try {
          await this._mutationQueue.run(async () => {
            this._assertNoIncompleteBootstrapLoad();
            const notification = await this._prepareRemoteUpdateNotification(
              capturedHashes,
              capturedHandlers,
            );
            this._dispatchUpdateHandlers(notification);
          });
          return;
        } catch (error) {
          if (!(error instanceof ACLOperationInProgressError)) throw error;
          conflict = error;
        }
      }
    });
  }

  private async _fireRemoteUpdateHandlers(hashes: string[]): Promise<void> {
    const handlers = Object.values(this._remoteHandlers);
    if (handlers.length === 0) return;
    if (this._remoteUpdateNotificationTail) {
      this._enqueueRemoteUpdateNotification(hashes, handlers);
      return;
    }
    try {
      const notification = await this._prepareRemoteUpdateNotification(
        hashes,
        handlers,
      );
      this._dispatchUpdateHandlers(notification);
    } catch (error) {
      if (error instanceof ACLOperationInProgressError) {
        this._enqueueRemoteUpdateNotification(hashes, handlers, error);
        return;
      }
      console.error(
        `Failed to prepare remote update notification for ${this.documentPath}`,
      );
    }
  }

  private async _fireOrDeferRemoteUpdateHandlers(hashes: string[]) {
    if (this._bootstrapLoadApplicationState === 'poisoned') {
      this._pendingBootstrapRemoteUpdateHashes.clear();
      return;
    }
    if (this._bootstrapLoadApplicationState === 'pending') {
      for (const hash of hashes) {
        this._pendingBootstrapRemoteUpdateHashes.add(hash);
      }
      return;
    }
    if (this._deferredRemoteUpdates !== undefined) {
      this._deferredRemoteUpdates.push([...hashes]);
      return;
    }
    await this._fireRemoteUpdateHandlers(hashes);
  }

  private async _prepareDeferredBootstrapRemoteUpdateNotification(): Promise<
    DocumentUpdateNotification<DocType, PublicKey> | undefined
  > {
    if (this._pendingBootstrapRemoteUpdateHashes.size === 0) return undefined;
    return this._prepareRemoteUpdateNotification([
      ...this._pendingBootstrapRemoteUpdateHashes,
    ]);
  }

  /** Run every local handler, then throw the first failure or all of them. */
  private async _fireLocalUpdateHandlers(
    hashes: string[],
    postPublishOperation?: string,
  ) {
    const errors: unknown[] = [];
    for (const handler of Object.values(this._localHandlers)) {
      try {
        const result = (handler as (
          current: DocType,
          readers: PublicKey[],
          writers: PublicKey[],
          hashes: string[],
        ) => unknown)(
          this._document,
          await this.getReaders(),
          await this.getWriters(),
          hashes,
        );
        if (result !== undefined) {
          void Promise.resolve(result).catch(() => {
            this._reportLocalUpdateHandlerFailure(
              postPublishOperation,
              true,
            );
          });
        }
      } catch (error) {
        errors.push(error);
      }
    }
    if (errors.length === 1) throw errors[0];
    if (errors.length > 1)
      throw new AggregateError(errors, 'Local update handlers failed');
  }

  private _reportLocalUpdateHandlerFailure(
    postPublishOperation?: string,
    asynchronous = false,
  ): void {
    if (postPublishOperation) {
      console.error(
        `[${this.documentPath}] ${postPublishOperation}: a local update ` +
          `handler failed after the ACL change was published and committed. ` +
          `The handler failure is not a retryable ACL publication failure.`,
      );
      return;
    }
    if (asynchronous) {
      console.error(
        `[${this.documentPath}] an asynchronous local update handler failed ` +
          'after the change was published.',
      );
    }
  }

  private _createSyncMessage(context: SyncMessageContext): CRDTSyncMessage<ChangesType> {
    return this._syncMessageFrom(context, this._lastSyncMessage);
  }

  private _syncMessageFrom(
    context: SyncMessageContext,
    lastSyncMessage: CRDTSyncMessage<ChangesType> | undefined,
  ): CRDTSyncMessage<ChangesType> {
    const {
      snapshot: _snapshot,
      tips: _tips,
      tipsHash: _tipsHash,
      ...retained
    } = lastSyncMessage || { documentId: this.documentPath };
    return { ...retained, signatureContext: context };
  }

  /**
   * Returns this peer's structural local-DAG frontier as a plain
   * string[] of CIDs -- the heads of EVERYTHING this peer has seen.
   *
   * NOTE: this is NOT the value advertised in a `securityAdvertiseV1` probe
   * and NOT the value the responder commits to on a current load response.
   * Both of those use `_servedFrontier()` instead -- the heads of the
   * change tree this peer can actually ship in a single load round.
   * See `_servedFrontier()`'s docstring for why the two differ (short
   * version: a load response only carries the tree rooted at
   * `_lastSyncMessage.changeId`, so concurrent local heads that aren't
   * cross-linked into that tree don't appear in what's served).
   *
   * `_currentFrontier()` is retained for callers that need the
   * structural truth of "what heads do I have locally?" rather than
   * "what would I advertise / serve?":
   *
   *   - `_makeChange()` cross-link selection (so a new local change
   *     can reference concurrent remote heads that landed since the
   *     last cached sync message).
   *   - Diagnostics / introspection paths.
   *
   * The frontier is the set of heads of the local merged-changes DAG:
   * CIDs that this peer has seen but that no other change references
   * as a parent or cross-link target. Computed as `_hashes \
   * _referencedAncestors`. See the `_referencedAncestors` field
   * docstring for why this matters: it is the part of the local DAG
   * that converges across honest peers regardless of differing sync
   * histories or pruning levels.
   *
   * Edge cases:
   *   - Empty DAG (founding member, brand-new document): `_hashes` is
   *     empty, the returned frontier is `[]`.
   *   - Just-loaded from snapshot: `_hashes` holds the snapshot
   *     boundary CID (and any post-snapshot changes). The boundary CID
   *     is NOT in `_referencedAncestors`, so it correctly appears as a
   *     head.
   *   - Pruned ancestors: irrelevant. Pruning removes CIDs from the
   *     in-memory change tree, and `_trimKnownChanges()` later forgets
   *     them from both sets together; they were never heads, and the
   *     newest 1,024 heads are retained.
   *
   * Returns a fresh array so callers can't mutate internal state. Digest
   * helpers sort independently, so we don't sort here.
   *
   * @internal
   */
  private _currentFrontier(): string[] {
    const out: string[] = [];
    for (const cid of this._hashes) {
      if (!this._referencedAncestors.has(cid)) {
        out.push(cid);
      }
    }
    return out;
  }

  /**
   * Returns the frontier this peer would *advertise as part of a load
   * response* -- the heads of the change tree this peer can actually ship
   * in a single `documentLoadV4` / `snapshotLoadV4` round.
   *
   * # Why this is NOT the same as `_currentFrontier()`
   *
   * `_currentFrontier()` returns the heads of the local DAG (`_hashes \
   * _referencedAncestors`) -- the structural truth of EVERYTHING this peer
   * has seen. That set is the right answer for "what is the logical state
   * of my local document?", but it is the WRONG answer for "what hash
   * should I advertise in a `securityAdvertiseV1` probe?".
   *
   * A load response only carries ONE change tree (rooted at
   * `_lastSyncMessage.changeId`), plus optionally `_latestSnapshot`.
   * `_lastSyncMessage` is refreshed by `_makeChange()` (its tree is
   * rooted at *this peer's* last locally-produced change) AND by
   * `_syncDocumentChanges()` (when an incoming remote tree subsumes the
   * cached root, including on relay peers that never make local changes;
   * see `_refreshLastSyncMessageFromSync()`). When the
   * incoming root is concurrent with the cached root, the cache is left
   * alone so served-frontier coverage cannot shrink; the next local
   * change re-bundles concurrent heads via cross-links from
   * `_recentTips` (`selectCrossLinks`).
   *
   * So when a peer has multiple concurrent heads (e.g. its own last local
   * change H1 plus remotely-applied changes H2, H3 that aren't yet
   * cross-linked from any local change), `_currentFrontier()` returns
   * `{H1, H2, H3}` but the load response only contains H1's subtree.
   * That creates an inconsistency: the security-advertisement probe would
   * bind `{H1, H2, H3}` and win the quorum vote, but the served payload's
   * structural frontier (`computeServedFrontier(...)` on the loader side)
   * hashes only `{H1}`, causing the loader's bind check to reject the
   * honest peer.
   *
   * # What this returns
   *
   * The heads of the served payload, computed via `computeServedFrontier`
   * over EXACTLY the same inputs the load response will carry:
   *   - `_lastSyncMessage?.changeId` -- root CID of the served tree (if any);
   *   - `_lastSyncMessage?.changes` -- the served tree itself (if any);
   *   - `_latestSnapshot?.lastChangeNodeCID` -- snapshot boundary CID (if any).
   *
   * This mirrors the loader's `_sendLoadRequestAndSync` binding check:
   * both sides hash the structurally-derived served frontier, so an
   * honest responder advertises a hash the loader can reproduce from the
   * payload it received. Two honest peers in the same logical state with
   * the same `_lastSyncMessage` / `_latestSnapshot` advertise the same
   * hash regardless of any unrelated concurrent heads they happen to be
   * holding in `_currentFrontier()`.
   *
   * # Trade-off (acknowledged)
   *
   * The quorum no longer verifies that a responder has all of its
   * logical heads -- only the ones it would actually serve. A peer with
   * un-served concurrent heads can pass quorum on the subset it ships
   * via load. This matches the existing load semantics (the load only
   * ever ships what `_lastSyncMessage` covers anyway) and is reconciled
   * by post-load GossipSub sync; the alternative (Option B in the design
   * notes) would require the load response itself to carry every head's
   * subtree, a larger protocol change.
   *
   * @internal
   */
  private _servedFrontier(): string[] {
    return computeServedFrontier(
      this._lastSyncMessage?.changeId,
      this._lastSyncMessage?.changes,
      this._latestSnapshot?.lastChangeNodeCID,
    );
  }

  /**
   * Record a CID as a recently-known tip for Merkle-CRDT cross-linking
   * (paper §VI.B.e). Called for both locally-generated and remote-applied
   * change nodes -- a peer A that just received B's change can cross-link
   * to it on A's next outgoing change, helping a third peer C that missed
   * B's broadcast discover the missing block. Cross-links to deferred CIDs
   * are emitted as leaf nodes with only `kind` set; the receiver fetches
   * the block from Helia when needed (see `_syncDocumentChanges`).
   *
   * Bounded to `MAX_RECENT_TIPS` entries (oldest evicted). If the CID is
   * already tracked, move it to the back so it remains a high-priority
   * cross-link candidate.
   */
  private _trackTip(cid: string, kind: CRDTChangeNodeKind): void {
    trackTipInList(this._recentTips, { cid, kind }, MAX_RECENT_TIPS);
  }

  /**
   * Keep, for the recorded recent tips this delivered tree carries and the
   * retained tree does not describe, the delivered history the retained tree
   * lacks, within one change frame in all.
   */
  private _rememberTipNodes(
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
  ): void {
    const tips = new Set(
      (this._recentTips ?? [])
        .map(({ cid }) => cid)
        .filter((cid) => this._hashes.has(cid)),
    );
    if (tips.size === 0 && this._tipNodes === undefined) return;
    const tipNodes = (this._tipNodes ??= new Map());
    for (const cid of tipNodes.keys()) if (!tips.has(cid)) tipNodes.delete(cid);
    for (const cid of tipNodes.keys()) tips.delete(cid);
    if (tips.size === 0) return;
    const described = describedCids(
      this._lastSyncMessage?.changeId,
      this._lastSyncMessage?.changes,
    );
    for (const cid of described) tips.delete(cid);
    let bytes = 0;
    for (const entry of tipNodes.values()) bytes += entry.bytes;
    for (const [cid, node] of [
      ...findInlineNodes(rootId, root, tips),
    ].reverse()) {
      const copy = carryRemoteSubtree(
        cid,
        node,
        described,
        new Set(citedWithoutChanges(cid, node)),
      );
      const copyBytes = this._nodeFrameBytes(copy);
      if (copyBytes > MAX_CHANGE_FRAME_BYTES) continue;
      bytes -= tipNodes.get(cid)?.bytes ?? 0;
      tipNodes.delete(cid);
      tipNodes.set(cid, { node: copy, bytes: copyBytes });
      bytes += copyBytes;
      for (const [oldest, entry] of tipNodes) {
        if (bytes <= MAX_CHANGE_FRAME_BYTES) break;
        tipNodes.delete(oldest);
        bytes -= entry.bytes;
      }
    }
  }

  /**
   * How many changes a recipient of the retained tree and the latest
   * snapshot could not obtain from this replica: blocks the tree cites
   * without their content above the snapshot that this replica does not
   * store, and with `complete`, held changes that the tree neither carries
   * nor cites as stored blocks and that the snapshot is not known to cover.
   * A snapshot the current writers do not verify conveys nothing, since
   * recipients reject it, so the change at its boundary counts as well.
   */
  private async _unservableChanges(
    complete = false,
    state = this._captureLoadResponseState(),
  ): Promise<number> {
    const { message, snapshot, hashes, covered } = state;
    const boundary = snapshot?.lastChangeNodeCID;
    const inline = new Set<string>();
    const cited = new Set<string>();
    if (message?.changes !== undefined)
      for (const { nodeId, change } of collectBoundedChangeTree(
        message.changeId,
        message.changes,
        { stopBelowNodeIds: boundary ? new Set([boundary]) : undefined },
      ))
        if (nodeId !== undefined)
          (change === undefined ? cited : inline).add(nodeId);
    for (const cid of inline) cited.delete(cid);
    const servable = async (cid: string): Promise<boolean> =>
      cid === boundary ||
      inline.has(cid) ||
      (cited.has(cid) && (await this._holdsBlock(cid)));
    let unservable =
      snapshot !== undefined && !(await this._isSnapshotServable(snapshot))
        ? 1
        : 0;
    for (const cid of cited) if (!(await servable(cid))) unservable++;
    if (complete)
      for (const cid of hashes)
        if (
          !cited.has(cid) &&
          covered?.has(cid) !== true &&
          !(await servable(cid))
        )
          unservable++;
    return unservable;
  }

  /**
   * The state a load response serves, captured at one instant so that its
   * tree, snapshot and the changes checked against them agree.
   */
  private _captureLoadResponseState(): LoadResponseState<ChangesType> {
    return {
      message: this._lastSyncMessage,
      snapshot: this._latestSnapshot,
      hashes: [...(this._hashes ?? [])],
      covered: this._snapshotCovered,
    };
  }

  /**
   * Before a recipient is sent the retained tree, cover what this replica
   * cannot serve with a snapshot, which the recipient applies instead. A
   * `complete` recipient needs every held change, as an invitation does.
   * Returns how many changes stay unservable. The caller holds
   * `_mutationQueue`.
   */
  private async _coverUnservableChangesUnlocked(
    complete = false,
  ): Promise<number> {
    if ((await this._unservableChanges(complete)) === 0) return 0;
    try {
      if ((await this._writers.check(this._userPublicKey)) === true)
        await this._snapshotUnlocked();
    } catch {
      // Reported by the count below.
    }
    return this._unservableChanges(complete);
  }

  /**
   * Cover what load responses cannot serve with a snapshot in the caller's
   * state transition. The next such snapshot waits four times as long as
   * this one took, and at least 1 s, so requests cannot keep this replica
   * snapshotting. The caller holds `_mutationQueue`.
   */
  private async _coverLoadResponsesUnlocked(): Promise<void> {
    const started = Date.now();
    try {
      await this._coverUnservableChangesUnlocked(true);
    } finally {
      const finished = Date.now();
      this._loadCoverageNotBefore = Math.max(
        this._loadCoverageNotBefore,
        finished +
          Math.max(
            LOAD_COVERAGE_MIN_SPACING_MS,
            LOAD_COVERAGE_SPACING_FACTOR * (finished - started),
          ),
      );
    }
  }

  /**
   * Whether a load request that started at `startedAt` has time to take the
   * snapshot that covers what it cannot serve: once the spacing after the
   * last such snapshot has passed, when the time the request has already
   * taken and this replica's last snapshot together come to at most 1 s,
   * well within the load deadline.
   */
  private _coversLoadInline(startedAt: number): boolean {
    const now = Date.now();
    return (
      now >= this._loadCoverageNotBefore &&
      now - startedAt + (this._lastSnapshotMs ?? 0) <= LOAD_COVERAGE_INLINE_MS
    );
  }

  /**
   * Ask, if this replica is a writer that can snapshot, for the background
   * snapshot that covers the `unservable` changes load responses cannot
   * serve. The caller holds `_mutationQueue`.
   */
  private async _requestLoadCoverageUnlocked(
    unservable: number,
  ): Promise<void> {
    if (
      this._snapshotUnsupported ||
      this._loadCoverageRequestedAt !== undefined ||
      this._loadCoverage !== undefined ||
      (await this._writers.check(this._userPublicKey).catch(() => false)) !==
        true
    )
      return;
    console.log(
      `[${this.documentPath}] Load responses cannot serve ${unservable} held changes until a background snapshot covers them`,
    );
    this._loadCoverageRequestedAt = Date.now();
  }

  /**
   * Queue, as a state transition of its own, the snapshot that covers what a
   * load response served without. It starts once the spacing after the last
   * one has passed and the loader has had the configured load timeout, and
   * 2 s more, to finish its probes and fetch the response it was advertised,
   * while no admitted load response is being prepared or sent, or regardless
   * once an advertised response would have expired. One is waiting, queued
   * or running at a time.
   */
  private _startLoadCoverage(): void {
    const requestedAt = this._loadCoverageRequestedAt;
    if (
      requestedAt === undefined ||
      this._loadCoverage !== undefined ||
      this._gcClosed
    )
      return;
    if (this._loadCoverageTimer !== undefined)
      clearTimeout(this._loadCoverageTimer);
    this._loadCoverageTimer = undefined;
    const now = Date.now();
    const ready = Math.max(
      this._loadCoverageNotBefore,
      requestedAt +
        Math.min(
          documentLoadResponseTimeoutMs(this.swarm.config?.loadQuorumTimeoutMs) +
            LOAD_COVERAGE_START_MARGIN_MS,
          ADVERTISED_LOAD_RESPONSE_TTL_MS,
        ),
    );
    const latest = Math.max(ready, requestedAt + ADVERTISED_LOAD_RESPONSE_TTL_MS);
    const at = this._loadResponsesInFlight > 0 ? latest : ready;
    if (at > now) {
      this._loadCoverageTimer = setTimeout(() => {
        this._loadCoverageTimer = undefined;
        this._startLoadCoverage();
      }, at - now);
      unrefTimer(this._loadCoverageTimer);
      return;
    }
    this._loadCoverageRequestedAt = undefined;
    const coverage: Promise<void> = this._runStateMutation(async () => {
      if (this._gcClosed) return;
      console.log(
        `Taking a snapshot of ${this.documentPath} that covers changes its load responses cannot serve`,
      );
      await this._coverLoadResponsesUnlocked();
    })
      .catch(() => undefined)
      .finally(() => {
        if (this._loadCoverage === coverage) this._loadCoverage = undefined;
      });
    this._loadCoverage = coverage;
  }

  /**
   * The changes of the recent reader and writer tips whose delivered history
   * this replica keeps, which a checkpoint stores because no snapshot covers
   * them.
   */
  private _uncarriedACLTips(): Pick<
    DocumentCheckpointState,
    'aclTips' | 'aclTipChanges'
  > {
    const aclTips: DocumentCheckpointState['aclTips'] = [];
    const aclTipChanges: Uint8Array[] = [];
    for (const { cid, kind } of this._recentTips) {
      const change = this._tipNodes?.get(cid)?.node.change;
      if (
        change === undefined ||
        (kind !== crdtReaderChangeNode && kind !== crdtWriterChangeNode)
      )
        continue;
      aclTips.push([cid, kind]);
      aclTipChanges.push(this._changesSerializer.serializeChanges(change));
    }
    return { aclTips, aclTipChanges };
  }

  /** Whether this replica stores the block `cid` names, so peers can fetch it. */
  private async _holdsBlock(cid: string): Promise<boolean> {
    try {
      return await this.swarm.heliaNode.blockstore.has(CID.parse(cid));
    } catch {
      return false;
    }
  }

  private _hasIntegrated(changes: ChangesType): boolean {
    return (
      this._crdtProvider.hasIntegrated?.(this._document, changes) !== false
    );
  }

  private _isWaiting(cid: string): boolean {
    return this._waiting?.entries.has(cid) === true;
  }

  private _hasDiscarded(document: DocType, changes: ChangesType): boolean {
    return this._crdtProvider.hasDiscarded?.(document, changes) === true;
  }

  /**
   * Whether the CRDT still holds the waiting document change `cid`. A change
   * the CRDT discarded stops waiting, so the caller applies it again.
   */
  private _holdsWaitingChange(
    document: DocType,
    cid: string,
    changes: ChangesType,
  ): boolean {
    if (!this._isWaiting(cid)) return false;
    if (!this._hasDiscarded(document, changes)) return true;
    this._waiting!.entries.delete(cid);
    return false;
  }

  private _isDelivered(cid: string): boolean {
    return this._hashes.has(cid) || this._isWaiting(cid);
  }

  private _noteWaiting(
    cid: string,
    kind: CRDTChangeNodeKind,
    changes?: ChangesType,
    unmerged?: true,
  ): void {
    this._waiting ??= { entries: new Map(), order: [], start: 0 };
    const waiting = this._waiting;
    if (!waiting.entries.has(cid)) waiting.order.push(cid);
    waiting.entries.set(cid, { kind, changes, unmerged });
    while (waiting.entries.size > MAX_WAITING_REMOTE_CHANGES) {
      waiting.entries.delete(waiting.order[waiting.start++]!);
    }
    if (waiting.order.length - waiting.start > 2 * MAX_WAITING_REMOTE_CHANGES) {
      waiting.order = [...waiting.entries.keys()];
      waiting.start = 0;
    } else if (waiting.start > MAX_WAITING_REMOTE_CHANGES) {
      waiting.order = waiting.order.slice(waiting.start);
      waiting.start = 0;
    }
  }

  /**
   * Hold a document change refused by actor binding as waiting, without its
   * changes, so nodes that reference it wait too and later trees are walked
   * down to it again. It is applied if a later delivery is admitted.
   */
  private _noteRefusedChange(cid: string): void {
    this._refusedChanges.delete(cid);
    this._refusedChanges.add(cid);
    if (this._refusedChanges.size > MAX_WAITING_REMOTE_CHANGES)
      this._refusedChanges.delete(this._refusedChanges.values().next().value!);
    this._noteWaiting(cid, crdtDocumentChangeNode);
  }

  /**
   * A delivered tree cited `cid` without its change and its block could not
   * be fetched. Nodes that reference it wait, so later trees are walked down
   * to it again and catch-up keeps asking for it.
   */
  private _noteMissingChange(cid: string): void {
    const missing = (this._missingChanges ??= new Set());
    missing.delete(cid);
    missing.add(cid);
    if (missing.size > MAX_WAITING_REMOTE_CHANGES)
      missing.delete(missing.values().next().value!);
  }

  /**
   * An applied snapshot covers `cids`, so they are no longer missing and the
   * nodes that waited only because they reference one are released. Changes
   * the CRDT holds and ACL changes held outside the ACL keep waiting.
   */
  private _stopWaitingFor(cids: ReadonlySet<string>): void {
    const entries = this._waiting?.entries;
    for (const cid of cids) {
      this._missingChanges?.delete(cid);
      const entry = entries?.get(cid);
      if (
        entry !== undefined &&
        entry.changes === undefined &&
        entry.unmerged === undefined &&
        this._refusedChanges?.has(cid) !== true
      )
        entries!.delete(cid);
    }
  }

  /** Whether a node referencing `cid` in a delivered tree must wait for it. */
  private _blocksReferences(cid: string): boolean {
    return this._isWaiting(cid) || this._missingChanges?.has(cid) === true;
  }

  private _recordRemoteChange(cid: string, kind: CRDTChangeNodeKind): void {
    this._hashes.add(cid);
    this._refusedChanges?.delete(cid);
    this._missingChanges?.delete(cid);
    this._waiting?.entries.delete(cid);
    if (kind === crdtDocumentChangeNode) {
      this._documentChangeCount++;
      this._changesSinceSnapshot++;
    }
  }

  /**
   * Record the waiting document changes the CRDT has integrated since they
   * were applied, whichever message supplied the dependency, and stop waiting
   * for those it discarded. Each waiting change is checked once.
   */
  private _recordIntegratedWaitingChanges(): string[] {
    const entries = this._waiting?.entries;
    if (!entries?.size) return [];
    const recorded: string[] = [];
    for (const [cid, { kind, changes }] of entries) {
      if (changes === undefined) continue;
      if (this._hasIntegrated(changes)) {
        this._recordRemoteChange(cid, kind);
        recorded.push(cid);
      } else if (this._hasDiscarded(this._document, changes)) {
        entries.delete(cid);
      }
    }
    for (let i = recorded.length - 1; i >= 0; i--) {
      this._trackTip(recorded[i]!, crdtDocumentChangeNode);
    }
    for (let i = recorded.length - 1; i >= 0; i--) {
      this._adoptWaitingNode(recorded[i]!);
    }
    return recorded;
  }

  /**
   * Keep the delivered history of the document changes in `waiting`, which
   * this tree delivered and which wait for a dependency, within one change
   * frame in all.
   */
  private _rememberWaitingNodes(
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
    waiting: ReadonlySet<string>,
  ): void {
    if (waiting.size === 0) return;
    const nodes = (this._waitingNodes ??= new Map());
    for (const cid of nodes.keys()) if (!this._isWaiting(cid)) nodes.delete(cid);
    const described = describedCids(
      this._lastSyncMessage?.changeId,
      this._lastSyncMessage?.changes,
    );
    let bytes = 0;
    for (const entry of nodes.values()) bytes += entry.bytes;
    for (const [cid, node] of [
      ...findInlineNodes(rootId, root, waiting),
    ].reverse()) {
      const copy = carryRemoteSubtree(
        cid,
        node,
        described,
        new Set(citedWithoutChanges(cid, node)),
      );
      const copyBytes = this._nodeFrameBytes(copy);
      if (copyBytes > MAX_CHANGE_FRAME_BYTES) continue;
      bytes -= nodes.get(cid)?.bytes ?? 0;
      nodes.delete(cid);
      nodes.set(cid, { node: copy, bytes: copyBytes });
      bytes += copyBytes;
      for (const [oldest, entry] of nodes) {
        if (bytes <= MAX_CHANGE_FRAME_BYTES) break;
        nodes.delete(oldest);
        bytes -= entry.bytes;
      }
    }
  }

  /** Make the delivered history of a waiting change recorded now its tip's. */
  private _adoptWaitingNode(cid: string): void {
    const entry = this._waitingNodes?.get(cid);
    if (entry === undefined) return;
    this._waitingNodes!.delete(cid);
    const tips = new Set(this._recentTips.map((tip) => tip.cid));
    if (!tips.has(cid)) return;
    if (entry.bytes > MAX_CHANGE_FRAME_BYTES) return;
    const tipNodes = (this._tipNodes ??= new Map());
    let bytes = 0;
    for (const [tip, node] of tipNodes)
      if (tips.has(tip) && tip !== cid) bytes += node.bytes;
      else tipNodes.delete(tip);
    tipNodes.set(cid, entry);
    bytes += entry.bytes;
    for (const [oldest, node] of tipNodes) {
      if (bytes <= MAX_CHANGE_FRAME_BYTES) break;
      tipNodes.delete(oldest);
      bytes -= node.bytes;
    }
  }

  /**
   * Hold a node of a delivered tree only once nothing it references there is
   * waiting. `candidates` are the nodes this message recorded or applied;
   * waiting nodes the tree carries are candidates too. Returns the nodes this
   * records; recorded nodes that turn out not to be held are left waiting.
   */
  private _settleDeliveredTree(
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
    candidates: Map<string, CRDTChangeNodeKind>,
  ): string[] {
    const entries = this._waiting?.entries;
    if (!entries?.size && !this._missingChanges?.size) return [];
    const carried = collectReferencedAncestors(rootId, root, new Set<string>());
    if (rootId !== undefined) carried.add(rootId);
    for (const cid of carried) {
      const entry = entries?.get(cid);
      if (
        entry !== undefined &&
        entry.changes === undefined &&
        entry.unmerged === undefined &&
        this._refusedChanges?.has(cid) !== true
      ) {
        candidates.set(cid, entry.kind);
      }
    }
    if (candidates.size === 0) return [];
    const held = selectAncestryClosedNodes(
      rootId,
      root,
      new Set(candidates.keys()),
      (cid) => !this._blocksReferences(cid),
    );
    const recorded: string[] = [];
    const blocked = new Set<string>();
    for (const [cid, kind] of candidates) {
      if (held.has(cid)) {
        if (this._hashes.has(cid)) continue;
        this._recordRemoteChange(cid, kind);
        recorded.push(cid);
      } else if (this._hashes.has(cid)) {
        this._hashes.delete(cid);
        if (kind === crdtDocumentChangeNode) {
          this._documentChangeCount--;
          this._changesSinceSnapshot--;
        }
        this._noteWaiting(cid, kind);
        blocked.add(cid);
      }
    }
    if (blocked.size > 0) {
      this._recentTips = this._recentTips.filter(
        ({ cid }) => !blocked.has(cid),
      );
    }
    for (let i = recorded.length - 1; i >= 0; i--) {
      this._trackTip(recorded[i]!, candidates.get(recorded[i]!)!);
    }
    return recorded;
  }

  /**
   * Serve the newest node of a delivered tree that this replica holds
   * completely. Primary parents are followed past changes that are still
   * waiting for a dependency, and a subtree holding such a change is not
   * served, so a checkpoint of the served tree stays restorable.
   */
  private _refreshServedTree(
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
  ): string | undefined {
    let nodeId = rootId;
    let node = root;
    while (nodeId !== undefined && !this._hashes.has(nodeId)) {
      const children = node.children;
      if (children === undefined || children === crdtChangeNodeDeferred) return;
      const parent = Object.entries(children).find(
        ([, child]) =>
          child.change !== undefined || child.children !== undefined,
      );
      if (parent === undefined) return;
      [nodeId, node] = parent;
    }
    if (nodeId === undefined) return;
    if (this._waiting?.entries.size || this._missingChanges?.size) {
      for (const cid of collectReferencedAncestors(
        nodeId,
        node,
        new Set<string>(),
      )) {
        if (this._blocksReferences(cid)) return;
      }
    }
    this._refreshLastSyncMessageFromSync(nodeId, node);
    return nodeId;
  }

  /**
   * Apply the remote document change `cid` to `document`. A change the
   * current batch planned for this frame is already in its document. Any
   * other change first settles the batch to what one-by-one application
   * would hold.
   */
  private _applyRemoteChanges(
    document: DocType,
    cid: string,
    changes: ChangesType,
  ): DocType {
    const batch = this._remoteBatchFrame;
    if (batch?.active) {
      const applied = batch.applied[batch.current]!;
      if (
        document === batch.document &&
        batch.frames[batch.current]!.has(cid) &&
        !applied.has(cid)
      ) {
        applied.set(cid, changes);
        return document;
      }
      this._endRemoteBatch(batch);
      if (document === batch.document) document = this._document;
    }
    const next = this._crdtProvider.remoteChange(document, changes);
    batch?.trailing.push(changes);
    return next;
  }

  /**
   * Stop applying ahead. When the batch planned changes its frames did not
   * apply, rebuild the document they did apply from the batch's base.
   */
  private _endRemoteBatch(
    batch: RemoteChangeBatch<DocType, ChangesType>,
  ): void {
    if (!batch.active) return;
    const complete = batch.frames.every((planned, index) =>
      [...planned.keys()].every((cid) => batch.applied[index]?.has(cid)),
    );
    this._settleRemoteBatch(batch, () =>
      complete ? batch.document : this._rebuildRemoteBatch(batch),
    );
  }

  /**
   * Install the document `settle` returns and stop applying ahead. A failure
   * leaves the document indeterminate, so the instance is poisoned.
   */
  private _settleRemoteBatch(
    batch: RemoteChangeBatch<DocType, ChangesType>,
    settle: () => DocType,
  ): void {
    let settled: DocType;
    try {
      settled = settle();
    } catch (error) {
      this._markDocumentStatePoisoned();
      throw error;
    } finally {
      batch.active = false;
      if (this._remoteBatch === batch) this._remoteBatch = undefined;
    }
    this._document = settled;
  }

  /**
   * A new copy of the batch's base holding the changes its first `frames`
   * frames applied. The base itself is never returned or consumed.
   */
  private _rebuildRemoteBatch(
    batch: RemoteChangeBatch<DocType, ChangesType>,
    frames = batch.applied.length,
  ): DocType {
    const provider = this._crdtProvider;
    const sets = batch.applied
      .slice(0, frames)
      .map((applied) => [...applied.values()]);
    let rebuilt =
      sets.length > 0
        ? provider.remoteChangeBatch!(batch.base, sets)
        : undefined;
    const applied = rebuilt?.[1] ?? 0;
    rebuilt ??= provider.remoteChangeBatch!(batch.base, [[]]);
    if (rebuilt === undefined)
      throw new Error(`Could not copy ${this.documentPath} to settle a batch`);
    let [document] = rebuilt;
    for (const changes of sets.slice(applied).flat())
      document = provider.remoteChange(document, changes);
    return document;
  }

  /**
   * Restore the document a batched frame that failed while applying its
   * changes leaves, as `_syncDocumentChanges` does for a single frame. The
   * frame's changes are applied again to the document before it, so the
   * provider decides whether that document can still be copied exactly as
   * it would one by one.
   */
  private _revertRemoteBatchFrame(
    batch: RemoteChangeBatch<DocType, ChangesType>,
  ): void {
    const applied = [
      ...batch.applied[batch.current]!.values(),
      ...batch.trailing,
    ];
    batch.applied[batch.current]!.clear();
    this._settleRemoteBatch(batch, () => {
      const provider = this._crdtProvider;
      const before = this._rebuildRemoteBatch(batch, batch.current);
      let after = before;
      for (const changes of applied)
        after = provider.remoteChange(after, changes);
      if (after === before) return before;
      return (
        (provider.cloneDocument ? provider.cloneDocument(before) : before) ??
        after
      );
    });
  }

  /**
   * Forget known CIDs that are older than one generation and no longer
   * retained, so `_hashes` and `_referencedAncestors` stay bounded however
   * long a document is edited. Runs after each remote sync and each snapshot,
   * including the depth-bound snapshot a writer takes as it keeps editing. A
   * change whose CID was forgotten is applied again if it is delivered again;
   * CRDT, ACL and keychain merges are idempotent, exactly as for a peer that
   * loaded the same snapshot.
   */
  private _trimKnownChanges(): void {
    if (
      this._isStateApplicationBlocked() ||
      !knownChangesNeedTrim(this._hashes, this._referencedAncestors)
    ) {
      return;
    }
    trimKnownChanges(
      this._hashes,
      this._referencedAncestors,
      retainedKnownChanges(
        this._lastSyncMessage?.changeId,
        this._lastSyncMessage?.changes,
        this._latestSnapshot?.lastChangeNodeCID,
        this._recentTips.map(({ cid }) => cid),
        this._currentFrontier(),
      ),
    );
  }

  private async _syncDocumentChanges(
    changeId: string | undefined,
    changes: CRDTChangeNode<ChangesType>,
    fetchOptions: DocumentChangeFetchOptions<DocumentKey> = {},
  ) {
    const signal = fetchOptions.signal;
    const assertStillActive = (): void => {
      throwIfLoadAborted(signal);
      this._assertDocumentStateNotPoisoned();
      fetchOptions.assertStillActive?.();
    };
    const maxBlockBytes = fetchOptions.maxBlockBytes;
    const maxAggregateBlockBytes = fetchOptions.maxAggregateBlockBytes;
    if (maxBlockBytes !== undefined) {
      assertPositiveSafeByteLimit(maxBlockBytes, 'Missing block byte limit');
    }
    if (maxAggregateBlockBytes !== undefined) {
      assertPositiveSafeByteLimit(
        maxAggregateBlockBytes,
        'Missing block aggregate byte limit',
      );
    }
    const aggregateBudget =
      fetchOptions.aggregateBudget ??
      (maxAggregateBlockBytes === undefined
        ? undefined
        : { maxBytes: maxAggregateBlockBytes, consumedBytes: 0 });
    if (aggregateBudget !== undefined) {
      assertPositiveSafeByteLimit(
        aggregateBudget.maxBytes,
        'Missing block aggregate byte limit',
      );
      if (
        !Number.isSafeInteger(aggregateBudget.consumedBytes) ||
        aggregateBudget.consumedBytes < 0 ||
        aggregateBudget.consumedBytes > aggregateBudget.maxBytes
      ) {
        throw new RangeError(
          'Missing block aggregate byte consumption must be in range',
        );
      }
    }
    const consumeBytes =
      aggregateBudget === undefined
        ? undefined
        : (byteLength: number): void => {
            assertStillActive();
            consumeDocumentChangeFetchBytes(aggregateBudget, byteLength);
          };
    assertStillActive();
    // Walk the incoming sync tree once and record every CID that appears
    // as a `children` key. Those CIDs are referenced ancestors -- by
    // definition no longer heads of the local DAG. Doing this BEFORE the
    // merge keeps `_currentFrontier()` correct regardless of whether the
    // referenced parent ends up applied inline or fetched lazily from the
    // blockstore: either way, the receiver now knows the parent relationship
    // the sender had.
    //
    // Idempotent and inexpensive: the helper walks at most the size of the
    // delivered tree (bounded by the sender's compaction config); duplicates
    // are no-ops in a Set. A certified ACL rejection withdraws the entries
    // this sync added unless a node that did apply still references them, so
    // a retried delivery can record them again without hiding applied heads.
    // Direct ACL entries that merged before the rejection are live, so they
    // are recorded and notified when their delivered ancestry is already
    // known; otherwise they stay unrecorded so a retry still walks their
    // discarded ancestors.
    const newlyReferencedAncestors = [
      ...collectReferencedAncestors(changeId, changes, new Set<string>()),
    ].filter((cid) => !this._referencedAncestors.has(cid));
    for (const cid of newlyReferencedAncestors) {
      this._referencedAncestors.add(cid);
    }
    const appliedDirectACLNodes = new Map<string, CRDTChangeNodeKind>();
    const rejectCertifiedACLMerge = async (
      error: unknown,
      appliedMissingHashes: readonly string[] = [],
    ): Promise<never> => {
      if (error instanceof ACLMergeRejectedError) {
        const recordable = selectAncestryClosedNodes(
          changeId,
          changes,
          new Set(appliedDirectACLNodes.keys()),
          (cid) => this._hashes.has(cid),
        );
        const recordedDirectACLNodes = [...appliedDirectACLNodes].filter(
          ([cid]) => recordable.has(cid),
        );
        for (const [cid, kind] of [...recordedDirectACLNodes].reverse()) {
          this._hashes.add(cid);
          this._trackTip(cid, kind);
        }
        appliedDirectACLNodes.clear();
        const appliedReferences = collectReferencedAncestors(
          changeId,
          changes,
          new Set<string>(),
          (parentId) => parentId !== undefined && this._hashes.has(parentId),
        );
        for (const cid of newlyReferencedAncestors) {
          if (!appliedReferences.has(cid)) {
            this._referencedAncestors.delete(cid);
          }
        }
        const committedHashes = [
          ...recordedDirectACLNodes.map(([cid]) => cid),
          ...appliedMissingHashes,
        ];
        if (committedHashes.length > 0) {
          await this._fireOrDeferRemoteUpdateHandlers(committedHashes);
        }
      }
      throw error;
    };

    // Only process hashes that we haven't seen yet.
    const newChangeEntries = await awaitLoadWork(
      this._mergeSyncTree(
        changeId,
        changes,
        this._lastSyncMessage && this._lastSyncMessage.changeId,
        this._hashes,
      ),
      signal,
    );
    assertStillActive();
    let authoredChanges:
      | Awaited<ReturnType<typeof this._admitAuthoredChanges>>
      | undefined;
    try {
      authoredChanges = await this._admitAuthoredChanges(
        changeId,
        newChangeEntries,
        signal,
      );
    } catch (error) {
      for (const cid of newlyReferencedAncestors)
        this._referencedAncestors.delete(cid);
      throw error;
    }
    assertStillActive();

    // First apply changes that were sent directly.
    const batch = this._remoteBatchFrame;
    const documentBeforeSync = this._document;
    let newDocument = this._document;
    let integratedDocumentChanges = 0;
    const sentDocumentChanges = new Map<string, ChangesType>();
    const newDocumentHashes: string[] = [];
    const newDocumentTips: Array<[string, CRDTChangeNodeKind]> = [];
    const missingDocumentHashes: [string, CRDTChangeNodeKind][] = [];
    const heldACLHashes = new Set<string>();
    try {
      for (const [sentHash, sentChangeKind, sentChanges] of newChangeEntries) {
        assertStillActive();
        if (authoredChanges?.rejected.has(sentHash)) continue;
        if (sentChanges) {
          switch (sentChangeKind) {
            case crdtDocumentChangeNode: {
              // Apply the changes that were sent directly. The CRDT already
              // holds a change that is waiting for a dependency, so that
              // change is only checked again unless the CRDT discarded it.
              // One refused earlier was never applied, and stays refused
              // until this delivery is committed.
              const bareChanges =
                authoredChanges?.admitted.get(sentHash) ?? sentChanges;
              if (
                this._refusedChanges?.has(sentHash) === true ||
                !this._holdsWaitingChange(newDocument, sentHash, bareChanges)
              ) {
                newDocument = this._applyRemoteChanges(
                  newDocument,
                  sentHash,
                  bareChanges,
                );
              }
              sentDocumentChanges.set(sentHash, bareChanges);
              newDocumentHashes.push(sentHash);
              newDocumentTips.push([sentHash, sentChangeKind]);
              break;
            }
            case crdtReaderChangeNode:
            case crdtWriterChangeNode: {
              // The ACL pre-pass merged these causal ancestors first, so this
              // root-first pass records them. A change still waiting for
              // missing ACL history stays held and waits.
              const merged = await this._mergeRemoteACL(
                sentChangeKind,
                sentHash,
                sentChanges,
                fetchOptions.signer,
                assertStillActive,
                signal,
              ).catch(rejectCertifiedACLMerge);
              if (merged) {
                appliedDirectACLNodes.set(sentHash, sentChangeKind);
              } else {
                heldACLHashes.add(sentHash);
              }
              assertStillActive();
              newDocumentHashes.push(sentHash);
              newDocumentTips.push([sentHash, sentChangeKind]);
              break;
            }
          }
        } else {
          missingDocumentHashes.push([sentHash, sentChangeKind]);
        }
      }
      if (newDocumentHashes.length) assertStillActive();
    } catch (error) {
      // Automerge outdated the document these entries consumed, so restore a
      // writable copy of the state the sync started from. When no faithful
      // copy exists, keep the applied entries: they are published remote
      // changes, and they stay unrecorded, so a redelivery records them.
      if (batch !== undefined) {
        this._revertRemoteBatchFrame(batch);
      } else if (newDocument !== documentBeforeSync) {
        this._document =
          (this._crdtProvider.cloneDocument
            ? this._crdtProvider.cloneDocument(documentBeforeSync)
            : documentBeforeSync) ?? newDocument;
      }
      throw error;
    }
    for (const hash of authoredChanges?.rejected ?? [])
      this._noteRefusedChange(hash);
    if (newDocumentHashes.length) {
      this._document = newDocument;
      for (const hash of sentDocumentChanges.keys())
        this._refusedChanges?.delete(hash);
      // A CRDT may buffer a change until its causal dependencies arrive.
      // Recording it now would let checkpoints and later deliveries treat it
      // as applied, so it waits until it integrates. A node that references a
      // waiting change in this tree waits with it, so later trees are still
      // walked down to that change.
      const kinds = new Map(newDocumentTips);
      const waitingHashes = new Set<string>(heldACLHashes);
      const waitingChanges = new Set<string>();
      for (const [hash, sentChanges] of sentDocumentChanges) {
        if (this._hasIntegrated(sentChanges)) continue;
        waitingHashes.add(hash);
        waitingChanges.add(hash);
        this._noteWaiting(hash, crdtDocumentChangeNode, sentChanges);
      }
      this._rememberWaitingNodes(changeId, changes, waitingChanges);
      let recordable = new Set(
        newDocumentHashes.filter((hash) => !waitingHashes.has(hash)),
      );
      if (this._waiting?.entries.size || this._missingChanges?.size) {
        const held = selectAncestryClosedNodes(
          changeId,
          changes,
          recordable,
          (cid) => !this._blocksReferences(cid),
        );
        for (const hash of recordable) {
          if (!held.has(hash)) this._noteWaiting(hash, kinds.get(hash)!);
        }
        recordable = held;
      }
      const recordedHashes = newDocumentHashes.filter((hash) =>
        recordable.has(hash),
      );
      const recordedTips = newDocumentTips.filter(([hash]) =>
        recordable.has(hash),
      );
      for (const [newHash, kind] of recordedTips) {
        this._recordRemoteChange(newHash, kind);
        if (kind === crdtDocumentChangeNode) integratedDocumentChanges++;
      }
      appliedDirectACLNodes.clear();
      // Track applied tips for Merkle-CRDT cross-linking (paper §VI.B.e)
      // *before* firing remote update handlers. Recording remote-applied
      // CIDs lets this peer cross-link to them on its next outgoing change,
      // helping other peers that may have missed the original broadcast.
      // The ordering matters: if a handler synchronously triggers a local
      // `change()`, `_makeChange()` must see the just-received remote tips
      // in `_recentTips` to cross-link to them. This matches the ordering
      // used in the missing-block fetch path below.
      //
      // `recordedTips` is populated in `mergeRemoteSyncTree`'s traversal
      // order, which is root-first (the remote head is the first entry, its
      // ancestors follow). `_trackTip` appends to the back of `_recentTips`
      // with LRU semantics, so pushing in root-first order would make the
      // head the *oldest* entry -- and when more than MAX_RECENT_TIPS new
      // entries arrive in one sync, the head would be evicted first. Walk
      // in reverse so the remote head ends up at the back (most-recent),
      // matching the intent of LRU tracking.
      for (let i = recordedTips.length - 1; i >= 0; i--) {
        const [cid, kind] = recordedTips[i]!;
        this._trackTip(cid, kind);
      }
      if (recordedHashes.length > 0) {
        assertStillActive();
        await this._fireOrDeferRemoteUpdateHandlers(recordedHashes);
      }
    }

    // Then apply missing hashes through a bounded worker pool. Every worker
    // receives the enclosing load signal, and all workers are awaited after
    // cancellation so no queued fetch can apply state after the caller's
    // deadline has rejected. An indeterminate ACL merge instead poisons the
    // document, aborts sibling fetches, and releases the queue immediately;
    // the poison assertion prevents an abort-ignoring fetch from applying
    // state if it ever settles later. A certified ACL rejection stops new
    // claims but lets in-flight siblings settle under the load signal, because
    // abandoning an opaque sibling merge would poison the document. Remote
    // update handlers are notified of what those siblings applied before the
    // rejection propagates, because a retry skips their recorded hashes.
    // A block that was not prefetched is read within the message's
    // `RemoteBlockFetches` bounds, when it has them; one they leave unread
    // stays missing.
    if (missingDocumentHashes.length > 0) {
      let nextIndex = 0;
      let fetchLimitExceeded = false;
      const appliedMissingDocumentHashes = new Array<string | undefined>(
        missingDocumentHashes.length,
      );
      const fetchController = new AbortController();
      let signalPoisonedWorkerPool!: () => void;
      const poisonedWorkerPool = new Promise<void>((resolve) => {
        signalPoisonedWorkerPool = resolve;
      });
      const forwardAbort = (): void => {
        if (!fetchController.signal.aborted) {
          fetchController.abort(signal?.reason);
        }
      };
      if (signal?.aborted) {
        forwardAbort();
      } else {
        signal?.addEventListener('abort', forwardAbort, { once: true });
      }
      const fetchSignal = fetchController.signal;
      const assertWorkerActive = (): void => {
        assertStillActive();
        throwIfLoadAborted(fetchSignal);
      };
      const fetchMissingBlock = (cid: CID, missingHash: string) => {
        const read = (readSignal: AbortSignal, progress?: () => void) =>
          this._getBlock(
            cid,
            {
              signal: readSignal,
              maxBlockBytes,
              consumeBytes:
                progress === undefined
                  ? consumeBytes
                  : (byteLength) => {
                      progress();
                      consumeBytes?.(byteLength);
                    },
            },
            fetchOptions.getKey,
          );
        return fetchOptions.remoteFetches === undefined
          ? readWithin(read, fetchSignal)
          : fetchOptions.remoteFetches.fetch(missingHash, read, fetchSignal);
      };
      const missing = (missingHash: string): void => {
        if (this._snapshotCovered?.has(missingHash) === true) return;
        this._noteMissingChange(missingHash);
        this._antiEntropy?.missingChange(missingHash);
      };
      let certifiedACLRejection: ACLMergeRejectedError | undefined;
      const worker = async (): Promise<void> => {
        while (!fetchLimitExceeded && !certifiedACLRejection) {
          assertWorkerActive();
          const index = nextIndex++;
          if (index >= missingDocumentHashes.length) return;
          const [missingHash, missingHashKind] =
            missingDocumentHashes[index]!;
          let fetched = false;
          try {
            const cid = CID.parse(missingHash);
            const prefetched = fetchOptions.prefetchedBlocks;
            const missingChanges = await awaitLoadWork(
              prefetched?.has(missingHash)
                ? this._decodeBlock(
                    cid,
                    prefetched.get(missingHash)!,
                    fetchSignal,
                    fetchOptions.getKey,
                  )
                : fetchMissingBlock(cid, missingHash),
              fetchSignal,
            );
            assertWorkerActive();
            // A block the message's fetch bounds left unread stays a missing
            // dependency, which catch-up asks peers for.
            if (missingChanges === undefined) {
              missing(missingHash);
              continue;
            }
            if (!missingChanges) {
              console.error(`Block '${missingHash}' returned nothing`);
              missing(missingHash);
              continue;
            }
            fetched = true;
            this._missingChanges?.delete(missingHash);
            switch (missingHashKind) {
              case crdtDocumentChangeNode: {
                let bareChanges: ChangesType;
                try {
                  bareChanges = await awaitLoadWork(
                    this._admitAuthoredChange(missingChanges),
                    fetchSignal,
                  );
                } catch (error) {
                  if (error instanceof CRDTActorBindingError)
                    this._noteRefusedChange(missingHash);
                  throw error;
                }
                assertWorkerActive();
                if (
                  this._refusedChanges?.has(missingHash) === true ||
                  !this._holdsWaitingChange(
                    this._document,
                    missingHash,
                    bareChanges,
                  )
                ) {
                  this._document = this._applyRemoteChanges(
                    this._document,
                    missingHash,
                    bareChanges,
                  );
                }
                this._refusedChanges?.delete(missingHash);
                if (!this._hasIntegrated(bareChanges)) {
                  this._noteWaiting(
                    missingHash,
                    missingHashKind,
                    bareChanges,
                  );
                  continue;
                }
                this._recordRemoteChange(missingHash, missingHashKind);
                integratedDocumentChanges++;
                this._trackTip(missingHash, missingHashKind);
                break;
              }
              case crdtReaderChangeNode:
              case crdtWriterChangeNode: {
                if (
                  !(await this._mergeRemoteACL(
                    missingHashKind,
                    missingHash,
                    missingChanges,
                    fetchOptions.signer,
                    assertWorkerActive,
                    fetchSignal,
                  ))
                ) {
                  continue;
                }
                this._recordRemoteChange(missingHash, missingHashKind);
                this._trackTip(missingHash, missingHashKind);
                break;
              }
            }
            appliedMissingDocumentHashes[index] = missingHash;
            assertWorkerActive();
          } catch (error) {
            if (this._bootstrapLoadApplicationState === 'poisoned') {
              if (!fetchController.signal.aborted) {
                fetchController.abort();
              }
              signalPoisonedWorkerPool();
              this._assertDocumentStateNotPoisoned();
            }
            if (signal?.aborted) throwIfLoadAborted(signal);
            if (error instanceof ACLMergeRejectedError) {
              certifiedACLRejection ??= error;
              throw error;
            }
            if (fetchLimitExceeded && fetchController.signal.aborted) return;
            if (error instanceof DocumentBlockReadLimitError) {
              fetchLimitExceeded = true;
              if (!fetchController.signal.aborted) {
                fetchController.abort(
                  new DocumentBlockReadLimitError(
                    'Missing change block fetch limits exceeded',
                  ),
                );
              }
              return;
            }
            // A provider/serializer can throw arbitrary values derived from
            // decrypted document bytes. Never pass that value to a logger.
            console.error(
              'Failed to fetch missing change from blockstore:',
              missingHash,
            );
            if (fetched) this._antiEntropy?.missingChange(missingHash);
            else missing(missingHash);
          }
        }
      };
      const workerCount = Math.min(
        LOAD_PREFETCH_MAX_CONCURRENCY,
        missingDocumentHashes.length,
      );
      let workerResults: PromiseSettledResult<void>[];
      try {
        const workersSettled = Promise.allSettled(
          Array.from({ length: workerCount }, () => worker()),
        );
        const workerPoolOutcome = await Promise.race([
          workersSettled.then((results) => ({
            kind: 'settled' as const,
            results,
          })),
          poisonedWorkerPool.then(() => ({ kind: 'poisoned' as const })),
        ]);
        if (workerPoolOutcome.kind === 'poisoned') {
          throw new Error(
            `Document ${this.documentPath} has indeterminate authorization state; ` +
              'discard this document instance before continuing',
          );
        }
        workerResults = workerPoolOutcome.results;
      } finally {
        signal?.removeEventListener('abort', forwardAbort);
      }
      assertStillActive();
      const appliedHashes = appliedMissingDocumentHashes.filter(
        (hash): hash is string => hash !== undefined,
      );
      if (certifiedACLRejection) {
        await rejectCertifiedACLMerge(certifiedACLRejection, appliedHashes);
      }
      const workerFailure = workerResults.find(
        (result): result is PromiseRejectedResult =>
          result.status === 'rejected',
      );
      if (workerFailure) throw workerFailure.reason;
      if (fetchLimitExceeded) {
        throw new DocumentBlockReadLimitError(
          'Missing change block fetch limits exceeded',
        );
      }
      if (appliedHashes.length > 0) {
        assertStillActive();
        await this._fireOrDeferRemoteUpdateHandlers(appliedHashes);
      }
    }
    assertStillActive();

    // A change this message integrated may have been the dependency a
    // waiting change needed, whichever message delivered that change. A node
    // of this tree is held only once nothing it references here waits.
    const integratedLater = [
      ...(this._mergedHeldACL?.splice(0) ?? []),
      ...(integratedDocumentChanges > 0
        ? this._recordIntegratedWaitingChanges()
        : []),
      ...this._settleDeliveredTree(
        changeId,
        changes,
        new Map(
          newChangeEntries
            .filter(([cid]) => this._hashes.has(cid))
            .map(([cid, kind]) => [cid, kind]),
        ),
      ),
    ];
    if (integratedLater.length > 0) {
      await this._fireOrDeferRemoteUpdateHandlers(integratedLater);
      assertStillActive();
    }

    // Only recorded nodes hide the heads they reference. A node left
    // unrecorded, such as a change still waiting for a dependency, references
    // nothing until it is recorded.
    if (newChangeEntries.some(([cid]) => !this._hashes.has(cid))) {
      const recordedReferences = collectReferencedAncestors(
        changeId,
        changes,
        new Set<string>(),
        (parentId) => parentId !== undefined && this._hashes.has(parentId),
      );
      for (const cid of newlyReferencedAncestors) {
        if (!recordedReferences.has(cid)) {
          this._referencedAncestors.delete(cid);
        }
      }
    }
    // Refresh `_lastSyncMessage` so the served frontier reflects what we now
    // hold. Without this, a relay peer that joined via `load()` (or that has
    // only ever applied remote changes via GossipSub) would keep
    // `_lastSyncMessage` undefined and `_servedFrontier()` would return `[]`,
    // making the peer advertise an empty-frontier digest in the initial-load
    // quorum probe AND ship an empty load response. Two such relay peers would
    // agree on the empty-set hash, satisfying quorum, and an honest newcomer
    // would accept an empty document while the mesh actually had data.
    //
    // We update only when the incoming tree subsumes our prior root --
    // i.e., `_lastSyncMessage.changeId` appears as a CID somewhere in the
    // received tree -- so the served-frontier coverage never shrinks. The
    // undefined-prior and same-root cases are also "subsumes" (vacuously
    // and trivially); concurrent independent roots are intentionally left
    // alone (matches the existing single-tree load semantics documented on
    // `_servedFrontier()`). The next local `_makeChange()` cross-links
    // through `_recentTips` regardless, so concurrent heads are recovered
    // on the next local write. Changes that are not integrated are not held
    // yet, so only the part of the tree below them is served. The frame
    // bounds the size of whichever part is adopted.
    const servedId = this._refreshServedTree(changeId, changes);
    this._rememberTipNodes(changeId, changes);
    const adoptedFrameBytes =
      servedId !== undefined && this._lastSyncMessage?.changeId === servedId
        ? fetchOptions.frameBytes
        : undefined;

    assertStillActive();
    if (this._isStateApplicationBlocked()) {
      this._bootstrapCompactionDeferred = true;
    } else {
      await this._maybeCompact(undefined, adoptedFrameBytes);
    }
    this._trimKnownChanges();
  }

  /**
   * Update `_lastSyncMessage` so it reflects the served frontier of a
   * just-applied remote sync tree. Called by `_syncDocumentChanges()`
   * after the merge has succeeded.
   *
   * Replacement policy: only swap the cached message when the incoming
   * tree *subsumes* the prior cached root, so the served frontier the
   * loader binds against can only grow, never shrink:
   *   - `_lastSyncMessage` is `undefined` (relay peer, no local change
   *     yet): adopt the incoming directly so the relay peer does not serve
   *     an empty frontier.
   *   - prior `changeId` appears anywhere in the incoming tree (root or
   *     descendant): the incoming tree includes the prior root's coverage
   *     by construction, so it is safe to replace.
   *   - prior `changeId` is independent of the incoming tree (concurrent
   *     heads, neither subsumes the other): leave the cached message in
   *     place. The next local `_makeChange()` will bundle both heads via
   *     cross-links from `_recentTips`. This matches the trade-off
   *     documented on `_servedFrontier()` -- a load response only ever
   *     carries one tree, so accepting a single root is the existing
   *     contract.
   *
   * The cached message's `documentId` / `keychainChanges` fields are
   * preserved across the swap. Response-specific fields
   * (`signature`, `tips`, `tipsHash`) are dropped because they are
   * regenerated per-response by the load / security-advertise handlers; leaving
   * a stale value would be misleading at best, a wire-protocol violation
   * at worst.
   *
   * Idempotent and inexpensive: the subsumption check walks the incoming
   * tree once (bounded by sender compaction config); the field-level
   * replacement is O(1) reference swaps.
   *
   * @internal
   */
  private _refreshLastSyncMessageFromSync(
    receivedChangeId: string | undefined,
    receivedChanges: CRDTChangeNode<ChangesType>,
  ): void {
    // Defensive: if the incoming carries no root CID we cannot meaningfully
    // refresh the served frontier with it. (`computeServedFrontier` will
    // produce `[]` for the resulting `_lastSyncMessage` and we would simply
    // re-introduce the empty-served-frontier bug.)
    if (!receivedChangeId) return;

    const priorChangeId = this._lastSyncMessage?.changeId;

    // Case 1: no prior cached message -- adopt the incoming. A relay peer
    // with no local changes otherwise serves an empty payload because
    // `_lastSyncMessage` is `undefined`.
    if (!priorChangeId) {
      this._lastSyncMessage = {
        ...(this._lastSyncMessage || { documentId: this.documentPath, signatureContext: 'ordinary-sync-v1' as const }),
        changeId: receivedChangeId,
        changes: receivedChanges,
        // Drop response-specific fields; they are regenerated per-response.
        signature: undefined,
        tips: undefined,
        tipsHash: undefined,
      };
      return;
    }

    // Case 2: same root -- already up to date, nothing to do. (CIDs are
    // content-addressed so equal `changeId` implies the same subtree.)
    if (priorChangeId === receivedChangeId) return;

    // Case 3: prior root is embedded in the incoming tree -- the incoming
    // subsumes the prior. Replace.
    if (treeContainsCid(receivedChangeId, receivedChanges, priorChangeId)) {
      this._lastSyncMessage = {
        ...this._lastSyncMessage!,
        changeId: receivedChangeId,
        changes: receivedChanges,
        signature: undefined,
        tips: undefined,
        tipsHash: undefined,
      };
      return;
    }

    // Case 4: concurrent / independent roots. Leave the cached message
    // alone so we do not shrink served-frontier coverage. The next local
    // `_makeChange()` cross-links via `_recentTips`, recovering both heads.
  }

  /**
   * Walk the change tree and apply only ACL (reader/writer) nodes.
   * This is a lightweight pre-pass used before snapshot verification to
   * ensure writer keys are populated without applying document changes.
   * ACL merges are idempotent, so re-applying them in the subsequent
   * full _syncDocumentChanges() call is safe.
   */
  private _collectACLFromTree(
    node: CRDTChangeNode<ChangesType>,
    rootId?: string,
  ): {
    readonly aclEntries: BoundedChangeTreeEntry<ChangesType>[];
    readonly hasACLNodes: boolean;
    readonly changes: CRDTChangeNode<ChangesType>;
  } {
    const { entries, root: changes } = snapshotBoundedChangeTree(rootId, node, {
      canonicalizeNodeId: (nodeId) => CID.parse(nodeId).toString(),
    });
    // Reject conflicting descriptions of one content-addressed node before
    // the ACL pre-pass can apply any of them.
    validateRemoteSyncTreeAliases(rootId, changes);
    return {
      aclEntries: this._orderACLAncestorsFirst(
        entries.filter(
          ({ kind, change }) =>
            change !== undefined &&
            (kind === crdtWriterChangeNode || kind === crdtReaderChangeNode),
        ),
        ({ nodeId }) => nodeId,
        rootId,
        changes,
      ),
      hasACLNodes: entries.some(
        ({ kind }) =>
          kind === crdtWriterChangeNode || kind === crdtReaderChangeNode,
      ),
      changes,
    };
  }

  /** Reorder the ACL entries `select` names into causal-ancestors-first order. */
  private _orderACLAncestorsFirst<Entry>(
    entries: Entry[],
    select: (entry: Entry) => string | undefined,
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
  ): Entry[] {
    let selected = 0;
    for (const entry of entries) {
      if (select(entry) !== undefined && ++selected > 1) {
        return reorderByRank(entries, select, rankAncestorsFirst(rootId, root));
      }
    }
    return entries;
  }

  private async _applyCollectedACL(
    entries: readonly BoundedChangeTreeEntry<ChangesType>[],
    assertStillActive?: () => void,
    signal?: AbortSignal,
    signer?: string,
  ): Promise<void> {
    for (const { nodeId, kind, change } of entries) {
      assertStillActive?.();
      // A recorded ACL node is already merged.
      if (
        change === undefined ||
        (nodeId !== undefined && this._hashes?.has(nodeId) === true)
      )
        continue;
      if (kind === crdtWriterChangeNode || kind === crdtReaderChangeNode) {
        await this._mergeRemoteACL(
          kind,
          nodeId,
          change,
          signer,
          assertStillActive,
          signal,
        );
      }
      assertStillActive?.();
    }
  }

  /**
   * Merge a delivered ACL node. When the ACL binds actors, its authored
   * envelope must verify first; a node that fails is merged nowhere and
   * waits. A node whose changes depend on ACL history this replica lacks is
   * held outside the live ACL, counted against its author, and noted as
   * waiting, so it is not recorded and later deliveries still carry it. A
   * merge that changes the same ACL then merges the held changes whose
   * dependencies it may have supplied and records their nodes. Returns
   * whether `changes` are in the live ACL.
   */
  private async _mergeRemoteACL(
    kind: HeldACLKind,
    cid: string | undefined,
    changes: ChangesType,
    signer: string | undefined,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<boolean> {
    let bare = changes;
    let author = signer;
    if (this._aclActorBinding(this._aclOf(kind)) !== undefined) {
      try {
        ({ changes: bare, signer: author } = await this._admitACLChange(
          kind,
          changes,
        ));
      } catch (error) {
        if (!(error instanceof CRDTActorBindingError)) throw error;
        if (cid !== undefined) this._noteWaiting(cid, kind, undefined, true);
        return false;
      }
    }
    let changed: boolean | void;
    try {
      changed = await this._mergeACL(kind, bare, assertStillActive, signal);
    } catch (error) {
      if (!(error instanceof ACLMergeDependencyError)) throw error;
      if (cid === undefined) return false;
      // Hold without yielding: a concurrent merge that supplies the
      // dependency then finds this change held. One that already ran before
      // the hold is caught by `ready()`.
      this._holdACLChange(kind, cid, bare, author, error.ready);
      if (error.ready?.() !== false) {
        await this._mergeReadyHeldACL(kind, assertStillActive, signal);
      }
      return false;
    }
    if (cid !== undefined) this._heldACL?.release(cid);
    if (changed !== false) {
      await this._mergeReadyHeldACL(kind, assertStillActive, signal);
    }
    return true;
  }

  private _mergeACL(
    kind: HeldACLKind,
    changes: ChangesType,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<boolean | void> {
    return kind === crdtWriterChangeNode
      ? this._mergeWriters(changes, assertStillActive, signal)
      : this._mergeReaders(changes, assertStillActive, signal);
  }

  private _holdACLChange(
    kind: HeldACLKind,
    cid: string,
    changes: ChangesType,
    signer: string | undefined,
    ready: (() => boolean) | undefined,
  ): void {
    this._noteWaiting(cid, kind, undefined, true);
    this._heldACL ??= new HeldACLChanges();
    const held = this._heldACL.get(cid);
    if (held !== undefined) {
      held.ready = ready;
      return;
    }
    let byteLength = Number.POSITIVE_INFINITY;
    try {
      byteLength = this._changesSerializer.serializeChanges(changes).byteLength;
    } catch {}
    this._heldACL.hold({
      cid,
      kind,
      changes,
      signer: signer ?? '',
      byteLength,
      ready,
    });
  }

  /** Merge held changes of `kind` whose dependencies may have arrived. */
  private async _mergeReadyHeldACL(
    kind: HeldACLKind,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<void> {
    const held = this._heldACL;
    if (held === undefined) return;
    for (let progressed = true; progressed;) {
      progressed = false;
      for (const entry of held.ready(kind)) {
        // Taken out first, so a concurrent drain cannot merge it as well.
        if (held.release(entry.cid) === undefined) continue;
        try {
          await this._mergeACL(kind, entry.changes, assertStillActive, signal);
        } catch (error) {
          if (error instanceof ACLMergeDependencyError) {
            held.hold({ ...entry, ready: error.ready });
            continue;
          }
          if (!(error instanceof ACLMergeRejectedError)) throw error;
          continue;
        }
        this._recordRemoteChange(entry.cid, kind);
        this._trackTip(entry.cid, kind);
        (this._mergedHeldACL ??= []).push(entry.cid);
        progressed = true;
      }
    }
  }

  private _applyACLFromTree(
    node: CRDTChangeNode<ChangesType>,
  ): Promise<void> {
    const { aclEntries } = this._collectACLFromTree(node);
    return this._applyCollectedACL(aclEntries);
  }

  /**
   * Sanctioned wrapper around `_readers.merge` that also drains any
   * pending BeeKEM Welcomes parked by `handleBeeKEMWelcomeRequestData`
   * because the local user was not yet a reader. Centralizing the
   * post-merge drain here closes the readers-ACL / Welcome reordering
   * race regardless of which code path applied the ACL change.
   *
   * All ACL-merge call sites for the readers ACL must go through this
   * helper -- a bare `_readers.merge(...)` would silently skip the
   * drain, leaving a Welcome parked until the next merge (or TTL
   * eviction) and re-introducing the readers-ACL / Welcome reordering
   * wedge that this buffering / drain pair is designed to close.
   * During a bootstrap load, draining is deferred until the response passes
   * its completeness checks so buffered state cannot build on a partial ACL.
   *
   * Drain is scheduled through the mutation queue because accepting a
   * buffered Welcome mutates keychain and BeeKEM state. It remains
   * fire-and-forget so ACL-merge callers do not await a reentrant queue slot
   * while their enclosing `sync()` still owns the current one. Errors are
   * caught and logged so a malformed buffered Welcome cannot starve the
   * receive path.
   *
   * @internal
   */
  private async _mergeReaders(
    changes: ChangesType,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<boolean | void> {
    let applied = false;
    let changed: boolean | void = true;
    this._readerMutationsInFlight = (this._readerMutationsInFlight ?? 0) + 1;
    try {
      changed = await retryLoadACLConflict(async () => {
        if (this._readerPublicationsInFlight > 0) {
          throw new Error(
            `Cannot merge a remote reader ACL change for ${this.documentPath} ` +
              'while a staged local reader publication is in flight. Retry the ' +
              'sync through the document membership queue.',
          );
        }
        assertStillActive?.();
        return await this._awaitACLMerge(
          () => this._readers.merge(changes),
          signal,
          () => {
            applied = true;
          },
        );
      }, signal);
      assertStillActive?.();
    } catch (error) {
      if (applied) this._markDocumentStatePoisoned();
      throw error;
    } finally {
      this._readerMutationsInFlight--;
      if (changed !== false)
        this._readerACLVersion = (this._readerACLVersion ?? 0) + 1;
    }
    if (!this._isStateApplicationBlocked()) {
      this._schedulePendingWelcomeDrain();
    }
    return changed;
  }

  /**
   * Run a remote ACL merge under an optional load deadline. Only a certified
   * pre-mutation rejection leaves authorization determinate: any other
   * failure, or abandoning a merge that has not settled, poisons the document
   * instance because an opaque merge may already have changed membership.
   * `onApplied` runs as soon as the merge fulfils, before this call returns,
   * so callers can fail closed if a later check rejects the applied change.
   */
  private async _awaitACLMerge<T>(
    merge: () => T | PromiseLike<T>,
    signal: AbortSignal | undefined,
    onApplied: () => void,
  ): Promise<T> {
    let settled = false;
    let tracked: Promise<T> | undefined;
    try {
      tracked = Promise.resolve(merge()).finally(() => {
        settled = true;
      });
      void tracked.then(onApplied, () => undefined);
      return await awaitLoadWork(tracked, signal);
    } catch (error) {
      if (tracked && !settled) {
        void tracked.catch(() => undefined);
        this._markDocumentStatePoisoned();
      } else if (
        !(error instanceof ACLOperationInProgressError) &&
        !(error instanceof ACLMergeRejectedError) &&
        !(error instanceof ACLMergeDependencyError)
      ) {
        this._markDocumentStatePoisoned();
      }
      throw error;
    }
  }

  private _schedulePendingWelcomeDrain(): void {
    if (this._pendingWelcomes.size === 0) return;
    void this._runStateMutation(() => this._drainPendingWelcomesUnlocked())
      .catch(() => {
        console.error('Failed to drain pending BeeKEM Welcomes');
      });
  }

  /**
   * Whether application-level signing is enabled for this document's swarm.
   * Centralizes the `enableSigning` config check to avoid drift across many call sites.
   */
  private _isSigningEnabled(): boolean {
    return this.swarm.config?.enableSigning !== false;
  }

  private async _captureLoadSession(
    issuer?: PublicKey,
  ): Promise<InitialLoadSessionBase<PublicKey>> {
    const writerVersion = this._writerKeysVersion ?? 0;
    this._assertLoadWriterVersion(writerVersion);
    const commitments = issuer === undefined
      ? await captureTrustedLoadSecurityCommitments(
          this.documentPath, this.swarm.resolveLoadSecurityCommitments,
        )
      : undefined;
    const existingWriterKeys = issuer === undefined
      ? await this._getWriterKeys()
      : [issuer];
    const stableKeys = new Map<string, PublicKey>();
    const authorities = await captureInitialLoadSignerAuthorities({
      documentPath: this.documentPath,
      existingWriterKeys,
      resolveTrustedDocumentWriters: this.swarm.resolveTrustedDocumentWriters as
        ((path: string) => readonly PublicKey[] | Promise<readonly PublicKey[]>) | undefined,
      serializePublicKey: async (key) => {
        const snapshot = await this._startMembershipPublicKeySnapshot(
          key,
          'Initial load',
        );
        stableKeys.set(snapshot.serialized, snapshot.publicKey);
        return snapshot.serialized;
      },
    });
    this._assertLoadWriterVersion(writerVersion);
    const stableAuthorities = Object.freeze(authorities.map(({ authorityId }) => Object.freeze({
      authorityId, publicKey: stableKeys.get(authorityId)!,
    })));
    const captured = {
      authorities: stableAuthorities,
      trustedSigners: createInitialLoadSignerLookup(stableAuthorities),
      authenticationBudget: new InitialLoadAuthenticationBudget(),
      writerVersion,
      bootstrap: existingWriterKeys.length === 0,
    };
    return issuer === undefined
      ? Object.freeze({ ...captured, context: 'load-response-v4', commitments: commitments! })
      : Object.freeze({ ...captured, context: 'invitation-catch-up-v1' });
  }

  /**
   * Address a captured session to one responder's libp2p PeerId with a fresh
   * challenge. A response is accepted only when it echoes that challenge, so it
   * answers the one request this responder was sent.
   */
  private _addressLoadSession(
    session: InitialLoadSessionBase<PublicKey>,
    responder: string,
  ): InitialLoadSession<PublicKey> {
    validateInitialLoadResponder(responder);
    return Object.freeze({
      ...session,
      responder,
      challenge: createInitialLoadChallenge(),
    });
  }

  private async _serializeInitialLoadRequest(session: InitialLoadSession<PublicKey>): Promise<Uint8Array> {
    const signature = this._serializeSignature(await this._authProvider.sign(
      initialLoadRequestSignaturePayload(this.documentPath, session.challenge, session.responder),
      this._userKey,
    ));
    const request: CRDTLoadRequest = {
      documentId: this.documentPath, signature,
      loadChallenge: new Uint8Array(session.challenge),
      responder: session.responder,
    };
    const encoded = copyUnsharedUint8Array(
      this._loadMessageSerializer.serializeLoadRequest(request), 1,
      MAX_SHARED_PROTOCOL_REQUEST_BYTES, 'Initial load request',
    );
    if (request.documentId !== this.documentPath || request.signature !== signature ||
        request.responder !== session.responder ||
        !initialLoadChallengeEquals(session.challenge, request.loadChallenge)) {
      throw new Error('Initial load request changed during serialization');
    }
    this._assertLoadWriterVersion(session.writerVersion);
    return encoded;
  }

  private _assertLoadWriterVersion(writerVersion: number): void {
    if ((this._writerMutationsInFlight ?? 0) !== 0 ||
        (this._writerKeysVersion ?? 0) !== writerVersion) {
      throw new _LoadWriterVersionConflictError();
    }
  }

  /**
   * Identifies the reader and writer ACLs, distributed keys and bootstrap
   * state a load response is authorized against, or `undefined` while either
   * ACL is changing or state application is blocked. Every change to them
   * moves it.
   */
  private _loadResponseRevision(): string | undefined {
    if (
      (this._writerMutationsInFlight ?? 0) !== 0 ||
      (this._writerPublicationsInFlight ?? 0) !== 0 ||
      (this._readerMutationsInFlight ?? 0) !== 0 ||
      (this._readerPublicationsInFlight ?? 0) !== 0 ||
      this._isStateApplicationBlocked()
    )
      return undefined;
    return [
      this._writerKeysVersion ?? 0,
      this._readerACLVersion ?? 0,
      this._loadResponseKeysVersion ?? 0,
      this._bootstrapLoadApplicationRevision ?? 0,
    ].join(':');
  }

  /**
   * The blocks a loader of the captured state may fetch from this replica,
   * the bytes of state its load response carries, and the bytes it is likely
   * to take.
   */
  private _loadResponseFootprint(state: LoadResponseState<ChangesType>): {
    cids: string[];
    bytes: number;
    estimate: number;
  } {
    const entries =
      state.message?.changes === undefined
        ? []
        : collectBoundedChangeTree(state.message.changeId, state.message.changes);
    const cids = entries.flatMap(({ nodeId }) =>
      nodeId === undefined ? [] : [nodeId],
    );
    const boundary = state.snapshot?.lastChangeNodeCID;
    if (boundary !== undefined) cids.push(boundary);
    const bytes = loadResponseValueBytes([
      state.snapshot?.state,
      ...entries.map(({ change }) => change),
    ]);
    return { cids, bytes, estimate: estimateLoadResponseBytes(bytes) };
  }

  private _advertisedLoadResponses(): AdvertisedLoadResponses {
    return (this._advertisedLoadResponseCache ??= new AdvertisedLoadResponses(
      advertisedLoadResponseBudget(this.swarm),
    ));
  }

  /**
   * The load response this document advertised to exactly this request, if
   * its ACLs, keys and application security state are unchanged. While an ACL
   * change is in flight, it waits for the running state transition first.
   */
  private async _advertisedLoadResponse(
    request: CRDTLoadRequest,
  ): Promise<AdvertisedLoadResponse | undefined> {
    const responses = this._advertisedLoadResponseCache;
    if (responses === undefined) return undefined;
    const challenge = bytesToHex(cloneInitialLoadChallenge(request.loadChallenge));
    if (!responses.has(challenge, request.signature)) return undefined;
    if (this._loadResponseRevision() === undefined)
      await this._runStateMutation(async () => undefined, true);
    const advertised = responses.get(
      challenge,
      request.signature,
      this._loadResponseRevision(),
    );
    if (advertised === undefined) return undefined;
    const securityState = await captureTrustedLoadSecurityCommitments(
      this.documentPath,
      this.swarm.resolveLoadSecurityCommitments,
    );
    if (
      !loadSecurityCommitmentsEqual(
        securityState,
        advertised.securityState as LoadSecurityCommitments,
      )
    ) {
      responses.delete(challenge, request.signature);
      return undefined;
    }
    return advertised;
  }

  /**
   * Capture the state a load response serves between two state transitions,
   * ahead of those still queued. When the captured tree and snapshot cannot
   * convey every held change, a load whose request, started at `startedAt`,
   * has no time for the snapshot that covers them, as `_coversLoadInline`
   * decides, is served what this replica can serve now, and the snapshot is
   * taken in the background for later loads. Otherwise the snapshot is taken
   * first, once the spacing after the last one has passed; an invitation
   * catch-up, which needs every change, takes it first regardless. Returns
   * nothing, after warning, when that state alone exceeds the load limit.
   */
  private async _createLoadResponsePlan(
    request: CRDTLoadRequest,
    context: 'load-response-v4' | 'invitation-catch-up-v1',
    startedAt = Date.now(),
    onCapture?: (
      footprint: { cids: string[]; estimate: number },
      revision: string | undefined,
    ) => void,
  ): Promise<CRDTSyncMessage<ChangesType> | undefined> {
    const challenge = cloneInitialLoadChallenge(request.loadChallenge!);
    const complete = context === 'invitation-catch-up-v1';
    const { state, keychainChanges, unservable, bytes } =
      await this._runStateMutation(async () => {
        let captured = this._captureLoadResponseState();
        let unservable = await this._unservableChanges(true, captured);
        if (
          unservable > 0 &&
          !complete &&
          !this._coversLoadInline(startedAt) &&
          (await this._unservableChanges(false, captured)) === 0
        ) {
          await this._requestLoadCoverageUnlocked(unservable);
          unservable = 0;
        }
        if (
          unservable > 0 &&
          (complete || Date.now() >= this._loadCoverageNotBefore)
        ) {
          await this._coverLoadResponsesUnlocked();
          captured = this._captureLoadResponseState();
          unservable = await this._unservableChanges(true, captured);
        }
        if (unservable > 0 && !complete) {
          await this._requestLoadCoverageUnlocked(unservable);
          unservable = await this._unservableChanges(false, captured);
        }
        if (unservable > 0)
          return { state: captured, keychainChanges: undefined, unservable, bytes: 0 };
        const footprint = this._loadResponseFootprint(captured);
        if (footprint.bytes > MAX_DOCUMENT_LOAD_RESPONSE_SIZE)
          return { state: captured, keychainChanges: undefined, unservable, bytes: footprint.bytes };
        const keychainChanges = await this._keychainChangesForVisibility();
        onCapture?.(footprint, this._loadResponseRevision());
        return { state: captured, keychainChanges, unservable, bytes: footprint.bytes };
      }, true);
    if (unservable > 0) {
      console.warn(
        `[${this.documentPath}] Declining a load: this replica cannot serve ${unservable} of the changes its tree names`,
      );
      throw new Error('Load response names changes it cannot serve');
    }
    if (!this._loadResponseFits(bytes, ' in document state alone')) return undefined;
    const message = this._syncMessageFrom(context, state.message);
    delete message.signature;
    message.loadChallenge = challenge;
    message.keychainChanges = keychainChanges;
    if (message.keychainChanges === undefined) throw new Error('Load response requires keychain changes');
    if (state.snapshot) message.snapshot = state.snapshot;
    message.tips = computeServedFrontier(
      message.changeId, message.changes, message.snapshot?.lastChangeNodeCID,
    );
    if (context === 'load-response-v4') {
      const signerAuthority = await requireSerializePublicKey(
        this._authProvider, 'Initial-load signer',
      )(this._userPublicKey);
      validateInitialLoadSignerAuthority(signerAuthority);
      message.signerAuthority = signerAuthority;
      message.loadSecurityState = await captureTrustedLoadSecurityCommitments(
        this.documentPath, this.swarm.resolveLoadSecurityCommitments,
      );
    }
    return snapshotSyncMessageForContext<ChangesType>(message, context);
  }

  private async _loadResponseManifestHash(
    message: CRDTSyncMessage<ChangesType>,
    snapshotBytes?: Uint8Array,
  ): Promise<Uint8Array> {
    message = snapshotSyncMessageForContext<ChangesType>(message, 'load-response-v4');
    return loadResponseManifestHash({
      changeId: message.changeId,
      changes: message.changes,
      snapshot: message.snapshot === undefined ? undefined : {
        stateBytes: snapshotBytes ?? this._loadResponseSnapshotBytes(message)!,
        lastChangeNodeCID: message.snapshot.lastChangeNodeCID,
      },
      keychainChangesBytes: message.keychainChanges === undefined ? undefined :
        this._changesSerializer.serializeChanges(message.keychainChanges),
    });
  }

  public async handleLoadRequestData(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    return this._handleLoadRequestData(message, stream, 'load-response-v4', admission);
  }

  /**
   * Answer an invitation catch-up. `beforeResponse` runs after the response
   * state is captured and before it is sent; the response is declined when
   * it rejects.
   *
   * @internal
   */
  public async handleInvitationCatchUpRequestData(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
    beforeResponse?: () => Promise<void>,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    return this._handleLoadRequestData(
      message,
      stream,
      'invitation-catch-up-v1',
      admission,
      beforeResponse,
    );
  }

  /**
   * Whether a load request names this node's libp2p PeerId as its responder.
   * A peer that relays someone else's signed request cannot obtain an answer
   * from a writer the request was not addressed to.
   */
  private _isLoadRequestAddressedHere(message: CRDTLoadRequest): boolean {
    let localPeer: unknown;
    try {
      localPeer = this.libp2p.peerId?.toString();
    } catch {
      return false;
    }
    return typeof localPeer === 'string' && localPeer.length > 0 &&
      message.responder === localPeer;
  }

  private async _isLoadRequesterAuthorized(
    message: CRDTLoadRequest,
    retryConflicts = true,
  ): Promise<boolean> {
    return (await this._loadRequester(message, retryConflicts)) !== undefined;
  }

  /** The reader or writer key that signed a load request addressed here. */
  private async _loadRequester(
    message: CRDTLoadRequest,
    retryConflicts = true,
  ): Promise<PublicKey | undefined> {
    if (!message.signature || !this._isLoadRequestAddressedHere(message)) return undefined;

    let signature: Uint8Array;
    let requestBytes: Uint8Array;
    try {
      signature = this._deserializeSignature(message.signature);
      requestBytes = initialLoadRequestSignaturePayload(
        message.documentId, message.loadChallenge!, message.responder,
      );
    } catch {
      return undefined;
    }
    const authorizedKeys = (
      await Promise.all(
        retryConflicts
          ? [
              retryACLConflict(() => this._readers.users()),
              retryACLConflict(() => this._writers.users()),
            ]
          : [this._readers.users(), this._writers.users()],
      )
    ).flat();
    for (const key of authorizedKeys) {
      if (
        (await this._authProvider.verify(new Uint8Array(requestBytes), key, new Uint8Array(signature))) === true
      ) {
        return key;
      }
    }
    return undefined;
  }

  /**
   * Send a load response once the requester is still authorized. The
   * requester is rechecked against the current ACLs without the state queue,
   * and the response is dispatched only if no ACL changed meanwhile, so a
   * response does not wait behind queued frames. While an ACL is changing,
   * the recheck takes a queue slot instead. A response captured under
   * `capturedRevision` is declined once the ACLs have moved past it.
   */
  private async _sendAuthorizedLoadResponse(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    data: Iterable<Uint8Array>,
    bootstrapRevision: number,
    admission?: SharedProtocolHandlerAdmission,
    capturedRevision?: string,
  ): Promise<void> {
    const dispatch = (authorized: boolean, revision: string | undefined) => {
      if (
        !authorized ||
        (capturedRevision !== undefined && revision !== capturedRevision)
      ) {
        return writeStream(stream, [] as Iterable<Uint8Array>);
      }
      this._assertBootstrapResponseRevision(bootstrapRevision);
      return writeStream(stream, data);
    };
    for (;;) {
      if (!isSharedProtocolHandlerActive(admission)) return;
      const revision = this._loadResponseRevision();
      if (revision === undefined) break;
      let authorized: boolean;
      try {
        authorized = await this._isLoadRequesterAuthorized(message, false);
      } catch (error) {
        if (!(error instanceof ACLOperationInProgressError)) throw error;
        await error.waitForSettlement();
        continue;
      }
      if (!isSharedProtocolHandlerActive(admission)) return;
      if (revision !== this._loadResponseRevision()) break;
      await dispatch(authorized, revision);
      return;
    }
    for (;;) {
      let conflict: ACLOperationInProgressError | undefined;
      const queued = await this._runStateMutation(async () => {
        if (!isSharedProtocolHandlerActive(admission)) return;
        // A provider-reported conflict cannot be awaited while this operation
        // owns the document FIFO. Release the queue, wait for settlement, and
        // re-authorize in a fresh queue slot.
        let authorized: boolean;
        try {
          authorized = await this._isLoadRequesterAuthorized(message, false);
        } catch (error) {
          if (!(error instanceof ACLOperationInProgressError)) throw error;
          conflict = error;
          return;
        }
        if (!isSharedProtocolHandlerActive(admission)) return;
        return { completion: dispatch(authorized, this._loadResponseRevision()) };
      });
      if (conflict === undefined) {
        await queued?.completion;
        return;
      }
      await (conflict as ACLOperationInProgressError).waitForSettlement();
      if (!isSharedProtocolHandlerActive(admission)) return;
    }
  }

  /**
   * Returns the current list of authorized writer public keys, populating
   * the document-scoped cache on miss. Callers must not mutate the result.
   * The cache is invalidated by `_mergeWriters` and
   * `_publishPreparedWriterChange` -- the only sanctioned mutation paths for
   * `_writers`.
   *
   * Race-safety has two layers:
   *  - Mutation-in-flight bypass: while `_writerMutationsInFlight > 0`,
   *    skip the cache entirely. Some ACLs mutate their backing state
   *    before their `add`/`remove` Promise resolves, so the cached list
   *    can be stale even though the post-await invalidation has not yet
   *    run. Bypassing forces a fresh `users()` read each call until all
   *    mutations have finished and the cache is re-populated by a clean
   *    miss.
   *  - Version check on cache fill: capture `_writerKeysVersion` before
   *    awaiting. If the version advances mid-fetch, the fetched list
   *    reflects the *pre*-invalidation ACL and is unsafe to return --
   *    discard it and loop. The loop converges once a fetch completes
   *    with no intervening invalidation; under continuous invalidation
   *    it would spin, but invalidations are bounded (one per ACL
   *    mutation) and not adversarial.
   */
  private async _getWriterKeys(): Promise<ReadonlyArray<PublicKey>> {
    while (true) {
      if (
        this._writerMutationsInFlight === 0 &&
        this._cachedWriterKeys !== null
      ) {
        return this._cachedWriterKeys;
      }
      const versionAtStart = this._writerKeysVersion;
      const fetched = await retryACLConflict(() => this._writers.users());
      // Only commit to the cache if (a) the version is still current AND
      // (b) no mutations are in flight. Either condition means the fetch
      // could be racing a still-incomplete mutation; in that case return
      // the freshly fetched list to the caller but leave the cache null
      // so the next caller re-fetches.
      if (
        this._writerKeysVersion === versionAtStart &&
        this._writerMutationsInFlight === 0
      ) {
        this._cachedWriterKeys = fetched;
        return fetched;
      }
      if (this._writerKeysVersion !== versionAtStart) {
        // Version advanced during fetch -- the fetched list reflects the
        // pre-invalidation ACL. Discard it and retry with the post-
        // invalidation state to avoid handing a stale list to signature
        // verification.
        continue;
      }
      // Mutation still in flight but version unchanged: the fetched list
      // reflects whatever the ACL exposed at this moment, which is the
      // best the caller can get. Don't cache (so subsequent reads see
      // the post-mutation state once it lands), but return the value.
      return fetched;
    }
  }

  /** Bump the writer-keys version so any in-flight `_getWriterKeys` aborts
   *  its assignment, and clear the cache for the next caller. */
  private _invalidateWriterKeyCache(): void {
    this._cachedWriterKeys = null;
    this._writerKeysVersion++;
  }

  /**
   * Run a writer-ACL mutation under a guard that closes the gap between
   * "underlying ACL state has changed" and "_getWriterKeys reflects the
   * change." We invalidate the cache *before* the mutation (so any
   * concurrent `_getWriterKeys` re-fetches against whatever state the
   * ACL exposes at that moment) AND set a mutation-in-flight flag that
   * forces `_getWriterKeys` to bypass the cache entirely while the
   * mutation runs. Both bookkeeping operations live in the prelude/
   * finally so they cannot drift out of sync with the underlying call.
   */
  private async _runWriterMutation<T>(op: () => Promise<T> | T): Promise<T> {
    this._writerMutationsInFlight++;
    this._invalidateWriterKeyCache();
    try {
      return await op();
    } finally {
      this._writerMutationsInFlight--;
      // Invalidate again post-mutation: the underlying ACL is now
      // authoritative and any value that landed in the cache during the
      // window must be discarded. Idempotent and cheap.
      this._invalidateWriterKeyCache();
    }
  }

  /**
   * Apply a writer ACL change and invalidate the cached key list unless the
   * ACL reports that the merge left its state unchanged. Ordinary sync
   * re-merges every inline writer node, so treating those re-merges as writer
   * changes would spuriously invalidate loads and tip votes verified against
   * the same writer set.
   */
  private async _mergeWriters(
    changes: ChangesType,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<boolean | void> {
    // Keep the mutation marker set while a transient ACL conflict settles and
    // the synchronous `merge()` is retried. A fetch that started before the
    // merge captured the old version and retries if the post-merge
    // invalidation below runs.
    let changed: boolean | void = true;
    let applied = false;
    this._writerMutationsInFlight++;
    try {
      changed = await retryLoadACLConflict(async () => {
        if (this._writerPublicationsInFlight > 0) {
          throw new Error(
            `Cannot merge a remote writer ACL change for ${this.documentPath} ` +
              'while a staged local writer publication is in flight. Retry the ' +
              'sync through the document membership queue.',
          );
        }
        assertStillActive?.();
        return await this._awaitACLMerge(
          () => this._writers.merge(changes),
          signal,
          () => {
            applied = true;
          },
        );
      }, signal);
      assertStillActive?.();
    } catch (error) {
      if (applied) this._markDocumentStatePoisoned();
      throw error;
    } finally {
      this._writerMutationsInFlight--;
      if (changed !== false) this._invalidateWriterKeyCache();
    }
    return changed;
  }

  /** Stage a writer addition without changing live authorization. */
  private async _prepareWriterAdd(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedWriterChange<ChangesType>> {
    const prepareAdd = capturePreparedDataMethod(
      this._writers,
      'prepareAdd',
      'Writer ACL prepareAdd',
    );
    const prepared = await this._stageACLChange(crdtWriterChangeNode, () =>
      retryACLConflict(() =>
        documentReflectApply(prepareAdd.method, prepareAdd.receiver, [
          publicKey,
        ]),
      ),
    );
    return this._capturePreparedWriterChange(prepared, 'addition');
  }

  /** Stage a writer removal without changing live authorization. */
  private async _prepareWriterRemove(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedWriterChange<ChangesType>> {
    const prepareRemove = capturePreparedDataMethod(
      this._writers,
      'prepareRemove',
      'Writer ACL prepareRemove',
    );
    const prepared = await this._stageACLChange(crdtWriterChangeNode, () =>
      retryACLConflict(() =>
        documentReflectApply(prepareRemove.method, prepareRemove.receiver, [
          publicKey,
        ]),
      ),
    );
    return this._capturePreparedWriterChange(prepared, 'removal');
  }

  /** Capture a staged writer delta and its synchronous commit by identity. */
  private _capturePreparedWriterChange(
    prepared: unknown,
    changeName: 'addition' | 'removal',
  ): CapturedPreparedWriterChange<ChangesType> {
    const changes = preparedDataProperty(
      prepared,
      'changes',
      `Prepared writer ACL ${changeName} changes`,
    );
    if (!changes.found) {
      throw new TypeError(
        `Prepared writer ACL ${changeName} must provide changes`,
      );
    }
    const commit = capturePreparedDataMethod(
      prepared,
      'commit',
      `Prepared writer ACL ${changeName} commit`,
    );
    return {
      changes: changes.value as ChangesType,
      commit,
    };
  }

  /** Stage and capture a reader addition without changing live authorization. */
  private async _prepareReaderAdd(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedReaderChange<ChangesType>> {
    const prepareAdd = capturePreparedDataMethod(
      this._readers,
      'prepareAdd',
      'Reader ACL prepareAdd',
    );
    const prepared = await this._stageACLChange(crdtReaderChangeNode, () =>
      retryACLConflict(() =>
        documentReflectApply(prepareAdd.method, prepareAdd.receiver, [
          publicKey,
        ]),
      ),
    );
    const changes = preparedDataProperty(
      prepared,
      'changes',
      'Prepared reader ACL changes',
    );
    if (!changes.found) {
      throw new TypeError('Prepared reader ACL change must provide changes');
    }
    return {
      changes: changes.value as ChangesType,
      claimCommit: capturePreparedDataMethod(
        prepared,
        'claimCommit',
        'Prepared reader ACL claimCommit',
      ),
    };
  }

  /** Stage and capture a reader removal without changing live authorization. */
  private async _prepareReaderRemove(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedReaderChange<ChangesType>> {
    const prepareRemove = capturePreparedDataMethod(
      this._readers,
      'prepareRemove',
      'Reader ACL prepareRemove',
    );
    const prepared = await this._stageACLChange(crdtReaderChangeNode, () =>
      retryACLConflict(() =>
        documentReflectApply(prepareRemove.method, prepareRemove.receiver, [
          publicKey,
        ]),
      ),
    );
    const changes = preparedDataProperty(
      prepared,
      'changes',
      'Prepared reader ACL changes',
    );
    if (!changes.found) {
      throw new TypeError('Prepared reader ACL change must provide changes');
    }
    return {
      changes: changes.value as ChangesType,
      claimCommit: capturePreparedDataMethod(
        prepared,
        'claimCommit',
        'Prepared reader ACL claimCommit',
      ),
    };
  }

  /** Stage and capture the epoch-key side of a reader revocation. */
  private async _prepareReaderRevocationEpoch(
    epochId: Uint8Array,
    documentKey: DocumentKey,
  ): Promise<CapturedDataMethod> {
    const prepareProperty = preparedDataProperty(
      this._keychain,
      'prepareEpochKey',
      'Reader revocation keychain prepareEpochKey',
    );
    if (!prepareProperty.found || typeof prepareProperty.value !== 'function') {
      throw new TypeError(
        `Cannot remove reader from "${this.documentPath}": ` +
          'Keychain.prepareEpochKey must be a function',
      );
    }
    const prepared = await documentReflectApply(
      prepareProperty.value,
      this._keychain,
      [epochId, documentKey],
    );
    return capturePreparedDataMethod(
      prepared,
      'claimCommit',
      'Prepared reader-revocation epoch claimCommit',
    );
  }

  /** Invoke a captured provider claim and fail closed if its state is uncertain. */
  private _claimPreparedCommit(
    claimCommit: CapturedDataMethod,
    label: string,
  ): CapturedCommitFinalizer {
    try {
      return invokePreparedCommitClaim(claimCommit, label);
    } catch (error) {
      // Once a custom claim method is invoked it may have mutated provider
      // state before throwing or returning an invalid asynchronous shape.
      this._markDocumentStatePoisoned();
      throw error;
    }
  }

  /** Publish a staged writer change, then commit it before local handlers run. */
  private async _publishPreparedWriterChange(
    prepared: CapturedPreparedWriterChange<ChangesType>,
    operation: string,
  ): Promise<void> {
    this._writerPublicationsInFlight++;
    try {
      const changes = await this._authorACLChange(
        crdtWriterChangeNode,
        prepared.changes,
      );
      await this._runWriterMutation(() =>
        this._makeChange(changes, crdtWriterChangeNode, {
          operation,
          commit: () => {
            finalizePreparedCommitClaim(
              {
                receiver: prepared.commit.receiver,
                finalize: prepared.commit.method,
              },
              'Writer ACL staged commit',
            );
            // Commit is synchronous, so this version bump is the first
            // observable step after live writer membership changes. Any
            // users() read started against the pre-commit ACL must retry
            // instead of returning that stale snapshot during handlers.
            this._invalidateWriterKeyCache();
          },
        }),
      );
    } finally {
      this._writerPublicationsInFlight--;
    }
  }

  /** Publish a staged reader change, then run its composed local commit. */
  private async _publishPreparedReaderChange(
    prepared: CapturedPreparedReaderChange<ChangesType>,
    operation: string,
    commit: () => void,
  ): Promise<void> {
    this._readerPublicationsInFlight++;
    try {
      const changes = await this._authorACLChange(
        crdtReaderChangeNode,
        prepared.changes,
      );
      await this._makeChange(changes, crdtReaderChangeNode, {
        operation,
        commit,
      });
    } finally {
      this._readerPublicationsInFlight--;
      this._readerACLVersion = (this._readerACLVersion ?? 0) + 1;
    }
  }

  /** Reconstruct a detached identity from its canonical encoding. */
  private async _snapshotMembershipPublicKey(
    publicKey: PublicKey,
    featureName: string,
    serializePublicKey: (publicKey: PublicKey) => Promise<string>,
    deserializePublicKey: (serialized: string) => Promise<PublicKey>,
  ): Promise<{ publicKey: PublicKey; serialized: string }> {
    const serialized: unknown = await serializePublicKey(publicKey);
    assertCanonicalACLIdentity(serialized);
    const mutableIdentity =
      (typeof publicKey === 'object' && publicKey !== null) ||
      typeof publicKey === 'function';
    const stablePublicKey = await deserializePublicKey(serialized);
    if (mutableIdentity && stablePublicKey === publicKey) {
      throw new Error(
        `${featureName} requires AuthProvider.deserializePublicKey to ` +
          'return a detached identity',
      );
    }
    if ((await serializePublicKey(stablePublicKey)) !== serialized) {
      throw new Error(
        `${featureName} rejected a non-canonical public-key round trip`,
      );
    }
    return { publicKey: stablePublicKey, serialized };
  }

  /**
   * Resolve the identity codecs synchronously, then start caller-input capture
   * before waiting for the mutation queue.
   */
  private _startMembershipPublicKeySnapshot(
    publicKey: PublicKey,
    featureName: string,
  ): Promise<{ publicKey: PublicKey; serialized: string }> {
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      featureName,
    );
    const deserializePublicKey = requireDeserializePublicKey(
      this._authProvider,
      featureName,
    );
    const snapshot = this._snapshotMembershipPublicKey(
      publicKey,
      featureName,
      serializePublicKey,
      deserializePublicKey,
    );
    void snapshot.catch(() => undefined);
    return snapshot;
  }

  /** Verify against current writers, reporting the signer to `verified`. */
  private async _verifyWriterSignature(
    raw: Uint8Array,
    signature: string,
    verified?: { signer?: PublicKey },
  ) {
    if (!this._isSigningEnabled()) {
      return true;
    }
    const signer = await this._writerSigner(raw, signature);
    if (verified !== undefined) verified.signer = signer;
    return signer !== undefined;
  }

  private async _serializeFrameSigner(
    signer: PublicKey,
  ): Promise<string | undefined> {
    try {
      return await requireSerializePublicKey(
        this._authProvider,
        'Held ACL changes',
      )(signer);
    } catch {
      return undefined;
    }
  }

  /** The current writer whose key verifies `signature` over `raw`. */
  private async _writerSigner(
    raw: Uint8Array,
    signature: string,
  ): Promise<PublicKey | undefined> {
    const writerKeys = await this._getWriterKeys();
    // Short-circuit: with no writers, no signature can verify. Avoids the
    // base64 decode for an unverifiable input.
    if (writerKeys.length === 0) {
      return undefined;
    }
    // Malformed base64 throws inside js-base64. A bad signature must surface
    // as a verification failure, not an exception -- the topic validator path
    // turns thrown errors into Ignore (effectively dropping the message
    // silently), which is a DoS surface for malformed input. Treat decode
    // failure as `false`.
    let signatureBytes: Uint8Array;
    try {
      signatureBytes = this._deserializeSignature(signature);
    } catch {
      return undefined;
    }
    return findMemberSignatureKey(writerKeys, (writerKey) =>
      this._authProvider.verify(
        new Uint8Array(raw),
        writerKey,
        new Uint8Array(signatureBytes),
      ),
    );
  }

  /**
   * Verify a snapshot signature by trying every authorized writer key.
   */
  private async _verifySnapshotSignature(payload: Uint8Array, signature: Uint8Array) {
    if (!this._isSigningEnabled()) {
      return true;
    }

    const writerKeys = await this._getWriterKeys();
    return verifyMemberSignature(writerKeys, (writerKey) =>
      this._authProvider.verify(payload, writerKey, signature),
    );
  }

  /**
   * Check, before any state is applied, that a quorum-bound first load's
   * snapshot will pass the apply-time check: a signature by a writer that the
   * response's CID-validated writer blocks establish. The blocks are decoded
   * into an isolated ACL with keys from a staged, uncommitted keychain merge,
   * so no live state changes. The payload is charged to the session budget
   * once and verified against each distinct writer key, the response signer
   * first.
   */
  /**
   * Whether a load's served snapshot verifies against the current writer ACL
   * and binds its actors, checked before the load changes any state.
   */
  private async _servedSnapshotVerifies(
    snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
    signal?: AbortSignal,
  ): Promise<boolean> {
    try {
      const payload = this._buildSnapshotSignPayload(
        this._changesSerializer.serializeChanges(snapshot.state),
        snapshot.lastChangeNodeCID,
        snapshot.timestamp,
        snapshot.compactedCount,
        snapshot.includes,
      );
      if (
        !(await awaitLoadWork(
          this._verifySnapshotSignature(payload, snapshot.signature),
          signal,
        ))
      )
        return false;
      if (this._actorBinding() !== undefined)
        await awaitLoadWork(this._verifySnapshotActors(snapshot.state), signal);
      return true;
    } catch {
      throwIfLoadAborted(signal);
      return false;
    }
  }

  /**
   * Whether a recipient would accept `snapshot` from this replica: the
   * current writers verify it. One that a since-removed writer signed no
   * longer verifies, though this replica adopted it while that writer could
   * sign.
   */
  private async _isSnapshotServable(
    snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
  ): Promise<boolean> {
    const writers = await this._getWriterKeys();
    const checked = this._snapshotServable;
    if (checked?.snapshot === snapshot && checked.writers === writers)
      return checked.verifies;
    const verifies = await this._servedSnapshotVerifies(snapshot);
    this._snapshotServable = { snapshot, writers, verifies };
    return verifies;
  }

  private async _isServedSnapshotSignedByServedWriter(
    session: InitialLoadSession<PublicKey>,
    message: CRDTSyncMessage<ChangesType>,
    prefetchedBlocks: ReadonlyMap<string, Uint8Array>,
    signal?: AbortSignal,
  ): Promise<boolean> {
    if (!this._isSigningEnabled()) return true;
    const snapshot = message.snapshot;
    if (snapshot === undefined) return false;
    let payload: Uint8Array;
    let signature: Uint8Array;
    try {
      payload = this._buildSnapshotSignPayload(
        this._changesSerializer.serializeChanges(snapshot.state),
        snapshot.lastChangeNodeCID,
        snapshot.timestamp,
        snapshot.compactedCount,
        snapshot.includes,
      );
      signature = copyUnsharedUint8Array(
        snapshot.signature,
        1,
        MAX_INITIAL_LOAD_AUTHENTICATION_SIGNATURE_BYTES,
        'Load snapshot signature',
      );
    } catch {
      return false;
    }
    if (
      payload.byteLength > MAX_INITIAL_LOAD_AUTHENTICATION_PAYLOAD_BYTES ||
      !session.authenticationBudget.reserve(payload.byteLength)
    ) {
      return false;
    }
    try {
      const writers = await this._writersEstablishedByLoadResponse(
        message,
        prefetchedBlocks,
        signal,
      );
      const serialize = requireSerializePublicKey(
        this._authProvider,
        'Load snapshot signer',
      );
      const seen = new Set<string>();
      const candidates: PublicKey[] = [];
      for (const writer of writers) {
        const authority = await serialize(writer);
        if (seen.has(authority)) continue;
        seen.add(authority);
        if (authority === message.signerAuthority) candidates.unshift(writer);
        else candidates.push(writer);
      }
      for (const writer of candidates) {
        throwIfLoadAborted(signal);
        if (
          (await this._authProvider.verify(
            new Uint8Array(payload),
            writer,
            new Uint8Array(signature),
          )) === true
        ) {
          if (this._actorBinding() !== undefined)
            await awaitLoadWork(
              this._verifySnapshotActors(snapshot.state),
              signal,
            );
          return true;
        }
      }
    } catch {
      throwIfLoadAborted(signal);
    }
    return false;
  }

  /**
   * The writer set that applying a load response's writer blocks to an empty
   * ACL would produce, computed in an isolated ACL instance. It is empty when
   * a writer block depends on history the response does not carry.
   */
  private async _writersEstablishedByLoadResponse(
    message: CRDTSyncMessage<ChangesType>,
    prefetchedBlocks: ReadonlyMap<string, Uint8Array>,
    signal?: AbortSignal,
  ): Promise<PublicKey[]> {
    const staged =
      message.keychainChanges === undefined
        ? undefined
        : this._keychain.prepareMerge(message.keychainChanges);
    if (staged !== undefined) {
      await awaitLoadWork(staged.hydrateKeys(), signal);
    }
    const getKey = (keyID: Uint8Array): DocumentKey | undefined =>
      staged?.getKey(keyID) ?? this._keychain.getKey(keyID);
    const writers = this._aclProvider.initialize();
    if (message.changes !== undefined) {
      const entries = collectBoundedChangeTree(
        message.changeId,
        message.changes,
      );
      const decoded = new Set<string>();
      const changes: ChangesType[] = [];
      for (const { nodeId, kind } of this._orderACLAncestorsFirst(
        entries,
        ({ nodeId, kind }) =>
          kind === crdtWriterChangeNode ? nodeId : undefined,
        message.changeId,
        message.changes,
      )) {
        if (kind !== crdtWriterChangeNode || nodeId === undefined) continue;
        const block = prefetchedBlocks.get(nodeId);
        if (block === undefined || decoded.has(nodeId)) continue;
        decoded.add(nodeId);
        const change = await this._decodeBlock(
          CID.parse(nodeId),
          block,
          signal,
          getKey,
        );
        if (this._aclActorBinding(writers) === undefined) {
          changes.push(change);
          continue;
        }
        try {
          changes.push(
            (await this._verifyACLChange(crdtWriterChangeNode, writers, change))
              .changes,
          );
        } catch (error) {
          if (!(error instanceof CRDTActorBindingError)) throw error;
        }
      }
      // A writer change still waiting for history would leave the set
      // partial, so no writer is established.
      if (mergeACLChanges(writers, changes).length > 0) return [];
    }
    return writers.users();
  }

  /** The ACL nodes the tree at `rootId` cites and nowhere carries inline. */
  private _citedACLNodes(
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
  ): string[] {
    const acl = new Set<string>();
    for (const { nodeId, kind } of collectBoundedChangeTree(rootId, root))
      if (
        nodeId !== undefined &&
        (kind === crdtWriterChangeNode || kind === crdtReaderChangeNode)
      )
        acl.add(nodeId);
    return citedWithoutChanges(rootId, root).filter((cid) => acl.has(cid));
  }

  private async _signAsWriter(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<string> {
    if (!this._isSigningEnabled()) {
      return '';
    }

    return this._signAsWriterUnconditional(message);
  }

  /**
   * Sign a sync message as a writer **regardless of the swarm-wide
   * `enableSigning` config**. Used by initial loads, security advertisements,
   * and membership-control paths, which always require writer authentication.
   *
   * SECURITY: callers that go through `_signAsWriter` should keep doing
   * so -- it preserves the existing `enableSigning` toggle for normal
   * sync-message signing. Only paths that have a documented "writer-auth
   * is mandatory" requirement should use the unconditional variant.
   */
  private async _signAsWriterUnconditional(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<string> {
    const { signature: oldSignature, ...messageWithoutSignature } = message;

    const raw = this._syncMessageSerializer.serializeSyncMessage(
      messageWithoutSignature,
    );
    const rawSignature = await this._authProvider.sign(raw, this._userKey);
    return this._serializeSignature(rawSignature);
  }

  /**
   * Sign a BeeKEM Welcome as a writer. Unlike `_signAsWriter`, this is
   * NOT gated on the swarm-wide `enableSigning` config: Welcomes are
   * always writer-authenticated, regardless of whether document-change
   * signing is enabled (see `beekem-welcome-handler.ts` for the receive
   * side and the SECURITY NOTE there for the threat model).
   */
  private async _signWelcomeAsWriter(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<string> {
    return this._signAsWriterUnconditional(message);
  }

  /**
   * Verify a writer signature on a membership-control message. Unlike
   * `_verifyWriterSignature`, this is NOT gated on the swarm-wide
   * `enableSigning` config.
   */
  private async _verifyMembershipWriterSignature(
    raw: Uint8Array,
    signature: string,
    verified?: { signer?: PublicKey },
  ): Promise<boolean> {
    const writerKeys = await this._getWriterKeys();
    if (writerKeys.length === 0) {
      return false;
    }
    let signatureBytes: Uint8Array;
    try {
      signatureBytes = this._deserializeSignature(signature);
    } catch {
      return false;
    }
    const signer = await findMemberSignatureKey(writerKeys, (writerKey) =>
      this._authProvider.verify(
        new Uint8Array(raw),
        writerKey,
        new Uint8Array(signatureBytes),
      ),
    );
    if (verified !== undefined) verified.signer = signer;
    return signer !== undefined;
  }

  /**
   * Authenticate a membership-control message against the current writer
   * ACL. The unsigned bytes must be unchanged and the writer ACL version
   * must be unchanged after verification.
   */
  private async _authenticateMembershipMessage(
    message: CRDTSyncMessage<ChangesType>,
    context: Extract<SyncMessageContext, 'beekem-path-update-v2'>,
  ): Promise<
    | {
        kind: 'authenticated';
        writerKeysVersion: number;
        raw: Uint8Array;
        signature: Uint8Array;
      }
    | {
        kind: 'missing-signature' | 'malformed' | 'invalid-signature' | 'changed';
      }
  > {
    const signature = message.signature;
    if (!signature) return { kind: 'missing-signature' };
    let unsigned: CRDTSyncMessage<ChangesType>;
    let expected: CRDTSyncMessage<ChangesType>;
    let raw: Uint8Array;
    const serialize = (): Uint8Array =>
      copyUnsharedUint8Array(
        this._syncMessageSerializer.serializeSyncMessage(unsigned),
        1,
        MAX_SHARED_PROTOCOL_REQUEST_BYTES,
        'Unsigned membership message',
      );
    try {
      const { signature: _signature, ...detached } =
        snapshotSyncMessageForContext<ChangesType>(message, context);
      unsigned = detached;
      expected = snapshotSyncMessageForContext<ChangesType>(
        unsigned,
        context,
        { retainCryptoKeys: true },
      );
      raw = serialize();
    } catch {
      return { kind: 'malformed' };
    }
    if (!syncMessageMatchesSnapshot(expected, unsigned, context)) {
      return { kind: 'malformed' };
    }
    const writerKeysVersion = this._writerKeysVersion;
    if ((await this._verifyMembershipWriterSignature(raw, signature)) !== true) {
      return { kind: 'invalid-signature' };
    }
    let rawAfterVerification: Uint8Array;
    try {
      rawAfterVerification = serialize();
    } catch {
      return { kind: 'changed' };
    }
    if (
      !equalBytes(raw, rawAfterVerification) ||
      this._writerKeysVersion !== writerKeysVersion
    ) {
      return { kind: 'changed' };
    }
    return {
      kind: 'authenticated',
      writerKeysVersion,
      raw,
      signature: this._deserializeSignature(signature),
    };
  }

  /**
   * Require a PathUpdate signer to own its sender leaf. Only the local leaf and
   * readers registered by this replica have an authenticated owner.
   */
  private async _isSignedBySenderLeafOwner(
    senderLeafIndex: number,
    authentication: {
      readonly writerKeysVersion: number;
      readonly raw: Uint8Array;
      readonly signature: Uint8Array;
    },
  ): Promise<boolean> {
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'BeeKEM PathUpdateV2 sender',
    );
    let owner: string | undefined;
    if (senderLeafIndex === this._beekem?.myLeafIndex) {
      owner = await serializePublicKey(this._userPublicKey);
    } else {
      for (const [identity, leafIndex] of this._readerLeafIndices) {
        if (leafIndex !== senderLeafIndex) continue;
        if (owner !== undefined) return false;
        owner = identity;
      }
    }
    if (owner === undefined) return false;
    for (const writer of await this._getWriterKeys()) {
      if ((await serializePublicKey(writer)) !== owner) continue;
      const verified = await this._authProvider.verify(
        new Uint8Array(authentication.raw),
        writer,
        new Uint8Array(authentication.signature),
      );
      return (
        verified === true &&
        this._writerKeysVersion === authentication.writerKeysVersion
      );
    }
    return false;
  }

  private _encoder = new TextEncoder();

  /**
   * Build a shared-protocol request: 4-byte big-endian path length, UTF-8
   * document path, then `parts`. Validates the path and the frame size
   * before allocating the frame.
   */
  private _buildPathPrefixedFrame(
    protocol: string,
    ...parts: Uint8Array[]
  ): Uint8Array {
    const pathBytes = this._encoder.encode(this.documentPath);
    if (pathBytes.length === 0 || pathBytes.length > MAX_DOCUMENT_PATH_LENGTH) {
      throw new Error(
        `Document path "${this.documentPath}" encoded length (${pathBytes.length}) exceeds ` +
          `the maximum allowed path length (${MAX_DOCUMENT_PATH_LENGTH} bytes) for the ${protocol} protocol`,
      );
    }
    const pathHeader = new Uint8Array(4);
    new DataView(pathHeader.buffer).setUint32(0, pathBytes.length, false);
    let frameLength = pathHeader.byteLength + pathBytes.byteLength;
    for (const part of parts) frameLength += part.byteLength;
    assertSharedProtocolRequestSize(
      frameLength,
      `${protocol} shared protocol request`,
    );
    return concatBytes([pathHeader, pathBytes, ...parts]);
  }

  private _deserializeSignature(signature: string): Uint8Array {
    return Base64.toUint8Array(signature);
  }

  private _serializeSignature(signature: Uint8Array): string {
    return Base64.fromUint8Array(signature);
  }

  private async _makeChange(
    changes: ChangesType,
    kind: CRDTChangeNodeKind = crdtDocumentChangeNode,
    postPublishCommit?: PostPublishCommit,
  ) {
    // Every later frame carries this change inline, so one change may use at
    // most half a frame. Refuse it before a block is stored or signed.
    if (kind === crdtDocumentChangeNode) {
      const ownFrameBytes = this._changeFrameBytes(changes, kind);
      if (ownFrameBytes > MAX_CHANGE_FRAME_BYTES)
        throw new GossipFrameLimitError(ownFrameBytes, MAX_CHANGE_FRAME_BYTES);
    }
    try {
      await this._makeChangeOnce(changes, kind, postPublishCommit);
      return;
    } catch (error) {
      // No change within that limit is refused for retained size: the tree is
      // compacted and the change published again from scratch.
      if (
        !(error instanceof GossipFrameLimitError) ||
        !(await this._compactRetainedTree())
      )
        throw error;
    }
    const compacted = this._lastSyncMessage;
    try {
      await this._makeChangeOnce(changes, kind, postPublishCommit);
    } catch (error) {
      // The snapshot holds the unpublished edit, so it cannot be discarded.
      if (
        kind !== crdtDocumentChangeNode ||
        error instanceof GossipFrameLimitError ||
        this._lastSyncMessage !== compacted
      )
        throw error;
      throw this._retireAfterUnrecoverableRollback(error);
    }
  }

  private async _makeChangeOnce(
    changes: ChangesType,
    kind: CRDTChangeNodeKind,
    postPublishCommit?: PostPublishCommit,
  ) {
    // A staged ACL change does not mutate live authorization until publication
    // resolves. Every caller supplying `postPublishCommit` owns the shared
    // membership queue, so supported remote sync cannot interleave with these
    // snapshots. A rejected publication restores exactly this call's DAG
    // bookkeeping and cannot be attached as an ancestor or cross-link by a
    // later message. A commit exception also rolls back the DAG, but a generic
    // ACL may already have changed its backing state; that path poisons the
    // document instance rather than assuming the staged mutation was atomic.
    // The encrypted block itself may remain orphaned in the content-addressed
    // blockstore, but no in-memory DAG root points to it.
    // GossipSub does not expose an acknowledgement that distinguishes
    // "rejected before send" from "accepted by the transport, then rejected
    // locally." In that narrow delivery-ambiguous case a remote peer may have
    // applied a delta that this sender rolls back; a later sync/load must
    // reconcile it. This boundary prevents deterministic local reattachment,
    // not a distributed publish transaction.
    const lastSyncMessageBefore = this._lastSyncMessage;
    const recentTipsBefore = [...this._recentTips];
    const newlyReferencedAncestors: string[] = [];
    let hash = '';
    let hashWasKnown = false;
    let commitResolved = false;
    let publishedBytes = 0;
    let uncoveredTip = false;
    let reachedNoMember = false;
    try {
      // Store changes in blockstore.
      hash = await this._putBlock(changes, kind);
      hashWasKnown = this._hashes.has(hash);
      this._hashes.add(hash);

      // Send new message.
      const updateMessage = this._createSyncMessage('ordinary-sync-v1');
      const changeNode: CRDTChangeNode<ChangesType> = { kind, change: changes };
      const primaryParentId = updateMessage.changeId;
      if (primaryParentId && updateMessage.changes) {
        // Primary back-pointer: include the previous head's subtree inline so
        // peers can apply our change without an extra round-trip for the parent.
        changeNode.children = {};
        changeNode.children[primaryParentId] = updateMessage.changes;

        // Cross-links (Merkle CRDT paper §VI.B.e): additionally reference other
        // recent tips so a peer who missed an intermediate message can still
        // discover the missing CID via a later message. A tip whose block
        // this replica stores is emitted as a *deferred* leaf (no `change`,
        // no `children`), which receivers that lack it fetch in
        // `_syncDocumentChanges`. A replica stores only the blocks of its own
        // changes and of those it fetched, so a remote tip delivered inline
        // is carried inline instead, with the delivered history this tree
        // does not carry yet, within the frame a change may use. When that
        // history is gone, as after a restore, or does not fit, the tip is
        // not cited at all: no peer could be relied on to serve it once its
        // author leaves. A snapshot then covers it.
        const crossLinkTips = selectCrossLinks(
          this._recentTips,
          primaryParentId,
          hash,
          MAX_CROSS_LINKS,
        );
        const stored = await Promise.all(
          crossLinkTips.map(({ cid }) => this._holdsBlock(cid)),
        );
        let carried: Set<string> | undefined;
        let inlineBytes: number | undefined;
        for (const [index, tip] of crossLinkTips.entries()) {
          // Skip if the tip is already a direct child of the new change node.
          if (changeNode.children[tip.cid]) continue;
          if (stored[index]) {
            changeNode.children[tip.cid] = { kind: tip.kind };
            continue;
          }
          carried ??= describedCids(primaryParentId, updateMessage.changes);
          if (carried.has(tip.cid)) continue;
          const tipNode = this._tipNodes?.get(tip.cid)?.node;
          if (tipNode !== undefined) {
            const held = new Set<string>();
            for (const cid of citedWithoutChanges(tip.cid, tipNode))
              if (!carried.has(cid) && (await this._holdsBlock(cid)))
                held.add(cid);
            const copy = carryRemoteSubtree(tip.cid, tipNode, carried, held);
            const tipBytes = this._nodeFrameBytes(copy);
            inlineBytes ??= this._changeFrameBytes(changes, kind);
            if (inlineBytes + tipBytes <= MAX_CHANGE_FRAME_BYTES) {
              inlineBytes += tipBytes;
              changeNode.children[tip.cid] = copy;
              for (const cid of describedCids(tip.cid, copy)) carried.add(cid);
              continue;
            }
          }
          if (this._snapshotCovered?.has(tip.cid) !== true) uncoveredTip = true;
        }
      }
      updateMessage.changeId = hash;
      updateMessage.changes = changeNode;

      // Record every CID this new change references as a parent / cross-link
      // target. The primary parent and all cross-link tips become *referenced
      // ancestors* and drop out of `_currentFrontier()`. Walks just the new
      // `changeNode` (not the full inherited subtree below it) because the
      // inherited subtree's ancestor relationships were already recorded
      // when each of those nodes was created or applied.
      if (changeNode.children) {
        for (const childCid of Object.keys(changeNode.children)) {
          if (!this._referencedAncestors.has(childCid)) {
            newlyReferencedAncestors.push(childCid);
          }
          this._referencedAncestors.add(childCid);
        }
      }

      // Track this new tip for future cross-linking. The primary parent is
      // also retained -- it's the immediate predecessor of *this* tip and may
      // still be useful as a cross-link target for the *next* change if a
      // later remote sync arrives in between.
      this._trackTip(hash, kind);

      // Sign new message.
      updateMessage.signature = await this._signAsWriter(updateMessage);

      const serializedUpdate =
        this._syncMessageSerializer.serializeSyncMessage(updateMessage);
      // GossipSub would silently drop a longer frame; this happens only when
      // compaction could not bound the retained tree. It is rolled back below
      // before the change becomes part of the retained tree.
      if (serializedUpdate.byteLength > MAX_GOSSIP_SYNC_MESSAGE_BYTES) {
        throw new GossipFrameLimitError(
          serializedUpdate.byteLength,
          MAX_GOSSIP_SYNC_MESSAGE_BYTES,
        );
      }
      publishedBytes = serializedUpdate.byteLength;
      if (!postPublishCommit) {
        this._lastSyncMessage = updateMessage;
      }

      // Encrypt sync message.
      const [documentKeyID, documentKey] = await this._keychain.current();
      if (!documentKey) {
        throw new Error(`Document ${this.documentPath} has an empty keychain!`);
      }
      const { nonce, data } = await this._authProvider.encrypt(
        serializedUpdate,
        documentKey,
        this._payloadAAD(documentKeyID, 'frame'),
      );
      if (!nonce) {
        throw new Error(`Failed to encrypt sync message! Nonce cannot be empty`);
      }
      const publication: unknown =
        await this.swarm.heliaNode.libp2p.services.pubsub.publish(
          this._topic,
          concatBytes([documentKeyID, nonce, data]),
        );
      const recipients = publicationRecipients(
        publication,
        this.swarm.heliaNode.libp2p.peerId?.toString(),
      );
      reachedNoMember =
        recipients !== undefined && !this._memberPeers.includesAny(recipients);
      if (!reachedNoMember) this._setDeliveryFailure(undefined);
      // Recorded once the founder frame is out, so a failure after this point
      // cannot let a retry found a second document under a new key.
      if (this._foundingPublication)
        this.swarm.recordFoundedDocument(this.documentPath);
      // This is the sole live-authorization commit point for staged writer
      // changes: publication has resolved, but no local observer has run yet.
      if (postPublishCommit) {
        try {
          postPublishCommit.commit();
        } catch (error) {
          // Custom ACL providers may mutate partially before throwing. The DAG
          // rollback below cannot prove their backing authorization reverted,
          // so every commit exception makes this instance unusable.
          this._markDocumentStatePoisoned();
          throw error;
        }
      }
      if (postPublishCommit) {
        this._lastSyncMessage = updateMessage;
      }
      commitResolved = true;
    } catch (error) {
      if (
        (postPublishCommit || error instanceof GossipFrameLimitError) &&
        !commitResolved
      ) {
        if (hash && !hashWasKnown) {
          this._hashes.delete(hash);
        }
        for (const childCid of newlyReferencedAncestors) {
          this._referencedAncestors.delete(childCid);
        }
        this._recentTips = recentTipsBefore;
        this._lastSyncMessage = lastSyncMessageBefore;
      }
      // A document change already in the retained tree is committed locally
      // when encryption or publication fails: the next frame carries it
      // inline, and sync and load responses serve it.
      if (postPublishCommit || this._lastSyncMessage === lastSyncMessageBefore)
        throw error;
      this._reportDeliveryFailure(hash, error);
    }
    if (reachedNoMember)
      this._reportDeliveryFailure(hash, new NoDeliveryPeersError());

    // Fire change handlers. Once the staged commit above succeeds, handler
    // failures are observer failures rather than retryable ACL publication
    // failures. Report them, but preserve the successful membership result.
    // A document change is still counted and compacted before its handler
    // failure is thrown, so a failing handler cannot grow the retained tree.
    let handlerFailure: { error: unknown } | undefined;
    try {
      await this._fireLocalUpdateHandlers(
        [hash],
        postPublishCommit?.operation,
      );
    } catch (error) {
      if (postPublishCommit)
        this._reportLocalUpdateHandlerFailure(postPublishCommit.operation);
      else handlerFailure = { error };
    }

    // Track document changes for compaction. Membership nodes deepen the
    // retained tree too, so every kind reaches the depth bound.
    if (kind === crdtDocumentChangeNode) {
      this._documentChangeCount++;
      this._changesSinceSnapshot++;
    }
    try {
      await this._maybeCompact(undefined, publishedBytes, uncoveredTip);
    } catch (error) {
      throw handlerFailure
        ? new AggregateError(
            [handlerFailure.error, error],
            'A local update handler and compaction failed after the change was committed',
          )
        : error;
    }
    if (handlerFailure) throw handlerFailure.error;
  }

  private _reportDeliveryFailure(changeId: string, error: unknown): void {
    const failure: ChangeDeliveryFailure = Object.freeze({
      documentPath: this.documentPath,
      changeId,
      error,
    });
    this._setDeliveryFailure(failure);
    const report = () =>
      console.error(`[${this.documentPath}] a delivery failure handler failed.`);
    for (const handler of Object.values(this._deliveryFailureHandlers)) {
      try {
        const result: unknown = handler(failure);
        if (result !== undefined) void Promise.resolve(result).catch(report);
      } catch {
        report();
      }
    }
  }

  private _setDeliveryFailure(next: ChangeDeliveryFailure | undefined): void {
    if (this._deliveryFailure === next) return;
    this._deliveryFailure = next;
    for (const handler of Object.values(this._deliveryStateHandlers)) {
      try {
        const result: unknown = handler(next);
        if (result !== undefined)
          void Promise.resolve(result).catch(() =>
            console.error(`[${this.documentPath}] a delivery state handler failed.`),
          );
      } catch {
        console.error(`[${this.documentPath}] a delivery state handler failed.`);
      }
    }
  }

  /** A member holds, or was sent, the state that `covered` was undelivered in. */
  private _confirmDelivery(covered: ChangeDeliveryFailure | undefined): void {
    if (covered !== undefined && this._deliveryFailure === covered)
      this._setDeliveryFailure(undefined);
  }

  /** `peer` published a sync request signed by a member's key that names it. */
  private _noteMemberPeer(peer: string): void {
    this._antiEntropy?.memberPeer(peer);
    this._memberPeers.note(peer);
  }

  /** A verified writer's message that names the undelivered change delivers it. */
  private _confirmDeliveryByMessage(
    message: CRDTSyncMessage<ChangesType>,
  ): void {
    const pending = this._deliveryFailure;
    if (pending !== undefined && syncMessageReferences(message, pending.changeId))
      this._confirmDelivery(pending);
  }

  /**
   * Returns the keychain changes to include in a load response based on
   * the document's history visibility setting.
   *
   * `since_invited` requires `_invitationEpoch` to be set (typically by the
   * BeeKEM Welcome flow when the local node joined). When it is unset --
   * e.g. for the original group creator that never received a Welcome --
   * the call falls back to `current_only` semantics rather than full
   * history. The intent of `since_invited` is to bound what *new joiners*
   * receive; emitting the full keychain whenever the local boundary is
   * unknown undermines that goal (and leaks every prior epoch to any
   * peer the local node responds to). Operators that genuinely want
   * founders to share full history should configure the document with
   * `historyVisibility: 'full_history'` explicitly.
   */
  private async _keychainChangesForVisibility(): Promise<ChangesType> {
    switch (this._historyVisibility) {
      case 'full_history':
        // Send all retained epoch keys.
        return this._keychain.history();
      case 'since_invited':
        if (this._invitationEpoch === undefined) {
          // Founding members have no invitation epoch. Request the narrowest
          // distribution interpretation. The provider rejects if its CRDT
          // cannot represent the isolated current key replay-safely.
          return await this._keychain.currentKeyChange();
        }
        if (typeof this._keychain.historySince !== 'function') {
          throw new TypeError(
            'Keychain must implement replay-safe history slicing',
          );
        }
        return await this._keychain.historySince(this._invitationEpoch);
      case 'current_only':
      default:
        // Request only the current key. Providers reject when their CRDT cannot
        // represent that isolated change replay-safely.
        return await this._keychain.currentKeyChange();
    }
  }

  /**
   * Returns the keychain changes to include in a BeeKEM Welcome to a
   * newly-added reader.
   *
   * The visibility computation here is from the **recipient's**
   * perspective, not the inviter's:
   *
   * - `current_only`: request only the current key. Providers reject when
   *   their CRDT cannot export it replay-safely. This does not redact retained
   *   CRDT history.
   * - `since_invited`: request only the current key. From the recipient's
   *   perspective, "since I was invited" is the current epoch
   *   (`welcomeEpochId`) onward, so the Welcome itself should carry
   *   exactly the current key (subsequent rotations arrive via BeeKEM
   *   PathUpdates). Using `_keychainChangesForVisibility()` here
   *   would instead leak the *inviter's* post-invite slice (or, for
   *   founders, the full history), violating the recipient's intended join
   *   boundary. Providers reject when they cannot make this isolated export
   *   replay-safe.
   * - `full_history`: send the full keychain so the recipient can audit
   *   or replay all prior blocks (matches the inviter-side visibility
   *   semantics).
   */
  private async _keychainChangesForWelcome(): Promise<ChangesType> {
    switch (this._historyVisibility) {
      case 'full_history':
        return this._keychain.history();
      case 'since_invited':
      case 'current_only':
      default:
        return await this._keychain.currentKeyChange();
    }
  }

  /**
   * Check if automatic compaction should be triggered based on the config.
   */
  private async _maybeCompact(
    signal?: AbortSignal,
    frameBytes = 0,
    uncovered = false,
  ) {
    // Each local change nests the retained tree one level deeper, so a writer
    // must compact before the tree reaches the serialization depth limit even
    // when periodic compaction is disabled.
    const canBound =
      !this._snapshotUnsupported &&
      !this._compactionInProgress &&
      this._lastSyncMessage?.changes !== undefined;
    const depthBound =
      canBound &&
      changeTreeDepth(
        this._lastSyncMessage!.changes!,
        CHANGE_TREE_COMPACTION_DEPTH,
      ) >= CHANGE_TREE_COMPACTION_DEPTH;
    // Every frame carries the retained tree, so it is also kept within half a
    // GossipSub frame. A writer that adopts a published tree measures the same
    // frame and prunes it the same way as its author, so their trees, and
    // load digests, stay identical.
    const oversized = canBound && frameBytes > RETAINED_TREE_HIGH_BYTES;
    const sizeBound = oversized && !depthBound;
    // A change the retained tree cannot carry reaches peers only through a
    // snapshot, which catch-up replies, loads and invitations include. So
    // does history that only the snapshots this replica merged cover.
    const coverage = canBound && (uncovered || this._snapshotMergePending);
    if (
      !depthBound &&
      !sizeBound &&
      !coverage &&
      !shouldCompact(
        this._compactionConfig.enabled,
        this._snapshotUnsupported,
        this._compactionInProgress,
        this._documentChangeCount,
        this._changesSinceSnapshot,
        this._compactionConfig.minChangesBeforeSnapshot,
        this._compactionConfig.snapshotInterval,
      )
    )
      return;

    // Only writers can create snapshots; read-only peers must not attempt compaction.
    if (
      (await retryLoadACLConflict(
        () => this._writers.check(this._userPublicKey),
        signal,
      )) !== true
    ) {
      return;
    }
    throwIfLoadAborted(signal);
    if (this._remoteBatch !== undefined)
      this._endRemoteBatch(this._remoteBatch);
    this._compactionInProgress = true;
    try {
      await this._snapshotUnlocked(
        signal,
        depthBound || sizeBound,
        oversized
          ? Math.min(CHANGE_TREE_COMPACTION_KEEP, this._sizeBoundKeepCount())
          : undefined,
      );
    } catch (error) {
      // The triggering change is already published. A failed bounded
      // snapshot is retried by the next change instead of rolling it back.
      if (!(depthBound || sizeBound || coverage) || signal?.aborted)
        throw error;
      console.warn(
        `${depthBound ? 'Depth' : sizeBound ? 'Size' : 'Coverage'}-bound compaction failed for ${this.documentPath}`,
      );
    } finally {
      this._compactionInProgress = false;
    }
  }

  /** Serialized size of a frame carrying only `changes`. */
  private _changeFrameBytes(
    changes: ChangesType,
    kind: CRDTChangeNodeKind,
  ): number {
    return this._nodeFrameBytes({ kind, change: changes });
  }

  /** Serialized size of a frame carrying only `node`. */
  private _nodeFrameBytes(node: CRDTChangeNode<ChangesType>): number {
    return this._syncMessageSerializer.serializeSyncMessage({
      documentId: this.documentPath,
      signatureContext: 'ordinary-sync-v1',
      changeId: FRAME_CID_PLACEHOLDER,
      changes: node,
      signature: FRAME_SIGNATURE_PLACEHOLDER,
    }).byteLength;
  }

  /**
   * How many inline changes, counted in `_pruneChanges` depth-bound order,
   * fit `RETAINED_TREE_KEEP_BYTES`. The newest change is always kept. Only the
   * tree's content decides, so every writer holding it prunes it alike.
   */
  private _sizeBoundKeepCount(): number {
    const root = this._lastSyncMessage?.changes;
    if (root === undefined) return 1;
    let bytes = 0;
    let kept = 0;
    const queue: CRDTChangeNode<ChangesType>[] = [root];
    for (let index = 0; index < queue.length; index++) {
      const node = queue[index]!;
      if (node.change !== undefined) {
        bytes += this._changesSerializer.serializeChanges(
          node.change,
        ).byteLength;
        if (kept > 0 && bytes > RETAINED_TREE_KEEP_BYTES) break;
        kept++;
      }
      if (
        node.children !== undefined &&
        node.children !== crdtChangeNodeDeferred
      )
        queue.push(...Object.values(node.children));
    }
    return Math.max(1, kept);
  }

  /** Size-bound compaction before a change is retried; true if it ran. */
  private async _compactRetainedTree(): Promise<boolean> {
    if (this._snapshotUnsupported || this._compactionInProgress) return false;
    this._compactionInProgress = true;
    try {
      return (
        (await this._snapshotUnlocked(
          undefined,
          true,
          this._sizeBoundKeepCount(),
        )) !== undefined
      );
    } catch {
      return false;
    } finally {
      this._compactionInProgress = false;
    }
  }

  /**
   * Prune the change tree in the last sync message. After a BFS traversal
   * retains `keepCount` document nodes, remaining children are removed.
   * Note: without `depthBound`, in branching histories, nodes already
   * enqueued in the BFS before the limit is reached are also retained, so the
   * actual count may exceed `keepCount`.
   *
   * @param keepCount Maximum number of change nodes to retain in the sync tree.
   * @param depthBound Count every node that carries an inline change, ACL or
   *   document, and no deferred leaves, so `keepCount` bounds both the retained
   *   depth and the changes a lagging peer can still receive inline. Exactly
   *   the first `keepCount` such nodes in BFS order are kept, so a sibling
   *   enqueued past them, such as a carried remote tip, is pruned too. ACL
   *   nodes below the cut are still preserved as re-attached leaves.
   * @returns Set of CID strings for document nodes that were pruned from the tree.
   *   ACL node CIDs are never included (they are always preserved).
   */
  private _pruneChanges(
    keepCount: number,
    depthBound = false,
  ): Set<string> {
    const prunedCIDs = new Set<string>();

    if (keepCount <= 0) {
      // Pruning everything (including root) is destructive and nonsensical; skip.
      return prunedCIDs;
    }
    if (!this._lastSyncMessage?.changes || !this._lastSyncMessage.changeId) {
      return prunedCIDs;
    }

    // Collect all ACL nodes from a subtree that is about to be pruned.
    // Re-attached ACL nodes are stored as leaf nodes (children stripped) so they
    // don't keep nested children subtrees alive after pruning. When one CID
    // appears both inline and as a deferred alias, the inline payload is kept
    // so receivers can apply it without fetching the block.
    // Non-ACL (document) node CIDs are added to the prunedCIDs set.
    const collectACLNodes = (
      children: Record<string, CRDTChangeNode<ChangesType>>,
      out: Record<string, CRDTChangeNode<ChangesType>>,
    ) => {
      const pending = Object.entries(children).reverse();
      while (pending.length > 0) {
        const [childHash, childNode] = pending.pop()!;
        if (
          childNode.kind === crdtReaderChangeNode ||
          childNode.kind === crdtWriterChangeNode
        ) {
          if (out[childHash]?.change === undefined) {
            // Shallow copy without children to avoid retaining the full subtree.
            const { children: _dropped, ...leafNode } = childNode;
            out[childHash] = leafNode as CRDTChangeNode<ChangesType>;
          }
        } else {
          // Document node being pruned -- record its CID.
          prunedCIDs.add(childHash);
        }
        if (
          childNode.children !== undefined &&
          childNode.children !== crdtChangeNodeDeferred
        ) {
          const nested = Object.entries(childNode.children);
          for (let index = nested.length - 1; index >= 0; index--) {
            pending.push(nested[index]!);
          }
        }
      }
    };

    // Validate, budget, and detach the entire retained tree before pruning.
    // All later traversal uses this immutable structural snapshot, so a proxy
    // cannot expose a different tree between preflight and mutation.
    const { root: preflightRoot } = snapshotBoundedChangeTree(
      this._lastSyncMessage.changeId,
      this._lastSyncMessage.changes,
      {
        canonicalizeNodeId: (nodeId) => CID.parse(nodeId).toString(),
      },
    );
    validateRemoteSyncTreeAliases(
      this._lastSyncMessage.changeId,
      preflightRoot,
    );

    // Work on a detached mutable copy and publish it only after the complete
    // prune succeeds. Change payloads remain shared, but traversal containers
    // are plain data objects captured by the preflight walk.
    const prunedRoot = { ...preflightRoot } as CRDTChangeNode<ChangesType>;
    const cloneQueue: Array<
      readonly [CRDTChangeNode<ChangesType>, CRDTChangeNode<ChangesType>]
    > = [[preflightRoot, prunedRoot]];
    for (let cloneIndex = 0; cloneIndex < cloneQueue.length; cloneIndex++) {
      const [source, target] = cloneQueue[cloneIndex]!;
      if (
        source.children === undefined ||
        source.children === crdtChangeNodeDeferred
      ) {
        continue;
      }
      const children: Record<string, CRDTChangeNode<ChangesType>> =
        Object.create(null);
      target.children = children;
      for (const [childId, child] of Object.entries(source.children)) {
        const childClone = { ...child } as CRDTChangeNode<ChangesType>;
        children[childId] = childClone;
        cloneQueue.push([child, childClone]);
      }
    }

    // BFS traversal to collect nodes up to the limit.
    // ACL nodes (reader/writer) are always preserved regardless of keepCount.
    //
    // When a document node at the boundary is pruned, ACL nodes from the
    // entire pruned subtree are collected and re-attached. This prevents
    // losing ACL state during pruning.
    //
    // For branching histories (DAG with multiple branches), keepCount is applied
    // globally across all branches. Once the limit is reached, all further
    // document nodes in any branch are pruned.
    const queue: Array<CRDTChangeNode<ChangesType>> = [
      prunedRoot,
    ];
    let documentNodesVisited = 0;
    let admitted = prunedRoot.change !== undefined ? 1 : 0;
    let qi = 0;

    while (qi < queue.length) {
      const current = queue[qi++]!;

      // ACL nodes are always kept -- never count them toward the limit.
      const isACLNode =
        current.kind === crdtReaderChangeNode ||
        current.kind === crdtWriterChangeNode;

      if (depthBound ? current.change !== undefined : !isACLNode) {
        documentNodesVisited++;
      }

      if (
        current.children !== undefined &&
        current.children !== crdtChangeNodeDeferred
      ) {
        if (
          shouldPruneDocumentChildren(
            isACLNode && !depthBound,
            documentNodesVisited,
            keepCount,
          )
        ) {
          // This document node is at the boundary -- prune its children,
          // but preserve any ACL nodes within the entire subtree.
          const preservedACL: Record<string, CRDTChangeNode<ChangesType>> = {};
          collectACLNodes(current.children, preservedACL);
          if (Object.keys(preservedACL).length > 0) {
            current.children = preservedACL;
          } else {
            delete current.children;
          }
        } else {
          const children = current.children;
          const cut: Record<string, CRDTChangeNode<ChangesType>> = {};
          for (const [childId, childNode] of Object.entries(children)) {
            if (depthBound && childNode.change !== undefined) {
              if (admitted >= keepCount) {
                cut[childId] = childNode;
                delete children[childId];
                continue;
              }
              admitted++;
            }
            queue.push(childNode);
          }
          if (Object.keys(cut).length > 0) {
            const preservedACL: Record<string, CRDTChangeNode<ChangesType>> =
              {};
            collectACLNodes(cut, preservedACL);
            for (const [aclId, aclNode] of Object.entries(preservedACL))
              if (children[aclId]?.change === undefined)
                children[aclId] = aclNode;
            if (Object.keys(children).length === 0) delete current.children;
          }
        }
      }
    }

    // Cross-links into pruned history name blocks a new replica cannot fetch
    // from the retained tree, and the snapshot already covers them.
    const retained: CRDTChangeNode<ChangesType>[] = [prunedRoot];
    const retainedInline = new Set<string>();
    for (let index = 0; index < retained.length; index++) {
      const children = retained[index]!.children;
      if (children === undefined || children === crdtChangeNodeDeferred)
        continue;
      for (const [childId, child] of Object.entries(children)) {
        if (child.change !== undefined) retainedInline.add(childId);
        retained.push(child);
      }
    }
    for (const node of retained) {
      const children = node.children;
      if (children === undefined || children === crdtChangeNodeDeferred)
        continue;
      for (const [childId, child] of Object.entries(children)) {
        if (
          child.kind === crdtDocumentChangeNode &&
          child.change === undefined &&
          child.children === undefined &&
          prunedCIDs.has(childId) &&
          !retainedInline.has(childId)
        ) {
          delete children[childId];
        }
      }
      if (Object.keys(children).length === 0) delete node.children;
    }

    console.log(
      `Pruned change tree for ${this.documentPath}: kept ${documentNodesVisited} document nodes, pruned ${prunedCIDs.size} blocks`,
    );
    this._lastSyncMessage = {
      ...this._lastSyncMessage,
      changes: prunedRoot,
    };

    return prunedCIDs;
  }

  /**
   * Delete currently unreferenced, unpinned blocks under a retention lease.
   * Only blocks this document stored itself are candidates: any writer can
   * name an arbitrary CID in its change tree.
   * Each deletion owns one mutation-queue slot until its I/O settles.
   */
  private async _gcPrunedBlocks(
    prunedCIDs: Set<string>,
    lifecycle: object = this._gcLifecycle,
  ): Promise<void> {
    if (this._gcClosed || lifecycle !== this._gcLifecycle) return;
    if (prunedCIDs.size === 0 && this._gcCandidates.size === 0) return;
    if (prunedCIDs.size > MAX_CHANGE_TREE_NODES)
      throw new RangeError('Garbage collection candidate limit exceeded');
    const nextCandidates = new Set(this._gcCandidates);
    for (const cid of prunedCIDs) {
      if (typeof cid === 'string' && !this._ownBlocks.has(cid)) continue;
      if (
        typeof cid !== 'string' ||
        !canRetainGcCandidate(
          nextCandidates.has(cid),
          nextCandidates.size,
          cid.length,
        )
      )
        throw new RangeError('Garbage collection candidate limit exceeded');
      nextCandidates.add(cid);
    }
    this._gcCandidates = nextCandidates;
    if (this._gcInProgress) {
      this._gcRequested = true;
      return this._gcInProgress;
    }
    const run = (async () => {
      for (let pass = 0; pass < 2; pass++) {
        if (this._gcClosed || lifecycle !== this._gcLifecycle) break;
        this._gcRequested = false;
        let reported = false;
        await collectLiveBlocks({
          exclusive: (operation) => this._mutationQueue.run(operation),
          capture: () => {
            const message = this._lastSyncMessage;
            const snapshot = this._latestSnapshot;
            const root = message?.changes;
            const boundary = snapshot?.lastChangeNodeCID;
            const tips = this._recentTips.map((tip) => ({ ...tip }));
            const isCurrent = () =>
              gcLeaseIsCurrent(
                this._lastSyncMessage === message && message?.changes === root,
                this._latestSnapshot === snapshot &&
                  snapshot?.lastChangeNodeCID === boundary,
                this._recentTips.length === tips.length &&
                  tips.every(
                    (tip, index) =>
                      this._recentTips[index].cid === tip.cid &&
                      this._recentTips[index].kind === tip.kind,
                  ),
                !this._gcClosed &&
                  this._gcLifecycle === lifecycle &&
                  !this._isStateApplicationBlocked(),
              );
            const protectedCids = [
              ...(boundary ? [boundary] : []),
              ...tips.map((tip) => tip.cid),
              ...(this._advertisedLoadResponseCache?.protectedCids() ?? []),
              ...(this._invitationBootstrapRetention?.protectedCids(
                this._readerRevocationCount,
              ) ?? []),
            ];
            const candidates = [...this._gcCandidates].filter((cid) =>
              this._ownBlocks.has(cid),
            );
            const selected =
              message?.changeId && root && snapshot
                ? filterDeletableCIDs(
                    candidates,
                    message.changeId,
                    root,
                    protectedCids,
                  )
                : new Set<string>();
            return {
              candidates: selected,
              isCurrent,
            };
          },
          isPinned: (cid) => this.swarm.heliaNode.pins.isPinned(CID.parse(cid)),
          remove: async (cid) => {
            // A change over one UnixFS chunk is a dag-pb root over leaves
            // this document wrote with it.
            const helia = this.swarm.heliaNode;
            const root = CID.parse(cid);
            for (const block of await listUnixFSFileBlocks(helia, root))
              await helia.blockstore.delete(block);
            await helia.blockstore.delete(root);
          },
          completed: (cid, outcome) => {
            if (outcome !== 'deleted') return;
            this._gcCandidates.delete(cid);
            this._ownBlocks.delete(cid);
          },
          yield: () => new Promise<void>((resolve) => setTimeout(resolve, 0)),
          failed: (error) => {
            if (reported) return;
            reported = true;
            console.error(
              `Document block garbage collection failed: ${describeGcFailure(error)}`,
            );
          },
        });
        if (!this._gcRequested || this._gcCandidates.size === 0) break;
      }
    })();
    this._gcInProgress = run;
    try {
      await run;
    } finally {
      if (this._gcInProgress === run) this._gcInProgress = undefined;
    }
  }

  /**
   * Handles a doc-load request with pre-read stream data. Called by the
   * shared protocol handler in Peerborne after reading and routing.
   *
   * @internal
   * @param message The deserialized load request (already parsed by the shared handler).
   * @param stream The stream object for sending the response.
   */
  private async _handleLoadRequestData(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    context: 'load-response-v4' | 'invitation-catch-up-v1',
    admission?: SharedProtocolHandlerAdmission,
    beforeResponse?: () => Promise<void>,
  ): Promise<void> {
    const startedAt = Date.now();
    let admitted = false;
    try {
      const bootstrapRevision = this._captureBootstrapResponseRevision();
      if (!isSharedProtocolHandlerActive(admission)) return;
      if (message.documentId !== this.documentPath) {
        console.warn('Shared doc-load request targeted the wrong document');
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      if (!(await this._isLoadRequesterAuthorized(message))) {
        console.warn('Shared doc-load request was unauthorized');
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
        return;
      }
      admitted = true;
      this._loadResponsesInFlight++;
      if (!isSharedProtocolHandlerActive(admission)) return;

      const advertised =
        context === 'load-response-v4'
          ? await this._advertisedLoadResponse(message)
          : undefined;
      let serializedLoad: Uint8Array;
      if (advertised !== undefined) {
        serializedLoad = advertised.plaintext;
      } else {
        const loadMessage = await this._createLoadResponsePlan(
          message,
          context,
          startedAt,
        );
        if (loadMessage === undefined) {
          if (isSharedProtocolHandlerActive(admission))
            await writeStream(stream, [] as Iterable<Uint8Array>);
          return;
        }
        await beforeResponse?.();
        if (!isSharedProtocolHandlerActive(admission)) return;

        loadMessage.signature =
          await this._signAsWriterUnconditional(loadMessage);
        serializedLoad =
          this._syncMessageSerializer.serializeSyncMessage(loadMessage);
      }

      // Encrypt the load response so keychain is not sent in plaintext.
      // NOTE: This uses the current key, which works for existing peers requesting
      // a reload (they already have the key). For NEW members being onboarded for
      // the first time, the key must be delivered out-of-band via BeeKEM Welcome
      // message -- they cannot decrypt this load response without the key.
      const [documentKeyID, documentKey] = await this._keychain.current();
      if (!documentKey) {
        throw new Error(`Document ${this.documentPath} has an empty keychain!`);
      }
      const { nonce, data } = await this._authProvider.encrypt(
        serializedLoad,
        documentKey,
        this._payloadAAD(documentKeyID, 'response'),
      );
      if (!nonce) {
        throw new Error(`Failed to encrypt sync message! Nonce cannot be empty`);
      }
      const assembled = concatBytes([documentKeyID, nonce, data]);
      if (!this._loadResponseFits(assembled.byteLength)) {
        if (isSharedProtocolHandlerActive(admission))
          await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }
      assertSharedProtocolRequestSize(
        assembled.byteLength,
        'Encrypted document-load response',
      );
      console.log('Sending encrypted shared doc-load response');

      await this._sendAuthorizedLoadResponse(
        message,
        stream,
        [assembled] as Iterable<Uint8Array>,
        bootstrapRevision,
        admission,
        advertised?.revision,
      );
    } catch {
      console.error('Shared doc-load request handling failed');
      // Ensure the stream is closed so the requester doesn't hang.
      try {
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
      } catch {
        // The shared handler owns final stream teardown.
      }
    } finally {
      if (admitted) {
        this._loadResponsesInFlight--;
        this._startLoadCoverage();
      }
    }
  }

  /**
   * Handles a snapshot-load request with pre-read stream data. Called by
   * the shared protocol handler in Peerborne after reading and routing.
   *
   * @internal
   * @param message The deserialized load request (already parsed by the shared handler).
   * @param stream The stream object for sending the response.
   */
  public async handleSnapshotLoadRequestData(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    const startedAt = Date.now();
    let admitted = false;
    try {
      const bootstrapRevision = this._captureBootstrapResponseRevision();
      if (!isSharedProtocolHandlerActive(admission)) return;
      if (message.documentId !== this.documentPath) {
        console.warn(
          'Shared snapshot-load request targeted the wrong document',
        );
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      if (!(await this._isLoadRequesterAuthorized(message))) {
        console.warn('Shared snapshot-load request was unauthorized');
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
        return;
      }
      admitted = true;
      this._loadResponsesInFlight++;
      if (!isSharedProtocolHandlerActive(admission)) return;

      const advertised = await this._advertisedLoadResponse(message);
      if (advertised ? !advertised.hasSnapshot : !this._latestSnapshot) {
        // No snapshot available -- respond with empty payload so the peer
        // can fall back to the normal doc-load protocol.
        console.log('No snapshot available; sending an empty response');
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      let serialized: Uint8Array;
      if (advertised !== undefined) {
        serialized = advertised.plaintext;
      } else {
        const snapshotMessage = await this._createLoadResponsePlan(
          message,
          'load-response-v4',
          startedAt,
        );
        if (snapshotMessage === undefined) {
          if (isSharedProtocolHandlerActive(admission))
            await writeStream(stream, [] as Iterable<Uint8Array>);
          return;
        }
        snapshotMessage.signature =
          await this._signAsWriterUnconditional(snapshotMessage);
        serialized =
          this._syncMessageSerializer.serializeSyncMessage(snapshotMessage);
      }

      // Encrypt the response.
      const [documentKeyID, documentKey] = await this._keychain.current();
      if (!documentKey) {
        throw new Error(`Document ${this.documentPath} has an empty keychain!`);
      }
      const { nonce, data } = await this._authProvider.encrypt(
        serialized,
        documentKey,
        this._payloadAAD(documentKeyID, 'response'),
      );
      if (!nonce) {
        throw new Error(`Failed to encrypt snapshot response! Nonce cannot be empty`);
      }
      const assembled = concatBytes([documentKeyID, nonce, data]);
      if (!this._loadResponseFits(assembled.byteLength)) {
        if (isSharedProtocolHandlerActive(admission))
          await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }
      assertSharedProtocolRequestSize(
        assembled.byteLength,
        'Encrypted snapshot-load response',
      );
      console.log('Sending encrypted shared snapshot-load response');

      await this._sendAuthorizedLoadResponse(
        message,
        stream,
        [assembled] as Iterable<Uint8Array>,
        bootstrapRevision,
        admission,
        advertised?.revision,
      );
    } catch {
      console.error('Shared snapshot-load request handling failed');
      // Ensure the stream is closed so the requester doesn't hang.
      try {
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
      } catch {
        // The shared handler owns final stream teardown.
      }
    } finally {
      if (admitted) {
        this._loadResponsesInFlight--;
        this._startLoadCoverage();
      }
    }
  }

  /**
   * Handles an initial-load quorum security-advertise request with pre-read
   * stream data. Called by the shared protocol handler in Peerborne
   * after reading and routing.
   *
   * Closes the "no quorum protocol for verifying initial document state"
   * gap tracked under issue #189 §5.4 item 2 (also bulleted in #186).
   * The wire protocol is `securityAdvertiseV1` (see `wire-protocols.ts`);
   * this method returns either an empty payload (decline) or an
   * encrypted `CRDTSyncMessage` whose only populated payload field is
   * `tipsHash`. The loader on the other side compares hashes across
   * multiple peers and requires Q-of-K agreement before accepting any
   * peer's full document state. See `load-quorum.ts` for the decision
   * logic.
   *
   * Authorization mirrors the doc-load / snapshot-load handlers: when
   * signing is enabled the requester must sign the document path with
   * a key that appears in the readers or writers ACL. The response is
   * encrypted under the document's current key so a peer that does
   * not already possess the key cannot use the tip hash as an oracle
   * (key delivery is handled by the BeeKEM Welcome path).
   *
   * @internal
   * @param message The deserialized load request (already parsed by the shared handler).
   * @param stream The stream object for sending the response.
   */
  public async handleSecurityAdvertiseRequestData(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    const startedAt = Date.now();
    let admitted = false;
    try {
      const bootstrapRevision = this._captureBootstrapResponseRevision();
      if (!isSharedProtocolHandlerActive(admission)) return;
      // Security advertisement runs on every `open()` from every peer that opens
      // this document, so a per-request log line scales with mesh size.
      // Drop the unconditional log entirely; the only field the handler
      // would have logged is attacker-controlled (`message`), and the
      // mismatch/unauthorized branches below already emit targeted
      // warnings when they fail.

      if (message.documentId !== this.documentPath) {
        console.warn(
          'Shared security-advertise request targeted the wrong document',
        );
        await writeStream(stream, [] as Iterable<Uint8Array>);
        return;
      }

      // Signing-disabled deployments retain the same trust posture across
      // all shared load protocols through the common authorization helper.
      const requester = await this._loadRequester(message);
      if (requester === undefined) {
        console.warn('Shared security-advertise request was unauthorized');
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
        return;
      }
      admitted = true;
      this._loadResponsesInFlight++;
      const signer = await requireSerializePublicKey(
        this._authProvider,
        'Load requester',
      )(requester);
      if (!isSharedProtocolHandlerActive(admission)) return;

      // The doc-load or snapshot-load that follows this advertisement serves
      // the plan captured here, if no ACL changed while it was captured.
      const preparation = this._advertisedLoadResponses().prepare(signer);
      let revision: string | undefined;
      let assembled: Uint8Array;
      try {
        const responsePlan = await this._createLoadResponsePlan(
          message,
          'load-response-v4',
          startedAt,
          ({ cids, estimate }, captured) => {
            if (preparation?.capture(cids, estimate) === true)
              revision = captured;
          },
        );
        const snapshotBytes =
          responsePlan && this._loadResponseSnapshotBytes(responsePlan);
        if (
          responsePlan === undefined ||
          !this._loadResponseSnapshotFits(snapshotBytes)
        ) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
          return;
        }
        const hash = await loadAdvertisementHash(
          this.documentPath, responsePlan.tips!, responsePlan.loadSecurityState!,
          await this._loadResponseManifestHash(responsePlan, snapshotBytes),
        );

        const advertisement: CRDTSyncMessage<ChangesType> = {
          documentId: this.documentPath,
          signatureContext: 'security-advertisement-v1',
          signerAuthority: responsePlan.signerAuthority,
          tipsHash: hash,
          loadChallenge: responsePlan.loadChallenge,
          loadSecurityState: responsePlan.loadSecurityState,
        };

        advertisement.signature =
          await this._signAsWriterUnconditional(advertisement);

        const serialized =
          this._syncMessageSerializer.serializeSyncMessage(advertisement);

        // Encrypt the response with the document's current key so that an
        // unauthorized peer that managed to connect to us but does not have
        // the key cannot read (or use as an oracle) the tip hash.
        const [documentKeyID, documentKey] = await this._keychain.current();
        if (!documentKey) {
          throw new Error(`Document ${this.documentPath} has an empty keychain!`);
        }
        const { nonce, data } = await this._authProvider.encrypt(
          serialized,
          documentKey,
          this._payloadAAD(documentKeyID, 'response'),
        );
        if (!nonce) {
          throw new Error(`Failed to encrypt security-advertise response! Nonce cannot be empty`);
        }
        assembled = concatBytes([documentKeyID, nonce, data]);

        if (revision !== undefined && revision === this._loadResponseRevision()) {
          responsePlan.signature =
            await this._signAsWriterUnconditional(responsePlan);
          const plaintext =
            this._syncMessageSerializer.serializeSyncMessage(responsePlan);
          if (
            plaintext.byteLength <= MAX_DOCUMENT_LOAD_RESPONSE_SIZE &&
            isSharedProtocolHandlerActive(admission)
          ) {
            preparation?.retain(
              bytesToHex(responsePlan.loadChallenge!),
              message.signature,
              {
                plaintext,
                hasSnapshot: responsePlan.snapshot !== undefined,
                revision,
                securityState: responsePlan.loadSecurityState,
              },
            );
          }
        }
      } finally {
        preparation?.release();
      }
      console.log('Sending encrypted shared security-advertise response');

      await this._sendAuthorizedLoadResponse(
        message,
        stream,
        [assembled] as Iterable<Uint8Array>,
        bootstrapRevision,
        admission,
      );
    } catch {
      console.error('Shared security-advertise request handling failed');
      // Ensure the stream is closed so the requester doesn't hang.
      try {
        if (isSharedProtocolHandlerActive(admission)) {
          await writeStream(stream, [] as Iterable<Uint8Array>);
        }
      } catch {
        // The shared handler owns final stream teardown.
      }
    } finally {
      if (admitted) {
        this._loadResponsesInFlight--;
        this._startLoadCoverage();
      }
    }
  }

  /** The serialized state of the snapshot `message` serves, if any. */
  private _loadResponseSnapshotBytes(
    message: CRDTSyncMessage<ChangesType>,
  ): Uint8Array | undefined {
    return message.snapshot === undefined
      ? undefined
      : this._changesSerializer.serializeChanges(
          this._bareSnapshotState(message.snapshot.state),
        );
  }

  /**
   * Whether a load response's snapshot can be hashed and served. One over the
   * manifest's payload bound is far over the load limit, so it is refused
   * with the load limit's warning before any hashing.
   */
  private _loadResponseSnapshotFits(snapshotBytes: Uint8Array | undefined): boolean {
    if (
      snapshotBytes === undefined ||
      snapshotBytes.byteLength <= MAX_LOAD_RESPONSE_MANIFEST_PAYLOAD_BYTES
    )
      return true;
    console.warn(
      `Load response for ${this.documentPath} carries a ${snapshotBytes.byteLength}-byte snapshot, over the ${MAX_DOCUMENT_LOAD_RESPONSE_SIZE}-byte load limit; peers cannot load the document from this replica`,
    );
    return false;
  }

  /**
   * Whether a load response of `byteLength` bytes fits the load limit. One
   * that does not is refused with a warning, which `measured` qualifies.
   */
  private _loadResponseFits(byteLength: number, measured = ''): boolean {
    if (byteLength <= MAX_DOCUMENT_LOAD_RESPONSE_SIZE) return true;
    console.warn(
      `Load response for ${this.documentPath} is ${byteLength} bytes, over the ${MAX_DOCUMENT_LOAD_RESPONSE_SIZE}-byte load limit${measured}; peers cannot load the document from this replica`,
    );
    return false;
  }

  private _buildSnapshotSignPayload(
    stateBytes: Uint8Array,
    lastChangeNodeCID: string,
    timestamp: number,
    compactedCount: number,
    includes?: readonly string[],
  ): Uint8Array {
    return buildSnapshotSignaturePayload(
      this.documentPath,
      stateBytes,
      lastChangeNodeCID,
      timestamp,
      compactedCount,
      includes,
    );
  }

  private _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string> {
    let id = snapshotIds.get(snapshot);
    if (id === undefined) {
      try {
        id = snapshotIdentity(
          this._buildSnapshotSignPayload(
            this._changesSerializer.serializeChanges(snapshot.state),
            snapshot.lastChangeNodeCID,
            snapshot.timestamp,
            snapshot.compactedCount,
            snapshot.includes,
          ),
        );
      } catch (error) {
        id = Promise.reject(error);
      }
      snapshotIds.set(snapshot, id);
      id.then(
        (settled) => settledSnapshotIds.set(snapshot, settled),
        () => {},
      );
    }
    return id;
  }

  /**
   * Whether this replica holds the state of the snapshot with identity `id`,
   * as far as identities already computed show.
   */
  private _holdsSnapshotState(id: string): boolean {
    return (
      (this._latestSnapshot !== undefined &&
        settledSnapshotIds.get(this._latestSnapshot) === id) ||
      this._includedSnapshots?.includes(id) === true
    );
  }

  /** Identities of the snapshots whose state this replica holds, newest first. */
  private async _snapshotsHeld(): Promise<string[]> {
    return [
      ...new Set([
        ...(this._latestSnapshot === undefined
          ? []
          : [await this._snapshotId(this._latestSnapshot)]),
        ...(this._includedSnapshots ?? []),
      ]),
    ].slice(0, MAX_SNAPSHOT_INCLUDES);
  }

  private async _ensureCurrentUserCanWrite() {
    // Check that we are a writer (allowed to write to this document).
    if (
      (await retryACLConflict(() =>
        this._writers.check(this._userPublicKey),
      )) !== true
    ) {
      throw new Error(
        `Current user does not have write permissions for: ${this.documentPath}`,
      );
    }
  }

  /**
   * Send a load request over the given stream and apply the response.
   * Aborting `signal` aborts the stream at once, also while the response is
   * read, and the response must arrive by `transferCapAt`.
   *
   * @returns `true` if a non-empty response was received and successfully synced.
   *   Returns `false` when:
   *   - The peer responded with an empty payload (e.g., peer has no snapshot).
   *   - The response payload is too short to contain a valid encrypted header.
   *   - The encryption keyID is not recognized (key not in our keychain).
   *   - The response documentId did not match the expected document.
   *   - The required trusted-writer signature failed.
   *   - `sync()` rejected the response (e.g., invalid inner signatures or auth failure).
   *
   * @throws When `decrypt()` itself fails (i.e., the keyID was recognized but
   *   decryption produced no output), or on other unexpected protocol errors.
   *   Callers (e.g., `load()`) should wrap calls in a try/catch and handle both a
   *   `false` return value (by trying the next available peer) and thrown errors.
   */
  private async _sendLoadRequestAndSync(
    session: InitialLoadSession<PublicKey>,
    stream: Pick<Stream, 'send' | 'onDrain' | 'close' | 'abort' | typeof Symbol.asyncIterator>,
    serializedRequest: Uint8Array,
    expectedTipsHashHex: string | null = null,
    maxResponseBytes?: number,
    requireCompleteCids = false,
    configuredResponseTimeoutMs?: number,
    beforeBootstrapComplete?: () => Promise<void>,
    signal?: AbortSignal,
    bootstrapContinuation?: InvitationBootstrapContinuation,
    transferCapAt?: number,
  ): Promise<boolean> {
    const requiredResponseSigner = session.context === 'invitation-catch-up-v1'
      ? session.authorities[0]?.publicKey : undefined;
    try {
      this._assertLoadWriterVersion(session.writerVersion);
      if (session.authorities.length === 0) {
        throw new Error('Initial loads require a trusted signing authority');
      }
      if (session.context === 'invitation-catch-up-v1' && expectedTipsHashHex !== null) {
        throw new Error('Invitation catch-up uses its pinned issuer, not a load quorum');
      }
    } catch (error) {
      try { stream.abort(new Error('Load session admission rejected')); } catch { /* already closed */ }
      throw error;
    }
    const continuingInvitationBootstrap =
      this._isActiveInvitationBootstrapContinuation(bootstrapContinuation);
    if (continuingInvitationBootstrap && requiredResponseSigner === undefined) {
      throw new Error(
        'Invitation bootstrap continuation requires a pinned response signer',
      );
    }
    const canUseCurrentBootstrapState = (): boolean =>
      (!this._beekemForkGuard || this._beekemForkGuard.acceptsWork) &&
      (continuingInvitationBootstrap
        ? this._bootstrapLoadApplicationState === 'pending' &&
          this._isActiveInvitationBootstrapContinuation(
            bootstrapContinuation,
          )
        : !this._isStateApplicationBlocked() &&
          this._activeInvitationBootstrapContinuation === undefined);
    const responseLimit = Math.min(
      assertPositiveSafeByteLimit(
        maxResponseBytes ?? MAX_DOCUMENT_LOAD_RESPONSE_SIZE,
        'Document load response byte limit',
      ),
      MAX_SHARED_PROTOCOL_REQUEST_BYTES,
    );
    const aggregateBudget: DocumentChangeFetchBudget = {
      maxBytes: responseLimit,
      consumedBytes: 0,
    };
    const prefetchedBlocks = new Map<string, Uint8Array>();
    let changeFetchOptions: DocumentChangeFetchOptions<DocumentKey> = {
      signal,
      prefetchedBlocks,
      assertStillActive: continuingInvitationBootstrap
        ? () => {
            if (!canUseCurrentBootstrapState()) {
              throw new Error(
                `Invitation bootstrap continuation for ${this.documentPath} is no longer active`,
              );
            }
          }
        : undefined,
    };
    const responseTimeoutMs = documentLoadResponseTimeoutMs(
      configuredResponseTimeoutMs ?? this.swarm.config?.loadQuorumTimeoutMs,
    );
    let responseAborted = false;
    const abortResponse = (error: Error): void => {
      if (responseAborted) return;
      responseAborted = true;
      try {
        stream.abort(error);
      } catch {
        // The stream may already have been reset by the transport.
      }
    };
    // Reject a poisoned instance before sending or consuming any more load
    // protocol traffic. Abort the already-dialed stream so this overlap does
    // not leak transport resources. The second check after response parsing
    // closes the race where another bootstrap becomes pending in flight.
    try {
      throwIfLoadAborted(signal);
    } catch (error) {
      abortResponse(error as Error);
      throw error;
    }
    if (!canUseCurrentBootstrapState()) {
      abortResponse(new Error('Document load rejected on poisoned instance'));
      return false;
    }
    let responseDeadline!: TransferDeadline;
    let onAbort: (() => void) | undefined;
    const deadline = new Promise<never>((_resolve, reject) => {
      const fail = (error: Error): void => {
        abortResponse(error);
        reject(error);
      };
      responseDeadline = new TransferDeadline(
        responseTimeoutMs,
        () => fail(new Error('Document load response deadline exceeded')),
        transferCapAt,
      );
      if (signal === undefined) return;
      onAbort = () => {
        try {
          throwIfLoadAborted(signal);
        } catch (error) {
          fail(error as Error);
        }
      };
      signal.addEventListener('abort', onAbort, { once: true });
    });
    const endResponseDeadline = (): void => {
      responseDeadline.clear();
      if (onAbort !== undefined) signal?.removeEventListener('abort', onAbort);
    };
    try {
      await Promise.race([writeStream(stream, [serializedRequest]), deadline]);
    } catch (error) {
      endResponseDeadline();
      throw error;
    }
    return await pipe(
      stream,
      async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
        let assembled: Uint8Array;
        const readResponse = readUint8Iterable(
          (async function* () {
            for await (const chunk of source) {
              if (chunk) responseDeadline.read(chunk.byteLength);
              yield chunk;
            }
          })(),
          responseLimit,
        ).catch((error) => {
          abortResponse(new Error('Document load response rejected'));
          throw error;
        });
        try {
          assembled = await Promise.race([readResponse, deadline]);
        } finally {
          endResponseDeadline();
        }
        throwIfLoadAborted(signal);
        if (!canUseCurrentBootstrapState()) return false;

        // Empty response means the peer couldn't serve this request.
        if (assembled.length === 0) {
          if (expectedTipsHashHex !== null)
            console.warn(
              `Load response for ${this.documentPath} was empty although its responder advertised the document; the responder declined to serve it, as it does, with a warning that names the size, when the response would exceed the ${MAX_DOCUMENT_LOAD_RESPONSE_SIZE}-byte load limit`,
            );
          return false;
        }

        // Decrypt the response. Extract the keyID from the header and
        // look it up in the keychain. Responses shorter than the encryption
        // header are treated as malformed and rejected.
        const keyIDLength = this._keychainProvider.keyIDLength;
        const nonceLength = this._authProvider.nonceBytes;
        if (
          !Number.isSafeInteger(keyIDLength) ||
          keyIDLength <= 0 ||
          !Number.isSafeInteger(nonceLength) ||
          nonceLength <= 0 ||
          !Number.isSafeInteger(keyIDLength + nonceLength + 1)
        ) {
          console.warn(
            `Load response for ${this.documentPath}: invalid provider framing widths`,
          );
          return false;
        }
        const headerLength = keyIDLength + nonceLength;
        if (responseLimit <= headerLength) {
          console.warn(
            `Load response for ${this.documentPath}: configured byte limit is below the minimum encrypted framing size`,
          );
          return false;
        }
        let rawContent: Uint8Array;
        if (assembled.length <= headerLength) {
          // Too short to contain a valid encrypted payload -- reject.
          console.warn(
            `Load response for ${this.documentPath}: payload too short (${assembled.length} <= ${headerLength}), skipping peer`,
          );
          return false;
        }

        const blockKeyID = assembled.slice(0, keyIDLength);
        const key = this._keychain.getKey(blockKeyID);
        if (key) {
          const blockNonce = assembled.slice(keyIDLength, headerLength);
          const blockData = assembled.slice(headerLength);
          const decrypted = await awaitLoadWork(
            this._authProvider.decrypt(
              blockData,
              key,
              blockNonce,
              this._payloadAAD(blockKeyID, 'response'),
            ),
            signal,
          );
          if (!decrypted) {
            throw new Error(
              `Failed to decrypt load response for ${this.documentPath}`,
            );
          }
          try {
            rawContent = copyUnsharedUint8Array(
              decrypted,
              1,
              responseLimit,
              'Load response plaintext',
            );
          } catch {
            console.warn(
              `Load response for ${this.documentPath}: malformed plaintext, skipping peer`,
            );
            return false;
          }
        } else {
          // KeyID not recognized -- peer sent encrypted data with a key we
          // don't have. Fail and let the caller try the next peer.
          console.warn(
            `Load response for ${this.documentPath}: unrecognized keyID, skipping peer`,
          );
          return false;
        }

        let message: CRDTSyncMessage<ChangesType>;
        try {
          message = snapshotSyncMessageForContext<ChangesType>(
            this._syncMessageSerializer.deserializeSyncMessage(rawContent),
            session.context,
          );
        } catch {
          console.warn(
            `Load response for ${this.documentPath}: malformed or cross-context message, skipping peer`,
          );
          return false;
        }
        throwIfLoadAborted(signal);
        if (!initialLoadChallengeEquals(session.challenge, message.loadChallenge)) return false;
        if (session.context === 'load-response-v4' &&
            !loadSecurityCommitmentsEqual(session.commitments, message.loadSecurityState!)) return false;
        if (message.documentId !== this.documentPath) {
          console.warn(
            `Load response documentId mismatch: expected ${this.documentPath}, got ${message.documentId}`,
          );
          return false;
        }
        // A partially-applied bootstrap cannot be repaired in place because
        // later trusted state would merge atop the prior live poison. Reject
        // every response, including an explicitly signer-pinned one, before
        // consulting the potentially attacker-shaped writer ACL.
        if (!canUseCurrentBootstrapState()) {
          return false;
        }
        if (
          !Array.isArray(message.tips) ||
          message.tips.some((tip) => typeof tip !== 'string')
        ) {
          console.warn(
            `Load response for ${this.documentPath}: missing required load tips, skipping peer`,
          );
          if (expectedTipsHashHex !== null) {
            throw new _QuorumBindCheckFailedError(
              '(missing tips)',
              'Quorum frontier binding: responder omitted required valid `tips` ' +
                'attestation on a current load response.',
            );
          }
          return false;
        }
        const loadWriterKeysVersion = session.writerVersion;
        const loadWriterAdmission: 'pinned' | 'bootstrap' | 'current-writer' =
          requiredResponseSigner !== undefined
            ? 'pinned'
            : session.bootstrap
              ? 'bootstrap'
              : 'current-writer';
        const originalSignature = message.signature;
        let originalUnsigned:
          | { raw: Uint8Array; unchanged: () => boolean }
          | undefined;
        if (
          originalSignature
        ) {
          originalUnsigned = this._serializeUnsignedForVerification(
            message,
            session.context,
            responseLimit,
          );
        }
        const originalSignedRaw = originalUnsigned?.raw;
        let originalSignatureBytes: Uint8Array | undefined;
        const getOriginalSignatureBytes = (): Uint8Array | undefined => {
          if (originalSignatureBytes) return originalSignatureBytes;
          if (!originalSignature) return undefined;
          try {
            originalSignatureBytes = this._deserializeSignature(
              originalSignature,
            );
            return originalSignatureBytes;
          } catch {
            return undefined;
          }
        };
        const selectedSigner = session.context === 'load-response-v4'
          ? session.trustedSigners(message.signerAuthority ?? '')
          : undefined;
        const verifyOriginalLoadSignature = async (): Promise<boolean> => {
          const signatureBytes = getOriginalSignatureBytes();
          if (!originalSignedRaw || !signatureBytes) return false;
          return await verifyInitialLoadAuthentication({
            payload: originalSignedRaw,
            signature: signatureBytes,
            signerAuthority: message.signerAuthority,
            trustedSigners: session.trustedSigners,
            budget: session.authenticationBudget,
            signal,
            verify: (payload, key, signature) => this._authProvider.verify(payload, key, signature),
          }) && originalUnsigned!.unchanged();
        };
        const reverifyCurrentLoadSigner = async (): Promise<boolean> => {
          if (!selectedSigner) return false;
          const allowed = await this._writers.check(selectedSigner.publicKey);
          this._assertLoadWriterVersion(loadWriterKeysVersion);
          if (allowed !== true) return false;
          const verified = await verifyOriginalLoadSignature();
          this._assertLoadWriterVersion(loadWriterKeysVersion);
          return verified;
        };
        {
          {
            if (!originalSignature) {
              console.warn(
                `Load response for ${this.documentPath}: missing signature, skipping peer`,
              );
              return false;
            }
            if (originalUnsigned === undefined) {
              console.warn(
                `Load response for ${this.documentPath}: unstable unsigned serialization, skipping peer`,
              );
              return false;
            }
            // Mirror `_verifyWriterSignature`: a malformed/non-string signature
            // can cause `js-base64` to throw. Treat decode failure as a
            // verification failure for this peer (skip and let the caller try
            // the next one) rather than letting the exception escape -- the
            // outer snapshot-load attempt swallows errors via a blanket
            // catch{}, which would hide the malformed input entirely.
            const signatureBytes = getOriginalSignatureBytes();
            if (!signatureBytes) {
              console.warn(
                `Load response for ${this.documentPath}: malformed signature, skipping peer`,
              );
              return false;
            }
            const verified =
              requiredResponseSigner === undefined
                ? await awaitLoadWork(
                    verifyOriginalLoadSignature(),
                    signal,
                  )
                : await awaitLoadWork(
                    this._authProvider.verify(
                      new Uint8Array(originalUnsigned.raw),
                      requiredResponseSigner,
                      new Uint8Array(signatureBytes),
                    ),
                    signal,
                  );
            if (verified !== true) {
              console.warn(
                `Load response for ${this.documentPath} failed writer signature verification, skipping peer`,
              );
              return false;
            }
            if (!originalUnsigned.unchanged()) {
              console.warn(
                `Load response for ${this.documentPath}: unstable unsigned serialization, skipping peer`,
              );
              return false;
            }
          }
        }
        const hasReplicatedState = (): boolean =>
          this._hashes.size > 0 ||
          this._lastSyncMessage !== undefined ||
          this._latestSnapshot !== undefined;
        const trackedBootstrapLoad =
          loadWriterAdmission === 'bootstrap' ||
          loadWriterAdmission === 'pinned';
        if (trackedBootstrapLoad) {
          changeFetchOptions = {
            ...changeFetchOptions,
            maxBlockBytes: responseLimit,
            maxAggregateBlockBytes: responseLimit,
            aggregateBudget,
          };
        }
        let beganBootstrapStateApplication = false;
        let trackedLoadHadEstablishedState = false;
        let trackedLoadMadeReplicatedProgress = false;
        const assertBootstrapCanComplete = async (): Promise<void> => {
          throwIfLoadAborted(signal);
          if (
            continuingInvitationBootstrap &&
            !canUseCurrentBootstrapState()
          ) {
            throw new Error(
              `Invitation bootstrap continuation for ${this.documentPath} is no longer active`,
            );
          }
          await awaitLoadWork(beforeBootstrapComplete?.(), signal);
          throwIfLoadAborted(signal);
          if (
            continuingInvitationBootstrap &&
            !canUseCurrentBootstrapState()
          ) {
            throw new Error(
              `Invitation bootstrap continuation for ${this.documentPath} is no longer active`,
            );
          }
        };
        const completeBootstrapStateApplication = async (): Promise<void> => {
          if (beganBootstrapStateApplication) {
            await this._mutationQueue.run(() => {
              throwIfLoadAborted(signal);
              return this._completeBootstrapStateApplicationUnlocked(
                assertBootstrapCanComplete,
                signal,
              );
            });
          }
        };
        const beginBootstrapStateApplication = (): void => {
          throwIfLoadAborted(signal);
          this._markBootstrapStateApplicationPending();
          beganBootstrapStateApplication = true;
        };
        const syncTrackedLoadMessageUnlocked = async (): Promise<boolean> => {
          // Established issuer-pinned catch-up can temporarily return a
          // complete document to the pending bootstrap state. Do not begin
          // that transition while an older observer notification is waiting:
          // finalization cannot await the observer without retaining this
          // queue slot, and dispatching first would overtake it.
          if (this._remoteUpdateNotificationTail) {
            return false;
          }
          const hashesBefore = this._hashes.size;
          const lastSyncMessageBefore = this._lastSyncMessage;
          const latestSnapshotBefore = this._latestSnapshot;
          trackedLoadHadEstablishedState =
            this._bootstrapLoadApplicationState === 'complete' ||
            hasReplicatedState();

          throwIfLoadAborted(signal);
          if (!canUseCurrentBootstrapState()) return false;
          const synced = await this._syncUnlocked(
            message,
            false,
            session.context,
            continuingInvitationBootstrap
              ? undefined
              : beginBootstrapStateApplication,
            continuingInvitationBootstrap,
            changeFetchOptions,
          );
          throwIfLoadAborted(signal);
          if (
            continuingInvitationBootstrap &&
            !canUseCurrentBootstrapState()
          ) {
            return false;
          }
          trackedLoadMadeReplicatedProgress =
            this._hashes.size > hashesBefore ||
            this._lastSyncMessage !== lastSyncMessageBefore ||
            this._latestSnapshot !== latestSnapshotBefore;

          if (
            synced === true &&
            loadWriterAdmission === 'pinned' &&
            !beganBootstrapStateApplication &&
            trackedLoadHadEstablishedState
          ) {
            await assertBootstrapCanComplete();
          }
          return synced;
        };
        const trackedLoadIsVacuous = (): boolean =>
          trackedBootstrapLoad &&
          !trackedLoadHadEstablishedState &&
          (!beganBootstrapStateApplication ||
            !trackedLoadMadeReplicatedProgress);
        // Writer authorization that changed after admission is a conflict,
        // not a peer miss; `load()` must not treat it as an unserved document.
        const assertLoadWriterVersionUnchanged = (): void =>
          this._assertLoadWriterVersion(loadWriterKeysVersion);
        const syncLoadMessage = async (): Promise<boolean> => {
          if (loadWriterAdmission === 'current-writer') {
            // Reverify while holding the membership queue. The writer set may
            // have changed after the early load-response admission check.
            return this._mutationQueue.run(async () => {
              if (!canUseCurrentBootstrapState()) {
                return false;
              }
              assertLoadWriterVersionUnchanged();
              if (
                (await awaitLoadWork(
                  reverifyCurrentLoadSigner(),
                  signal,
                )) !== true
              ) {
                return false;
              }
              return this._syncUnlocked(
                message,
                false,
                session.context,
                undefined,
                false,
                changeFetchOptions,
              );
            });
          }
          if (loadWriterAdmission === 'bootstrap') {
            // A pinned first-load authority is valid only while the
            // writer ACL and local DAG are still pristine at the queued
            // application boundary. An existing document whose ACL
            // reached zero writers must not regain bootstrap authority merely
            // because a peer still holds an old document key.
            return this._mutationQueue.run(async () => {
              if (!canUseCurrentBootstrapState()) {
                return false;
              }
              assertLoadWriterVersionUnchanged();
              const currentWriters = await awaitLoadWork(
                this._getWriterKeys(),
                signal,
              );
              if (currentWriters.length > 0) {
                if (
                  (await awaitLoadWork(
                  reverifyCurrentLoadSigner(),
                  signal,
                )) !== true
                ) {
                  return false;
                }
                return syncTrackedLoadMessageUnlocked();
              }
              if (
                this._bootstrapLoadApplicationState !== 'pristine' ||
                this._hashes.size > 0 ||
                this._lastSyncMessage !== undefined ||
                this._latestSnapshot !== undefined ||
                this._subscribed ||
                this._createdLocally
              ) {
                return false;
              }
              return syncTrackedLoadMessageUnlocked();
            });
          }
          // Pinned invitation catch-up uses
          // the same fail-closed application marker. A pinned signer cannot
          // recover an instance after a partial bootstrap because that would
          // merge trusted data atop unknown live state.
          if (continuingInvitationBootstrap) {
            // Invitation acceptance already owns the mutation FIFO across
            // open and catch-up. Re-entering it here would deadlock; the
            // unforgeable continuation capability confines this unlocked
            // path to that one in-progress transaction.
            if (!canUseCurrentBootstrapState()) return false;
            assertLoadWriterVersionUnchanged();
            return syncTrackedLoadMessageUnlocked();
          }
          return this._mutationQueue.run(async () => {
            if (!canUseCurrentBootstrapState()) return false;
            assertLoadWriterVersionUnchanged();
            return syncTrackedLoadMessageUnlocked();
          });
        };
        // CIDs the sync will skip, with everything beneath them.
        const knownLoadCids = async (): Promise<Set<string> | undefined> => {
          if (message.changeId === undefined && message.changes === undefined)
            return new Set();
          // Snapshot only committed-known hashes while serialized with state
          // mutation. Reading the live Set outside the queue could observe a
          // hash installed by a mutation that later rolls back, skip its
          // prefetch, and let sync partially mutate before discovering the
          // block is unavailable. Invitation catch-up already owns this
          // queue slot, so its direct snapshot is equally stable.
          return continuingInvitationBootstrap
            ? canUseCurrentBootstrapState()
              ? new Set(this._hashes)
              : undefined
            : await this._mutationQueue.run(async () =>
                canUseCurrentBootstrapState()
                  ? new Set(this._hashes)
                  : undefined,
              );
        };
        const prefetchLoadBlocks = async (
          cidsToPrefetch: readonly string[],
        ): Promise<{ missingCids: string[]; limitExceeded: boolean }> => {
          const missingCids: string[] = [];
          let nextIndex = 0;
          let prefetchLimitExceeded = false;
          const consumePrefetchedBytes = (byteLength: number): void =>
            consumeDocumentChangeFetchBytes(aggregateBudget, byteLength);
          const prefetchController = new AbortController();
          const forwardPrefetchAbort = (): void => {
            if (!prefetchController.signal.aborted) {
              prefetchController.abort(signal?.reason);
            }
          };
          if (signal?.aborted) {
            forwardPrefetchAbort();
          } else {
            signal?.addEventListener('abort', forwardPrefetchAbort, {
              once: true,
            });
          }
          const prefetchSignal = prefetchController.signal;
          const workerCount = Math.min(
            LOAD_PREFETCH_MAX_CONCURRENCY,
            cidsToPrefetch.length,
          );
          // Bitswap waits for a block no reachable peer holds until the read
          // is aborted. A block whose bytes stop arriving for the deadline is
          // unavailable, and the first one ends the prefetch, since the load
          // needs them all.
          let unavailable = false;
          const worker = async (): Promise<void> => {
            while (!prefetchLimitExceeded && !unavailable) {
              throwIfLoadAborted(signal);
              const i = nextIndex++;
              if (i >= cidsToPrefetch.length) return;
              const cidStr = cidsToPrefetch[i]!;
              try {
                const cid = CID.parse(cidStr);
                // Fetch once before state application. Helia validates
                // content vs CID on `get`; caching the bounded raw block lets
                // `_syncDocumentChanges` decrypt and deserialize that exact
                // value without a second blockstore read or byte budget.
                const block = await readWithin(
                  (readSignal, progress) =>
                    this._readBlock(cid, {
                      signal: readSignal,
                      maxBlockBytes: trackedBootstrapLoad
                        ? responseLimit
                        : undefined,
                      consumeBytes: (byteLength) => {
                        progress();
                        if (trackedBootstrapLoad)
                          consumePrefetchedBytes(byteLength);
                      },
                    }),
                  prefetchSignal,
                );
                throwIfLoadAborted(prefetchSignal);
                prefetchedBlocks.set(cidStr, block);
              } catch (error) {
                if (signal?.aborted) throwIfLoadAborted(signal);
                if (
                  (prefetchLimitExceeded || unavailable) &&
                  prefetchController.signal.aborted
                ) {
                  return;
                }
                if (error instanceof DocumentBlockReadLimitError) {
                  prefetchLimitExceeded = true;
                  prefetchController.abort(
                    new DocumentBlockReadLimitError(
                      'Load pre-fetch limits exceeded',
                    ),
                  );
                  return;
                }
                missingCids.push(cidStr);
                unavailable = true;
                prefetchController.abort(
                  new Error('Load pre-fetch found an unavailable block'),
                );
                return;
              }
            }
          };
          let prefetchResults: PromiseSettledResult<void>[];
          try {
            prefetchResults = await Promise.allSettled(
              Array.from({ length: workerCount }, () => worker()),
            );
          } finally {
            signal?.removeEventListener('abort', forwardPrefetchAbort);
          }
          throwIfLoadAborted(signal);
          const prefetchFailure = prefetchResults.find(
            (result): result is PromiseRejectedResult =>
              result.status === 'rejected',
          );
          if (prefetchFailure) throw prefetchFailure.reason;
          return { missingCids, limitExceeded: prefetchLimitExceeded };
        };
        let responseDigest: string | undefined;
        if (session.context === 'load-response-v4') {
          const manifestHash = await awaitLoadWork(this._loadResponseManifestHash(message), signal);
          const servedFrontier = computeServedFrontier(
            message.changeId, message.changes, message.snapshot?.lastChangeNodeCID,
          );
          responseDigest = bytesToHex(await awaitLoadWork(loadAdvertisementHash(
            this.documentPath, servedFrontier, session.commitments, manifestHash,
          ), signal));
          const advertisedDigest = bytesToHex(await awaitLoadWork(loadAdvertisementHash(
            this.documentPath, message.tips, session.commitments, manifestHash,
          ), signal));
          if (!constantTimeHexEquals(responseDigest, advertisedDigest)) {
            throw new _QuorumBindCheckFailedError(advertisedDigest, 'Load frontier attestation contradicts the served state');
          }
        }
        // Quorum frontier binding (#186 / #189 §5.4.2). When the loader
        // ran a quorum probe round, the served full-load payload must
        // structurally describe the same tip set the responder voted
        // for. Done BEFORE `this.sync(...)` so a Byzantine peer that
        // voted hash X but serves a load with a different frontier
        // never gets to mutate the in-memory document.
        //
        // CRITICAL: the bind decision is derived from the ACTUAL served
        // payload, NOT from the responder-supplied `message.tips`.
        // Trusting `message.tips` creates a hole: a Byzantine peer could
        // vote hash X, put the matching
        // tip CIDs in `message.tips`, and then serve a `changes` /
        // `snapshot` payload describing a completely different state.
        // The advertised-vs-claimed check would pass even though the
        // application would receive divergent content. Frontier
        // computation therefore delegates to `computeServedFrontier`, which
        // walks the served `changes` tree (plus the snapshot boundary
        // CID) and returns the set of payload CIDs that no other node
        // in the same payload references as a parent -- i.e. the heads
        // of what was actually served. We then hash that frontier and
        // compare to `winningHashHex`.
        //
        // We additionally REQUIRE `message.tips` on every load response.
        // The load-response contract mandates the responder commit
        // to an explicit frontier attestation; a responder that omits
        // `tips` is recorded as a per-peer bind failure so the loader
        // retries the next agreeing peer. The structural check is the
        // primary defense; the explicit `tips` requirement ensures
        // protocol compliance AND that the defense-in-depth check above
        // (verifying `tips` matches the structurally-derived served
        // frontier inside the response digest) actually runs. Catches the
        // responder-equivocation mode where `tips` and `changes` were
        // assembled inconsistently — e.g. a peer that claims extra
        // heads in `tips` that are not present in the served tree.
        //
        // Throws the module-private `_QuorumBindCheckFailedError` on
        // mismatch so the surrounding `load()` loop can record this
        // peer as a bind-failure and proceed to the NEXT peer in the
        // agreeing cohort. Previously this site threw
        // `LoadQuorumFailedError` directly, which `load()` re-raised --
        // letting a single malicious peer in the agreeing cohort vote
        // for the majority hash, serve a mismatched full load, and
        // unilaterally DoS the entire load by aborting before the
        // honest agreeing peers could be tried. `load()` only escalates to
        // a structured `LoadQuorumFailedError` with reason
        // `bind-check-failed-all-agreeing-peers`
        // when EVERY narrowed peer fails the bind step.
        if (expectedTipsHashHex !== null) {
          // The response digest above binds the STRUCTURALLY derived
          // served frontier, not the responder's own `tips` attestation.
          const servedHex = responseDigest!;
          if (!constantTimeHexEquals(expectedTipsHashHex, servedHex)) {
            console.warn(
              `[${this.documentPath}] Quorum frontier binding FAILED: ` +
                `expected tipsHash=${expectedTipsHashHex.slice(0, 12)}... but ` +
                `served payload's frontier hashes to ${servedHex.slice(0, 12)}.... ` +
                `An agreeing peer voted for one tip set and served a ` +
                `different one; treating as Byzantine equivocation.`,
            );
            throw new _QuorumBindCheckFailedError(
              servedHex,
              `Quorum frontier binding mismatch (served payload): expected ` +
                `${expectedTipsHashHex.slice(0, 12)}... got ${servedHex.slice(0, 12)}...`,
            );
          }
          // Content-address verification.
          //
          // The structural bind above proves Q peers agree on the
          // FRONTIER CIDs and that those CIDs appear as keys in the
          // served tree. It does NOT prove the inline `change` content
          // for each CID actually hashes back to that CID -- a Byzantine
          // peer could vote for the agreed frontier and then serve a
          // tree whose `children` map uses the agreed CIDs as keys but
          // whose inline `change` values are forged.
          //
          // On a FIRST load (`_writers` empty), per-change signature
          // verification inside the CRDT merge cannot fire -- there are
          // no writer keys to verify against -- so forged inline content
          // would otherwise reach `_crdtProvider.remoteChange`/
          // `_mergeWriters`/`_mergeReaders` unchecked.
          //
          // Defense: strip inline `change` content from every node in
          // the served tree before applying. `sync()` then routes each
          // CID through `missingDocumentHashes -> _getBlock(cid) ->
          // helia.blockstore.get(cid)`, which content-validates the
          // fetched bytes against the CID intrinsically (a Byzantine
          // peer cannot serve bytes that hash to a CID they did not
          // produce, and bitswap will retrieve from an honest peer in
          // the agreeing cohort that does hold the legitimate block).
          //
          // Cost: N bitswap roundtrips instead of one inline load. Paid

          // null` path is untouched.
          //
          // Snapshots: `CRDTSnapshotNode.state` is NOT CID-addressed --
          // the snapshot's `lastChangeNodeCID` only identifies the
          // boundary, not the snapshot bytes. Defense is the writer
          // signature (`_verifySnapshotSignature`). On a first load the
          // writer set exists only in the CID-validated ACL blocks, so the
          // snapshot is verified and applied after those blocks merge; the
          // stripped inline ACL is never trusted. Pruning keeps history only
          // in the snapshot, so a first load that does not apply the agreed
          // snapshot is a bind failure rather than a partial success.
          // Capture every CID that appears in the served tree BEFORE
          // stripping. `_syncDocumentChanges` swallows per-block fetch
          // failures (logs + returns); without a post-sync verification
          // step a transient bitswap/blockstore miss would let this
          // method return `true` with only a partially-applied document
          // and `load()` report success. After `sync()` we re-check that
          // every captured CID is now in `_hashes`; any missing CID is
          // surfaced as a per-peer bind failure so the loader can retry
          // the next peer in the agreeing cohort. A CID known before the
          // sync is not captured, nor is anything beneath it: the merge
          // stops there, and its older ancestors may have been forgotten.
          const provenSnapshotBoundariesBeforeSync =
            this._latestSnapshot?.lastChangeNodeCID === undefined
              ? new Set<string>()
              : new Set([this._latestSnapshot.lastChangeNodeCID]);
          const knownBeforeSync = await knownLoadCids();
          if (knownBeforeSync === undefined) return false;
          const preLoadWriterCount = (
            await retryLoadACLConflict(() => this._writers.users(), signal)
          ).length;
          const requiresServedSnapshot =
            preLoadWriterCount === 0 && message.snapshot !== undefined;
          // Once a writer set exists, the agreed snapshot covers its boundary
          // and everything beneath it, which the merge then skips, so only
          // the changes above it are fetched and installed.
          const servedBoundary =
            preLoadWriterCount > 0
              ? message.snapshot?.lastChangeNodeCID
              : undefined;
          const cidsToInstall = (stopBelow: ReadonlySet<string>) =>
            collectInvitationCidsToInstall(
              message.changeId,
              message.changes,
              stopBelow,
              knownBeforeSync,
            );
          const expectedCids =
            servedBoundary === undefined
              ? cidsToInstall(provenSnapshotBoundariesBeforeSync)
              : cidsToInstall(
                  new Set([
                    ...provenSnapshotBoundariesBeforeSync,
                    servedBoundary,
                  ]),
                ).filter((cid) => cid !== servedBoundary);
          const servedSnapshotHeld =
            message.snapshot !== undefined &&
            (await this._snapshotsHeld()).includes(
              await this._snapshotId(message.snapshot),
            );
          const reliesOnServedSnapshot =
            servedBoundary !== undefined &&
            !knownBeforeSync.has(servedBoundary) &&
            !servedSnapshotHeld;
          if (
            servedBoundary !== undefined &&
            !servedSnapshotHeld &&
            !(await this._servedSnapshotVerifies(message.snapshot!, signal))
          ) {
            throw new _QuorumBindCheckFailedError(
              '(untrusted-snapshot-signature)',
              'Quorum-bound load snapshot is not signed by a current writer or does not bind its actors',
            );
          }

          stripInlineChanges(message.changes);
          if (requiresServedSnapshot) {
            changeFetchOptions = {
              ...changeFetchOptions,
              applySnapshotAfterChanges: true,
            };
          }

          // A response without a changes tree serves nothing usable when it
          // also lacks a snapshot, and on a first load it has no
          // CID-validated ACL that could authenticate one. Without this guard
          // the path falls through to the validated load-response sync
          // boundary (which returns `true` for a vacuously-empty message)
          // and `load()` reports success with no state applied. Treat it as
          // a per-peer bind failure so the agreeing-cohort load loop tries
          // the next peer (which may serve a real changes tree).
          if (
            message.changes === undefined &&
            (message.snapshot === undefined || preLoadWriterCount === 0)
          ) {
            console.warn(
              `[${this.documentPath}] Quorum-bound first-load response ` +
                `carries no changes tree that can establish its writer ` +
                `set. Treating as bind failure so the loader tries the next ` +
                `agreeing peer.`,
            );
            throw new _QuorumBindCheckFailedError(
              '(snapshot-only first-load)',
              `Quorum-bound first-load response had no changes tree; no ` +
                `authenticated state can be applied.`,
            );
          }

          // PRE-FETCH gate.
          //
          // A POST-sync `_hashes`-coverage check alone is insufficient because
          // `sync()` mutates the document as each fetched block lands
          // -- so a missing CID would still leave the document
          // partially mutated by the time the post-check threw a bind
          // failure. To keep a failed quorum-bound load from altering
          // local state at all, pull every required block from Helia
          // here (BEFORE `sync()` is allowed to mutate). Helia's
          // blockstore content-validates each fetch against its CID
          // intrinsically; bitswap retrieves from any peer in the swarm
          // that holds the legitimate block. If ANY fetch fails (CID
          // not retrievable from any peer, content/CID mismatch, or
          // timeout inside Helia), throw a per-peer bind failure with
          // ZERO state mutation -- the load loop can cleanly retry the
          // next peer in the agreeing cohort, or escalate to
          // `bind-check-failed-all-agreeing-peers` if every peer
          // exhausts.
          //
          // Run via a bounded worker pool so a single slow peer cannot
          // pessimize the load AND a large load response (many CIDs)
          // cannot trigger a burst of parallel `blockstore.get()` fetches
          // that exhaust libp2p/Helia per-connection stream quotas or
          // pressure memory by buffering N inline payloads at once. The
          // previous implementation used `Promise.allSettled` over the
          // full `expectedCids` list with no concurrency cap, which
          // worked fine for typical loads but scaled linearly with the
          // worst-case adversary-shaped response. `LOAD_PREFETCH_MAX_CONCURRENCY`
          // (8) is a balance: large enough to overlap WAN-latency-bound
          // bitswap fetches, small enough to bound peak resource use on
          // the loader. Block bytes are cached locally on success; the
          // subsequent `sync()` call only does local lookups for those
          // CIDs and applies them.
          const cidsToPrefetch = expectedCids;
          if (cidsToPrefetch.length > 0) {
            const { missingCids, limitExceeded } =
              await prefetchLoadBlocks(cidsToPrefetch);
            if (limitExceeded) {
              throw new _QuorumBindCheckFailedError(
                '(prefetch-limits-exceeded)',
                'Quorum-bound load pre-fetch exceeded block retrieval limits',
              );
            }
            if (missingCids.length > 0) {
              console.warn(
                `[${this.documentPath}] Quorum-bound load pre-fetch ` +
                  `failed: ${missingCids.length} of ${cidsToPrefetch.length} ` +
                  `expected CIDs were not retrievable from Helia (e.g. ` +
                  `${missingCids
                    .slice(0, 3)
                    .map((c) => c.slice(0, 12) + '...')
                    .join(', ')}). Recording peer as bind-failed BEFORE ` +
                  `any state mutation; the loader will try the next ` +
                  `agreeing peer with a clean document.`,
              );
              throw new _QuorumBindCheckFailedError(
                '(prefetch-missing-blocks)',
                `Quorum-bound load pre-fetch could not retrieve ` +
                  `${missingCids.length} of ${cidsToPrefetch.length} expected ` +
                  `CIDs from Helia; aborting before sync() so document ` +
                  `state is unchanged.`,
              );
            }
          }

          // The agreed digest binds the snapshot's state and boundary but not
          // who signed it. A first load verifies the snapshot only after its
          // writer blocks merge, when the instance can no longer try another
          // peer, so check the same rule here before any state application.
          if (
            requiresServedSnapshot &&
            !(await awaitLoadWork(
              this._isServedSnapshotSignedByServedWriter(
                session,
                message,
                prefetchedBlocks,
                signal,
              ),
              signal,
            ))
          ) {
            throw new _QuorumBindCheckFailedError(
              '(untrusted-snapshot-signature)',
              'Quorum-bound first-load snapshot is not signed by a writer its ACL establishes',
            );
          }

          const syncResult = await syncLoadMessage();
          throwIfLoadAborted(signal);
          if (syncResult !== true) {
            console.warn(
              `sync rejected message during load for ${this.documentPath}`,
            );
            // Return false so the caller tries the next peer.
            return false;
          }
          // Post-sync verification: every
          // CID we expected from the (stripped) served tree must have
          // been delivered via either inline application (for the
          // non-stripped path this branch never reaches) or via the
          // `_getBlock(cid)` Helia fetch path inside
          // `_syncDocumentChanges`. A missing CID means bitswap could
          // not retrieve that block; without surfacing this the load
          // would silently report success with a partial document.
          const missingCids: string[] = [];
          for (const cid of expectedCids) {
            if (!this._isDelivered(cid)) missingCids.push(cid);
          }
          if (missingCids.length > 0) {
            console.warn(
              `[${this.documentPath}] Quorum-bound load did not complete: ` +
                `${missingCids.length} of ${expectedCids.length} expected ` +
                `CIDs were not fetched from Helia (e.g. ${missingCids
                  .slice(0, 3)
                  .map((c) => c.slice(0, 12) + '...')
                  .join(', ')}). Recording peer as bind-failed so the ` +
                `loader tries the next agreeing peer.`,
            );
            throw new _QuorumBindCheckFailedError(
              '(missing-blocks)',
              `Quorum-bound load completed sync() but ${missingCids.length} ` +
                `of ${expectedCids.length} expected CIDs were not retrievable; ` +
                `served tree had stripped inline content and bitswap could ` +
                `not retrieve the missing blocks.`,
            );
          }
          if (
            (requiresServedSnapshot || reliesOnServedSnapshot) &&
            !this._holdsSnapshotFrom(message)
          ) {
            console.warn(
              `[${this.documentPath}] Quorum-bound load did not apply ` +
                `its agreed snapshot. Recording peer as bind-failed so the ` +
                `loader does not report a partial document.`,
            );
            throw new _QuorumBindCheckFailedError(
              '(snapshot-not-applied)',
              `Quorum-bound load did not apply its agreed snapshot; ` +
                `the served change tail alone can omit pruned history.`,
            );
          }

          if (trackedLoadIsVacuous()) {
            console.warn(
              `Bootstrap load for ${this.documentPath} applied no state; skipping peer`,
            );
            return false;
          }

          await completeBootstrapStateApplication();
          throwIfLoadAborted(signal);
          return true;
        }

        const snapshotBoundaryBeforeSync =
          this._latestSnapshot?.lastChangeNodeCID;
        const knownBeforeSync =
          requireCompleteCids || trackedBootstrapLoad
            ? await knownLoadCids()
            : new Set<string>();
        if (knownBeforeSync === undefined) return false;
        if (trackedBootstrapLoad) {
          // Tracked loads cannot recover from a partial application, so fetch
          // every hash-only node before state application, except those the
          // tree also carries inline, which the merge applies from there. A
          // peer whose advertised blocks are unavailable is skipped with
          // state unchanged.
          const servedSnapshotBoundary = message.snapshot?.lastChangeNodeCID;
          const stopBelowNodeIds = new Set<string>();
          if (snapshotBoundaryBeforeSync !== undefined) {
            stopBelowNodeIds.add(snapshotBoundaryBeforeSync);
          }
          if (servedSnapshotBoundary !== undefined) {
            stopBelowNodeIds.add(servedSnapshotBoundary);
          }
          let hashOnlyCids: string[];
          // A first load verifies its snapshot against the writers the ACL
          // pre-pass merges from inline nodes, beneath the snapshot boundary
          // too, so the ACL nodes the tree only cites are fetched and carried
          // inline.
          let citedACL: string[] = [];
          try {
            hashOnlyCids =
              message.changes === undefined
                ? message.changeId === undefined
                  ? []
                  : [message.changeId]
                : citedWithoutChanges(
                    message.changeId,
                    message.changes,
                    stopBelowNodeIds,
                  );
            if (
              loadWriterAdmission === 'bootstrap' &&
              message.snapshot !== undefined &&
              message.changes !== undefined
            )
              citedACL = this._citedACLNodes(message.changeId, message.changes);
          } catch {
            console.warn(
              `Load response for ${this.documentPath}: malformed change tree, skipping peer`,
            );
            return false;
          }
          hashOnlyCids = hashOnlyCids.filter(
            (cid) => cid !== servedSnapshotBoundary,
          );
          // The merge stops at known CIDs, so nothing at or beneath one is needed.
          const needed = new Set(
            collectInvitationCidsToInstall(
              message.changeId,
              message.changes,
              stopBelowNodeIds,
              knownBeforeSync,
            ),
          );
          const cidsToPrefetch = [
            ...new Set([
              ...hashOnlyCids.filter((cid) => needed.has(cid)),
              ...citedACL,
            ]),
          ];
          if (cidsToPrefetch.length > 0) {
            const { missingCids, limitExceeded } =
              await prefetchLoadBlocks(cidsToPrefetch);
            if (limitExceeded || missingCids.length > 0) {
              console.warn(
                `Load response for ${this.documentPath}: ` +
                  `${limitExceeded ? 'block retrieval limits exceeded' : `${missingCids.length} of ${cidsToPrefetch.length} blocks unavailable`}` +
                  ` before state application, skipping peer`,
              );
              return false;
            }
          }
          if (citedACL.length > 0) {
            const changes = new Map<string, ChangesType>();
            try {
              for (const cid of citedACL)
                changes.set(
                  cid,
                  await this._decodeBlock(
                    CID.parse(cid),
                    prefetchedBlocks.get(cid)!,
                    signal,
                  ),
                );
            } catch {
              throwIfLoadAborted(signal);
              console.warn(
                `Load response for ${this.documentPath}: a cited ACL block could not be decoded before state application, skipping peer`,
              );
              return false;
            }
            inlineCitedChanges(message.changeId, message.changes!, changes);
          }
        }
        const syncResult = requireCompleteCids || trackedBootstrapLoad
          ? await syncInvitationMessageCompletely(
              message,
              { has: (cid) => this._isDelivered(cid) },
              syncLoadMessage,
              loadWriterAdmission === 'pinned' ? 'catch-up' : 'bootstrap',
              {
                provenSnapshotBoundariesBeforeSync:
                  snapshotBoundaryBeforeSync === undefined
                    ? undefined
                    : new Set([snapshotBoundaryBeforeSync]),
                knownBeforeSync,
                isSnapshotApplied: () =>
                  this._holdsSnapshotFrom(message),
              },
            )
          : await syncLoadMessage();
        throwIfLoadAborted(signal);
        if (syncResult !== true) {
          console.warn(
            `sync rejected message during load for ${this.documentPath}`,
          );
          // Return false so the caller tries the next peer.
          return false;
        }
        if (trackedLoadIsVacuous()) {
          console.warn(
            `Bootstrap load for ${this.documentPath} applied no state; skipping peer`,
          );
          return false;
        }
        await completeBootstrapStateApplication();
        throwIfLoadAborted(signal);
        return true;
      },
    );
  }

  /**
   * Probe one peer for a signed security advertisement matching the captured
   * challenge and trusted tuple. Return its detached digest and canonical
   * signer authority, or null for any invalid, declined, or failed response.
   * The caller bounds the round's duration and cancels the underlying stream.
   *
   * @internal
   */
  private async _probeSecurityAdvertise(
    session: InitialLoadSession<PublicKey>,
    peer: import('@multiformats/multiaddr').Multiaddr,
    serializedRequest: Uint8Array,
    signal?: AbortSignal,
  ): Promise<SignerAttributedLoadQuorumVote | null> {
    let rawStream: import('@libp2p/interface').Stream;
    let stream: Stream;
    try {
      this._beekemForkGuard?.assertAcceptsWork();
      rawStream = await this.libp2p.dialProtocol(peer, [securityAdvertiseV1], {
        runOnLimitedConnection: true,
        signal,
      });
      stream = rawStream;
    } catch {
      return null;
    }
    let streamAborted = false;
    const abortStream = (message: string): void => {
      if (streamAborted) return;
      streamAborted = true;
      try {
        rawStream.abort(new Error(message));
      } catch {
        void Promise.resolve()
          .then(() => rawStream.close())
          .catch(() => undefined);
        void Promise.resolve()
          .then(() => rawStream.closeRead())
          .catch(() => undefined);
      }
    };
    const onAbort = () => abortStream('security-advertise probe aborted');
    if (signal) {
      if (signal.aborted) {
        abortStream('security-advertise probe aborted');
        return null;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    try {
      this._beekemForkGuard?.assertAcceptsWork();
      await writeStream(stream, [serializedRequest]);
      const assembled = await readUint8Iterable(
        stream,
        MAX_SECURITY_ADVERTISE_RESPONSE_SIZE,
      );
      this._beekemForkGuard?.assertAcceptsWork();
      if (assembled.length === 0) {
        return null;
      }
      const keyIDLength = this._keychainProvider.keyIDLength;
      const nonceLength = this._authProvider.nonceBytes;
      if (
        !Number.isSafeInteger(keyIDLength) ||
        keyIDLength <= 0 ||
        !Number.isSafeInteger(nonceLength) ||
        nonceLength <= 0 ||
        !Number.isSafeInteger(keyIDLength + nonceLength + 1) ||
        keyIDLength + nonceLength + 1 > MAX_SECURITY_ADVERTISE_RESPONSE_SIZE
      ) {
        return null;
      }
      const headerLength = keyIDLength + nonceLength;
      if (assembled.length <= headerLength) {
        return null;
      }
      const blockKeyID = assembled.slice(0, keyIDLength);
      const key = this._keychain.getKey(blockKeyID);
      if (!key) {
        return null;
      }
      const blockNonce = assembled.slice(keyIDLength, headerLength);
      const blockData = assembled.slice(headerLength);
      const decrypted = await this._authProvider.decrypt(
        blockData,
        key,
        blockNonce,
        this._payloadAAD(blockKeyID, 'response'),
      );
      if (!decrypted) {
        return null;
      }
      let stablePlaintext: Uint8Array;
      try {
        stablePlaintext = copyUnsharedUint8Array(
          decrypted,
          1,
          MAX_SECURITY_ADVERTISE_RESPONSE_SIZE,
          'Security advertisement plaintext',
        );
      } catch {
        return null;
      }
      let message: CRDTSyncMessage<ChangesType>;
      try {
        message = snapshotSyncMessageForContext<ChangesType>(
          this._syncMessageSerializer.deserializeSyncMessage(stablePlaintext),
          'security-advertisement-v1',
        );
      } catch {
        return null;
      }
      if (message.documentId !== this.documentPath) {
        return null;
      }
      let stableTipsHash: Uint8Array;
      try {
        stableTipsHash = copyUnsharedUint8Array(
          message.tipsHash,
          TIPS_HASH_LENGTH,
          TIPS_HASH_LENGTH,
          'Security advertisement digest',
        );
      } catch {
        return null;
      }
      if (session.context !== 'load-response-v4' ||
          !initialLoadChallengeEquals(session.challenge, message.loadChallenge) ||
          !loadSecurityCommitmentsEqual(session.commitments, message.loadSecurityState!)) return null;
      this._assertLoadWriterVersion(session.writerVersion);
      if (!message.signature) return null;
      const unsigned = this._serializeUnsignedForVerification(
        message,
        'security-advertisement-v1',
        MAX_SECURITY_ADVERTISE_RESPONSE_SIZE,
      );
      if (unsigned === undefined) return null;
      const signer = await identifyInitialLoadSigner({
        payload: unsigned.raw,
        signature: this._deserializeSignature(message.signature),
        signerAuthority: message.signerAuthority,
        trustedSigners: session.trustedSigners,
        budget: session.authenticationBudget,
        signal,
        verify: (payload, key, sig) => this._authProvider.verify(payload, key, sig),
      });
      this._assertLoadWriterVersion(session.writerVersion);
      this._beekemForkGuard?.assertAcceptsWork();
      if (!signer || !unsigned.unchanged()) return null;
      return {
        hash: stableTipsHash,
        signerAuthority: session.authorities[signer.keyIndex].authorityId,
      };
    } catch {
      return null;
    } finally {
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      abortStream('security-advertise probe completed');
    }
  }

  /**
   * Run a single security-advertise probe with a hard timeout. The probe itself
   * never throws (`_probeSecurityAdvertise` returns `null` on any failure
   * mode); a timeout also resolves to `null` so the caller can treat the
   * peer as a non-vote rather than a disagreement.
   *
   * Stream cancellation: when the timeout wins the race, the underlying
   * probe's libp2p stream is torn down via an AbortController so the
   * pending probe doesn't keep the resource alive in the background. Prior
   * to this fix, every timed-out probe leaked one libp2p stream per
   * `load()` call; under partitions or slow peers, K such leaks per load
   * could exhaust per-connection stream quotas.
   *
   * @internal
   */
  private async _raceSecurityAdvertiseProbe(
    session: InitialLoadSession<PublicKey>,
    peer: import('@multiformats/multiaddr').Multiaddr,
    serializedRequest: Uint8Array,
    timeoutMs: number,
  ): Promise<SignerAttributedLoadQuorumVote | null> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
    });
    try {
      return await Promise.race([
        this._probeSecurityAdvertise(session, peer, serializedRequest, controller.signal),
        timeout,
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      // Whether the probe won or the timeout won, abort the controller so
      // any in-flight probe (loser of the race, still pending on the event
      // loop) tears down its stream. Aborting AFTER the probe has already
      // resolved is a no-op: the probe's finally block will have already
      // detached the listener and closed the stream itself.
      controller.abort();
    }
  }

  /**
   * Extract the remote peer-id portion of a Multiaddr in a form suitable
   * for keying the quorum decision map. For relay-circuit multiaddrs (e.g.
   * `.../p2p/<relay>/p2p-circuit/p2p/<remote>`), the remote peer-id is the
   * LAST `/p2p/<id>` segment. Falls back to the full multiaddr string when
   * no `/p2p/<id>` segment is present so two responses from the same peer
   * always collide on the same map key.
   *
   * @internal
   */
  private _peerIdOf(peer: import('@multiformats/multiaddr').Multiaddr): string {
    const str = peer.toString();
    const matches = [...str.matchAll(/\/p2p\/([^/]+)/g)];
    return matches.length > 0 ? matches[matches.length - 1][1] : str;
  }

  // API Methods --------------------------------------------------------------

  /**
   * Close the subscription race after a verified invitation bootstrap by
   * loading directly from the exact endpoint named by the signed offer. This
   * deliberately bypasses the ordinary initial-load quorum only for this
   * issuer-pinned response; normal `load()` behavior is unchanged.
   */
  private async _loadInvitationCatchUp(
    founderAddress: string,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    bootstrapContinuation?: InvitationBootstrapContinuation,
  ): Promise<boolean> {
    if (
      !this._isActiveInvitationBootstrapContinuation(bootstrapContinuation) ||
      this._bootstrapLoadApplicationState !== 'pending'
    ) {
      this._assertNoIncompleteBootstrapLoad();
      throw new Error(
        `Invitation catch-up for ${this.documentPath} requires an active bootstrap transaction`,
      );
    }
    const deadline = Date.now() + INVITATION_STREAM_TIMEOUT_MS;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) throw new Error('Invitation catch-up deadline exceeded');
        const responders = new WeakMap<object, string>();
        return await withIssuerPinnedInvitationStream(
          founderAddress,
          async (address, signal, forceNewConnection) => {
            const options = {
              runOnLimitedConnection: true,
              force: forceNewConnection,
              signal,
            };
            const connection = await this.libp2p.dial(multiaddr(address) as any, options);
            const stream = await connection.newStream([invitationCatchUpV1], options);
            responders.set(stream, connection.remotePeer.toString());
            return stream;
          },
          async (rawStream, signal) => {
            // Capture and sign inside each stream deadline so a provider that
            // never settles cannot hold the invitation transaction's
            // `_mutationQueue` slot.
            const session = this._addressLoadSession(
              await awaitLoadWork(this._captureLoadSession(issuerPublicKey), signal),
              responders.get(rawStream) as string,
            );
            const serializedRequest = await awaitLoadWork(
              this._serializeInitialLoadRequest(session),
              signal,
            );
            throwIfLoadAborted(signal);
            return this._sendLoadRequestAndSync(
              session,
              rawStream,
              serializedRequest,
              null,
              MAX_INVITATION_MESSAGE_BYTES,
              true,
              remainingMs,
              () =>
                this._assertAcceptedInvitationMembership(
                  issuerPublicKey,
                  role,
                  signal,
                ),
              signal,
              bootstrapContinuation,
            );
          },
          remainingMs,
        );
      } catch (error) {
        if (!(error instanceof _LoadWriterVersionConflictError) || attempt === 2) {
          throw error;
        }
      }
    }
    throw new Error('Invitation catch-up exhausted its retry limit');
  }

  // https://gist.github.com/alanshaw/591dc7dd54e4f99338a347ef568d6ee9#duplex-it
  /**
   * Load existing state using the current V4 protocol. Before network
   * requests, capture a fresh challenge, canonical trusted writer authorities,
   * and locally resolved control/group commitments. A first load requires
   * resolveTrustedDocumentWriters; every normal load requires
   * resolveLoadSecurityCommitments. A remote response cannot supply its own
   * trust root. Signing is mandatory.
   *
   * Quorum selection counts each authenticated authority once. When the
   * captured trusted writer set has exactly one authority, a valid response
   * from any of its devices is accepted without a second vote; devices that
   * advertise different states are tried, most-advertised state first, each
   * bound to its own digest. The selected response must match the captured
   * challenge and tuple, and its derived frontier and manifest must match the
   * bound digest, before mutation. A first load also checks, before mutation,
   * that a writer its writer blocks establish signed its snapshot. Quorum loads prefetch the served tree's CIDs before applying
   * state. With loadQuorumEnabled false, one trusted signed V4 response may be
   * selected; challenge, tuple, signature, and frontier checks still apply.
   *
   * @param preferredPeer Optional peer to try first (typically a PeerId from a
   *   pubsub message sender), matched against the last `/p2p/<id>` segment of
   *   each connection's multiaddr.
   * @param signal Optional cancellation. Once it aborts, no further peer is
   *   tried and an in-flight response stops before it applies more state.
   * @returns true after successful loading; false if no usable response is
   * available without a quorum decision. Neither result authorizes creation.
   * @throws {LoadQuorumFailedError} If required agreement or bound delivery fails.
   * @throws {Error} If no peer served the document and a response was
   * discarded because writer authorization changed while it was being
   * applied. The load can be retried.
   * @throws {Error} If trust configuration is absent or bootstrap application
   * left incomplete state. Discard an instance with incomplete application.
   */
  public async load(
    preferredPeer?: PeerId | string,
    signal?: AbortSignal,
  ): Promise<boolean> {
    return this._loadAuthenticated(preferredPeer, signal);
  }

  private async _loadAuthenticated(
    preferredPeer?: PeerId | string,
    signal?: AbortSignal,
    soleWriter?: SoleWriterAdvertisement,
    catchUp = false,
  ): Promise<boolean> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    if (this._beekemForkGuard) await this._beekemForkGuard.acquire();
    this._assertNoIncompleteBootstrapLoad();

    if (soleWriter && !this._canLoadFromSoleWriter(soleWriter)) return false;
    const shuffledPeers = await this._shuffledPeers(soleWriter?.peer);
    if (shuffledPeers.length === 0) {
      this._assertNoIncompleteBootstrapLoad();
      return false;
    }

    this._beekemForkGuard?.assertAcceptsWork();
    const session = await this._captureLoadSession();
    throwIfLoadAborted(signal);
    let trustedAuthorities = session.authorities.map(
      ({ authorityId }) => authorityId,
    );
    if (soleWriter) {
      const local = await requireSerializePublicKey(
        this._authProvider,
        'Initial load',
      )(this._userPublicKey);
      throwIfLoadAborted(signal);
      // A witness of this replica's own key, from another of its devices,
      // trusts only that key, so other writers cannot vote against it.
      if (
        session.bootstrap ||
        !session.authorities.some(
          ({ authorityId }) => authorityId === soleWriter.member,
        ) ||
        (soleWriter.ownKey === true
          ? soleWriter.member !== local
          : session.authorities.some(
              ({ authorityId }) =>
                authorityId !== soleWriter.member && authorityId !== local,
            )) ||
        !this._canLoadFromSoleWriter(soleWriter)
      )
        return false;
      trustedAuthorities = [soleWriter.member];
    } else if (catchUp && !session.bootstrap) {
      // No quorum this replica could reach excludes its only other writer,
      // since its own devices are the remaining voters.
      const local = await requireSerializePublicKey(
        this._authProvider,
        'Initial load',
      )(this._userPublicKey);
      throwIfLoadAborted(signal);
      const others = trustedAuthorities.filter((id) => id !== local);
      if (others.length === 1 && others.length < trustedAuthorities.length)
        trustedAuthorities = others;
    }

    const orderedPeers = [...shuffledPeers];

    if (preferredPeer) {
      const preferredId = preferredPeer.toString();
      const preferredIdx = orderedPeers.findIndex(p => {
        const matches = [...p.toString().matchAll(/\/p2p\/([^/]+)/g)];
        const peerId = matches.length > 0 ? matches[matches.length - 1][1] : null;
        return peerId != null && peerId === preferredId;
      });
      if (preferredIdx > 0) {
        const [preferred] = orderedPeers.splice(preferredIdx, 1);
        orderedPeers.unshift(preferred);
      }
    }

    // Each responder receives its own signed request and challenge, so a peer
    // cannot relay another responder's request or answer as its own vote.
    const addressedRequests = new Map<string, Promise<{
      session: InitialLoadSession<PublicKey>;
      serializedRequest: Uint8Array;
    }>>();
    const addressedRequest = (peer: import('@multiformats/multiaddr').Multiaddr) => {
      const responder = loadCandidateResponders.get(peer) ?? this._peerIdOf(peer);
      let request = addressedRequests.get(responder);
      if (request === undefined) {
        request = (async () => {
          const addressed = this._addressLoadSession(session, responder);
          return {
            session: addressed,
            serializedRequest: await this._serializeInitialLoadRequest(addressed),
          };
        })();
        addressedRequests.set(responder, request);
      }
      return request;
    };

    const quorumPeers = dedupePeersByPeerId(
      orderedPeers,
      (p) => this._peerIdOf(p),
    );

    const timeoutMs = this.swarm.config?.loadQuorumTimeoutMs ?? 5000;
    const quorumResult = await runLoadQuorum({
      peers: quorumPeers,
      peerIdOf: (p) => this._peerIdOf(p),
      probeFn: async (peer) => {
        const request = await addressedRequest(peer);
        return this._raceSecurityAdvertiseProbe(
          request.session, peer, request.serializedRequest, timeoutMs,
        );
      },
      documentPath: this.documentPath,
      trustedAuthorities,
      config: {
        enabled: this.swarm.config?.loadQuorumEnabled ?? true,
        k: this.swarm.config?.loadQuorumK ?? DEFAULT_LOAD_QUORUM_K,
        q: this.swarm.config?.loadQuorumQ,
        timeoutMs,
        allowSinglePeer:
          this.swarm.config?.loadQuorumAllowSinglePeer ?? false,
      },
    });

    let winningHashHex: string | null = null;
    const boundHashHexes = new Map<
      import('@multiformats/multiaddr').Multiaddr,
      string
    >();
    if ('skipped' in quorumResult) {

      const quorumWasEnabled = this.swarm.config?.loadQuorumEnabled ?? true;
      if (quorumWasEnabled && quorumPeers.length === 0) {
        this._assertNoIncompleteBootstrapLoad();
        return false;
      }

    } else {
      winningHashHex = quorumResult.winningHashHex;
      orderedPeers.length = 0;
      orderedPeers.push(...quorumResult.narrowedPeers);
      quorumResult.narrowedPeers.forEach((peer, index) =>
        boundHashHexes.set(peer, quorumResult.boundHashHexes[index]),
      );
    }

    const narrowedCohortSize = orderedPeers.length;

    const agreeingPeerBindFailures = new Map<string, string>();
    let writerConflict: _LoadWriterVersionConflictError | undefined;
    const peerTransferBudgetMs = loadPeerTransferBudgetMs(
      documentLoadResponseTimeoutMs(this.swarm.config?.loadQuorumTimeoutMs),
      MAX_DOCUMENT_LOAD_RESPONSE_SIZE,
    );
    for (const peer of orderedPeers) {
      throwIfLoadAborted(signal);
      // One budget covers the peer's snapshot-load and doc-load, so a peer
      // that trickles both cannot hold the load for twice its share.
      const transferCapAt = Date.now() + peerTransferBudgetMs;
      let peerBindFailed = false;
      if (this._compactionConfig.enabled) {
        try {
          this._beekemForkGuard?.assertAcceptsWork();
          console.log('Trying snapshot-load from peer:', peer.toString());
          const request = await addressedRequest(peer);
          const snapshotStream = await this.libp2p.dialProtocol(peer, [
            snapshotLoadV4,
          ], { runOnLimitedConnection: true, signal });
          const loaded = await this._sendLoadRequestAndSync(
            request.session,
            snapshotStream,
            request.serializedRequest,
            boundHashHexes.get(peer) ?? winningHashHex,
            undefined,
            false,
            undefined,
            undefined,
            signal,
            undefined,
            transferCapAt,
          );
          if (loaded) {
            this._assertNoIncompleteBootstrapLoad();
            return true;
          }
        } catch (err) {
          this._assertNoIncompleteBootstrapLoad();
          if (err instanceof _QuorumBindCheckFailedError) {
            console.warn(
              `[${this.documentPath}] Agreeing peer ${peer.toString()} failed ` +
                `quorum frontier bind on snapshot-load (offending hash ${err.advertisedHex}); ` +
                `marking peer as Byzantine for this load and trying next peer in agreeing cohort.`,
            );
            agreeingPeerBindFailures.set(this._peerIdOf(peer), err.advertisedHex);
            peerBindFailed = true;
          } else if (err instanceof _LoadWriterVersionConflictError) {
            writerConflict = err;
          }
        }
      }

      if (peerBindFailed || Date.now() >= transferCapAt) {
        continue;
      }

      try {
        this._beekemForkGuard?.assertAcceptsWork();
        console.log('Trying doc-load from peer:', peer.toString());
        const request = await addressedRequest(peer);
        const docStream = await this.libp2p.dialProtocol(peer, [
          documentLoadV4,
        ], { runOnLimitedConnection: true, signal });
        const loaded = await this._sendLoadRequestAndSync(
          request.session,
          docStream,
          request.serializedRequest,
          boundHashHexes.get(peer) ?? winningHashHex,
          undefined,
          false,
          undefined,
          undefined,
          signal,
          undefined,
          transferCapAt,
        );
        if (loaded) {
          this._assertNoIncompleteBootstrapLoad();
          return true;
        }
      } catch (err) {
        this._assertNoIncompleteBootstrapLoad();
        if (err instanceof _QuorumBindCheckFailedError) {
          console.warn(
            `[${this.documentPath}] Agreeing peer ${peer.toString()} failed ` +
              `quorum frontier bind on doc-load (offending hash ${err.advertisedHex}); ` +
              `marking peer as Byzantine for this load and trying next peer in agreeing cohort.`,
          );
          agreeingPeerBindFailures.set(this._peerIdOf(peer), err.advertisedHex);
          continue;
        }
        if (err instanceof _LoadWriterVersionConflictError) {
          writerConflict = err;
        }
        console.warn(
          `Failed to load document via ${documentLoadV4}:`,
          peer.toString(),
        );
      }
    }

    if (winningHashHex !== null) {
      if (
        narrowedCohortSize > 0 &&
        agreeingPeerBindFailures.size === narrowedCohortSize
      ) {
        throw new LoadQuorumFailedError({
          documentPath: this.documentPath,
          reason: 'bind-check-failed-all-agreeing-peers',
          respondingCount: 0,
          requiredQ: 0,
          agreement: new Map([[winningHashHex, 0]]),
          agreeingPeerBindFailures,
        });
      }
      throw new LoadQuorumFailedError({
        documentPath: this.documentPath,
        reason: 'agreeing-peers-unreachable',
        respondingCount: 0,
        requiredQ: 0,
        agreement: new Map([[winningHashHex, 0]]),
        agreeingPeerBindFailures,
      });
    }

    // A response discarded because writer authorization changed mid-apply
    // is not a peer miss; report the conflict so the caller can retry.
    if (writerConflict !== undefined) {
      throw writerConflict;
    }

    this._assertNoIncompleteBootstrapLoad();
    console.log(`No connected peer served ${this.documentPath}`);
    return false;
  }

  /**
   * Open an existing document, or activate verified invitation state.
   * A failed or empty load never creates a document. Use create() with an
   * application-owned path to explicitly authorize founding a new document.
   *
   * @returns true when existing state is activated.
   * @throws {Error} If state cannot be loaded or another activation is running.
   */
  public async open(): Promise<boolean> {
    if (this._activationInProgress) throw new Error('Document activation is in progress');
    this._activationInProgress = true;
    const lifecycle = this._closeLifecycle;
    try {
      if (this._beekemForkGuard) await this._beekemForkGuard.acquire();
      return this._coordinated
        ? await this._openCoordinated()
        : await this._open(undefined, false, lifecycle);
    }
    finally { this._activationInProgress = false; }
  }

  private _activationInProgress = false;
  private _closeLifecycle: object = {};
  private _openingLoad?: AbortController;
  private _foundingPublication = false;
  private _preOpenAuthorityPathReserved = false;
  private _localCheckpointReady = false;
  private _checkpointOutput: Promise<unknown> = Promise.resolve();
  private _lastSyncRequestAt = 0;
  private _lastSyncResponseAt = 0;
  private _antiEntropy?: AntiEntropy;
  private readonly _antiEntropyHandlers = new Map<string, AntiEntropyHandler>();
  private _syncRequestsSeen = new Map<string, number>();
  private _syncRequestClock = 0;
  private readonly _knownSyncSnapshots = new Set<string>();
  private readonly _sentSyncRequests = new Map<string, number>();
  private _loadNoticesSeen = new Map<string, number>();
  private readonly _coveredLoadNotices = new Set<string>();
  private readonly _loadNoticesSent = new Map<string, number>();

  /** Automatic catch-up state for this document. */
  public get antiEntropyStatus(): AntiEntropyStatus {
    return this._antiEntropy?.status() ?? disabledAntiEntropyStatus;
  }

  /**
   * Observe automatic catch-up: detected gaps, requests, loads and repairs.
   * Handlers run in a microtask after the event and cannot interrupt it.
   *
   * @param handlerId An identifier used to unsubscribe the handler later.
   */
  public subscribeToAntiEntropy(
    handlerId: string,
    handler: AntiEntropyHandler,
  ): void {
    this._antiEntropyHandlers.set(handlerId, handler);
  }

  public unsubscribeFromAntiEntropy(handlerId: string): void {
    this._antiEntropyHandlers.delete(handlerId);
  }

  private _localPeerId(): string | undefined {
    return this.swarm.heliaNode.libp2p.peerId?.toString();
  }

  /**
   * Whether `cid` is held or covered by held state: recorded, referenced as
   * a parent by a held change, or covered by the latest snapshot. A cited
   * change whose block could not be fetched is not held.
   */
  private _holdsChange(cid: string): boolean {
    if (this._missingChanges?.has(cid) === true) return false;
    return (
      this._hashes.has(cid) ||
      this._referencedAncestors.has(cid) ||
      this._latestSnapshot?.lastChangeNodeCID === cid ||
      this._snapshotCovered?.has(cid) === true
    );
  }

  /**
   * Start automatic catch-up once the document is subscribed. Coordinated
   * documents, unsigned swarms and nodes without a libp2p identity skip it.
   */
  private _startAntiEntropy(pubsub: GossipSub): void {
    const config = resolveAntiEntropyConfig(this.swarm.config?.antiEntropy);
    const libp2p = this.swarm.heliaNode.libp2p;
    if (
      !config.enabled ||
      this._coordinated ||
      !this._subscribed ||
      !this._isSigningEnabled() ||
      this._localPeerId() === undefined ||
      typeof pubsub.addEventListener !== 'function' ||
      typeof pubsub.removeEventListener !== 'function'
    )
      return;
    const topic = this._topic;
    const antiEntropy = new AntiEntropy(
      config,
      {
        request: () =>
          this._runStateMutation(() => this._publishSyncRequest(false)),
        hasPendingChanges: () =>
          this._crdtProvider.hasPendingChanges?.(this._document) === true,
        isKnown: (cid) => this._holdsChange(cid),
        canLoad: () => this.swarm.resolveLoadSecurityCommitments !== undefined,
        isConnected: (peer) =>
          libp2p
            .getConnections()
            .some(
              (connection) =>
                connection.status === 'open' &&
                connection.remotePeer?.toString() === peer,
            ),
        canLoadFromSoleWriter: (writer) => this._canLoadFromSoleWriter(writer),
        load: (peer, signal, soleWriter) =>
          this._loadAuthenticated(peer, signal, soleWriter, true),
      },
      antiEntropyBudgetFor(this.swarm),
      (event) => this._emitAntiEntropy(antiEntropy, event),
    );
    const onSubscriptionChange = (
      event: CustomEvent<SubscriptionChangeData>,
    ): void => {
      const { peerId, subscriptions } = event.detail;
      if (
        subscriptions.some(
          (subscription) =>
            subscription.topic === topic && subscription.subscribe,
        )
      )
        antiEntropy.peerSubscribed(
          peerId.toString(),
          libp2p
            .getConnections(peerId)
            .some((connection) => connection.direction === 'outbound'),
        );
    };
    pubsub.addEventListener('subscription-change', onSubscriptionChange);
    antiEntropy.onClose(() =>
      pubsub.removeEventListener('subscription-change', onSubscriptionChange),
    );
    this._antiEntropy = antiEntropy;
    antiEntropy.start();
  }

  private _emitAntiEntropy(
    antiEntropy: AntiEntropy,
    event: AntiEntropyEvent,
  ): void {
    if (this._antiEntropyHandlers.size === 0) return;
    const status = antiEntropy.status();
    queueMicrotask(() => {
      for (const handler of this._antiEntropyHandlers.values()) {
        try {
          handler(event, status);
        } catch {
          console.warn('Anti-entropy handler failed');
        }
      }
    });
  }

  /**
   * Ask current members for missed updates using the existing authenticated
   * local membership. Automatic catch-up (`antiEntropy` in the Peerborne
   * config) sends the same request without an application call.
   */
  public async requestSync(): Promise<void> {
    if (this._coordinated)
      throw new Error(
        'Legacy document operations are unavailable in coordinated mode',
      );
    await this._runStateMutation(async () => {
      if ((await this._publishSyncRequest(true)) === 'sent')
        this._antiEntropy?.manualRequest();
    });
  }

  private async _publishSyncRequest(
    strict: boolean,
  ): Promise<AntiEntropyRequestOutcome> {
    const requesterPeer = this._localPeerId();
    if (
      !this._subscribed ||
      !this._lastSyncMessage?.changeId ||
      !this._isSigningEnabled() ||
      requesterPeer === undefined
    ) {
      if (!strict) return 'not-ready';
      throw new Error('Sync requests require an open authenticated document');
    }
    if (
      (await this._writers.check(this._userPublicKey)) !== true &&
      (await this._readers.check(this._userPublicKey)) !== true
    ) {
      if (!strict) return 'not-ready';
      throw new Error('Sync requests require current document membership');
    }
    const now = Date.now();
    if (now - this._lastSyncRequestAt < 2000) return 'rate-limited';
    const request = {
      documentId: this.documentPath,
      requester: await requireSerializePublicKey(
        this._authProvider,
        'Sync request',
      )(this._userPublicKey),
      requesterPeer,
      requestId: randomHex(16),
      issuedAtMs: now,
      knownSnapshots: [...new Set([
        ...(this._latestSnapshot ? [await syncSnapshotHint(this._latestSnapshot.signature)] : []),
        ...[...this._knownSyncSnapshots].reverse(),
      ])].slice(0, 32),
      knownTips: [
        ...new Set([
          this._lastSyncMessage.changeId,
          ...(this._latestSnapshot?.lastChangeNodeCID ? [this._latestSnapshot.lastChangeNodeCID] : []),
          ...this._recentTips
            .slice()
            .reverse()
            .map((tip) => tip.cid),
        ]),
      ].slice(0, 32),
    };
    const signature = this._serializeSignature(
      await this._authProvider.sign(
        syncRequestSigningPayload(request),
        this._userKey,
      ),
    );
    await this._publishSyncBytes(
      encodeSyncRequest({ ...request, signature }),
    );
    this._lastSyncRequestAt = now;
    this._sentSyncRequests.set(request.requestId, now);
    if (this._sentSyncRequests.size > MAX_SENT_SYNC_REQUESTS)
      this._sentSyncRequests.delete(
        this._sentSyncRequests.keys().next().value!,
      );
    return 'sent';
  }

  private _observeSyncRequestClock(): number | undefined {
    const now = Date.now();
    if (!Number.isSafeInteger(now) || now < 0) return;
    this._syncRequestClock = advanceSyncRequestClock(
      this._syncRequestClock,
      now,
    );
    return this._syncRequestClock;
  }

  private _syncRequestCanBeAdmitted(
    request: SyncRequest,
    now: number,
  ): boolean {
    if (!Number.isSafeInteger(request.issuedAtMs) || request.issuedAtMs < 0)
      return false;
    this._syncRequestsSeen = pruneSyncRequestReplays(
      [...this._syncRequestsSeen.keys()],
      this._syncRequestsSeen,
      now,
    );
    const id = JSON.stringify([request.requester, request.requestId]);
    return (
      classifySyncRequestReplay(
        request.issuedAtMs,
        now,
        this._syncRequestsSeen.has(id),
        this._syncRequestsSeen.size,
        128,
      ) === 'fresh'
    );
  }

  private async _verifySyncRequest(
    request: SyncRequest,
    role = this._syncRequestRole(request),
  ): Promise<boolean> {
    return (await role) !== undefined;
  }

  private _canLoadFromSoleWriter(writer: SoleWriterAdvertisement): boolean {
    const now = this._observeSyncRequestClock();
    return (
      this._writerMutationsInFlight === 0 &&
      writer.writerVersion === this._writerKeysVersion &&
      now !== undefined &&
      isSyncRequestFresh(writer, now)
    );
  }

  /**
   * Whether no other writer could corroborate `writers[index]` for this
   * replica: it is the only writer, or the only one besides this replica's
   * own writer key.
   */
  private async _isSoleWriter(
    writers: readonly PublicKey[],
    index: number,
  ): Promise<boolean> {
    if (writers.length === 1) return true;
    if (writers.length !== 2) return false;
    const serialize = requireSerializePublicKey(
      this._authProvider,
      'Sync request',
    );
    return (
      (await serialize(writers[1 - index]!)) ===
      (await serialize(this._userPublicKey))
    );
  }

  /** The verified requester's current role, or undefined if unauthenticated. */
  private async _syncRequestRole(
    request: SyncRequest,
  ): Promise<'sole-writer' | 'writer' | 'reader' | undefined> {
    if (
      request.documentId !== this.documentPath ||
      !this._isSigningEnabled()
    )
      return;
    const writers = await this._writers.users();
    const keys = [...writers, ...(await this._readers.users())];
    for (const [index, key] of keys.entries()) {
      if (
        (await requireSerializePublicKey(
          this._authProvider,
          'Sync request',
        )(key)) !== request.requester
      )
        continue;
      return (await this._authProvider.verify(
        syncRequestSigningPayload(request),
        key,
        this._deserializeSignature(request.signature),
      )) === true
        ? index < writers.length
          ? (await this._isSoleWriter(writers, index)) ? 'sole-writer' : 'writer'
          : 'reader'
        : undefined;
    }
    return;
  }

  /**
   * Feed a member's request to automatic catch-up. Its first known tip is the
   * requester's head: an equal head postpones this replica's periodic
   * request; a held head, once verified, retracts the member's earlier
   * advertisement; and an unknown head, once verified, is recorded as newer
   * state that the member's PeerId can serve. Advertisements are keyed by the
   * member's signing key, so one identity counts once.
   */
  private async _observeSyncRequest(
    request: SyncRequest,
    now: number | undefined,
    role: () => Promise<'sole-writer' | 'writer' | 'reader' | undefined>,
    isCurrent: () => boolean,
  ): Promise<void> {
    const antiEntropy = this._antiEntropy;
    if (
      antiEntropy === undefined ||
      now === undefined ||
      !isSyncRequestFresh(request, now) ||
      request.documentId !== this.documentPath ||
      request.requesterPeer === this._localPeerId()
    )
      return;
    const head = request.knownTips[0]!;
    const held =
      head === this._lastSyncMessage?.changeId || this._holdsChange(head);
    if (head === this._lastSyncMessage?.changeId)
      antiEntropy.equivalentRequest();
    if (
      held
        ? !antiEntropy.admitRetraction(request.requester)
        : !antiEntropy.admitAdvertisement(request.requester, head)
    )
      return;
    const writerVersion = this._writerKeysVersion;
    const verified = await role();
    const own = request.requester === (await this._localSignerAuthority());
    if (verified === undefined || !isCurrent()) return;
    this._noteMemberPeer(request.requesterPeer);
    if (held) antiEntropy.retractAdvertisement(request.requester);
    else
      antiEntropy.advertisement(
        request.requester,
        request.requesterPeer,
        head,
        verified !== 'reader',
        verified === 'sole-writer' && writerVersion === this._writerKeysVersion
          ? { writerVersion, issuedAtMs: request.issuedAtMs }
          : undefined,
        own,
      );
  }

  /**
   * Answer a member's sync request. `sender` is the GossipSub publisher of
   * the frame; a request whose signed `requesterPeer` names another peer is
   * ignored, so one member cannot speak for other PeerIds.
   */
  private async _handleSyncRequest(
    request: SyncRequest,
    isCurrent: () => boolean = () => this._subscribed,
    sender?: string,
  ): Promise<void> {
    if (sender === undefined || sender !== request.requesterPeer) return;
    await this._runStateMutation(async () => {
      if (!isCurrent()) return;
      let now = this._observeSyncRequestClock();
      let verification: ReturnType<typeof this._syncRequestRole> | undefined;
      const role = () => (verification ??= this._syncRequestRole(request));
      await this._observeSyncRequest(request, now, role, isCurrent);
      if (!isCurrent()) return;
      const pending = this._deliveryFailure;
      if (
        pending !== undefined &&
        request.knownTips.includes(pending.changeId) &&
        (await role()) !== undefined
      ) {
        this._noteMemberPeer(request.requesterPeer);
        this._confirmDelivery(pending);
      }
      if (!isCurrent()) return;
      const covered = this._deliveryFailure;
      let previous = this._lastSyncMessage,
        snapshot = this._latestSnapshot;
      const hasChange = !!previous?.changeId && !!previous.changes;
      const changeKnown =
        previous?.changeId !== undefined &&
        request.knownTips.includes(previous.changeId);
      const headUnknown =
        changeKnown &&
        (this._unheldTip(request, previous!.changeId!) !== undefined ||
          this._heldFrameFor(request) !== undefined);
      if (
        now === undefined ||
        !syncResponseAllowed(
          now,
          this._lastSyncResponseAt,
          hasChange,
          changeKnown && !headUnknown,
          snapshot !== undefined,
          false,
        ) ||
        !this._syncRequestCanBeAdmitted(request, now)
      )
        return;
      if (!(await this._verifySyncRequest(request, verification))) return;
      this._noteMemberPeer(request.requesterPeer);
      if ((await this._writers.check(this._userPublicKey)) !== true) {
        await this._serveHeldFrame(request, await role(), isCurrent);
        return;
      }
      let snapshotKnown =
        !snapshot ||
        request.knownSnapshots.includes(
          await syncSnapshotHint(snapshot.signature),
        );
      if (!snapshotKnown && !(await this._isSnapshotServable(snapshot!))) {
        snapshot = await this._servableLatestSnapshotUnlocked();
        previous = this._lastSyncMessage;
        snapshotKnown = snapshot === undefined;
      }
      const tip =
        changeKnown && snapshotKnown
          ? this._unheldTip(request, previous!.changeId!)
          : undefined;
      if (changeKnown && snapshotKnown && tip === undefined) {
        await this._serveHeldFrame(request, await role(), isCurrent);
        return;
      }
      const changes =
        tip === undefined
          ? previous!.changes
          : await this._carriedTip(tip, previous!);
      now = this._observeSyncRequestClock();
      if (
        !isCurrent() ||
        now === undefined ||
        !this._syncRequestCanBeAdmitted(request, now) ||
        !syncResponseAllowed(
          now,
          this._lastSyncResponseAt,
          hasChange,
          changeKnown && tip === undefined,
          snapshot !== undefined,
          snapshotKnown,
        )
      )
        return;
      const message: CRDTSyncMessage<ChangesType> = {
        documentId: this.documentPath,
        signatureContext: 'ordinary-sync-v1',
        changeId: tip ?? previous!.changeId,
        changes,
        ...(snapshot === undefined || snapshotKnown ? {} : { snapshot }),
      };
      // A reply GossipSub would drop is not sent, and does not use up the
      // response rate limit. Its snapshot is not left out to make it fit:
      // the tree's changes then depend on history the requester lacks, and
      // applying such replies on every request delays the load it needs past
      // the responder's deadline. A signed load notice answers the request
      // instead, so a requester that lacks any of this writer's state loads.
      const unsignedBytes =
        this._syncMessageSerializer.serializeSyncMessage(message).byteLength +
        FRAME_SIGNATURE_PLACEHOLDER.length;
      if (unsignedBytes > MAX_GOSSIP_SYNC_MESSAGE_BYTES) {
        console.warn(
          `Sync response for ${this.documentPath} exceeds the GossipSub frame limit; the requester must load the document`,
        );
        if (message.snapshot !== undefined)
          await this._publishLoadNotice(request, message.snapshot, isCurrent);
        return;
      }
      const id = JSON.stringify([request.requester, request.requestId]);
      this._syncRequestsSeen = rememberSyncRequest(
        this._syncRequestsSeen,
        id,
        request.issuedAtMs,
        128,
      );
      this._lastSyncResponseAt = now;
      try {
        message.signature = await this._signAsWriter(message);
        const publication = await this._publishSyncBytes(
          this._syncMessageSerializer.serializeSyncMessage(message),
          () => {
            const dispatch = this._observeSyncRequestClock();
            return (
              isCurrent() &&
              dispatch !== undefined &&
              isSyncRequestFresh(request, dispatch)
            );
          },
        );
        if (
          publicationRecipients(publication, this._localPeerId())?.includes(
            request.requesterPeer,
          ) &&
          (tip === undefined ||
            (covered !== undefined &&
              syncMessageReferences(message, covered.changeId)))
        )
          this._confirmDelivery(covered);
      } finally {
        const settled = this._observeSyncRequestClock();
        if (settled !== undefined) this._lastSyncResponseAt = settled;
      }
    });
  }

  /**
   * The latest snapshot, once the current writers verify it. A sync reply
   * carries no other, since its requester would reject it. One they do not
   * verify is replaced with this writer's own when the spacing after the
   * last snapshot that covered what load responses could not serve has
   * passed, and that spacing then applies to the next. The caller holds
   * `_mutationQueue`.
   */
  private async _servableLatestSnapshotUnlocked(): Promise<
    CRDTSnapshotNode<ChangesType> | undefined
  > {
    if (Date.now() >= this._loadCoverageNotBefore)
      await this._coverLoadResponsesUnlocked();
    const snapshot = this._latestSnapshot;
    return snapshot !== undefined && (await this._isSnapshotServable(snapshot))
      ? snapshot
      : undefined;
  }

  /**
   * Answer `request`, whose reply would not fit a GossipSub frame because of
   * `snapshot`, with a signed load notice. It names the snapshot and this
   * writer's state version, so the requester loads only when it lacks some
   * of that state. One notice answers one request, each requester gets at
   * most one every 2 s, and all requesters together at most four.
   */
  private async _publishLoadNotice(
    request: SyncRequest,
    snapshot: CRDTSnapshotNode<ChangesType>,
    isCurrent: () => boolean,
  ): Promise<void> {
    const responderPeer = this._localPeerId();
    let now = this._observeSyncRequestClock();
    if (
      responderPeer === undefined ||
      responderPeer === request.requesterPeer ||
      now === undefined ||
      !this._loadNoticeAllowed(request.requesterPeer, now) ||
      !this._syncRequestCanBeAdmitted(request, now)
    )
      return;
    let version = '';
    try {
      const encoded = this._crdtProvider.encodeVersion?.(this._document);
      if (
        encoded !== undefined &&
        encoded.byteLength > 0 &&
        encoded.byteLength <= MAX_LOAD_NOTICE_VERSION_BYTES
      )
        version = Base64.fromUint8Array(encoded);
    } catch {
      version = '';
    }
    const unsigned: Omit<LoadNotice, 'signature' | 'version'> = {
      documentId: this.documentPath,
      responder: await requireSerializePublicKey(
        this._authProvider,
        'Load notice',
      )(this._userPublicKey),
      responderPeer,
      requester: request.requester,
      requesterPeer: request.requesterPeer,
      requestId: request.requestId,
      issuedAtMs: now,
      snapshotHint: await syncSnapshotHint(snapshot.signature),
      snapshotId: await this._snapshotId(snapshot),
    };
    // Keys and signatures share the notice's bytes with the version, so a
    // notice that does not fit with it is sent without it.
    const encode = async (described: string): Promise<Uint8Array> => {
      const notice = { ...unsigned, version: described };
      const signature = this._serializeSignature(
        await this._authProvider.sign(
          loadNoticeSigningPayload(notice),
          this._userKey,
        ),
      );
      return encodeLoadNotice({ ...notice, signature });
    };
    let bytes: Uint8Array | undefined;
    for (const described of new Set([version, ''])) {
      try {
        bytes = await encode(described);
        break;
      } catch {
        bytes = undefined;
      }
    }
    now = this._observeSyncRequestClock();
    if (
      bytes === undefined ||
      !isCurrent() ||
      now === undefined ||
      !this._loadNoticeAllowed(request.requesterPeer, now) ||
      !this._syncRequestCanBeAdmitted(request, now)
    )
      return;
    this._syncRequestsSeen = rememberSyncRequest(
      this._syncRequestsSeen,
      JSON.stringify([request.requester, request.requestId]),
      request.issuedAtMs,
      128,
    );
    this._loadNoticesSent.delete(request.requesterPeer);
    this._loadNoticesSent.set(request.requesterPeer, now);
    if (this._loadNoticesSent.size > MAX_LOAD_NOTICE_REQUESTERS)
      this._loadNoticesSent.delete(this._loadNoticesSent.keys().next().value!);
    await this._publishSyncBytes(bytes, () => {
      const dispatch = this._observeSyncRequestClock();
      return (
        isCurrent() &&
        dispatch !== undefined &&
        isSyncRequestFresh(request, dispatch)
      );
    });
  }

  /**
   * Whether a load notice may answer `requesterPeer` now: at most one per
   * requester every 2 s, and at most four to all requesters together.
   */
  private _loadNoticeAllowed(requesterPeer: string, now: number): boolean {
    const last = this._loadNoticesSent.get(requesterPeer);
    if (last !== undefined && now - last < LOAD_NOTICE_INTERVAL_MS)
      return false;
    let recent = 0;
    for (const at of this._loadNoticesSent.values())
      if (now - at < LOAD_NOTICE_INTERVAL_MS) recent++;
    return recent < MAX_LOAD_NOTICES_PER_INTERVAL;
  }

  /**
   * The notice's signer, if it is a current writer whose signature verifies:
   * `'own-key'` when it is this replica's own key, signed by another of its
   * devices, and `'sole-writer'` when no other writer could corroborate it.
   */
  private async _loadNoticeRole(
    notice: LoadNotice,
  ): Promise<'own-key' | 'sole-writer' | 'writer' | undefined> {
    const writers = await this._writers.users();
    const serialize = requireSerializePublicKey(
      this._authProvider,
      'Load notice',
    );
    for (const [index, key] of writers.entries()) {
      if ((await serialize(key)) !== notice.responder) continue;
      if (
        (await this._authProvider.verify(
          loadNoticeSigningPayload(notice),
          key,
          this._deserializeSignature(notice.signature),
        )) !== true
      )
        return;
      if (notice.responder === (await serialize(this._userPublicKey)))
        return 'own-key';
      return (await this._isSoleWriter(writers, index))
        ? 'sole-writer'
        : 'writer';
    }
    return;
  }

  /**
   * Whether a load notice publishes a fresh answer to one of this replica's
   * own requests that it has not seen before.
   */
  private async _loadNoticeAnswersOwnRequest(
    notice: LoadNotice,
    now: number,
  ): Promise<boolean> {
    const sentAt = this._sentSyncRequests.get(notice.requestId);
    if (
      notice.documentId !== this.documentPath ||
      notice.requesterPeer !== this._localPeerId() ||
      sentAt === undefined ||
      !isSyncRequestFresh({ issuedAtMs: sentAt }, now) ||
      !isSyncRequestFresh(notice, now)
    )
      return false;
    if (
      notice.requester !==
      (await requireSerializePublicKey(
        this._authProvider,
        'Load notice',
      )(this._userPublicKey))
    )
      return false;
    this._loadNoticesSeen = pruneSyncRequestReplays(
      [...this._loadNoticesSeen.keys()],
      this._loadNoticesSeen,
      now,
    );
    return (
      classifySyncRequestReplay(
        notice.issuedAtMs,
        now,
        this._loadNoticesSeen.has(
          JSON.stringify([notice.responder, notice.requestId]),
        ),
        this._loadNoticesSeen.size,
        MAX_LOAD_NOTICES_SEEN,
      ) === 'fresh'
    );
  }

  /**
   * Feed a writer's load notice that answers this replica's own request to
   * automatic catch-up. `sender` is the GossipSub publisher of the frame,
   * which must be the notice's signed `responderPeer`. A notice whose state
   * this replica holds is remembered, so that writer's next notice for the
   * same state is answered without verifying it again; it changes nothing
   * else, since the snapshot it names is not bound to the writer that signed
   * it. Any other notice opens a gap that a load from that writer repairs.
   */
  private async _handleLoadNotice(
    notice: LoadNotice,
    isCurrent: () => boolean = () => this._subscribed,
    sender?: string,
  ): Promise<void> {
    if (sender === undefined || sender !== notice.responderPeer) return;
    await this._runStateMutation(async () => {
      const antiEntropy = this._antiEntropy;
      const now = this._observeSyncRequestClock();
      if (
        antiEntropy === undefined ||
        !isCurrent() ||
        now === undefined ||
        !(await this._loadNoticeAnswersOwnRequest(notice, now))
      )
        return;
      const covered = JSON.stringify([
        notice.responder,
        notice.snapshotHint,
        notice.version === ''
          ? notice.snapshotId
          : bytesToHex(await sha256(Base64.toUint8Array(notice.version))),
      ]);
      if (
        this._coveredLoadNotices.has(covered) ||
        !antiEntropy.admitLoadNotice(
          notice.responder,
          notice.responder ===
            (await requireSerializePublicKey(
              this._authProvider,
              'Load notice',
            )(this._userPublicKey)),
        )
      )
        return;
      const writerVersion = this._writerKeysVersion;
      const role = await this._loadNoticeRole(notice);
      const verified = this._observeSyncRequestClock();
      if (
        role === undefined ||
        !isCurrent() ||
        verified === undefined ||
        !(await this._loadNoticeAnswersOwnRequest(notice, verified))
      )
        return;
      this._loadNoticesSeen = rememberSyncRequest(
        this._loadNoticesSeen,
        JSON.stringify([notice.responder, notice.requestId]),
        notice.issuedAtMs,
        MAX_LOAD_NOTICES_SEEN,
      );
      this._noteMemberPeer(notice.responderPeer);
      await this._snapshotsHeld();
      const version =
        notice.version === '' || this._crdtProvider.coversVersion === undefined
          ? undefined
          : Base64.toUint8Array(notice.version);
      const held =
        version === undefined
          ? () => this._holdsSnapshotState(notice.snapshotId)
          : () => {
              try {
                return (
                  this._crdtProvider.coversVersion?.(
                    this._document,
                    version,
                  ) === true
                );
              } catch {
                return false;
              }
            };
      if (held()) {
        this._coveredLoadNotices.delete(covered);
        this._coveredLoadNotices.add(covered);
        if (this._coveredLoadNotices.size > MAX_COVERED_LOAD_NOTICES)
          this._coveredLoadNotices.delete(
            this._coveredLoadNotices.values().next().value!,
          );
        return;
      }
      antiEntropy.loadNotice(
        notice.responder,
        notice.responderPeer,
        held,
        (role === 'sole-writer' || role === 'own-key') &&
          writerVersion === this._writerKeysVersion
          ? {
              writerVersion,
              issuedAtMs: notice.issuedAtMs,
              ...(role === 'own-key' ? { ownKey: true } : {}),
            }
          : undefined,
        role === 'own-key',
      );
    });
  }

  /** Whether `cid` is a recorded change that no recorded change references. */
  private _isHead(cid: string): boolean {
    return this._hashes.has(cid) && !this._referencedAncestors.has(cid);
  }

  /**
   * The newest recent tip, other than this writer's served root, that is one
   * of its heads, that the requester does not name, and whose delivered
   * history this writer keeps. Only a requester whose head this writer holds
   * can be known to lack it.
   */
  private _unheldTip(request: SyncRequest, served: string): string | undefined {
    if (!this._holdsChange(request.knownTips[0]!)) return;
    for (let index = this._recentTips.length - 1; index >= 0; index--) {
      const { cid } = this._recentTips[index]!;
      if (
        cid !== served &&
        this._isHead(cid) &&
        !request.knownTips.includes(cid) &&
        this._tipNodes?.has(cid) === true
      )
        return cid;
    }
    return;
  }

  /**
   * A tip's delivered history, citing without their changes the CIDs the
   * served tree describes, which a requester that holds its root holds.
   */
  private async _carriedTip(
    cid: string,
    served: CRDTSyncMessage<ChangesType>,
  ): Promise<CRDTChangeNode<ChangesType>> {
    const node = this._tipNodes!.get(cid)!.node;
    const carried = describedCids(served.changeId, served.changes);
    const held = new Set<string>();
    for (const cited of citedWithoutChanges(cid, node))
      if (!carried.has(cited) && (await this._holdsBlock(cited)))
        held.add(cited);
    return carryRemoteSubtree(cid, node, carried, held);
  }

  /**
   * Keep the frame that delivered `message`, byte for byte, while its root
   * is one of this replica's heads, so the writer that signed it can recover
   * the change after reopening from an earlier checkpoint.
   */
  private async _holdFrame(
    message: CRDTSyncMessage<ChangesType>,
    frame: Uint8Array,
    signer: PublicKey,
  ): Promise<void> {
    for (const cid of [...(this._heldFrames?.keys() ?? [])])
      if (!this._isHead(cid)) this._heldFrames!.delete(cid);
    const root = message.changeId;
    if (
      root === undefined ||
      message.snapshot !== undefined ||
      !this._isHead(root) ||
      frame.byteLength > MAX_HELD_FRAME_BYTES
    )
      return;
    const serialized = await this._serializeFrameSigner(signer);
    if (serialized === undefined) return;
    const frames = (this._heldFrames ??= new Map());
    frames.delete(root);
    frames.set(root, { frame: frame.slice(), signer: serialized });
    let bytes = 0;
    for (const entry of frames.values()) bytes += entry.frame.byteLength;
    for (const [cid, entry] of frames) {
      if (frames.size <= MAX_HELD_FRAMES && bytes <= MAX_HELD_FRAME_BYTES)
        break;
      frames.delete(cid);
      bytes -= entry.frame.byteLength;
    }
  }

  /**
   * The newest held frame that the requester signed and whose root is still
   * one of this replica's heads that the requester does not name, encrypted
   * under `keyId` when it is given. Only a requester whose head this replica
   * holds can be known to lack it.
   */
  private _heldFrameFor(
    request: SyncRequest,
    keyId?: Uint8Array,
  ): Uint8Array | undefined {
    const frames = this._heldFrames;
    if (!frames?.size || !this._holdsChange(request.knownTips[0]!)) return;
    let found: Uint8Array | undefined;
    for (const [cid, { frame, signer }] of frames)
      if (
        signer === request.requester &&
        this._isHead(cid) &&
        !request.knownTips.includes(cid) &&
        (keyId === undefined ||
          equalBytes(frame.subarray(0, keyId.byteLength), keyId))
      )
        found = frame;
    return found;
  }

  /**
   * Re-publish, unchanged, a held frame that a current writer's verified
   * request shows it lacks. The frame keeps that writer's signature and its
   * encryption, so receivers verify it exactly as the original, and only a
   * frame under the current document key is sent.
   */
  private async _serveHeldFrame(
    request: SyncRequest,
    role: 'sole-writer' | 'writer' | 'reader' | undefined,
    isCurrent: () => boolean,
  ): Promise<void> {
    if (role !== 'writer' && role !== 'sole-writer') return;
    const [keyId] = await this._keychain.current();
    if (keyId === undefined || !isCurrent()) return;
    const frame = this._heldFrameFor(request, keyId);
    const now = this._observeSyncRequestClock();
    if (
      frame === undefined ||
      now === undefined ||
      !this._syncRequestCanBeAdmitted(request, now) ||
      !syncResponseAllowed(
        now,
        this._lastSyncResponseAt,
        true,
        false,
        false,
        false,
      )
    )
      return;
    this._syncRequestsSeen = rememberSyncRequest(
      this._syncRequestsSeen,
      JSON.stringify([request.requester, request.requestId]),
      request.issuedAtMs,
      128,
    );
    this._lastSyncResponseAt = now;
    try {
      const dispatch = this._observeSyncRequestClock();
      if (
        isCurrent() &&
        dispatch !== undefined &&
        isSyncRequestFresh(request, dispatch)
      )
        await this.swarm.heliaNode.libp2p.services.pubsub.publish(
          this._topic,
          frame,
        );
    } finally {
      const settled = this._observeSyncRequestClock();
      if (settled !== undefined) this._lastSyncResponseAt = settled;
    }
  }

  /** Returns the GossipSub publication, or undefined when nothing was sent. */
  private async _publishSyncBytes(
    bytes: Uint8Array,
    isCurrent?: () => boolean,
  ): Promise<unknown> {
    assertSharedProtocolRequestSize(
      bytes.byteLength,
      'Document sync message',
    );
    if (isCurrent && !isCurrent()) return undefined;
    const [keyId, key] = await this._keychain.current();
    if (!key) throw new Error('Document has no encryption key');
    const { nonce, data } = await this._authProvider.encrypt(
      bytes,
      key,
      this._payloadAAD(keyId, 'frame'),
    );
    if (!nonce) throw new Error('Encrypted sync requires a nonce');
    const frame = concatBytes([keyId, nonce, data]);
    if (isCurrent && !isCurrent()) return undefined;
    return this.swarm.heliaNode.libp2p.services.pubsub.publish(
      this._topic,
      frame,
    );
  }
  /**
   * Capture a bounded, self-signed local checkpoint, encrypted with AES-GCM
   * under `storageKey` and bound to this document path. Restore it with
   * `restoreEncryptedCheckpoint()` and the same key before `open()`. Use a
   * non-extractable 256-bit AES-GCM key that the application keeps apart from
   * the checkpoint. The checkpoint is local recovery, not a network trust or
   * backup format: it holds document keys, so never send it to another party.
   */
  public async exportEncryptedCheckpoint(
    storageKey: CryptoKey,
  ): Promise<Uint8Array> {
    assertCheckpointStorageKey(storageKey, 'encrypt');
    return this._exportCheckpoint(async (checkpoint) => {
      try {
        return await sealDocumentCheckpoint(
          checkpoint,
          this.documentPath,
          storageKey,
        );
      } finally {
        checkpoint.payload.fill(0);
      }
    });
  }

  /**
   * Capture a bounded, self-signed local checkpoint as plaintext. The payload
   * is unencrypted binary holding this document's state and its raw document
   * keys. Never store it unencrypted and never transmit it; use
   * `exportEncryptedCheckpoint()` unless the application encrypts it at once
   * with its own authenticated storage format. A state larger than
   * `MAX_DOCUMENT_CHECKPOINT_BYTES` rejects with
   * `DocumentCheckpointLimitError`. Local changes wait only while the state
   * is captured, not while the checkpoint is signed, and exports resolve in
   * the order they captured the state.
   */
  public async exportPlaintextCheckpoint(): Promise<DocumentCheckpoint> {
    return this._exportCheckpoint(async (checkpoint) => checkpoint);
  }

  /**
   * Capture the state under the state queue, then sign it and pass it to
   * `finish` after every earlier export has finished.
   */
  private async _exportCheckpoint<T>(
    finish: (checkpoint: DocumentCheckpoint) => Promise<T>,
  ): Promise<T> {
    const exported = await this._runStateMutation(async () => {
      if (this._inTransaction || this._hashes.size === 0)
        throw new Error('No committed document state to checkpoint');
      const message: CRDTSyncMessage<ChangesType> = {
        documentId: this.documentPath,
        signatureContext: 'ordinary-sync-v1',
        ...(this._lastSyncMessage?.changeId === undefined
          ? {}
          : {
              changeId: this._lastSyncMessage.changeId,
              changes: this._lastSyncMessage.changes,
            }),
      };
      assertCheckpointChangeHistory(this.documentPath, message, this._hashes);
      if (this._beekemInitialized && !this._kemKeyPair)
        throw new Error('Checkpoint requires the persistent KEM identity');
      const beekem =
        this._beekemInitialized && this._beekem
          ? await this._beekem.exportLocalState(this._kemKeyPair!.publicKey)
          : null;
      const changes = (value: ChangesType) =>
        checkpointChanges(value, this._changesSerializer);
      const snapshot = this._latestSnapshot;
      const snapshotState =
        snapshot === undefined ? undefined : changes(snapshot.state);
      const [documentForm, document] = this._checkpointDocument(snapshot);
      const payload = encodeCheckpointState({
        documentPath: this.documentPath,
        owner: await requireSerializePublicKey(
          this._authProvider,
          'Local checkpoint',
        )(this._userPublicKey),
        documentForm,
        document,
        readers: changes(this._readers.current()),
        writers: changes(this._writers.current()),
        keychain: changes(this._keychain.history()),
        actors: encodeCRDTActorManifest(this._actorBindings.registrations()),
        writerActors: encodeCRDTActorManifest(
          this._aclActorBindings?.[crdtWriterChangeNode].registrations() ?? [],
        ),
        readerActors: encodeCRDTActorManifest(
          this._aclActorBindings?.[crdtReaderChangeNode].registrations() ?? [],
        ),
        message: this._syncMessageSerializer.serializeSyncMessage(message),
        snapshot:
          snapshot === undefined
            ? null
            : {
                state: snapshotState!,
                lastChangeNodeCID: snapshot.lastChangeNodeCID,
                compactedCount: snapshot.compactedCount,
                includes: [...(snapshot.includes ?? [])],
                signature: snapshot.signature,
                timestamp: snapshot.timestamp,
              },
        hashes: [...this._hashes],
        ancestors: [...this._referencedAncestors],
        recentTips: this._recentTips.map(({ cid, kind }) => [cid, kind]),
        ...this._uncarriedACLTips(),
        ownBlocks: [...this._ownBlocks],
        gcCandidates: [...this._gcCandidates],
        snapshotCovered:
          snapshot === undefined
            ? []
            : [...(this._snapshotCovered ?? [])].filter((cid) =>
                this._hashes.has(cid),
              ),
        documentChangeCount: this._documentChangeCount,
        changesSinceSnapshot: this._changesSinceSnapshot,
        historyVisibility: this._historyVisibility,
        invitationEpoch: this._invitationEpoch ?? null,
        beekem:
          beekem === null
            ? null
            : {
                generation: beekem.generation,
                leafPublicKey: beekem.leafPublicKey,
                sealedLeafPrivateKey: beekem.sealedLeafPrivateKey,
                welcome:
                  beekem.welcome === null
                    ? null
                    : serializeBeeKEMLocalRecovery(beekem.welcome),
                digest: beekem.lastAppliedUpdateDigest,
                parentTreeHash: beekem.lastAppliedParentTreeHash,
              },
        readerLeaves: [...this._readerLeafIndices],
        readerKemKeys: [...this._readerKemPublicKeys],
        welcomes: [...this._beekemWelcomeByLeaf].map(([leaf, welcome]) => [
          leaf,
          serializeBeeKEMWelcomeV2ForWire(welcome),
        ]),
      });
      const result = this._checkpointOutput.then(async () => {
        try {
          const signature = copyUnsharedUint8Array(
            await this._authProvider.sign(
              new Uint8Array(payload),
              this._userKey,
            ),
            1,
            8192,
            'Checkpoint signature',
          );
          return await finish({ payload, signature });
        } catch (error) {
          payload.fill(0);
          throw error;
        }
      });
      this._checkpointOutput = result.catch(() => undefined);
      return { result };
    });
    return exported.result;
  }

  /**
   * The document state in its most compact form: the changes after the latest
   * snapshot, which the checkpoint stores anyway, unless they outgrow the
   * full state.
   */
  private _checkpointDocument(
    snapshot: CRDTSnapshotNode<ChangesType> | undefined,
  ): [CheckpointDocumentForm, CheckpointChanges] {
    const provider = this._crdtProvider;
    const changes = (value: ChangesType) =>
      checkpointChanges(value, this._changesSerializer);
    const full = (): [CheckpointDocumentForm, CheckpointChanges] =>
      provider.compactSnapshots &&
      provider.getSnapshot &&
      provider.applySnapshot
        ? ['snapshot', changes(provider.getSnapshot(this._document))]
        : ['history', changes(provider.getHistory(this._document))];
    if (snapshot === undefined || !provider.getChangesSinceSnapshot)
      return full();
    const base = this._bareSnapshotState(snapshot.state);
    let since: ChangesType | undefined;
    try {
      since = provider.getChangesSinceSnapshot(this._document, base);
    } catch {
      return full();
    }
    if (since === undefined) return full();
    const sinceSnapshot = changes(since);
    if (
      checkpointChangesByteLength(sinceSnapshot) <=
      checkpointChangesByteLength(changes(base))
    )
      return ['since-snapshot', sinceSnapshot];
    const fallback = full();
    return checkpointChangesByteLength(fallback[1]) <
      checkpointChangesByteLength(sinceSnapshot)
      ? fallback
      : ['since-snapshot', sinceSnapshot];
  }

  /**
   * Restore a checkpoint from `exportEncryptedCheckpoint()` on a fresh
   * instance, before `open()`. It must be sealed under `storageKey` for this
   * document path and signed by this identity. Supply the independently
   * trusted commitment that `documentCheckpointCommitment` computed from these
   * bytes to restrict restoration to that exact checkpoint.
   */
  public async restoreEncryptedCheckpoint(
    sealed: Uint8Array,
    storageKey: CryptoKey,
    expectedCommitment?: Uint8Array,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    assertCheckpointStorageKey(storageKey, 'decrypt');
    const bytes = captureEncryptedDocumentCheckpoint(sealed);
    const commitment =
      expectedCommitment === undefined
        ? undefined
        : copyUnsharedUint8Array(expectedCommitment, 32, 32, 'Checkpoint commitment');
    if (
      !checkpointCommitmentPermitsRestore(
        commitment !== undefined,
        commitment !== undefined &&
          equalBytes(commitment, await digestDocumentCheckpointPayload(bytes)),
      )
    )
      throw new Error('Local checkpoint commitment mismatch');
    const checkpoint = await openSealedDocumentCheckpoint(
      bytes,
      this.documentPath,
      storageKey,
    );
    try {
      await this.restorePlaintextCheckpoint(checkpoint);
    } finally {
      checkpoint.payload.fill(0);
    }
  }

  /**
   * Restore this identity's authenticated plaintext checkpoint from
   * `exportPlaintextCheckpoint()` on a fresh instance.
   * All fallible decoding/provider work is staged before any live state changes.
   * The next open activates the restored local state without a network load.
   * Supply the independently trusted commitment from
   * `documentCheckpointCommitment` to restrict restoration to that exact state.
   * Applications must protect the pin and keep it current independently of the
   * checkpoint. A signature alone cannot establish freshness.
   */
  public async restorePlaintextCheckpoint(
    checkpoint: DocumentCheckpoint,
    expectedCommitment?: Uint8Array,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    const { payload, signature } = captureDocumentCheckpoint(checkpoint);
    const commitment =
      expectedCommitment === undefined
        ? undefined
        : copyUnsharedUint8Array(expectedCommitment, 32, 32, 'Checkpoint commitment');
    return this._runStateMutation(async () => {
      if (this._gcClosed) {
        throw new Error('Document is closed');
      }
      if (
        this._activationInProgress ||
        this._subscribed ||
        this._createdLocally ||
        this._localCheckpointReady ||
        this._hashes.size > 0 ||
        this._lastSyncMessage !== undefined ||
        this._latestSnapshot !== undefined ||
        (await this._readers.users()).length > 0 ||
        (await this._writers.users()).length > 0 ||
        (await this._keychain.keys()).length > 0
      )
        throw new Error('Checkpoint restoration requires a fresh document');
      if (
        !checkpointCommitmentPermitsRestore(
          commitment !== undefined,
          commitment !== undefined &&
            equalBytes(commitment, await digestDocumentCheckpointPayload(payload)),
        )
      ) {
        throw new Error('Local checkpoint commitment mismatch');
      }
      if (
        (await this._authProvider.verify(
          new Uint8Array(payload),
          this._userPublicKey,
          new Uint8Array(signature),
        )) !== true
      ) {
        throw new Error('Local checkpoint authentication failed');
      }
      const state = decodeCheckpointState(payload);
      if (
        state.documentPath !== this.documentPath ||
        state.owner !==
          (await requireSerializePublicKey(
            this._authProvider,
            'Local checkpoint',
          )(this._userPublicKey))
      ) {
        throw new Error(
          'Local checkpoint belongs to another document or identity',
        );
      }
      const decodeChanges = (changes: CheckpointChanges) =>
        restoreCheckpointChanges(changes, this._changesSerializer);
      const readers = this._aclProvider.initialize();
      const writers = this._aclProvider.initialize();
      readers.merge(decodeChanges(state.readers));
      writers.merge(decodeChanges(state.writers));
      if (
        !(await writers.check(this._userPublicKey)) &&
        !(await readers.check(this._userPublicKey))
      )
        throw new Error('Checkpoint identity has no document access');
      const keychain = this._keychainProvider.initialize();
      const preparedKeychain = keychain.prepareMerge(
        decodeChanges(state.keychain),
      );
      await preparedKeychain.hydrateKeys();
      preparedKeychain.commit();
      if ((await keychain.keys()).length === 0)
        throw new Error('Checkpoint has no document keys');
      const actorBindings = new CRDTActorBindings();
      const binding = this._actorBinding();
      const registrations = decodeCRDTActorManifest(
        new Uint8Array(state.actors),
      );
      if (binding !== undefined) {
        actorBindings.record(
          await this._deriveActorBindings(binding, registrations),
        );
      } else if (registrations.length > 0) {
        throw new CRDTActorBindingError(
          'Checkpoint carries actor bindings this provider cannot check',
        );
      }
      const aclActorBindings = {
        [crdtWriterChangeNode]: await this._restoreACLActorBindings(
          crdtWriterChangeNode,
          writers,
          state.writerActors,
        ),
        [crdtReaderChangeNode]: await this._restoreACLActorBindings(
          crdtReaderChangeNode,
          readers,
          state.readerActors,
        ),
      };
      const message = snapshotSyncMessageForContext<ChangesType>(
        this._syncMessageSerializer.deserializeSyncMessage(
          new Uint8Array(state.message),
        ),
        'ordinary-sync-v1',
      );
      if (message.snapshot !== undefined)
        throw new Error('Invalid checkpoint change root');
      const hashes = new Set(state.hashes);
      assertCheckpointChangeHistory(this.documentPath, message, hashes);
      const snapshot: CRDTSnapshotNode<ChangesType> | undefined =
        state.snapshot === null
          ? undefined
          : {
              state: decodeChanges(state.snapshot.state),
              lastChangeNodeCID: state.snapshot.lastChangeNodeCID,
              compactedCount: state.snapshot.compactedCount,
              ...(state.snapshot.includes.length > 0
                ? { includes: state.snapshot.includes }
                : {}),
              signature: state.snapshot.signature,
              timestamp: state.snapshot.timestamp,
            };
      if (snapshot !== undefined) await this._snapshotId(snapshot);
      const provider = this._crdtProvider;
      const fromState = (value: ChangesType) =>
        provider.applySnapshot
          ? provider.applySnapshot(provider.newDocument(), value)
          : provider.remoteChange(provider.newDocument(), value);
      const stored = decodeChanges(state.document);
      if (state.documentForm === 'snapshot' && !provider.applySnapshot)
        throw new Error(
          'Checkpoint state needs a provider that applies snapshots',
        );
      const document =
        state.documentForm === 'history'
          ? provider.remoteChange(provider.newDocument(), stored)
          : state.documentForm === 'snapshot'
            ? provider.applySnapshot!(provider.newDocument(), stored)
            : provider.remoteChange(
                fromState(this._bareSnapshotState(snapshot!.state)),
                stored,
              );
      const beekem = state.beekem === null ? null : new BeeKEM();
      if (beekem !== null && state.beekem !== null) {
        if (!this._kemKeyPair)
          throw new Error(
            'Restore the persistent KEM identity before the checkpoint',
          );
        await beekem.restoreLocalState(
          {
            generation: state.beekem.generation,
            leafPublicKey: state.beekem.leafPublicKey,
            sealedLeafPrivateKey: state.beekem.sealedLeafPrivateKey,
            welcome:
              state.beekem.welcome === null
                ? null
                : deserializeBeeKEMLocalRecovery(state.beekem.welcome),
            lastAppliedUpdateDigest: state.beekem.digest,
            lastAppliedParentTreeHash: state.beekem.parentTreeHash,
          },
          this._kemKeyPair,
        );
      }
      const readerKemKeys = new Map(state.readerKemKeys);
      const welcomes = new Map(
        state.welcomes.map(([leaf, welcome]) => [
          leaf,
          deserializeBeeKEMWelcomeV2FromWire(welcome),
        ]),
      );
      const ancestors = new Set(state.ancestors);
      const recentTips = state.recentTips.map(([cid, kind]) => ({
        cid,
        kind: kind as CRDTChangeNodeKind,
      }));
      // A snapshot never covers reader or writer changes, so the next local
      // change carries the ACL tips the retained tree does not describe.
      const tipNodes = new Map<
        string,
        { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
      >();
      let tipBytes = 0;
      state.aclTips.forEach(([cid, kind], index) => {
        const node: CRDTChangeNode<ChangesType> = {
          kind,
          change: this._changesSerializer.deserializeChanges(
            new Uint8Array(state.aclTipChanges[index]!),
          ),
        };
        const bytes = this._nodeFrameBytes(node);
        tipBytes += bytes;
        if (tipBytes > MAX_CHANGE_FRAME_BYTES)
          throw new Error('Checkpoint ACL tips exceed one change frame');
        tipNodes.set(cid, { node, bytes });
      });
      const readerLeaves = new Map(state.readerLeaves);
      const invitationEpoch = state.invitationEpoch ?? undefined;
      const restoredFounder =
        state.invitationEpoch === null &&
        (await writers.check(this._userPublicKey)) === true &&
        (beekem === null
          ? (await writers.users()).length === 1 &&
            (await readers.users()).length === 0
          : beekem.myLeafIndex === 0);
      this._document = document;
      this._actorBindings = actorBindings;
      this._localActor = undefined;
      this._aclActorBindings = aclActorBindings;
      this._aclActors = undefined;
      this._readers = readers;
      this._writers = writers;
      // Held ACL changes and waiting nodes belong to the replaced state.
      this._heldACL = undefined;
      this._mergedHeldACL = undefined;
      this._waiting = undefined;
      this._missingChanges = undefined;
      this._tipNodes = tipNodes.size === 0 ? undefined : tipNodes;
      this._waitingNodes = undefined;
      this._heldFrames = undefined;
      this._snapshotCovered =
        snapshot === undefined || state.snapshotCovered.length === 0
          ? undefined
          : new Set(state.snapshotCovered);
      this._keychain = keychain;
      this._lastSyncMessage = message;
      this._hashes = hashes;
      this._referencedAncestors = ancestors;
      this._recentTips = recentTips;
      this._ownBlocks = new Set(state.ownBlocks);
      this._gcCandidates = new Set(state.gcCandidates);
      this._latestSnapshot = snapshot;
      this._includedSnapshots = [...(snapshot?.includes ?? [])];
      this._snapshotMergePending = false;
      this._documentChangeCount = state.documentChangeCount;
      this._changesSinceSnapshot = state.changesSinceSnapshot;
      this._historyVisibility = state.historyVisibility;
      this._invitationEpoch = invitationEpoch;
      this._beekem = beekem;
      this._beekemInitialized = beekem !== null;
      this._readerLeafIndices = readerLeaves;
      this._readerKemPublicKeys = readerKemKeys;
      this._beekemWelcomeByLeaf = welcomes;
      this._createdLocally = restoredFounder;
      this._invalidateWriterKeyCache();
      this._localCheckpointReady = true;
    });
  }

  /**
   * Create a new document under an application-owned path without querying
   * peers. Rejects a path that this node already created or holds open, and
   * an instance with restored or loaded state: open that path instead, since
   * creating it again would found a different document with a new key.
   */
  public async create(): Promise<boolean> {
    this._assertNoIncompleteBootstrapLoad(true);
    if (this._activationInProgress || this._subscribed || this._hashes.size > 0 || this._createdLocally || this._localCheckpointReady) {
      throw new Error('Cannot create a document with existing local state');
    }
    this._activationInProgress = true;
    const lifecycle = this._closeLifecycle;
    try {
      if (this._beekemForkGuard) await this._beekemForkGuard.acquire();
      return this._coordinated
        ? await this._openCoordinated()
        : await this._open(undefined, true, lifecycle);
    }
    finally { this._activationInProgress = false; }
  }

  private async _openCoordinated(): Promise<boolean> {
    if (this._subscribed) throw new Error('Document is already open');
    const engine = this._coordinated!;
    let registered = this._preOpenAuthorityPathReserved;
    let registering = false;
    try {
      if (
        this.swarm.validateDocumentPath &&
        (await this.swarm.validateDocumentPath(
          this.documentPath,
          this._userPublicKey,
        )) !== true
      )
        throw new Error('Document path is not authorized');
      if (this._gcClosed) throw new Error('Coordinated document is closed');
      const pubsub = this.swarm.heliaNode.libp2p.services.pubsub as GossipSub;
      if (!registered) {
        registering = true;
        this.swarm.registerDocument(this.documentPath, this);
        registered = true;
      }
      await engine.activate();
      if (this._gcClosed) throw new Error('Coordinated document is closed');
      this._pubsubHandler = (event) => {
        if (event.detail.topic !== this._topic) return;
        const data = event.detail.data;
        const from =
          event.detail.type === 'signed'
            ? event.detail.from.toString()
            : undefined;
        if (isDocumentRedeliveryFrame(data)) {
          void this._answerSecurityRedelivery(data, from).catch(() => {});
          return;
        }
        if (isDocumentCatchUpRequestFrame(data)) {
          void this._answerSecurityCatchUp(data, from).catch(() => {});
          return;
        }
        if (
          isDocumentCatchUpCheckpointFrame(data) ||
          isDocumentCatchUpRefusalFrame(data)
        ) {
          void this._receiveSecurityCatchUp(data, from).catch(() => {});
          return;
        }
        void this._receiveSecurityFrame(
          event.detail.data,
          gossipSender(event.detail),
        ).catch(() => {});
      };
      this._securitySubscriptionHandler = (event) => {
        if (
          !this._subscribed ||
          !event.detail?.subscriptions?.some(
            (subscription) =>
              subscription.subscribe && subscription.topic === this._topic,
          )
        )
          return;
        void this.retrySecurityPublications().catch(() => {});
        const peer = String(event.detail.peerId);
        const now = Date.now();
        // The subscriber may be the controller coming online. Any peer can
        // subscribe, so this happens at most once per interval per document.
        if (
          this._coordinated?.needsJoinCatchUp() &&
          now - this._catchUpPulledAt >= CATCH_UP_PULL_INTERVAL_MS
        ) {
          this._catchUpPulledAt = now;
          this._scheduleSecurityCatchUp(jitter(CATCH_UP_SETTLE_MS), true);
        }
        if (now - (this._redeliveryPeers.get(peer) ?? -Infinity) < REDELIVERY_PEER_DEBOUNCE_MS)
          return;
        this._redeliveryPeers.delete(peer);
        this._redeliveryPeers.set(peer, now);
        if (this._redeliveryPeers.size > 256)
          this._redeliveryPeers.delete(this._redeliveryPeers.keys().next().value!);
        this._scheduleSecurityRedelivery(jitter(REDELIVERY_SETTLE_MS));
      };
      // A peer that reconnects subscribes again; its first subscription since
      // disconnecting asks at once instead of waiting out the debounce.
      this._securityDisconnectHandler = (event) => {
        this._redeliveryPeers.delete(String(event.detail));
      };
      const libp2p = this.swarm.heliaNode.libp2p as {
        addEventListener?: (type: string, listener: EventListener) => void;
      };
      libp2p.addEventListener?.(
        'peer:disconnect',
        this._securityDisconnectHandler as EventListener,
      );
      pubsub.addEventListener('message', this._pubsubHandler as EventListener);
      pubsub.addEventListener(
        'subscription-change',
        this._securitySubscriptionHandler as EventListener,
      );
      pubsub.subscribe(this._topic);
      this._subscribed = true;
      // Peers connected before open announced their subscriptions already, so
      // restored publications cannot wait for a subscription change.
      void this.retrySecurityPublications().catch(() => {});
      this._scheduleSecurityRedelivery(jitter(REDELIVERY_SETTLE_MS));
      if (engine.needsJoinCatchUp())
        this._scheduleSecurityCatchUp(jitter(CATCH_UP_SETTLE_MS));
      return true;
    } catch (error) {
      if (registered) await this.close();
      else if (registering) await engine.close();
      throw error;
    }
  }

  /** Accept only the encrypted, signed coordinator document format. */
  public async receiveSecurityFrame(frame: Uint8Array): Promise<boolean> {
    return this._receiveSecurityFrame(frame);
  }

  private async _receiveSecurityFrame(
    frame: Uint8Array,
    sender?: string,
  ): Promise<boolean> {
    const engine = this._coordinated;
    if (!engine)
      throw new Error('Document does not use coordinated security');
    if (!this._subscribed) throw new Error('Coordinated document is not open');
    let applied: boolean;
    try {
      applied = await engine.receive(frame, sender);
    } finally {
      // Ask soon only when a frame newly starts waiting; repeats follow the backoff.
      if (engine.heldGeneration !== this._redeliveryHeldSeen) {
        this._redeliveryHeldSeen = engine.heldGeneration;
        this._redeliveryBackoff = REDELIVERY_MIN_SPACING_MS;
        this._scheduleSecurityRedelivery(jitter(REDELIVERY_SETTLE_MS));
      }
    }
    if (applied) {
      // The request's heads let the frame's author release it from its
      // outbox when GossipSub handed it only to a relay, and ask for what an
      // answer cut short left out.
      this._scheduleSecurityRedelivery(jitter(REDELIVERY_ACKNOWLEDGE_MS));
      const rosterIsCurrent = engine.captureStrictNotificationGuard();
      if (rosterIsCurrent) {
        await this._fireStrictCoordinatedUpdateHandlers(
          Object.values(this._remoteHandlers),
          rosterIsCurrent,
        );
        return true;
      }
      this._document = engine.document;
      const readers = await this.getReaders(),
        writers = await this.getWriters();
      this._dispatchUpdateHandlers({
        handlers: Object.values(this._remoteHandlers),
        document: this._document,
        readers,
        writers,
        hashes: [],
      });
    }
    return applied;
  }

  /**
   * Ask the current controller, on the document topic, for an encrypted
   * checkpoint, which this document merges when it arrives. Requests also go
   * out automatically when a member opens without content or a role update
   * reaches it without content, and when frames stay held after a redelivery
   * request brought none of them in. While no checkpoint arrives, requests back
   * off from 5 s to 2 min. A request is bound to this node's libp2p PeerId,
   * which GossipSub signs as its sender. After the controller refuses a
   * request, automatic requests stop until this is called again.
   */
  public async requestSecurityCatchUp(): Promise<void> {
    const engine = this._catchUpEngine();
    if (!engine.topicCatchUpEnabled)
      throw new Error('Authenticated document catch-up is disabled');
    engine.resumeCatchUp();
    await this._sendSecurityCatchUp();
  }

  private async _sendSecurityCatchUp(): Promise<void> {
    const engine = this._catchUpEngine();
    const peer = this.swarm.heliaNode.libp2p.peerId?.toString();
    if (!peer) return;
    const now = Date.now();
    this._catchUpSentAt = now;
    this._catchUpRetryAt = now + this._catchUpBackoff;
    this._scheduleSecurityCatchUp(this._catchUpBackoff, false, true);
    this._catchUpBackoff = Math.min(
      this._catchUpBackoff * 2,
      CATCH_UP_MAX_RETRY_MS,
    );
    const frame = await engine.createTopicCatchUpRequest(peer);
    engine.assertPublicationDispatchAllowed();
    await this.swarm.heliaNode.libp2p.services.pubsub.publish(this._topic, frame);
  }

  /**
   * Topic catch-up requests sealed under the current epoch key and ignored
   * because their issue time was more than 60 s from this node's clock.
   */
  public get securityCatchUpStaleRequests(): number {
    return this._coordinated?.staleCatchUpRequests ?? 0;
  }

  private _securityCatchUpNeeded(): boolean {
    const engine = this._coordinated;
    if (!engine?.canRequestCatchUp() || !this._subscribed || this._gcClosed)
      return false;
    if (this._catchUpForHeld && !engine.hasHeldFrames())
      this._catchUpForHeld = false;
    return this._catchUpForHeld || engine.needsJoinCatchUp();
  }

  /**
   * Schedule a request while one is needed. Requests keep their backoff, which
   * resets only once a checkpoint meets the need; a subscribing peer brings a
   * joining member's next request forward to 5 s after the last.
   */
  private _scheduleSecurityCatchUp(
    delayMs: number,
    soon = false,
    replace = false,
  ): void {
    if (
      !this._coordinated?.topicCatchUpEnabled ||
      !this._subscribed ||
      this._gcClosed
    )
      return;
    const now = Date.now();
    const due = Math.max(
      now + delayMs,
      soon
        ? this._catchUpSentAt + CATCH_UP_MIN_RETRY_MS
        : this._catchUpRetryAt,
    );
    if (this._catchUpTimer !== undefined) {
      if (!replace && this._catchUpDue <= due) return;
      clearTimeout(this._catchUpTimer);
    }
    this._catchUpDue = due;
    this._catchUpTimer = setTimeout(() => {
      this._catchUpTimer = undefined;
      if (this._securityCatchUpNeeded())
        void this._sendSecurityCatchUp().catch(() => {});
    }, due - now);
    unrefTimer(this._catchUpTimer);
  }

  private _resetSecurityCatchUp(): void {
    if (this._catchUpTimer !== undefined) clearTimeout(this._catchUpTimer);
    this._catchUpTimer = undefined;
    this._catchUpForHeld = false;
    this._catchUpRetryAt = -Infinity;
    this._catchUpBackoff = CATCH_UP_MIN_RETRY_MS;
  }

  /** Answer a verified member's topic request when this replica is the controller. */
  private async _answerSecurityCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<void> {
    const engine = this._coordinated;
    if (!engine || !this._subscribed || this._gcClosed) return;
    const checkpoint = await engine.answerTopicCatchUp(frame, from);
    if (!checkpoint || !this._subscribed || this._gcClosed) return;
    engine.assertPublicationDispatchAllowed();
    await this.swarm.heliaNode.libp2p.services.pubsub.publish(
      this._topic,
      checkpoint,
    );
  }

  /** Merge a checkpoint, or accept a refusal, that answers one of this replica's topic requests. */
  private async _receiveSecurityCatchUp(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<void> {
    const engine = this._coordinated;
    if (!engine || !this._subscribed || this._gcClosed) return;
    if (isDocumentCatchUpRefusalFrame(frame)) {
      if (
        (await engine.receiveTopicCatchUpRefusal(frame, from)) &&
        this._catchUpTimer !== undefined
      ) {
        clearTimeout(this._catchUpTimer);
        this._catchUpTimer = undefined;
      }
      return;
    }
    if (!(await engine.receiveTopicCatchUp(frame, from))) return;
    if (!this._securityCatchUpNeeded()) this._resetSecurityCatchUp();
    const rosterIsCurrent = engine.captureStrictNotificationGuard()!;
    await this._fireStrictCoordinatedUpdateHandlers(
      Object.values(this._remoteHandlers),
      rosterIsCurrent,
    );
  }

  /** Create an encrypted request for the current controller to relay through the application. */
  public async createSecurityCatchUpRequest(): Promise<Uint8Array> {
    return this._catchUpEngine().createCatchUpRequest();
  }

  /** Answer an authenticated current member's request with an encrypted checkpoint. */
  public async createSecurityCatchUpCheckpoint(
    request: Uint8Array,
  ): Promise<Uint8Array> {
    return this._catchUpEngine().createCatchUpCheckpoint(request);
  }

  /** Durably merge a solicited current-controller checkpoint with accepted local state. */
  public async applySecurityCatchUpCheckpoint(
    checkpoint: Uint8Array,
  ): Promise<void> {
    const engine = this._catchUpEngine();
    await engine.applyCatchUpCheckpoint(checkpoint);
    const rosterIsCurrent = engine.captureStrictNotificationGuard()!;
    void this._fireStrictCoordinatedUpdateHandlers(
      Object.values(this._remoteHandlers),
      rosterIsCurrent,
    ).catch(() =>
      console.error(`Remote update handler failed for ${this.documentPath}`),
    );
  }

  private _catchUpEngine() {
    if (!this._coordinated || !this._subscribed || this._gcClosed)
      throw new Error('Coordinated document is not open');
    return this._coordinated;
  }

  private async _fireStrictCoordinatedUpdateHandlers(
    handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[],
    rosterIsCurrent: () => boolean,
    onFailure?: () => void,
  ): Promise<void> {
    const canDispatch = () =>
      this._subscribed && !this._gcClosed && rosterIsCurrent();
    if (!canDispatch()) return;
    const document = this._coordinated!.document;
    this._document = document;
    if (handlers.length === 0) return;
    try {
      const readers = await this.getReaders();
      if (!canDispatch()) return;
      const writers = await this.getWriters();
      this._dispatchUpdateHandlers(
        { handlers, document, readers, writers, hashes: [], canDispatch },
        onFailure,
      );
    } catch (error) {
      if (canDispatch()) throw error;
    }
  }

  /**
   * Apply a controller-signed role update. At a new group context, this
   * author's unsent frames from the retired context are re-signed and sent
   * when it can still write them, and removed otherwise.
   */
  public async applySecurityAuthorityUpdate(
    encoded: Uint8Array,
  ): Promise<CoordinatedAuthorityUpdateResult> {
    if (!this._coordinated)
      throw new Error('Document does not use coordinated security');
    if (!this._subscribed) throw new Error('Coordinated document is not open');
    const result = await this._coordinated.applyAuthorityUpdate(encoded);
    if (result.resent > 0 || result.waiting > 0)
      void this.retrySecurityPublications().catch(() => {});
    if (this._coordinated.needsJoinCatchUp())
      this._scheduleSecurityCatchUp(jitter(CATCH_UP_SETTLE_MS));
    return result;
  }

  /**
   * Apply a controller-signed role update matching the authenticated group
   * state before opening a fresh strict coordinated document. The instance
   * reserves its local document path until it closes.
   */
  public async applySecurityAuthorityUpdateBeforeOpen(
    encoded: Uint8Array,
  ): Promise<void> {
    const engine = this._coordinated;
    if (!engine)
      throw new Error('Document does not use coordinated security');
    if (this._activationInProgress || this._subscribed || this._gcClosed)
      throw new Error('Authority recovery requires a fresh unopened document');
    const owned = copyUnsharedUint8Array(
      encoded, 1, MAX_DOCUMENT_SECURITY_FRAME_BYTES, 'authority update',
    );
    this._activationInProgress = true;
    try {
      if (
        this.swarm.validateDocumentPath &&
        (await this.swarm.validateDocumentPath(
          this.documentPath,
          this._userPublicKey,
        )) !== true
      )
        throw new Error('Document path is not authorized');
      if (this._gcClosed)
        throw new Error('Authority recovery requires a fresh unopened document');
      if (!this._preOpenAuthorityPathReserved) {
        this.swarm.registerDocument(this.documentPath, this);
        this._preOpenAuthorityPathReserved = true;
      }
      try {
        await engine.applyAuthorityUpdateBeforeOpen(owned);
        if (this._gcClosed) throw new Error('Coordinated document is closed');
      } catch (error) {
        // A failed role check can still leave restored state in this session.
        await this.close().catch(() => {});
        throw error;
      }
    } finally {
      this._activationInProgress = false;
    }
  }

  /**
   * Ask peers to resend the frames this replica lacks after its accepted heads.
   * Requests are also sent automatically on open, when a peer subscribes,
   * shortly after a frame applies, while frames wait for predecessors, and
   * every 30-60 s. The request is bound to this node's libp2p PeerId, which
   * GossipSub signs as its sender, and its heads show each frame's author
   * which of its frames this member holds.
   */
  /**
   * Redelivery requests sealed under the current epoch key and ignored because
   * their issue time was more than 60 s from this node's clock. Redelivery
   * needs clocks within that range.
   */
  public get securityRedeliveryStaleRequests(): number {
    return this._coordinated?.staleRedeliveryRequests ?? 0;
  }

  public async requestSecurityRedelivery(): Promise<void> {
    const engine = this._coordinated;
    if (!engine || !this._subscribed || this._gcClosed)
      throw new Error('Coordinated document is not open');
    const peer = this.swarm.heliaNode.libp2p.peerId?.toString();
    if (!peer) return;
    this._redeliveryDeferredUntil = undefined;
    this._redeliverySentAt = Date.now();
    this._redeliveryBackoff = engine.hasHeldFrames()
      ? Math.min(this._redeliveryBackoff * 2, REDELIVERY_PERIOD_MS[0])
      : REDELIVERY_MIN_SPACING_MS;
    this._scheduleSecurityRedelivery(
      engine.hasHeldFrames() ? this._redeliveryBackoff : jitter(REDELIVERY_PERIOD_MS),
      true,
    );
    const frame = await engine.createRedeliveryRequest(peer);
    engine.assertPublicationDispatchAllowed();
    await this.swarm.heliaNode.libp2p.services.pubsub.publish(this._topic, frame);
    if (engine.canRequestCatchUp() && engine.hasHeldFrames())
      this._awaitRedeliveryProgress(engine.heldProgress);
  }

  /** Ask the controller for a checkpoint when no held frame applies after a redelivery request. */
  private _awaitRedeliveryProgress(mark: number): void {
    if (!this._subscribed || this._gcClosed) return;
    // Later requests, such as acknowledgments, keep the armed deadline unless
    // a held frame or the gap before one made progress since it was armed.
    if (this._redeliveryProgressTimer !== undefined) {
      if (this._redeliveryProgressMark === mark) return;
      clearTimeout(this._redeliveryProgressTimer);
    }
    this._redeliveryProgressMark = mark;
    this._redeliveryProgressTimer = setTimeout(() => {
      this._redeliveryProgressTimer = undefined;
      const engine = this._coordinated;
      if (
        !engine ||
        !this._subscribed ||
        this._gcClosed ||
        !engine.hasHeldFrames() ||
        engine.heldProgress !== mark
      )
        return;
      this._catchUpForHeld = true;
      this._scheduleSecurityCatchUp(0);
    }, CATCH_UP_REDELIVERY_WAIT_MS);
    unrefTimer(this._redeliveryProgressTimer);
  }

  private _scheduleSecurityRedelivery(delayMs: number, replace = false): void {
    if (!this._coordinated || !this._subscribed || this._gcClosed) return;
    const now = Date.now();
    const due = Math.max(
      now + delayMs,
      this._redeliverySentAt + REDELIVERY_MIN_SPACING_MS,
    );
    if (this._redeliveryTimer !== undefined) {
      if (!replace && this._redeliveryDue <= due) return;
      clearTimeout(this._redeliveryTimer);
    }
    this._redeliveryDue = due;
    this._redeliveryTimer = setTimeout(() => {
      this._redeliveryTimer = undefined;
      if (!this._subscribed || this._gcClosed) return;
      const now = Date.now();
      this._redeliveryDeferredUntil ??= now + REDELIVERY_BACKLOG_WAIT_MS;
      if (
        this._coordinated?.hasReceivedBacklog() &&
        now < this._redeliveryDeferredUntil
      ) {
        this._scheduleSecurityRedelivery(REDELIVERY_BACKLOG_POLL_MS);
        return;
      }
      this._redeliveryDeferredUntil = undefined;
      void this.requestSecurityRedelivery().catch(() => {});
    }, due - now);
    unrefTimer(this._redeliveryTimer);
  }

  /** Resend retained frames a verified member asked for; others' after a pause. */
  private async _answerSecurityRedelivery(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<void> {
    const engine = this._coordinated;
    if (!engine || !this._subscribed || this._gcClosed) return;
    const answer = await engine.answerRedelivery(frame, from);
    // Outbox frames the requester holds can leave the outbox.
    if (answer.delivered && this._subscribed && !this._gcClosed)
      void this.retrySecurityPublications().catch(() => {});
    const publish = async (frames: readonly Uint8Array[]) => {
      for (const value of frames) {
        if (!this._subscribed || this._gcClosed) return;
        engine.assertPublicationDispatchAllowed();
        await this.swarm.heliaNode.libp2p.services.pubsub.publish(
          this._topic,
          value,
        );
      }
    };
    await publish(answer.own);
    if (answer.others.length === 0) return;
    await new Promise<void>((resolve) =>
      unrefTimer(
        setTimeout(
          resolve,
          Math.min(answer.rank, REDELIVERY_RESPONSE_MAX_RANK) *
            REDELIVERY_RESPONSE_STEP_MS +
            jitter(REDELIVERY_RESPONSE_JITTER_MS),
        ),
      ),
    );
    if (this._subscribed && !this._gcClosed)
      await publish(engine.unansweredRedeliveries(answer));
  }

  private _securityPublicationTask?: Promise<SecurityPublicationReport>;
  private _securityPublicationQueued?: Promise<SecurityPublicationReport>;


  /**
   * Retry durable encrypted publications without running local change
   * callbacks again. Publications that reach no topic peer stay queued, and
   * later local changes join the last of them. A publication sealed for an
   * earlier group context or authority head is never sent, since no current
   * member can accept it. It stays queued while its author can still re-sign
   * its frames into the current context, and is otherwise dropped and
   * counted; the security option `onPublicationsDropped` hears about every
   * drop, including those of background retries.
   */
  public async retrySecurityPublications(): Promise<SecurityPublicationReport> {
    const engine = this._coordinated;
    if (!engine || !this._subscribed)
      throw new Error('Coordinated document is not open');
    if (this._securityPublicationQueued) return this._securityPublicationQueued;
    const previous = this._securityPublicationTask ?? Promise.resolve();
    const task: Promise<SecurityPublicationReport> = previous
      .catch(() => {})
      .then(async () => {
        if (this._securityPublicationQueued === task)
          this._securityPublicationQueued = undefined;
        const pubsub = this.swarm.heliaNode.libp2p.services.pubsub;
        // Without topic peers a publish reaches nobody; skip reading the outbox.
        const unreachable =
          typeof pubsub.getSubscribers === 'function' &&
          pubsub.getSubscribers(this._topic).length === 0;
        if (unreachable) {
          const pending = await engine.hasQueuedPublications();
          if (pending !== undefined) return { sent: 0, pending, dropped: 0 };
        }
        let sent = 0,
          dropped = 0,
          waiting = false,
          undelivered = false;
        do {
          const batch = await engine.dispatchablePublications();
          dropped += batch.dropped;
          waiting = batch.waiting;
          undelivered = batch.undelivered;
          if (unreachable)
            return {
              sent,
              pending:
                batch.publications.length !== 0 || undelivered || waiting,
              dropped,
            };
          for (const { row, send } of batch.publications) {
            engine.assertPublicationDispatchAllowed();
            const result: unknown = await pubsub.publish(this._topic, send);
            // Keep these frames and their successors until a topic peer receives them.
            if (!securityPublicationReachedPeers(result))
              return { sent, pending: true, dropped };
            // A relay that never proved membership does not count as delivery.
            if (
              !(await engine.publicationDispatched(
                row,
                send,
                publicationRecipients(result, this._localPeerId()),
              ))
            )
              undelivered = true;
            sent++;
          }
          // Re-signed retired frames that waited for outbox space follow.
        } while (await engine.continueResend());
        return { sent, pending: waiting || undelivered, dropped };
      })
      .finally(() => {
        if (this._securityPublicationTask === task)
          this._securityPublicationTask = undefined;
        if (this._securityPublicationQueued === task)
          this._securityPublicationQueued = undefined;
      });
    this._securityPublicationTask = task;
    this._securityPublicationQueued = task;
    return task;
  }

  private async _changeCoordinated(
    change: ChangeFnType,
    message?: string,
  ): Promise<void> {
    if (!this._subscribed) throw new Error('Coordinated document is not open');
    const engine = this._coordinated!;
    await engine.change(change, message);
    const rosterIsCurrent = engine.captureStrictNotificationGuard();
    if (rosterIsCurrent) {
      void this._fireStrictCoordinatedUpdateHandlers(
        Object.values(this._localHandlers),
        rosterIsCurrent,
        () => this._reportLocalUpdateHandlerFailure(undefined, true),
      ).catch(() => this._reportLocalUpdateHandlerFailure());
    } else {
      this._document = engine.document;
      void this._fireLocalUpdateHandlers([]).catch(() =>
        this._reportLocalUpdateHandlerFailure(),
      );
    }
    try {
      await this.retrySecurityPublications();
    } catch {
      throw new Error(
        'Document change committed; call retrySecurityPublications to retry encrypted delivery',
      );
    }
  }

  /** Cheap authenticity check for a frame skipped by receive admission. */
  private async _checkSkippedGossipFrame(
    frame: Uint8Array,
  ): Promise<SkippedFrameKind | undefined> {
    const keyEnd = this._keychainProvider.keyIDLength;
    const [currentKeyId] = await this._keychain.current();
    if (
      currentKeyId === undefined ||
      frame.byteLength <= keyEnd ||
      !equalBytes(frame.subarray(0, keyEnd), currentKeyId)
    )
      return undefined;
    const content = await this._decryptGossipFrame(frame);
    if (content === undefined) return undefined;
    return isSyncRequest(content) || isLoadNotice(content) ? 'request' : 'sync';
  }

  private async _isCurrentEpochGossipFrame(
    frame: Uint8Array,
  ): Promise<boolean> {
    const keyEnd = this._keychainProvider.keyIDLength;
    const [currentKeyId] = await this._keychain.current();
    return (
      currentKeyId !== undefined &&
      frame.byteLength > keyEnd &&
      equalBytes(frame.subarray(0, keyEnd), currentKeyId)
    );
  }

  private _decryptGossipFrame(frame: Uint8Array) {
    const keyEnd = this._keychainProvider.keyIDLength;
    const nonceEnd = keyEnd + this._authProvider.nonceBytes;
    if (frame.byteLength <= nonceEnd) return undefined;
    return this._decryptBlock(
      frame.subarray(0, keyEnd),
      frame.subarray(keyEnd, nonceEnd),
      frame.subarray(nonceEnd),
      'frame',
    );
  }

  private async _open(
    bootstrapContinuation?: InvitationBootstrapContinuation,
    createLocally = false,
    lifecycle = this._closeLifecycle,
  ): Promise<boolean> {
    if (this._subscribed) throw new Error('Document is already open');
    const continuingInvitationBootstrap =
      this._isActiveInvitationBootstrapContinuation(bootstrapContinuation);
    const assertNotClosed = (): void => {
      if (this._closeLifecycle !== lifecycle)
        throw this._closedWhileOpening();
    };
    const assertCanOpen = (): void => {
      assertNotClosed();
      this._beekemForkGuard?.assertAcceptsWork();
      if (continuingInvitationBootstrap) {
        if (this._bootstrapLoadApplicationState !== 'pending') {
          throw new Error(
            `Invitation activation for ${this.documentPath} requires pending bootstrap state`,
          );
        }
        return;
      }
      this._assertNoIncompleteBootstrapLoad();
    };
    assertCanOpen();
    if (continuingInvitationBootstrap && !this._invitationBootstrapReady) {
      throw new Error(
        `Invitation activation for ${this.documentPath} requires verified bootstrap state`,
      );
    }
    // Cache the topic once so that subscribe and unsubscribe always target
    // the same string, even if config.pubsubDocumentPrefix changes later.
    this._topic = this._computeTopic();

    // A verified invitation bootstrap already supplied and authenticated the
    // complete state. Skip the normal load in that one-shot case: a failed
    // network load must never make an invited joiner create a divergent new
    // document. The flag is consumed before any await so it cannot leak into a
    // retry after a later failure.
    const bootstrappedFromInvitation = this._invitationBootstrapReady;
    this._invitationBootstrapReady = false;
    const restoredLocally = this._localCheckpointReady;
    this._localCheckpointReady = false;
    const loadedFromPeer = bootstrappedFromInvitation || restoredLocally
      ? true
      : createLocally ? false : await this._loadWhileOpening();
    assertCanOpen();
    const isExisting = loadedFromPeer || this._hashes.size > 0;

    // Validate document path BEFORE subscribing to pubsub or registering
    // protocol handlers. This prevents temporarily joining an unauthorized topic.
    // _pubsubHandler is not yet assigned, so if validation throws, close() will
    // not attempt to unsubscribe from a subscription that was never created.
    if (!isExisting) {
      const validateFn = this.swarm.validateDocumentPath;
      if (!createLocally) {
        throw new Error('No document state is available; use create() to authorize a new document');
      }
      if (validateFn) {
        let allowed: boolean;
        try {
          allowed = await validateFn(this.documentPath, this._userPublicKey);
        } catch (err) {
          throw err instanceof Error ? err : new Error(String(err));
        }
        if (allowed !== true) {
          throw new Error(
            `Document path "${this.documentPath}" is not allowed for the current user`,
          );
        }
      }
    }
    assertCanOpen();
    if (!isExisting && this.swarm.hasLocalDocument(this.documentPath)) {
      throw new Error(
        `Document ${this.documentPath} was already created or is open on this node; open it instead`,
      );
    }

    // Assign pubsub handler AFTER validation succeeds. This ensures close()
    // won't try to unsubscribe if open() failed during validation.
    // A frame skipped for capacity is kept only if it decrypts under the
    // current document key, so non-members and members holding only a
    // retired epoch key cannot displace a member's frame.
    const receiveAdmission = new GossipReceiveAdmission(
      undefined,
      undefined,
      (frame) => this._checkSkippedGossipFrame(frame),
    );
    this._gossipReceiveAdmission = receiveAdmission;
    const reportReceiveFailure = () => {
      if (receiveAdmission.active)
        console.error('Inbound sync message handling failed');
    };
    const receiveFrame = async (
      frame: Uint8Array,
      sender: string,
    ): Promise<void> => {
      const rawContent = await this._decryptGossipFrame(frame);
      if (!rawContent || !receiveAdmission.active) return;

      if (isSyncRequest(rawContent)) {
        if (!(await this._isCurrentEpochGossipFrame(frame))) return;
        const request = decodeSyncRequest(rawContent);
        if (request) {
          await this._handleSyncRequest(
            request,
            () => this._subscribed && receiveAdmission.active,
            sender,
          );
        }
        return;
      }
      if (isLoadNotice(rawContent)) {
        const notice = decodeLoadNotice(rawContent);
        if (notice) {
          await this._handleLoadNotice(
            notice,
            () => this._subscribed && receiveAdmission.active,
            sender,
          );
        }
        return;
      }

      const message = snapshotSyncMessageForContext<ChangesType>(
        this._syncMessageSerializer.deserializeSyncMessage(rawContent),
        'ordinary-sync-v1',
      );
      if (message.documentId !== this.documentPath) return;

      const applied = await this._syncGossipMessage(
        message,
        () => receiveAdmission.active,
        // A reply carrying a snapshot is not a frame the author published,
        // so it must not trigger size-bound compaction.
        message.snapshot === undefined ? rawContent.byteLength : undefined,
        frame,
      );
      if (applied && receiveAdmission.active) {
        this._antiEntropy?.memberPeer(sender);
        this._confirmDeliveryByMessage(message);
      }
    };
    // A kept frame is retried through the full receive path, which repeats
    // every validator check before applying it.
    const retryFrame = (sender: string) => (frame: Uint8Array) =>
      receiveFrame(frame, sender).catch(reportReceiveFailure);
    this._pubsubHandler = (rawMessage) => {
      if (rawMessage.detail.topic !== this._topic) return;

      const sender = gossipSender(rawMessage.detail);
      void receiveAdmission
        .run(
          rawMessage.detail.data,
          (frame) => receiveFrame(frame, sender),
          retryFrame(sender),
          sender,
        )
        .catch(reportReceiveFailure);
    };

    // All registration and subscription steps are inside try/catch so that
    // close() cleans up any partially-registered state on failure.
    const pubsub = this.swarm.heliaNode.libp2p.services
      .pubsub as GossipSub;

    try {
      assertCanOpen();
      // Register this document with the swarm BEFORE subscribing to pubsub.
      // registerDocument() throws on duplicate document paths; doing this first
      // avoids subscribing to a topic that would then be unsubscribed by close()
      // on failure, which could disrupt an already-open instance for the same path.
      this.swarm.registerDocument(this.documentPath, this);

      // Subscribe to pubsub topic.
      // Cast required: EventHandler<CustomEvent<Message>> is incompatible with PubSubBaseProtocol's
      // addEventListener due to duplicate @libp2p/interface versions in the dependency tree
      pubsub.addEventListener('message', this._pubsubHandler as EventListener);
      pubsub.subscribe(this._topic);
      this._subscribed = true;

      // Register GossipSub topic validator for authorization enforcement.
      // When enabled, messages from unauthorized peers are rejected at the
      // transport layer with a P4 penalty in peer scoring.
      // Skip entirely when signing is disabled to avoid unnecessary per-message decryption.
      if (this.swarm.config?.enableTopicValidators && this._isSigningEnabled()) {
        if (typeof pubsub.topicValidators?.set === 'function') {
          const topicValidator: TopicValidatorFn = async (
            _peerId: PeerId,
            message: Message,
          ): Promise<TopicValidatorResult> => {
            try {
              const result = await receiveAdmission.run(
                message.data,
                async (frame) => {
                  // Keep attacker-controlled decryption and decoding outside the
                  // shared state queue. Only the final health and current-writer
                  // authorization decision must be serialized with mutations.
                  const rawContent = await this._decryptGossipFrame(frame);
                  if (!rawContent || !receiveAdmission.active) {
                    // Unknown-key and forged packets are ignored without a
                    // per-packet log so untrusted peers cannot amplify logging.
                    return TopicValidatorResult.Ignore;
                  }

                  if (isSyncRequest(rawContent)) {
                    if (!(await this._isCurrentEpochGossipFrame(frame))) {
                      return TopicValidatorResult.Ignore;
                    }
                    const request = decodeSyncRequest(rawContent);
                    if (
                      !request ||
                      request.requesterPeer !== gossipSender(message)
                    )
                      return TopicValidatorResult.Reject;
                    return await this._runStateMutation(async () => {
                      if (!receiveAdmission.active)
                        return TopicValidatorResult.Ignore;
                      const now = this._observeSyncRequestClock();
                      if (
                        now === undefined ||
                        !isSyncRequestFresh(request, now)
                      )
                        return TopicValidatorResult.Ignore;
                      const signatureValid =
                        await this._verifySyncRequest(request);
                      if (!receiveAdmission.active)
                        return TopicValidatorResult.Ignore;
                      if (!signatureValid) return TopicValidatorResult.Reject;
                      this._noteMemberPeer(request.requesterPeer);
                      const verified = this._observeSyncRequestClock();
                      return verified !== undefined &&
                        isSyncRequestFresh(request, verified)
                        ? TopicValidatorResult.Accept
                        : TopicValidatorResult.Ignore;
                    });
                  }

                  if (isLoadNotice(rawContent)) {
                    const notice = decodeLoadNotice(rawContent);
                    if (
                      !notice ||
                      notice.documentId !== this.documentPath ||
                      notice.responderPeer !== gossipSender(message)
                    )
                      return TopicValidatorResult.Reject;
                    return await this._runStateMutation(async () => {
                      if (!receiveAdmission.active)
                        return TopicValidatorResult.Ignore;
                      const now = this._observeSyncRequestClock();
                      if (now === undefined || !isSyncRequestFresh(notice, now))
                        return TopicValidatorResult.Ignore;
                      const role = await this._loadNoticeRole(notice);
                      if (!receiveAdmission.active)
                        return TopicValidatorResult.Ignore;
                      if (role === undefined) return TopicValidatorResult.Reject;
                      const verified = this._observeSyncRequestClock();
                      return verified !== undefined &&
                        isSyncRequestFresh(notice, verified)
                        ? TopicValidatorResult.Accept
                        : TopicValidatorResult.Ignore;
                    });
                  }

                  let syncMessage: CRDTSyncMessage<ChangesType>;
                  try {
                    syncMessage = snapshotSyncMessageForContext<ChangesType>(
                      this._syncMessageSerializer.deserializeSyncMessage(
                        rawContent,
                      ),
                      'ordinary-sync-v1',
                    );
                  } catch {
                    return TopicValidatorResult.Reject;
                  }

                  if (syncMessage.documentId !== this.documentPath) {
                    return TopicValidatorResult.Reject;
                  }

                  if (!syncMessage.signature) {
                    return TopicValidatorResult.Reject;
                  }

                  const unsigned = this._serializeUnsignedForVerification(
                    syncMessage,
                    'ordinary-sync-v1',
                    MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  );
                  if (unsigned === undefined) {
                    return TopicValidatorResult.Reject;
                  }
                  const signature = syncMessage.signature;

                  return await this._runStateMutation(async () => {
                    // Verify against the writer set in the same queue slot as
                    // the bootstrap-health check performed by _runStateMutation.
                    if (!receiveAdmission.active)
                      return TopicValidatorResult.Ignore;
                    const signatureValid = await this._verifyWriterSignature(
                      unsigned.raw,
                      signature,
                    );
                    if (!receiveAdmission.active)
                      return TopicValidatorResult.Ignore;
                    return signatureValid === true && unsigned.unchanged()
                      ? TopicValidatorResult.Accept
                      : TopicValidatorResult.Reject;
                  });
                },
                retryFrame(gossipSender(message)),
                gossipSender(message),
              );
              return receiveAdmission.active
                ? (result ?? TopicValidatorResult.Ignore)
                : TopicValidatorResult.Ignore;
            } catch {
              if (receiveAdmission.active)
                console.warn(
                  'Topic validator: unexpected error, ignoring message',
                );
              return TopicValidatorResult.Ignore;
            }
          };
          this._topicValidator = topicValidator;
          pubsub.topicValidators.set(this._topic, topicValidator);
        }
      }

      if (!isExisting) {
        await this._runStateMutation(async () => {
          assertNotClosed();
          if (
            this._bootstrapLoadApplicationState !== 'pristine' ||
            this._hashes.size > 0 ||
            this._lastSyncMessage !== undefined ||
            this._latestSnapshot !== undefined
          ) {
            throw new Error(
              `Document state changed while opening ${this.documentPath}`,
            );
          }
          this._createdLocally = true;
          // Stage the current user as the founder writer. Live authorization is
          // installed only after the replicated ACL change is published.
          const founderWriter = await this._prepareWriterAdd(
            this._userPublicKey,
          );

          // Add initial document key.
          console.log(`Adding a key to ${this.documentPath}`);
          await this._keychain.add();
          assertNotClosed();

          // The founder ACL must be part of the replicated change DAG. Keeping
          // it only in the creator's in-memory ACL lets first-load peers decrypt
          // document state but leaves them unable to authenticate later writer
          // updates (or write as the same restored identity).
          this._foundingPublication = true;
          try {
            await this._publishPreparedWriterChange(
              founderWriter,
              'open founder writer',
            );
          } finally {
            this._foundingPublication = false;
          }
        });
      }
      assertNotClosed();
    } catch (err) {
      // Clean up any partially-registered state to avoid leaked handlers,
      // subscriptions, or registry entries.
      await this._cleanupFailedOpen(continuingInvitationBootstrap);
      throw err;
    }

    this._beekemForkGuard?.assertAcceptsWork();
    this._startAntiEntropy(pubsub);
    return isExisting;
  }

  private _closedWhileOpening(): Error {
    return new Error(`Document ${this.documentPath} was closed while opening`);
  }

  private async _loadWhileOpening(): Promise<boolean> {
    const opening = new AbortController();
    this._openingLoad = opening;
    try {
      return await awaitLoadWork(this.load(undefined, opening.signal), opening.signal);
    } finally {
      if (this._openingLoad === opening) this._openingLoad = undefined;
    }
  }

  private async _cleanupFailedOpen(insideInvitationQueue: boolean): Promise<void> {
    if (insideInvitationQueue && this._beekemForkGuard) {
      // The outer invitation call drains and releases after leaving this queue slot.
      this._beekemForkGuard.beginClose();
      await this._closeResources().catch(() => {});
      return;
    }
    await this.close().catch(() => {});
  }

  /**
   * Disconnects from this peerborne document. Running this method disconnects from the
   * document pubsub topic.
   *
   * Multiple open `PeerborneDocument` instances sharing the same
   * `documentPath` are not supported. Cleanup is instance-safe, so a failed or
   * stale instance does not unregister a newer live document.
   */
  public close(): Promise<void> {
    return this._oversizedEditClose ?? this._closeDocument();
  }

  private _closeDocument(): Promise<void> {
    const guard = this._beekemForkGuard;
    if (!guard) return this._closeResources();
    guard.beginClose();
    return this._guardedClose ??= this._closeGuarded(guard);
  }

  private async _closeGuarded(guard: BeeKEMForkQuarantine): Promise<void> {
    await this._closeResources();
    await this._mutationQueue.run(async () => {
      if (
        this._bootstrapLoadApplicationState !== 'pending' &&
        this._bootstrapLoadApplicationState !== 'poisoned'
      ) {
        await guard.release();
      }
    });
  }

  private async _closeResources(): Promise<void> {
    this._closeLifecycle = {};
    this._openingLoad?.abort(this._closedWhileOpening());
    this._openingLoad = undefined;
    this._antiEntropy?.close();
    this._antiEntropy = undefined;
    this._gossipReceiveAdmission?.close();
    this._gossipReceiveAdmission = undefined;
    this._remoteBlockFetches?.abortAll();
    this._advertisedLoadResponses().clear();
    this._gcClosed = true;
    this._gcLifecycle = {};
    if (this._redeliveryTimer !== undefined) clearTimeout(this._redeliveryTimer);
    this._redeliveryTimer = undefined;
    if (this._redeliveryProgressTimer !== undefined)
      clearTimeout(this._redeliveryProgressTimer);
    this._redeliveryProgressTimer = undefined;
    if (this._catchUpTimer !== undefined) clearTimeout(this._catchUpTimer);
    this._catchUpTimer = undefined;
    if (this._loadCoverageTimer !== undefined) clearTimeout(this._loadCoverageTimer);
    this._loadCoverageTimer = undefined;
    const coordinatedClose = this._coordinated?.close();
    await this._gcInProgress?.catch(() => {});
    await coordinatedClose;
    // Use the cached topic for cleanup; it is initialized in the constructor.
    const topic = this._topic;

    if (this._pubsubHandler) {
      const pubsub = this.swarm.heliaNode.libp2p.services
        .pubsub as GossipSub;

      // Only unsubscribe if this instance actually subscribed. If open()
      // failed before pubsub.subscribe() completed, unsubscribing here
      // would remove a subscription belonging to another instance.
      if (this._subscribed) {
        pubsub.unsubscribe(topic);
        this._subscribed = false;
      }

      // Cast required: see addEventListener comment above
      pubsub.removeEventListener('message', this._pubsubHandler as EventListener);
      if (this._securitySubscriptionHandler)
        pubsub.removeEventListener(
          'subscription-change',
          this._securitySubscriptionHandler as EventListener,
        );
      this._securitySubscriptionHandler = undefined;
      if (this._securityDisconnectHandler)
        (
          this.swarm.heliaNode.libp2p as {
            removeEventListener?: (type: string, listener: EventListener) => void;
          }
        ).removeEventListener?.(
          'peer:disconnect',
          this._securityDisconnectHandler as EventListener,
        );
      this._securityDisconnectHandler = undefined;

      if (
        this._topicValidator &&
        pubsub.topicValidators?.get(topic) === this._topicValidator
      ) {
        pubsub.topicValidators.delete(topic);
      }
      this._topicValidator = undefined;
    }

    // Unregister this document from the shared V2 protocol handler registry.
    // Pass `this` so only this instance is removed (instance-safe).
    this.swarm.unregisterDocument(this.documentPath, this);
    this._preOpenAuthorityPathReserved = false;
  }

  /**
   * Given a sync message containing a list of hashes:
   * - Fetch new changes that are only hashes (missing change itself) from the blockstore (using the hash).
   * - Apply new changes to the existing CRDT document.
   *
   * @param message A sync message to apply.
   * @returns `true` if the message was applied successfully, `false` if rejected due to auth failure.
   *
   * **BREAKING CHANGE:** Return type changed from `Promise<void>` to
   * `Promise<boolean>`. TypeScript callers with explicit `Promise<void>` type
   * annotations will need to update. Callers should now check the returned
   * boolean to determine whether the message was applied successfully. The
   * former public `verifySignature` bypass was also removed; ordinary sync
   * always verifies signatures when signing is enabled. Protocol handlers
   * that already verified a specialized message use an internal boundary.
   */
  public async sync(
    message: OrdinarySyncMessage<ChangesType>,
  ): Promise<boolean> {
    let detached: CRDTSyncMessage<ChangesType>;
    try {
      detached = snapshotSyncMessageForContext<ChangesType>(
        message,
        'ordinary-sync-v1',
      );
    } catch {
      return false;
    }
    return this._runStateMutation(async () => {
      const applied = await this._syncUnlocked(detached, true, 'ordinary-sync-v1');
      if (applied) this._confirmDeliveryByMessage(detached);
      return applied;
    });
  }

  /**
   * Apply an ordinary sync frame received over GossipSub. Blocks the frame
   * cites without their changes are fetched outside the state queue, only
   * after its writer signature verifies, so a block that no reachable peer
   * holds cannot stall local changes, other frames or `close()`.
   */
  /** Returns whether the authenticated message was applied. */
  private async _syncGossipMessage(
    message: CRDTSyncMessage<ChangesType>,
    isActive: () => boolean,
    frameBytes?: number,
    frame?: Uint8Array,
  ): Promise<boolean> {
    let remoteFetches: RemoteBlockFetchScope | undefined;
    let prefetchedBlocks: ReadonlyMap<string, Uint8Array> | undefined;
    try {
      if (this._unknownDeferredCids(message, false).length > 0) {
        const cids = await this._runStateMutation(async () =>
          isActive() && (await this._verifyOrdinarySyncSignature(message))
            ? this._unknownDeferredCids(message, true)
            : undefined,
        );
        if (cids === undefined) return false;
        if (cids.length > 0) {
          // The scope starts no fetch after the prefetch, so the frame then
          // applies without the blocks it could not prefetch.
          remoteFetches = this._blockFetches().begin();
          prefetchedBlocks = await remoteFetches.prefetch(
            cids,
            (cid, signal, consumeBytes) =>
              this._readBlock(CID.parse(cid), { signal, consumeBytes }),
            LOAD_PREFETCH_MAX_CONCURRENCY,
          );
        }
      }
      return await this._queueGossipFrame({
        message,
        isActive,
        frameBytes,
        frame,
        prefetchedBlocks,
        remoteFetches,
      });
    } finally {
      remoteFetches?.end();
    }
  }

  /**
   * Apply `queued` in its own `_mutationQueue` slot. When the provider applies
   * remote changes in batches, a slot also applies the frames queued directly
   * behind it that join its batch, and their slots return their results.
   */
  private async _queueGossipFrame(
    queued: QueuedGossipFrame<ChangesType>,
  ): Promise<boolean> {
    const before = this._mutationQueue.enqueued;
    let failed = false;
    const slot = this._runStateMutation(async () => {
      if (queued.settled !== undefined) return;
      if (queued.position !== undefined)
        this._queuedGossipFrames.delete(queued.position);
      try {
        await this._applyGossipFrames(this._claimQueuedGossipFrames(queued));
      } catch (error) {
        failed = true;
        throw error;
      }
    });
    if (
      this._crdtProvider.remoteChangeBatch !== undefined &&
      this._mutationQueue.enqueued === before + 1
    ) {
      queued.position = this._mutationQueue.enqueued;
      this._queuedGossipFrames.set(queued.position, queued);
    }
    try {
      await slot;
    } catch (error) {
      if (failed || queued.settled === undefined) {
        if (queued.position !== undefined)
          this._queuedGossipFrames.delete(queued.position);
        throw error;
      }
    }
    const settled = queued.settled!;
    if ('error' in settled) throw settled.error;
    return settled.applied;
  }

  /** `first` and the frames whose slots wait directly behind it. */
  private _claimQueuedGossipFrames(
    first: QueuedGossipFrame<ChangesType>,
  ): QueuedGossipFrame<ChangesType>[] {
    const frames = [first];
    if (first.position === undefined) return frames;
    let bytes = first.frameBytes ?? first.frame?.byteLength ?? 0;
    for (
      let position = first.position + 1;
      frames.length < MAX_BATCHED_GOSSIP_FRAMES;
      position++
    ) {
      const queued = this._queuedGossipFrames.get(position);
      if (queued === undefined) break;
      bytes += queued.frameBytes ?? queued.frame?.byteLength ?? 0;
      if (bytes > MAX_BATCHED_GOSSIP_FRAME_BYTES) break;
      this._queuedGossipFrames.delete(position);
      frames.push(queued);
    }
    return frames;
  }

  /**
   * Apply the first of consecutive queued frames, with the frames after it
   * that join its batch, and return the rest to their own slots, so work
   * queued ahead of those slots runs between batches.
   */
  private async _applyGossipFrames(
    frames: readonly QueuedGossipFrame<ChangesType>[],
  ): Promise<void> {
    let applied = 0;
    try {
      if (frames.length > 1) {
        const plan = await this._planRemoteBatch(frames).catch(() => []);
        if (plan.length > 1) applied = await this._applyRemoteBatch(plan);
      }
      if (applied === 0) {
        await this._settleGossipFrame(frames[0]!);
        applied = 1;
      }
    } finally {
      for (const queued of frames.slice(Math.max(applied, 1)))
        if (queued.settled === undefined)
          this._queuedGossipFrames.set(queued.position!, queued);
    }
  }

  private _admitsQueuedGossipFrame(): boolean {
    if (this._beekemForkGuard?.acceptsWork === false) return false;
    try {
      this._assertNoIncompleteBootstrapLoad();
      return true;
    } catch {
      return false;
    }
  }

  private async _settleGossipFrame(
    queued: QueuedGossipFrame<ChangesType>,
  ): Promise<void> {
    try {
      queued.settled = { applied: await this._applyGossipFrame(queued) };
    } catch (error) {
      queued.settled = { error };
    }
  }

  private async _applyGossipFrame(
    queued: QueuedGossipFrame<ChangesType>,
  ): Promise<boolean> {
    const { message, isActive, frame } = queued;
    if (!isActive()) return false;
    const antiEntropy = this._antiEntropy;
    const { changeId } = message;
    const newlyHeld =
      antiEntropy !== undefined &&
      changeId !== undefined &&
      !this._holdsChange(changeId);
    const verified: { signer?: PublicKey } = {};
    const applied = await this._syncUnlocked(
      message,
      true,
      'ordinary-sync-v1',
      undefined,
      false,
      {
        assertStillActive: () => {
          if (!isActive())
            throw new Error('GossipSub receive subscription closed');
        },
        frameBytes: queued.frameBytes,
        prefetchedBlocks: queued.prefetchedBlocks,
        remoteFetches: queued.remoteFetches,
      },
      verified,
    );
    if (applied && newlyHeld && isActive() && this._holdsChange(changeId))
      antiEntropy.acknowledge();
    if (
      applied &&
      frame !== undefined &&
      verified.signer !== undefined &&
      isActive()
    )
      await this._holdFrame(message, frame, verified.signer);
    return applied;
  }

  /**
   * The leading frames that can be applied in one batch: each verifies
   * against the current writers, carries no snapshot, keychain or ACL
   * change, and carries inline every node it adds, each a document change
   * that passes actor binding and that this replica neither waits for nor
   * refused. Nothing is recorded. A frame keeps the signatures it verified,
   * so planning it again only rechecks them against changed writers and the
   * remembered actor bindings.
   */
  private async _planRemoteBatch(
    frames: readonly QueuedGossipFrame<ChangesType>[],
  ): Promise<PlannedGossipFrame<ChangesType>[]> {
    const plan: PlannedGossipFrame<ChangesType>[] = [];
    const known = new Set(this._hashes);
    const bindings = new Map<string, CRDTSignedActorRegistration>();
    const actorBinding = this._actorBinding();
    for (const queued of frames) {
      const { message } = queued;
      const { changeId } = message;
      if (
        !queued.isActive() ||
        changeId === undefined ||
        message.changes === undefined ||
        message.snapshot !== undefined ||
        message.keychainChanges !== undefined ||
        queued.prefetchedBlocks !== undefined ||
        queued.remoteFetches !== undefined
      )
        break;
      let entries: [string, CRDTChangeNodeKind, ChangesType | undefined][];
      try {
        const tree = this._collectACLFromTree(message.changes, changeId);
        if (
          tree.aclEntries.some(
            ({ nodeId }) => nodeId === undefined || !this._hashes.has(nodeId),
          )
        )
          break;
        entries = mergeRemoteSyncTree(
          changeId,
          tree.changes,
          this._lastSyncMessage?.changeId,
          known,
        );
      } catch {
        break;
      }
      if (
        entries.some(
          ([cid, kind, sent]) =>
            kind !== crdtDocumentChangeNode ||
            sent === undefined ||
            this._isWaiting(cid) ||
            this._refusedChanges?.has(cid) === true ||
            this._missingChanges?.has(cid) === true,
        )
      )
        break;
      queued.verdict ??= { authored: new Map() };
      const { verdict } = queued;
      if (verdict.writers !== this._writerKeysVersion) {
        verdict.signed = await this._verifyOrdinarySyncSignature(message);
        verdict.writers = this._writerKeysVersion;
      }
      if (!verdict.signed) break;
      const changes = new Map<string, ChangesType>();
      for (const [cid, , sent] of entries) {
        if (actorBinding === undefined) {
          changes.set(cid, sent!);
          continue;
        }
        let authored = verdict.authored.get(cid);
        try {
          if (authored === undefined) {
            authored = await this._verifyAuthoredChange(sent!);
            verdict.authored.set(cid, authored);
          } else if (authored.binding !== undefined) {
            this._actorBindings.check([authored.binding]);
          }
        } catch {
          break;
        }
        if (authored.binding !== undefined) {
          const [actor, registration] = authored.binding;
          const bound = bindings.get(actor);
          if (
            bound !== undefined &&
            !sameCRDTActorRegistration(bound, registration)
          )
            break;
          bindings.set(actor, registration);
        }
        changes.set(cid, authored.changes);
      }
      if (changes.size !== entries.length) break;
      for (const cid of changes.keys()) known.add(cid);
      plan.push({ queued, changes });
    }
    return plan;
  }

  /**
   * Apply the planned frames' changes in one provider step, then run each
   * frame through the sync path, which finds its planned changes applied.
   * Remote update handlers are notified once the document is settled.
   * Returns how many leading frames were applied.
   */
  private async _applyRemoteBatch(
    plan: readonly PlannedGossipFrame<ChangesType>[],
  ): Promise<number> {
    const base = this._document;
    let prepared: readonly [DocType, number] | undefined;
    try {
      prepared = this._crdtProvider.remoteChangeBatch!(
        base,
        plan.map(({ changes }) => [...changes.values()]),
      );
    } catch {
      return 0;
    }
    if (prepared === undefined) return 0;
    const [document, count] = prepared;
    const batch: RemoteChangeBatch<DocType, ChangesType> = {
      base,
      document,
      frames: plan.slice(0, count).map(({ changes }) => changes),
      applied: [],
      trailing: [],
      current: 0,
      active: true,
    };
    this._document = document;
    this._remoteBatch = batch;
    const deferred: string[][] = [];
    this._deferredRemoteUpdates = deferred;
    let index = 0;
    try {
      for (; index < count; index++) {
        if (!batch.active || (index > 0 && !this._admitsQueuedGossipFrame()))
          break;
        batch.current = index;
        batch.applied[index] = new Map();
        batch.trailing = [];
        this._remoteBatchFrame = batch;
        try {
          await this._settleGossipFrame(plan[index]!.queued);
        } finally {
          this._remoteBatchFrame = undefined;
        }
        const planned = [...batch.frames[index]!.keys()];
        if (
          batch.active &&
          planned.some((cid) => !batch.applied[index]!.has(cid))
        )
          this._endRemoteBatch(batch);
      }
    } finally {
      try {
        this._endRemoteBatch(batch);
      } finally {
        this._deferredRemoteUpdates = undefined;
        for (const hashes of deferred)
          await this._fireRemoteUpdateHandlers(hashes);
      }
    }
    return index;
  }

  private async _verifyOrdinarySyncSignature(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<boolean> {
    if (!this._isSigningEnabled()) return true;
    const signature = message.signature;
    if (!signature) return false;
    const unsigned = this._serializeUnsignedForVerification(
      message,
      'ordinary-sync-v1',
      MAX_SHARED_PROTOCOL_REQUEST_BYTES,
    );
    return (
      unsigned !== undefined &&
      (await this._verifyWriterSignature(unsigned.raw, signature)) === true &&
      unsigned.unchanged()
    );
  }

  /**
   * CIDs a sync tree cites without their changes that this replica lacks.
   * `validate` checks and canonicalizes the tree first, as `_syncUnlocked()`
   * will, and ignores history below the message's snapshot, whose state this
   * replica either holds already or applies.
   */
  private _unknownDeferredCids(
    message: CRDTSyncMessage<ChangesType>,
    validate: boolean,
  ): string[] {
    const { changeId, changes } = message;
    if (changeId === undefined || changes === undefined) return [];
    const boundary = validate
      ? message.snapshot?.lastChangeNodeCID
      : undefined;
    const known = boundary ? new Set(this._hashes).add(boundary) : this._hashes;
    try {
      return mergeRemoteSyncTree(
        changeId,
        validate ? this._collectACLFromTree(changes, changeId).changes : changes,
        this._lastSyncMessage?.changeId,
        known,
      )
        .filter(([, , change]) => change === undefined)
        .map(([cid]) => cid);
    } catch {
      return [];
    }
  }

  /**
   * Whether a replica that cannot merge snapshots prefers `incoming` to its
   * latest one when neither includes the other.
   */
  private _ordersAfterLatestSnapshot(
    incoming: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
  ): boolean {
    return (
      !this._latestSnapshot ||
      incoming.compactedCount > this._latestSnapshot.compactedCount ||
      (incoming.compactedCount === this._latestSnapshot.compactedCount &&
        String(incoming.lastChangeNodeCID ?? '') >
          String(this._latestSnapshot.lastChangeNodeCID ?? ''))
    );
  }

  private async _syncValidatedProtocolMessage(
    message: CRDTSyncMessage<ChangesType>,
    context: Extract<
      SyncMessageContext,
      'load-response-v4' | 'invitation-bootstrap-v1' | 'invitation-catch-up-v1'
    >,
    expectedWriterKeysVersion?: number,
  ): Promise<boolean> {
    return this._runStateMutation(async () => {
      if (
        expectedWriterKeysVersion !== undefined &&
        (this._writerKeysVersion !== expectedWriterKeysVersion ||
          this._writerMutationsInFlight !== 0)
      ) {
        throw new _LoadWriterVersionConflictError();
      }
      return await this._syncUnlocked(message, false, context);
    });
  }

  /**
   * Activate key state only on Peerborne's reserved invitation candidate.
   * The caller must hold `_mutationQueue` with bootstrap state pending.
   */
  private async _syncInvitationBootstrapWithKeychain(
    message: CRDTSyncMessage<ChangesType>,
    invitationKeychain: Keychain<ChangesType, DocumentKey>,
    beekem: BeeKEM,
    changeFetchOptions: DocumentChangeFetchOptions<DocumentKey> = {},
  ): Promise<boolean> {
    if (
      !this.swarm.isPendingInvitationDocument(this.documentPath, this) ||
      this._hashes.size > 0 ||
      this._subscribed
    ) {
      return false;
    }
    const previousKeychain = this._keychain;
    this._keychain = invitationKeychain;
    try {
      const snapshotBoundaryBeforeSync =
        this._latestSnapshot?.lastChangeNodeCID;
      const synced = await syncInvitationMessageCompletely(
        message,
        { has: (cid) => this._isDelivered(cid) },
        () =>
          awaitLoadWork(
            this._syncUnlocked(
              message,
              false,
              'invitation-bootstrap-v1',
              undefined,
              true,
              changeFetchOptions,
            ),
            changeFetchOptions.signal,
          ),
        'bootstrap',
        {
          provenSnapshotBoundariesBeforeSync:
            snapshotBoundaryBeforeSync === undefined
              ? undefined
              : new Set([snapshotBoundaryBeforeSync]),
          isSnapshotApplied: () => this._holdsSnapshotFrom(message),
        },
      );
      if (!synced) {
        this._keychain = previousKeychain;
        return false;
      }
      this._beekem = beekem;
      this._beekemInitialized = true;
      return true;
    } catch (error) {
      this._keychain = previousKeychain;
      throw error;
    }
  }

  private _holdsSnapshotFrom(
    message: CRDTSyncMessage<ChangesType>,
  ): boolean {
    return (
      message.snapshot !== undefined &&
      this._appliedSnapshotSource === message.snapshot
    );
  }

  /**
   * Serialize a detached unsigned copy of `message` for signature
   * verification. The returned `unchanged` check re-serializes after
   * verification and rejects serializer-driven drift from `message`.
   */
  private _serializeUnsignedForVerification(
    message: CRDTSyncMessage<ChangesType>,
    context: SyncMessageContext,
    maxBytes: number,
  ): { raw: Uint8Array; unchanged: () => boolean } | undefined {
    let unsigned: CRDTSyncMessage<ChangesType>;
    let expected: CRDTSyncMessage<ChangesType>;
    try {
      const { signature: _signature, ...detached } =
        snapshotSyncMessageForContext<ChangesType>(message, context);
      unsigned = detached;
      expected = snapshotSyncMessageForContext<ChangesType>(
        unsigned,
        context,
        { retainCryptoKeys: true },
      );
    } catch {
      return undefined;
    }
    const serialize = (): Uint8Array =>
      copyUnsharedUint8Array(
        this._syncMessageSerializer.serializeSyncMessage(unsigned),
        1,
        maxBytes,
        'Unsigned sync message',
      );
    let raw: Uint8Array;
    try {
      raw = serialize();
    } catch {
      return undefined;
    }
    if (!syncMessageMatchesSnapshot(expected, unsigned, context)) {
      return undefined;
    }
    return {
      raw,
      unchanged: () => {
        try {
          return (
            equalBytes(raw, serialize()) &&
            syncMessageMatchesSnapshot(expected, unsigned, context)
          );
        } catch {
          return false;
        }
      },
    };
  }

  /** Apply a sync message after any required membership-queue admission. */
  private _countChangesAppliedAboveSnapshot(
    message: CRDTSyncMessage<ChangesType>,
    hashesBefore: ReadonlySet<string>,
  ): number {
    if (message.changes === undefined) return 0;
    const boundary = message.snapshot?.lastChangeNodeCID;
    const counted = new Set<string>();
    for (const { nodeId, kind } of collectBoundedChangeTree(
      message.changeId,
      message.changes,
      { stopBelowNodeIds: new Set(boundary === undefined ? [] : [boundary]) },
    )) {
      if (
        nodeId !== undefined &&
        nodeId !== boundary &&
        kind === crdtDocumentChangeNode &&
        this._hashes.has(nodeId) &&
        !hashesBefore.has(nodeId)
      ) {
        counted.add(nodeId);
      }
    }
    return counted.size;
  }

  private async _syncUnlocked(
    message: CRDTSyncMessage<ChangesType>,
    verifySignature: boolean,
    context: Extract<SyncMessageContext, 'ordinary-sync-v1' | 'load-response-v4' | 'invitation-bootstrap-v1' | 'invitation-catch-up-v1'>,
    onStateApplicationStart?: () => void,
    continuePendingBootstrapApplication = false,
    changeFetchOptions: DocumentChangeFetchOptions<DocumentKey> = {},
    verified: { signer?: PublicKey } = {},
  ): Promise<boolean> {
    const assertStillActive = (): void => {
      throwIfLoadAborted(changeFetchOptions.signal);
      changeFetchOptions.assertStillActive?.();
    };
    assertStillActive();
    if (continuePendingBootstrapApplication) {
      if (this._bootstrapLoadApplicationState !== 'pending') {
        throw new Error(
          `Bootstrap sync for ${this.documentPath} requires pending state`,
        );
      }
    } else {
      this._assertNoIncompleteBootstrapLoad();
    }
    let sourceSnapshot: object | undefined;
    if (context !== 'ordinary-sync-v1') {
      try {
        const descriptor = Object.getOwnPropertyDescriptor(message, 'snapshot');
        if (
          descriptor !== undefined &&
          'value' in descriptor &&
          typeof descriptor.value === 'object' &&
          descriptor.value !== null
        ) {
          sourceSnapshot = descriptor.value as object;
        }
        message = snapshotSyncMessageForContext<ChangesType>(
          message,
          context,
        );
      } catch {
        return false;
      }
    }
    if (message.documentId !== this.documentPath) {
      return false;
    }
    const signature = message.signature;
    const signingEnabled = this._isSigningEnabled();
    if (signingEnabled && !signature) {
      return false;
    }

    // Only serialize for signature verification -- skip when signing is disabled
    // to avoid expensive serialization of large messages.
    if (signingEnabled && verifySignature) {
      const unsigned = this._serializeUnsignedForVerification(
        message,
        context,
        MAX_SHARED_PROTOCOL_REQUEST_BYTES,
      );
      if (unsigned === undefined) {
        return false;
      }
      if (
        (await awaitLoadWork(
          this._verifyWriterSignature(unsigned.raw, signature!, verified),
          changeFetchOptions.signal,
        )) !== true
      ) {
        console.warn(
          `Received a sync message with an invalid signature for ${message.documentId}`,
        );
        return false;
      }
      if (!unsigned.unchanged()) {
        return false;
      }
    }
    assertStillActive();

    // Validate and collect the complete ACL pre-pass before any keychain, ACL,
    // snapshot, or document mutation. This makes malformed/over-budget change
    // trees all-or-nothing at the sync boundary.
    let changeTreePreflight:
      | ReturnType<typeof this._collectACLFromTree>
      | undefined;
    const incomingChanges = message.changes;
    const incomingChangeId = message.changeId;
    if (incomingChanges !== undefined) {
      if (incomingChangeId === undefined) {
        throw new TypeError('Change tree is missing its root CID');
      }
      changeTreePreflight = this._collectACLFromTree(
        incomingChanges,
        incomingChangeId,
      );
    }
    assertStillActive();
    // Serialize the frame signer once, before any ACL merge, so holding an
    // ACL change never waits for it.
    const signer =
      verified.signer === undefined || changeTreePreflight?.hasACLNodes !== true
        ? undefined
        : await awaitLoadWork(
            this._serializeFrameSigner(verified.signer),
            changeFetchOptions.signal,
          );
    assertStillActive();

    // Any writer can sign a response, and an honest one is encrypted under a
    // key the receiver holds, so it may only re-deliver known keys. New keys
    // come from BeeKEM rotations, the invitation, or a checkpoint. A no-op is
    // still committed below so providers retain causal metadata.
    const keychainChanges = message.keychainChanges;
    const preparedKeychainMerge =
      keychainChanges === undefined
        ? undefined
        : this._keychain.prepareMerge(keychainChanges);
    if (preparedKeychainMerge !== undefined) {
      const [liveCommitment, preparedCommitment] = await awaitLoadWork(
        Promise.all([
          this._keychain.stateCommitment(),
          preparedKeychainMerge.stateCommitment(),
        ]),
        changeFetchOptions.signal,
      );
      if (!equalBytes(liveCommitment, preparedCommitment)) {
        console.warn(
          `Rejected keychain changes that would add keys to ${this.documentPath}`,
        );
        return false;
      }
    }
    assertStillActive();

    let stateApplicationStarted = false;
    const beginStateApplication = (): void => {
      assertStillActive();
      if (stateApplicationStarted) return;
      stateApplicationStarted = true;
      onStateApplicationStart?.();
    };

    // Pre-pass: apply only ACL nodes from the change tree to populate
    // _writers/_readers. This is needed before snapshot verification since
    // _verifySnapshotSignature() requires writer keys. ACL merges are
    // idempotent, so re-applying them in _syncDocumentChanges() is safe.
    // It runs before the keychain commit so a rejected ACL merge leaves the
    // keychain unchanged.
    if (changeTreePreflight && changeTreePreflight.aclEntries.length > 0) {
      await this._admitACLEntries(
        incomingChangeId,
        changeTreePreflight.aclEntries,
        changeFetchOptions.signal,
      );
      assertStillActive();
      beginStateApplication();
      await this._applyCollectedACL(
        changeTreePreflight.aclEntries,
        assertStillActive,
        changeFetchOptions.signal,
        signer,
      );
      assertStillActive();
    }

    if (preparedKeychainMerge !== undefined) {
      assertStillActive();
      try {
        preparedKeychainMerge.commit();
      } catch (error) {
        // A provider-reported no-op can still partially mutate before throwing.
        if (onStateApplicationStart !== undefined) {
          this._markBootstrapStateApplicationPending();
        }
        console.error(
          `Failed to merge keychain changes in ${this.documentPath}`,
        );
        throw error;
      }
    }

    let appliedSnapshot = false;
    let receivedSnapshotHint: string | undefined;
    const applyIncomingSnapshot = async (
      incoming: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
    ): Promise<void> => {
      let incomingId: string;
      try {
        if (!isSnapshotBoundary(incoming.lastChangeNodeCID))
          throw new TypeError('Invalid snapshot boundary');
        incomingId = await this._snapshotId(incoming);
      } catch {
        console.warn(
          `Rejected snapshot for ${this.documentPath}: malformed snapshot fields`,
        );
        return;
      }
      if (context === 'ordinary-sync-v1' && signingEnabled) {
        try {
          const stateBytes = this._changesSerializer.serializeChanges(incoming.state);
          const payload = this._buildSnapshotSignPayload(stateBytes, incoming.lastChangeNodeCID, incoming.timestamp, incoming.compactedCount, incoming.includes);
          if (await this._verifySnapshotSignature(payload, incoming.signature)) {
            receivedSnapshotHint = await syncSnapshotHint(incoming.signature);
          }
        } catch {}
      }
      const held = await this._snapshotsHeld();
      if (held.includes(incomingId)) {
        this._appliedSnapshotSource = sourceSnapshot;
        return;
      }
      // The latest snapshot may be the only cover of history this replica
      // pruned, so only a snapshot that includes it replaces it. Any other
      // state is applied as well, and a writer then snapshots the merged state.
      const supersedes =
        this._latestSnapshot === undefined ||
        incoming.includes?.includes(held[0]!) === true;
      // Verify the snapshot signature against the deterministic payload
      // by trying all authorized writers.
      // When signing is disabled, skip serialization and signature
      // verification -- accept the snapshot unconditionally.
      // WARNING: This means any peer can inject arbitrary snapshot state when
      // signing is disabled. Only disable signing in trusted or development
      // environments where all peers are known and authenticated by other means.
      let snapshotSignatureValid = !signingEnabled || receivedSnapshotHint !== undefined;
      if (signingEnabled && context !== 'ordinary-sync-v1') {
        try {
          const stateBytes = this._changesSerializer.serializeChanges(incoming.state);
          const signPayload = this._buildSnapshotSignPayload(
            stateBytes, incoming.lastChangeNodeCID, incoming.timestamp, incoming.compactedCount, incoming.includes,
          );
          snapshotSignatureValid = await awaitLoadWork(
            this._verifySnapshotSignature(signPayload, incoming.signature),
            changeFetchOptions.signal,
          );
        } catch {
          console.warn(
            `Rejected snapshot for ${this.documentPath}: malformed snapshot fields`,
          );
        }
      }
      let snapshotActors:
        | Awaited<ReturnType<typeof this._verifySnapshotActors>>
        | undefined;
      if (!snapshotSignatureValid) {
        console.warn(
          `Rejected snapshot for ${this.documentPath}: no authorized writer produced a valid signature`,
        );
      } else if (this._actorBinding() !== undefined) {
        try {
          snapshotActors = await awaitLoadWork(
            this._verifySnapshotActors(incoming.state),
            changeFetchOptions.signal,
          );
        } catch (error) {
          throwIfLoadAborted(changeFetchOptions.signal);
          snapshotSignatureValid = false;
          console.warn(
            `Rejected snapshot for ${this.documentPath}: its actor manifest does not bind its state`,
          );
        }
        assertStillActive();
      }
      const merge =
        snapshotSignatureValid &&
        !supersedes &&
        !this._snapshotUnsupported &&
        this._crdtProvider.getSnapshot !== undefined &&
        (await retryLoadACLConflict(
          () => this._writers.check(this._userPublicKey),
          changeFetchOptions.signal,
        )) === true;
      assertStillActive();
      if (snapshotSignatureValid) {
        // Apply the snapshot state. Use applySnapshot when available (e.g.
        // Automerge save format differs from incremental changes), otherwise
        // fall back to remoteChange (works for Yjs where snapshots are valid updates).
        beginStateApplication();
        const state = snapshotActors?.state ?? incoming.state;
        this._document = this._crdtProvider.applySnapshot
          ? this._crdtProvider.applySnapshot(this._document, state)
          : this._crdtProvider.remoteChange(this._document, state);
        if (snapshotActors !== undefined)
          this._actorBindings.record(
            snapshotActors.bindings,
            await this._currentWriterAuthorities(),
          );
        const replace =
          supersedes || (!merge && this._ordersAfterLatestSnapshot(incoming));
        const included = replace
          ? [...(incoming.includes ?? []), ...held]
          : [incomingId, ...(incoming.includes ?? []), ...held.slice(1)];
        this._includedSnapshots = [...new Set(included)].slice(
          0,
          MAX_SNAPSHOT_INCLUDES,
        );
        if (replace) this._latestSnapshot = incoming;
        if (merge) this._snapshotMergePending = true;
        this._appliedSnapshotSource = sourceSnapshot;
        appliedSnapshot = true;
        // Ensure our local document change count is at least as high as
        // the snapshot's compactedCount. This prevents re-triggering
        // compaction below the threshold after applying a remote snapshot.
        this._documentChangeCount = Math.max(
          this._documentChangeCount,
          incoming.compactedCount,
        );
        this._changesSinceSnapshot = 0;
        // Mark the snapshot boundary CID as seen so _mergeSyncTree skips
        // it and all ancestor nodes. This prevents re-applying pre-snapshot
        // changes (which the snapshot already covers) and avoids inflating
        // _documentChangeCount / _changesSinceSnapshot.
        const previouslyCovered =
          replace && !supersedes ? undefined : this._snapshotCovered;
        this._snapshotCovered = previouslyCovered;
        if (incoming.lastChangeNodeCID) {
          this._hashes.add(incoming.lastChangeNodeCID);
          const boundaryWaiting = this._waiting?.entries.get(
            incoming.lastChangeNodeCID,
          );
          if (
            boundaryWaiting?.kind === crdtDocumentChangeNode &&
            boundaryWaiting.unmerged === undefined &&
            this._refusedChanges?.has(incoming.lastChangeNodeCID) !== true
          )
            this._waiting!.entries.delete(incoming.lastChangeNodeCID);
          const covered = collectCoveredBySnapshot(
            message.changeId,
            changeTreePreflight?.changes,
            incoming.lastChangeNodeCID,
          );
          this._snapshotCovered =
            previouslyCovered === undefined
              ? covered
              : new Set([
                  ...[...previouslyCovered].filter((cid) =>
                    this._hashes.has(cid),
                  ),
                  ...covered,
                ]);
          this._stopWaitingFor(covered);
        }
        console.log(
          `Applied remote snapshot for ${this.documentPath}: ${incoming.compactedCount} nodes compacted`,
        );
      }
    };
    // Apply snapshot if present and more recent than ours.
    // Happens before full change sync so document changes that are already
    // covered by the snapshot don't need to be applied first (CRDTs handle
    // duplicate application correctly, but this avoids unnecessary work).
    // A first load whose ACL arrives only in CID-addressed blocks verifies the
    // snapshot after those blocks establish the writer set.
    const snapshotAfterChanges =
      changeFetchOptions.applySnapshotAfterChanges === true;
    if (message.snapshot && !snapshotAfterChanges) {
      await applyIncomingSnapshot(message.snapshot);
    }
    const hashesBeforeChanges = snapshotAfterChanges
      ? new Set(this._hashes)
      : undefined;
    const documentChangeCountBeforeChanges = this._documentChangeCount;

    // Full change sync: process all nodes (document + ACL) from the DAG.
    // ACL nodes applied in the pre-pass above will be re-merged idempotently.
    if (changeTreePreflight) {
      beginStateApplication();
      // An ordinary sync bounds the block fetches it starts. Loads and
      // invitations need every block and bound them with their own deadlines.
      const remoteFetches =
        context === 'ordinary-sync-v1' &&
        changeFetchOptions.remoteFetches === undefined
          ? this._blockFetches().begin()
          : undefined;
      try {
        await this._syncDocumentChanges(
          message.changeId,
          changeTreePreflight.changes,
          {
            ...changeFetchOptions,
            signer,
            ...(remoteFetches === undefined ? {} : { remoteFetches }),
          },
        );
      } finally {
        remoteFetches?.end();
      }
      assertStillActive();
    }
    this._antiEntropy?.remoteStateApplied();

    if (message.snapshot && snapshotAfterChanges) {
      await applyIncomingSnapshot(message.snapshot);
      assertStillActive();
    }
    // Waiting changes, whichever message delivered them, can depend on the
    // snapshot's history.
    const integratedBySnapshot: string[] = [];
    if (appliedSnapshot) {
      integratedBySnapshot.push(...this._recordIntegratedWaitingChanges());
      if (changeTreePreflight) {
        integratedBySnapshot.push(
          ...this._settleDeliveredTree(
            message.changeId,
            changeTreePreflight.changes,
            new Map(),
          ),
        );
        if (integratedBySnapshot.length > 0) {
          const recorded = new Set(integratedBySnapshot);
          collectReferencedAncestors(
            message.changeId,
            changeTreePreflight.changes,
            this._referencedAncestors,
            (parentId) => parentId !== undefined && recorded.has(parentId),
          );
          this._refreshServedTree(
            message.changeId,
            changeTreePreflight.changes,
          );
        }
      }
    }
    if (message.snapshot && snapshotAfterChanges && appliedSnapshot) {
      // Count only changes the snapshot does not cover, as if it had been
      // applied before the change sync.
      const newerChanges = this._countChangesAppliedAboveSnapshot(
        message,
        hashesBeforeChanges!,
      );
      this._documentChangeCount =
        Math.max(
          documentChangeCountBeforeChanges,
          message.snapshot.compactedCount,
        ) + newerChanges;
      this._changesSinceSnapshot = newerChanges;
    }

    assertStillActive();
    if (appliedSnapshot) {
      await this._fireOrDeferRemoteUpdateHandlers([
        ...integratedBySnapshot,
        ...(message.snapshot!.lastChangeNodeCID
          ? [message.snapshot!.lastChangeNodeCID]
          : []),
      ]);
    }
    if (receivedSnapshotHint) {
      assertStillActive();
      this._knownSyncSnapshots.add(receivedSnapshotHint);
      if (this._knownSyncSnapshots.size > 32) this._knownSyncSnapshots.delete(this._knownSyncSnapshots.values().next().value!);
    }
    if (this._snapshotMergePending) {
      assertStillActive();
      if (this._isStateApplicationBlocked()) {
        this._bootstrapCompactionDeferred = true;
      } else {
        await this._maybeCompact(changeFetchOptions.signal);
      }
    }
    return true;
  }

  /**
   * Subscribes a change handler to the document. Use this method to receive real-time
   * updates to the document.
   *
   * @param id A unique id for this handler. Used to unsubscribe this handler.
   * @param handler A function that is called when a change is received.
   * @param originFilter Determines what kinds of change events trigger the handler.
   *     'remote' indicates that the change was received from a remote peer.
   *     'local' indicates that the change was received from the local document.
   *     'all' indicates that all changes should be handled.
   */
  public subscribe(
    id: string,
    handler: PeerborneDocumentChangeHandler<DocType, PublicKey>,
    originFilter: 'all' | 'remote' | 'local' = 'all',
  ) {
    this._assertNoIncompleteBootstrapLoad(true);
    switch (originFilter) {
      case 'all': {
        this._remoteHandlers[id] = handler;
        this._localHandlers[id] = handler;
        break;
      }
      case 'remote': {
        this._remoteHandlers[id] = handler;
        break;
      }
      case 'local': {
        this._localHandlers[id] = handler;
        break;
      }
    }
  }

  /**
   * Subscribe to local changes that were committed but not delivered, because
   * encrypting or publishing their frame failed, for example when GossipSub
   * has no topic peers and does not allow publishing to none. A frame that is
   * published but reaches no peer known to serve a member, as by default with
   * no topic peers or only a relay, is reported with a `NoDeliveryPeersError`.
   * `change()` and `endChange()` still resolve for such a change: it stays in
   * the document, and it reaches peers with the next change's frame or a sync
   * or load response. Do not repeat the edit. A coordinated document reports a
   * delivery failure by rejecting instead, and does not call these handlers.
   *
   * Until a member receives it, the change exists only on this device.
   * Export a checkpoint after a delivery failure: if the instance is later
   * retired, it is reopened from the last checkpoint, and an undelivered
   * change made after that checkpoint is lost.
   *
   * @param id An id to remove the handler with `unsubscribeDeliveryFailures(id)`.
   * @param handler Called synchronously with each delivery failure. A thrown
   *   error or rejected promise is logged and does not affect the change.
   */
  public subscribeDeliveryFailures(
    id: string,
    handler: PeerborneDocumentDeliveryFailureHandler,
  ) {
    this._assertNoIncompleteBootstrapLoad(true);
    this._deliveryFailureHandlers[id] = handler;
  }

  /**
   * The latest local change that is committed but not known to have reached
   * a member, as reported to `subscribeDeliveryFailures()` handlers. It is
   * cleared on evidence that a member holds the change or was sent it: a
   * later local frame or sync response sent to a peer that recently proved it
   * serves a member, a member's sync request that names the change, or a
   * writer's frame that names it. A peer proves it serves a member only with
   * a sync request signed by a member's key that names that peer as its
   * publisher. This is evidence of delivery, not an acknowledgment that a
   * member stored it. A load served to a member is not evidence until the
   * member's next sync request names the change. A member with automatic
   * catch-up sends that request one to two seconds after a frame adds a
   * change, so a change that reaches members only through a relay clears
   * within a few seconds.
   * Local update handlers see the value after their change. A coordinated
   * document never sets it.
   */
  public get deliveryFailure(): ChangeDeliveryFailure | undefined {
    return this._deliveryFailure;
  }

  /**
   * Call `handler` with `deliveryFailure` each time it is set or cleared.
   *
   * @param id An id to remove the handler with `unsubscribeDeliveryState(id)`.
   * @param handler Called synchronously. A thrown error or rejected promise is
   *   logged and does not affect the document.
   */
  public subscribeDeliveryState(
    id: string,
    handler: PeerborneDocumentDeliveryStateHandler,
  ) {
    this._assertNoIncompleteBootstrapLoad(true);
    this._deliveryStateHandlers[id] = handler;
  }

  /** Remove a handler added with `subscribeDeliveryState()`. */
  public unsubscribeDeliveryState(id: string) {
    delete this._deliveryStateHandlers[id];
  }

  /**
   * Remove a handler added with `subscribeDeliveryFailures()`.
   *
   * @param id The id the handler was subscribed with.
   */
  public unsubscribeDeliveryFailures(id: string) {
    delete this._deliveryFailureHandlers[id];
  }

  /**
   * Unsubscribes a change handler from the document.
   *
   * @param id The id of the handler to unsubscribe.
   */
  public unsubscribe(id: string) {
    if (this._remoteHandlers[id]) {
      delete this._remoteHandlers[id];
    }
    if (this._localHandlers[id]) {
      delete this._localHandlers[id];
    }
  }

  // TODO: Unit tests for PeerborneDocument require mocking libp2p, Helia,
  // and all providers -- deferred to integration testing (see e2e/).

  /**
   * Start a change transaction. Changes made via `addChange()` will be batched
   * and applied atomically when `endChange()` is called.
   */
  public startChange() {
    this._assertNoIncompleteBootstrapLoad();
    if (this._inTransaction) {
      throw new Error('Transaction already in progress');
    }
    this._inTransaction = true;
    this._pendingChangeFns = [];
  }

  /**
   * Queue a change function within an active transaction.
   * Must be called between `startChange()` and `endChange()`.
   */
  public addChange(changeFn: ChangeFnType) {
    this._assertNoIncompleteBootstrapLoad();
    if (!this._inTransaction) {
      throw new Error('No transaction in progress. Call startChange() first.');
    }
    if (this._committing) {
      throw new Error('Cannot add changes while endChange() is committing.');
    }
    this._pendingChangeFns.push(changeFn);
  }

  /**
   * End the transaction and apply all queued changes atomically.
   * This sends a single sync message for all batched changes.
   *
   * A failure is handled as in `change()`: once the batch is stored and in
   * the retained change tree it is kept, and an encryption or publication
   * failure is reported to `subscribeDeliveryFailures()` handlers instead of
   * rejecting. A batch that fails before that point is discarded. Either way
   * the transaction ends, and a new one must be started.
   *
   * A queued change function that throws is handled as in `change()`: a
   * coordinated document stages the batch on a private copy and leaves the
   * document unchanged. Otherwise Automerge discards the batch, and an
   * in-place provider (Yjs, Loro) publishes the edits made before the throw
   * as this transaction's change and then rethrows the original error, so no
   * later change depends on an unpublished edit. If committing that partial
   * edit fails too, the call rejects as `change()` does.
   *
   * @throws {Error} If any step in the commit pipeline fails.
   */
  public async endChange(message?: string) {
    if (this._coordinated) {
      if (!this._inTransaction || this._committing)
        throw new Error('No available document transaction');
      const pending = [...this._pendingChangeFns];
      this._inTransaction = false;
      this._pendingChangeFns = [];
      this._committing = true;
      try {
        if (pending.length)
          await this._changeCoordinated(
            ((doc: unknown) => {
              for (const change of pending)
                (change as (doc: unknown) => void)(doc);
            }) as ChangeFnType,
            message,
          );
      } finally {
        this._committing = false;
      }
      return;
    }
    return this._runStateMutation(() => this._endChangeUnlocked(message));
  }

  private async _endChangeUnlocked(message?: string) {
    if (!this._inTransaction) {
      throw new Error('No transaction in progress. Call startChange() first.');
    }
    if (this._committing) {
      throw new Error('endChange() is already in progress. Await the previous call.');
    }

    // Snapshot pending fns so late addChange() calls during await don't
    // unpredictably modify the batch being committed.
    const pendingFns = [...this._pendingChangeFns];
    if (pendingFns.length === 0) {
      this._inTransaction = false;
      this._pendingChangeFns = [];
      return;
    }

    this._committing = true;
    try {
      await this._ensureCurrentUserCanWrite();

      // Compose all queued change functions into a single localChange call
      // to produce one atomic delta. This ensures providers like Automerge
      // (which return incremental deltas) don't drop earlier changes.
      const composedFn = ((doc: any) => {
        for (const fn of pendingFns) {
          (fn as any)(doc);
        }
      }) as ChangeFnType;
      await this._commitLocalChange(composedFn, message);
    } finally {
      this._inTransaction = false;
      this._pendingChangeFns = [];
      this._committing = false;
    }
  }

  /**
   * Applies a new local change (defined by `changeFn`) to the peerborne document and updates
   * all peers.
   * If `changeFn` throws, the call rejects. A coordinated document
   * (`peerborne.doc(path, { security })`) stages the edit on a private copy,
   * so the document is unchanged and nothing is published. Otherwise
   * Automerge discards the edit, and an in-place provider (Yjs, Loro)
   * publishes the edits made before the throw and then rethrows the original
   * error. If committing that partial edit fails too, an `AggregateError`
   * holds the change function's error and the commit error. The call rejects
   * with it when the partial edit was kept, as described below, and otherwise
   * retires the instance with it as the cause.
   *
   * The change is committed locally once its block is stored and it is in the
   * retained change tree. When encrypting or publishing its frame then fails,
   * for example because GossipSub has no topic peers, or the frame reaches
   * no member's peer, the call still resolves: the change stays in the
   * document, the next change's frame carries it inline, and sync and load
   * responses serve it. The failure is reported to
   * `subscribeDeliveryFailures()` handlers. A failure from a local
   * update handler or compaction rejects the call but also keeps the change.
   *
   * A frame that outgrows GossipSub only because of the retained history is
   * first compacted and published again. A failure before that point (block
   * storage, signing or the frame size check) discards the change, so no
   * later change depends on an edit peers never received. The attempt's
   * history bookkeeping is removed. Automerge outdates the document a change
   * consumes, so the document before the call is restored as a writable copy
   * from `CRDTProvider.cloneDocument()`, which makes later changes under a
   * new actor. An in-place provider (Yjs, Loro) cannot undo its edit,
   * Automerge cannot copy a document that holds remote changes waiting for
   * missing dependencies, and a change that fails after that compaction is
   * already in its snapshot. In those cases the instance is retired: the call
   * rejects with an error whose `cause` is the failure, and the instance
   * refuses further work until it is reopened from accepted state, such as
   * the last checkpoint exported before the failure.
   * A change too large for one frame retires the instance with a
   * `GossipFrameLimitError` instead.
   *
   * @param changeFn A function that makes changes to the current CRDT document.
   * @param message An optional change message/description to include.
   */
  public async change(changeFn: ChangeFnType, message?: string) {
    if (this._coordinated) {
      if (this._inTransaction)
        throw new Error('Cannot change during an active transaction');
      return this._changeCoordinated(changeFn, message);
    }
    return this._runStateMutation(() =>
      this._changeUnlocked(changeFn, message),
    );
  }

  private async _changeUnlocked(changeFn: ChangeFnType, message?: string) {
    if (this._inTransaction) {
      throw new Error('Cannot call change() during an active transaction. Use addChange() instead.');
    }
    await this._ensureCurrentUserCanWrite();
    await this._commitLocalChange(changeFn, message);
  }

  /**
   * Apply and publish a local change, discarding it when it fails before it
   * reaches the retained tree. The state queue keeps remote syncs out of the
   * attempt, and Sets iterate in insertion order, so the CIDs past each Set's
   * earlier size are the attempt's own.
   */
  private async _commitLocalChange(changeFn: ChangeFnType, message?: string) {
    await this._prepareLocalActor();
    const originalDocument = this._document;
    const hashSizeBefore = this._hashes.size;
    const referencedAncestorsSizeBefore = this._referencedAncestors.size;
    const lastSyncSnapshot = this._lastSyncMessage;
    const changeCountSnapshot = this._documentChangeCount;
    const compactionCountSnapshot = this._changesSinceSnapshot;
    const recentTipsSnapshot = [...this._recentTips];

    const { changes, failure } = this._applyLocalChange(changeFn, message);
    try {
      await this._makeChange(await this._authorLocalChange(changes));
    } catch (error) {
      const commitError =
        error instanceof GossipFrameLimitError
          ? this._retireAfterOversizedLocalChange(error)
          : error;
      const thrown = failure
        ? partialChangeCommitFailure(failure.error, commitError)
        : commitError;
      if (this._lastSyncMessage !== lastSyncSnapshot) throw thrown;
      deleteEntriesAfter(this._hashes, hashSizeBefore);
      deleteEntriesAfter(
        this._referencedAncestors,
        referencedAncestorsSizeBefore,
      );
      this._lastSyncMessage = lastSyncSnapshot;
      this._documentChangeCount = changeCountSnapshot;
      this._changesSinceSnapshot = compactionCountSnapshot;
      this._recentTips = recentTipsSnapshot;
      throw this._restoreDocumentBeforeChange(originalDocument, thrown);
    }
    if (failure) throw failure.error;
  }

  /**
   * Return to `original` after a discarded local change, or retire the
   * instance when no faithful copy exists. Returns the error to throw.
   */
  private _restoreDocumentBeforeChange(
    original: DocType,
    thrown: unknown,
  ): unknown {
    // A retired instance is closed and keeps its document.
    if (this._oversizedEditClose) return thrown;
    const copies = this._crdtProvider.cloneDocument !== undefined;
    // A provider that copies returns its input only for an empty change. One
    // that does not copy returned the document it edited in place.
    if (this._document === original)
      return copies ? thrown : this._retireAfterUnrecoverableRollback(thrown);
    const restored = this._crdtProvider.cloneDocument
      ? this._crdtProvider.cloneDocument(original)
      : original;
    if (restored === undefined)
      return this._retireAfterUnrecoverableRollback(thrown);
    this._document = restored;
    return thrown;
  }

  /**
   * A failed local change that the provider cannot roll back, because it
   * edits in place (Yjs, Loro) or a copy would lose Automerge changes waiting
   * for missing dependencies, stays in the document unpublished. A later
   * change would depend on it, so the instance is retired and must be
   * reopened from accepted state.
   */
  private _retireAfterUnrecoverableRollback(cause: unknown): Error {
    this._retirementReason =
      `Document ${this.documentPath} was retired because a failed change ` +
      'could not be rolled back; open a fresh instance from accepted state ' +
      'before continuing';
    this._bootstrapLoadApplicationRevision++;
    this._oversizedEditClose ??= Promise.resolve().then(() =>
      this._closeDocument(),
    );
    void this._oversizedEditClose.catch(() => {});
    return new Error(this._retirementReason, { cause });
  }

  /**
   * A local change that cannot be published is already in the local
   * document: Yjs edits in place, and Automerge marks the previous document
   * outdated. A later change would depend on the unpublished edit, so the
   * instance is retired, as for an oversized block, and must be reopened
   * from accepted state. The DAG was rolled back, so nothing reached history.
   */
  private _retireAfterOversizedLocalChange(
    error: GossipFrameLimitError,
  ): GossipFrameLimitError {
    this._bootstrapLoadApplicationRevision++;
    this._oversizedEditClose ??= Promise.resolve().then(() =>
      this._closeDocument(),
    );
    void this._oversizedEditClose.catch(() => {});
    return new GossipFrameLimitError(error.byteLength, error.limit, true);
  }

  private _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined {
    return this._coordinated ? undefined : this._crdtProvider?.actorBinding;
  }

  private _localSignerAuthority(): Promise<string> {
    return (this._localSigner ??= requireSerializePublicKey(
      this._authProvider,
      'CRDT actor binding',
    )(this._userPublicKey));
  }

  /**
   * Select the derived actor the next local change is made under. A document
   * that no longer writes under this instance's actor, such as a rollback
   * copy or a restored checkpoint, gets a fresh nonce, so an actor whose
   * position may already be published is never reused.
   */
  private async _prepareLocalActor(): Promise<void> {
    const binding = this._actorBinding();
    if (
      binding === undefined ||
      (this._localActor !== undefined &&
        binding.localActor(this._document) === this._localActor.actor)
    )
      return;
    this._localActor = await this._newLocalActor(binding);
  }

  private async _newLocalActor(
    binding: CRDTActorBinding<DocType, ChangesType>,
  ): Promise<{ actor: string; registration: CRDTSignedActorRegistration }> {
    const registration = {
      signer: await this._localSignerAuthority(),
      nonce: createCRDTActorNonce(),
    };
    const registrationSignature = this._isSigningEnabled()
      ? await this._authProvider.sign(
          crdtActorRegistrationPayload(this.documentPath, registration),
          this._userKey,
        )
      : new Uint8Array(0);
    return {
      actor: binding.actorFromDigest(
        await deriveCRDTActorDigest(this.documentPath, registration),
      ),
      registration: { ...registration, registrationSignature },
    };
  }

  /**
   * Register a fresh actor for a separate editing copy of this document, such
   * as an editor mirror whose operations later enter through `change()`.
   * Returns the provider's native actor identifier, or `undefined` when the
   * provider does not bind actors. Release it with `releaseActor()` when the
   * copy is discarded. An instance holds at most 64 reservations and refuses
   * another until one is released.
   */
  public async reserveActor(): Promise<string | undefined> {
    const binding = this._actorBinding();
    if (binding === undefined) return undefined;
    if (this._reservedActors.size >= MAX_RESERVED_CRDT_ACTORS)
      throw new CRDTActorBindingError(
        `Release one of ${MAX_RESERVED_CRDT_ACTORS} reserved actors before reserving another`,
      );
    const { actor, registration } = await this._newLocalActor(binding);
    this._reservedActors.set(actor, registration);
    return actor;
  }

  /** Stop accepting local changes under an actor from `reserveActor()`. */
  public releaseActor(actor: string): void {
    this._reservedActors.delete(actor);
  }

  /** Sign a local change and attach its authorship. */
  private async _authorLocalChange(changes: ChangesType): Promise<ChangesType> {
    const binding = this._actorBinding();
    if (binding === undefined) return changes;
    const local = this._localActor;
    if (local === undefined)
      throw new CRDTActorBindingError('No local actor is prepared');
    const actors = [...binding.changeActors(changes)];
    const registrationOf = (actor: string) =>
      actor === local.actor
        ? local.registration
        : this._reservedActors.get(actor);
    const actor = actors[0] ?? local.actor;
    const registration = registrationOf(actor);
    if (
      registration === undefined ||
      actors.some((other) => registrationOf(other) !== registration)
    )
      throw new CRDTActorBindingError(
        'A local change may only add operations under one of its own actors',
      );
    const signature = this._isSigningEnabled()
      ? await this._authProvider.sign(
          crdtChangeAuthorPayload(
            this.documentPath,
            registration,
            this._changesSerializer.serializeChanges(changes),
          ),
          this._userKey,
        )
      : new Uint8Array(0);
    if (actors.length > 0) await this._recordBindings([[actor, registration]]);
    return binding.attach(
      changes,
      encodeCRDTChangeAuthor({ ...registration, signature }),
    );
  }

  /** The current writers' signer authorities, whose bindings are kept longest. */
  private _currentWriterAuthorities(): Promise<ReadonlySet<string>> {
    const version = this._writerKeysVersion;
    if (
      this._writerAuthorities === undefined ||
      this._writerAuthorities.version !== version
    ) {
      const authorities = Promise.resolve()
        .then(() => this._getWriterKeys())
        .then((keys) =>
          Promise.all(
            keys.map(
              requireSerializePublicKey(
                this._authProvider,
                'CRDT actor binding',
              ),
            ),
          ),
        )
        .then((serialized) => new Set(serialized) as ReadonlySet<string>)
        .catch(() => new Set<string>() as ReadonlySet<string>);
      this._writerAuthorities = { version, authorities };
    }
    return this._writerAuthorities.authorities;
  }

  private async _recordBindings(
    entries: readonly (readonly [string, CRDTSignedActorRegistration])[],
    bindings: CRDTActorBindings = this._actorBindings,
  ): Promise<void> {
    if (entries.length === 0) return;
    bindings.record(entries, await this._currentWriterAuthorities());
  }

  private _changeAuthorKey(signer: string): Promise<PublicKey> {
    let key = this._changeAuthorKeys.get(signer);
    if (key === undefined) {
      key = (async () => {
        let deserialized: PublicKey;
        let canonical: string;
        try {
          deserialized = await requireDeserializePublicKey(
            this._authProvider,
            'CRDT actor binding',
          )(signer);
          canonical = await requireSerializePublicKey(
            this._authProvider,
            'CRDT actor binding',
          )(deserialized);
        } catch {
          throw new CRDTActorBindingError('Invalid change signer');
        }
        if (canonical !== signer)
          throw new CRDTActorBindingError('Noncanonical change signer');
        return deserialized;
      })();
      if (this._changeAuthorKeys.size >= 256)
        this._changeAuthorKeys.delete(this._changeAuthorKeys.keys().next().value!);
      this._changeAuthorKeys.set(signer, key);
      key.catch(() => {
        if (this._changeAuthorKeys.get(signer) === key)
          this._changeAuthorKeys.delete(signer);
      });
    }
    return key;
  }

  /**
   * Check a registration this replica does not remember yet: the signature its
   * signer made over the document path and nonce. A registration that
   * conflicts with a remembered binding is rejected first.
   */
  private async _verifyRegistration(
    actor: string,
    registration: CRDTSignedActorRegistration,
    bindings: CRDTActorBindings = this._actorBindings,
  ): Promise<void> {
    const known = bindings.get(actor);
    if (known !== undefined) {
      if (sameCRDTActorRegistration(known, registration)) return;
      bindings.check([[actor, registration]]);
    }
    if (!this._isSigningEnabled()) return;
    const key = [
      registration.signer,
      bytesToHex(registration.nonce),
      bytesToHex(registration.registrationSignature),
    ].join('\0');
    if (this._verifiedRegistrations.has(key)) {
      this._verifiedRegistrations.delete(key);
      this._verifiedRegistrations.add(key);
      return;
    }
    if (
      (await this._authProvider.verify(
        crdtActorRegistrationPayload(this.documentPath, registration),
        await this._changeAuthorKey(registration.signer),
        registration.registrationSignature,
      )) !== true
    )
      throw new CRDTActorBindingError('Invalid actor registration signature');
    this._verifiedRegistrations.add(key);
    if (this._verifiedRegistrations.size > MAX_CRDT_ACTOR_BINDINGS)
      this._verifiedRegistrations.delete(
        this._verifiedRegistrations.values().next().value!,
      );
  }

  /**
   * Verify a remote document change before it is applied: its author's
   * signatures, and that every actor it adds operations for is the actor its
   * author's registration derives and is not bound to another registration.
   * Nothing is recorded; the returned binding is recorded by the caller.
   */
  private async _verifyAuthoredChange(changes: ChangesType): Promise<{
    readonly changes: ChangesType;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }> {
    const binding = this._actorBinding()!;
    const [prefix, bare] = binding.detach(changes);
    const author = decodeCRDTChangeAuthor(prefix);
    const actors = binding.changeActors(bare);
    const actor = binding.actorFromDigest(
      await deriveCRDTActorDigest(this.documentPath, author),
    );
    if ([...actors].some((changed) => changed !== actor))
      throw new CRDTActorBindingError(
        'A change adds operations under an actor its signer does not own',
      );
    if (
      this._isSigningEnabled() &&
      (await this._authProvider.verify(
        crdtChangeAuthorPayload(
          this.documentPath,
          author,
          this._changesSerializer.serializeChanges(bare),
        ),
        await this._changeAuthorKey(author.signer),
        author.signature,
      )) !== true
    )
      throw new CRDTActorBindingError('Invalid change author signature');
    if (actors.size === 0) return { changes: bare };
    const registration = {
      signer: author.signer,
      nonce: author.nonce,
      registrationSignature: author.registrationSignature,
    };
    await this._verifyRegistration(actor, registration);
    return { changes: bare, binding: [actor, registration] };
  }

  /** Verify and record one remote document change, returning its bare change. */
  private async _admitAuthoredChange(changes: ChangesType): Promise<ChangesType> {
    if (this._actorBinding() === undefined) return changes;
    const verified = await this._verifyAuthoredChange(changes);
    if (verified.binding) await this._recordBindings([verified.binding]);
    return verified.changes;
  }

  /**
   * Verify every inline document change of a sync tree before any is applied
   * and record the bindings of those that pass. A relayed change that fails
   * actor binding is left out, so a forgery inside an honest writer's tree
   * cannot block that writer's own changes; the caller holds it as waiting so
   * its descendants are walked again later. Any other failure, or a failing
   * root, rejects the message.
   */
  private async _admitAuthoredChanges(
    rootId: string | undefined,
    entries: readonly [string, CRDTChangeNodeKind, ChangesType | undefined][],
    signal?: AbortSignal,
  ): Promise<
    | {
        readonly admitted: ReadonlyMap<string, ChangesType>;
        readonly rejected: ReadonlySet<string>;
      }
    | undefined
  > {
    if (this._actorBinding() === undefined) return undefined;
    const documentEntries = entries.filter(
      (entry): entry is [string, CRDTChangeNodeKind, ChangesType] =>
        entry[1] === crdtDocumentChangeNode && entry[2] !== undefined,
    );
    const outcomes = await awaitLoadWork(
      mapWithConcurrency(
        documentEntries,
        CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
        async ([, , changes]) => {
          try {
            return {
              ok: true as const,
              verified: await this._verifyAuthoredChange(changes),
            };
          } catch (error) {
            return { ok: false as const, error };
          }
        },
      ),
      signal,
    );
    const admitted = new Map<string, ChangesType>();
    const rejected = new Set<string>();
    const preferred = await awaitLoadWork(
      this._currentWriterAuthorities(),
      signal,
    );
    documentEntries.forEach(([hash], index) => {
      const outcome = outcomes[index]!;
      try {
        if (!outcome.ok) throw outcome.error;
        if (outcome.verified.binding)
          this._actorBindings.record([outcome.verified.binding], preferred);
        admitted.set(hash, outcome.verified.changes);
      } catch (error) {
        if (hash === rootId || !(error instanceof CRDTActorBindingError))
          throw error;
        rejected.add(hash);
      }
    });
    if (rejected.size > 0)
      console.warn(
        `Skipped ${rejected.size} relayed change(s) in ${this.documentPath} that failed actor binding`,
      );
    return { admitted, rejected };
  }

  private _aclOf(kind: HeldACLKind): ACL<ChangesType, PublicKey> {
    return kind === crdtWriterChangeNode ? this._writers : this._readers;
  }

  /** The binding hooks of an ACL whose changes this document binds to signers. */
  private _aclActorBinding(
    acl: ACL<ChangesType, PublicKey> | undefined,
  ): ACLActorBinding<ChangesType> | undefined {
    return this._coordinated ? undefined : acl?.actorBinding;
  }

  private _aclBindings(kind: HeldACLKind): CRDTActorBindings {
    this._aclActorBindings ??= {
      [crdtWriterChangeNode]: new CRDTActorBindings(),
      [crdtReaderChangeNode]: new CRDTActorBindings(),
    };
    return this._aclActorBindings[kind];
  }

  /**
   * Make the ACL of `kind` write under an actor derived from the local
   * signer. A replaced ACL instance, such as one a checkpoint restored, or a
   * `fresh` request gets a new nonce, so a position that may already be
   * published is never reused.
   */
  private async _bindACLActor(kind: HeldACLKind, fresh = false): Promise<void> {
    const acl = this._aclOf(kind);
    const binding = this._aclActorBinding(acl);
    if (binding === undefined) return;
    this._aclActors ??= new Map();
    const current = this._aclActors.get(kind);
    if (!fresh && current?.acl === acl) return;
    const registration = {
      signer: await this._localSignerAuthority(),
      nonce: createCRDTActorNonce(),
    };
    const registrationSignature = this._isSigningEnabled()
      ? await this._authProvider.sign(
          crdtActorRegistrationPayload(this.documentPath, registration),
          this._userKey,
        )
      : new Uint8Array(0);
    const actor = binding.actorFromDigest(
      await deriveACLActorDigest(this.documentPath, kind, registration),
    );
    binding.setLocalActor(actor);
    this._aclActors.set(kind, {
      acl,
      actor,
      registration: { ...registration, registrationSignature },
    });
  }

  /** Stage an ACL change under this instance's bound actor for that ACL. */
  private async _stageACLChange<T>(
    kind: HeldACLKind,
    stage: () => Promise<T>,
  ): Promise<T> {
    await this._bindACLActor(kind);
    try {
      return await stage();
    } catch (error) {
      if (!(error instanceof ACLActorUnavailableError)) throw error;
      await this._bindACLActor(kind, true);
      return stage();
    }
  }

  /** Sign a staged local ACL change and attach its authorship. */
  private async _authorACLChange(
    kind: HeldACLKind,
    changes: ChangesType,
  ): Promise<ChangesType> {
    const acl = this._aclOf(kind);
    const binding = this._aclActorBinding(acl);
    if (binding === undefined) return changes;
    const local = this._aclActors?.get(kind);
    if (local === undefined || local.acl !== acl)
      throw new CRDTActorBindingError('No local ACL actor is bound');
    const actors = binding.changeActors(changes);
    if ([...actors].some((actor) => actor !== local.actor))
      throw new CRDTActorBindingError(
        'A local ACL change may only add operations under its own actor',
      );
    const signature = this._isSigningEnabled()
      ? await this._authProvider.sign(
          aclChangeAuthorPayload(
            this.documentPath,
            kind,
            local.registration,
            this._changesSerializer.serializeChanges(changes),
          ),
          this._userKey,
        )
      : new Uint8Array(0);
    if (actors.size > 0)
      await this._recordBindings(
        [[local.actor, local.registration]],
        this._aclBindings(kind),
      );
    return binding.attach(
      changes,
      encodeCRDTChangeAuthor({ ...local.registration, signature }),
    );
  }

  /**
   * Verify a delivered ACL change before it is merged: its author's
   * signatures over the change and this ACL, and that every actor it adds
   * operations for is the actor its registration derives for this ACL and is
   * not bound to another registration. Nothing is recorded; the returned
   * binding is recorded by the caller.
   */
  private async _verifyACLChange(
    kind: HeldACLKind,
    acl: ACL<ChangesType, PublicKey>,
    changes: ChangesType,
  ): Promise<{
    readonly changes: ChangesType;
    readonly signer: string;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }> {
    const binding = this._aclActorBinding(acl)!;
    const [prefix, bare] = binding.detach(changes);
    const author = decodeCRDTChangeAuthor(prefix);
    const actors = binding.changeActors(bare);
    const actor = binding.actorFromDigest(
      await deriveACLActorDigest(this.documentPath, kind, author),
    );
    if ([...actors].some((changed) => changed !== actor))
      throw new CRDTActorBindingError(
        'An ACL change adds operations under an actor its signer does not own',
      );
    if (
      this._isSigningEnabled() &&
      (await this._authProvider.verify(
        aclChangeAuthorPayload(
          this.documentPath,
          kind,
          author,
          this._changesSerializer.serializeChanges(bare),
        ),
        await this._changeAuthorKey(author.signer),
        author.signature,
      )) !== true
    )
      throw new CRDTActorBindingError('Invalid ACL change author signature');
    if (actors.size === 0) return { changes: bare, signer: author.signer };
    const registration = {
      signer: author.signer,
      nonce: author.nonce,
      registrationSignature: author.registrationSignature,
    };
    await this._verifyRegistration(
      actor,
      registration,
      this._aclBindings(kind),
    );
    return {
      changes: bare,
      signer: author.signer,
      binding: [actor, registration],
    };
  }

  /**
   * Verify and record one delivered ACL change, returning it bare. The
   * outcome is remembered for the delivered change object, so the passes of
   * one sync verify it once.
   */
  private async _admitACLChange(
    kind: HeldACLKind,
    changes: ChangesType,
  ): Promise<{ readonly changes: ChangesType; readonly signer: string }> {
    const cached = this._admittedACLOutcome(changes);
    if (cached !== undefined) {
      if ('refusal' in cached) throw cached.refusal;
      return cached;
    }
    let verified: Awaited<ReturnType<typeof this._verifyACLChange>>;
    try {
      verified = await this._verifyACLChange(kind, this._aclOf(kind), changes);
    } catch (error) {
      if (error instanceof CRDTActorBindingError)
        this._rememberACLAdmission(changes, { refusal: error });
      throw error;
    }
    if (verified.binding)
      await this._recordBindings([verified.binding], this._aclBindings(kind));
    const admitted = { changes: verified.changes, signer: verified.signer };
    this._rememberACLAdmission(changes, admitted);
    return admitted;
  }

  private _admittedACLOutcome(changes: ChangesType) {
    return (typeof changes === 'object' && changes !== null) ||
      typeof changes === 'function'
      ? this._admittedACL?.get(changes as object)
      : undefined;
  }

  private _rememberACLAdmission(
    changes: ChangesType,
    outcome:
      | { readonly changes: ChangesType; readonly signer: string }
      | { readonly refusal: unknown },
  ): void {
    if (
      (typeof changes === 'object' && changes !== null) ||
      typeof changes === 'function'
    )
      (this._admittedACL ??= new WeakMap()).set(changes as object, outcome);
  }

  /**
   * Verify the inline ACL changes of a sync tree before any is merged. A
   * relayed change that fails actor binding is merged nowhere and waits, so
   * a forgery inside an honest writer's tree cannot block that tree. A failing
   * root rejects the message.
   */
  private async _admitACLEntries(
    rootId: string | undefined,
    entries: readonly BoundedChangeTreeEntry<ChangesType>[],
    signal?: AbortSignal,
  ): Promise<void> {
    if (
      this._aclActorBinding(this._writers) === undefined &&
      this._aclActorBinding(this._readers) === undefined
    )
      return;
    const pending = entries.filter(
      (
        entry,
      ): entry is BoundedChangeTreeEntry<ChangesType> & {
        readonly nodeId: string;
        readonly kind: HeldACLKind;
        readonly change: ChangesType;
      } =>
        entry.nodeId !== undefined &&
        entry.change !== undefined &&
        (entry.kind === crdtWriterChangeNode ||
          entry.kind === crdtReaderChangeNode) &&
        this._aclActorBinding(this._aclOf(entry.kind)) !== undefined &&
        !this._hashes.has(entry.nodeId),
    );
    const outcomes = await awaitLoadWork(
      mapWithConcurrency(
        pending,
        CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
        async ({ kind, change }) => {
          try {
            return {
              ok: true as const,
              verified: await this._verifyACLChange(
                kind,
                this._aclOf(kind),
                change,
              ),
            };
          } catch (error) {
            return { ok: false as const, error };
          }
        },
      ),
      signal,
    );
    let refused = 0;
    const preferred = await awaitLoadWork(
      this._currentWriterAuthorities(),
      signal,
    );
    pending.forEach(({ nodeId, kind, change }, index) => {
      const outcome = outcomes[index]!;
      try {
        if (!outcome.ok) throw outcome.error;
        if (outcome.verified.binding)
          this._aclBindings(kind).record([outcome.verified.binding], preferred);
        this._rememberACLAdmission(change, {
          changes: outcome.verified.changes,
          signer: outcome.verified.signer,
        });
      } catch (error) {
        if (nodeId === rootId || !(error instanceof CRDTActorBindingError))
          throw error;
        this._rememberACLAdmission(change, { refusal: error });
        refused++;
      }
    });
    if (refused > 0)
      console.warn(
        `Skipped ${refused} relayed ACL change(s) in ${this.documentPath} that failed actor binding`,
      );
  }

  /**
   * Validate a snapshot state's actor manifest: each signed registration
   * derives a distinct actor present in the state and does not conflict with
   * a binding this replica remembers. The manifest may omit actors whose
   * bindings its signer forgot. Returns the bare state; nothing is recorded.
   */
  private async _verifySnapshotActors(state: ChangesType): Promise<{
    readonly state: ChangesType;
    readonly bindings: readonly (readonly [string, CRDTSignedActorRegistration])[];
  }> {
    const binding = this._actorBinding()!;
    const [prefix, bare] = binding.detach(state);
    const bindings = await this._deriveActorBindings(
      binding,
      decodeCRDTActorManifest(prefix),
    );
    const actors = binding.stateActors(bare);
    if (bindings.some(([actor]) => !actors.has(actor)))
      throw new CRDTActorBindingError(
        'Snapshot actor manifest names an actor outside its state',
      );
    await mapWithConcurrency(
      bindings,
      CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
      ([actor, registration]) => this._verifyRegistration(actor, registration),
    );
    this._actorBindings.check(bindings);
    return { state: bare, bindings };
  }

  private async _deriveActorBindings(
    binding: CRDTActorBinding<DocType, ChangesType>,
    registrations: readonly CRDTSignedActorRegistration[],
  ): Promise<(readonly [string, CRDTSignedActorRegistration])[]> {
    const actors = await mapWithConcurrency(
      registrations,
      CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
      async (registration) =>
        binding.actorFromDigest(
          await deriveCRDTActorDigest(this.documentPath, registration),
        ),
    );
    if (new Set(actors).size !== actors.length)
      throw new CRDTActorBindingError('Actor manifest repeats an actor');
    return registrations.map((registration, index) => [
      actors[index]!,
      registration,
    ]);
  }

  /** Remembered ACL actor bindings a checkpoint carries, derived again. */
  private async _restoreACLActorBindings(
    kind: HeldACLKind,
    acl: ACL<ChangesType, PublicKey>,
    encoded: Uint8Array,
  ): Promise<CRDTActorBindings> {
    const registrations = decodeCRDTActorManifest(new Uint8Array(encoded));
    const bindings = new CRDTActorBindings();
    if (registrations.length === 0) return bindings;
    const binding = this._aclActorBinding(acl);
    if (binding === undefined)
      throw new CRDTActorBindingError(
        'Checkpoint carries ACL actor bindings this ACL cannot check',
      );
    const actors = await mapWithConcurrency(
      registrations,
      CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
      async (registration) =>
        binding.actorFromDigest(
          await deriveACLActorDigest(this.documentPath, kind, registration),
        ),
    );
    if (new Set(actors).size !== actors.length)
      throw new CRDTActorBindingError('ACL actor manifest repeats an actor');
    bindings.record(
      registrations.map((registration, index) => [
        actors[index]!,
        registration,
      ]),
    );
    return bindings;
  }

  /** Attach the remembered registrations of the actors in a snapshot state. */
  private _attachSnapshotActors(state: ChangesType): ChangesType {
    const binding = this._actorBinding();
    if (binding === undefined) return state;
    return binding.attach(
      state,
      encodeCRDTActorManifest(
        this._actorBindings.registrations(binding.stateActors(state)),
      ),
    );
  }

  /** The snapshot state without its actor manifest, for state digests. */
  private _bareSnapshotState(state: ChangesType): ChangesType {
    const binding = this._actorBinding();
    if (binding === undefined) return state;
    try {
      return binding.detach(state)[1];
    } catch {
      return state;
    }
  }

  /** Publish a partial in-place edit before its change function's error is rethrown. */
  private _applyLocalChange(
    changeFn: ChangeFnType,
    message?: string,
  ): { changes: ChangesType; failure?: { error: unknown } } {
    const binding = this._actorBinding();
    if (
      binding !== undefined &&
      this._localActor !== undefined &&
      binding.localActor(this._document) !== this._localActor.actor
    )
      this._document = binding.setLocalActor(
        this._document,
        this._localActor.actor,
      );
    try {
      const [document, changes] = this._crdtProvider.localChange(
        this._document,
        message || '',
        changeFn,
      );
      this._document = document;
      return { changes };
    } catch (error) {
      if (!(error instanceof PartialLocalChangeError)) throw error;
      const partial = error as PartialLocalChangeError<DocType, ChangesType>;
      this._document = partial.document;
      return { changes: partial.changes, failure: { error: partial.cause } };
    }
  }

  /**
   * Returns the total number of change nodes (including ACL nodes) tracked
   * in the current document history. This is a count of all known CIDs,
   * not the depth of the longest path in the DAG.
   */
  public historySize(): number {
    this._assertNoIncompleteBootstrapLoad();
    return this._hashes.size;
  }

  /**
   * Returns the current snapshot, if one exists.
   */
  public get latestSnapshot(): CRDTSnapshotNode<ChangesType> | undefined {
    this._assertNoIncompleteBootstrapLoad();
    return this._latestSnapshot;
  }

  /**
   * Lazy-load a historical change block by CID.
   *
   * Used to fetch change data on demand for history-visibility consumers (e.g.
   * audit UI, diff viewers) when the change has been pruned from the in-memory
   * sync tree but the block is still present in the Helia blockstore. The
   * returned `ChangesType` is the deserialized, decrypted payload. With a
   * provider that has an `actorBinding`, a document change carries its
   * authored-change envelope, which `actorBinding.detach()` separates.
   *
   * Returns `undefined` when:
   * - The CID is not in `_hashes`: this document never saw the change, or
   *   forgot it after it left the retained tree (see `hasChange`).
   * - The block is missing from the blockstore (e.g. it was GC'd locally and
   *   no peer has re-served it yet). Callers that need stronger guarantees can
   *   fall back to dialing peers via the existing sync protocols.
   *
   * Throws when:
   * - The CID is malformed.
   * - The block is present locally but decryption fails (wrong/missing
   *   keychain entry) or the payload fails to deserialize (corrupted data).
   *   These are treated as hard errors so callers can distinguish a recoverable
   *   "missing block" condition from a stronger data-integrity issue.
   *
   * @param cid CID string of the change block to load.
   * @returns The deserialized change payload, or `undefined` if unavailable.
   */
  public async loadChangeBlock(cid: string): Promise<ChangesType | undefined> {
    this._assertNoIncompleteBootstrapLoad();
    const changes = await lazyLoadChangeBlock<CID, ChangesType>(
      cid,
      this._hashes,
      (c) => CID.parse(c),
      (parsedCID) => this._getBlock(parsedCID),
      // Intentionally no-op onMissing: missing-after-GC is an expected outcome
      // for the lazy-load path (audit UIs, diff viewers) and should not spam
      // logs. Callers that want visibility can detect `undefined` themselves.
    );
    this._assertNoIncompleteBootstrapLoad();
    return changes;
  }

  /**
   * Check whether a CID is known to this document (i.e. present in the
   * in-memory `_hashes` set). Useful for callers that want to confirm a
   * change exists before attempting a lazy load.
   *
   * Note: returning `true` only proves the CID has been observed (it is
   * tracked in `_hashes` for sync-message dedup). It does NOT guarantee the
   * underlying block is locally available -- after `gcAfterPrune` runs, the
   * CID can remain in `_hashes` even though the block has been removed from
   * the blockstore. Callers should therefore still handle
   * `loadChangeBlock(cid)` resolving to `undefined` (and may need to fall
   * back to dialing peers). `_hashes` is bounded: a CID outside the retained
   * tree, the snapshot boundary, the recent tips and the newest frontier
   * heads is forgotten once roughly 1,024 to 2,048 newer CIDs are known,
   * after which this returns `false`.
   */
  public hasChange(cid: string): boolean {
    this._assertNoIncompleteBootstrapLoad();
    return this._hashes.has(cid);
  }

  /**
   * Creates a snapshot of the current document state.
   *
   * The snapshot compacts all current change nodes into a single state representation.
   * Requires `CRDTProvider.getSnapshot()` to be implemented.
   *
   * @returns The created snapshot node, or undefined if the provider does not support snapshots.
   * @throws {Error} If the current user does not have write access to this document.
   *   Only writers are authorized to create snapshots.
   */
  public async snapshot(): Promise<CRDTSnapshotNode<ChangesType> | undefined> {
    return this._runStateMutation(() => this._snapshotUnlocked());
  }

  /** Retry bounded local GC work without creating a new snapshot. */
  public async collectGarbage(): Promise<Readonly<{ pending: number }>> {
    if (this._gcClosed)
      throw new Error('Document garbage collection is closed');
    if (this._coordinated || !this._compactionConfig.gcAfterPrune)
      throw new Error('Document block garbage collection is not enabled');
    this._assertNoIncompleteBootstrapLoad();
    await this._gcPrunedBlocks(new Set());
    return Object.freeze({ pending: this._gcCandidates.size });
  }

  private async _snapshotUnlocked(
    signal?: AbortSignal,
    depthBound = false,
    boundedKeepCount = CHANGE_TREE_COMPACTION_KEEP,
  ): Promise<CRDTSnapshotNode<ChangesType> | undefined> {
    const started = Date.now();
    const gcLifecycle = this._gcLifecycle;
    await this._ensureCurrentUserCanWrite();
    throwIfLoadAborted(signal);

    if (!this._crdtProvider.getSnapshot) {
      console.warn('CRDTProvider does not implement getSnapshot(); compaction disabled.');
      this._snapshotUnsupported = true;
      return undefined;
    }

    const state = this._attachSnapshotActors(
      this._crdtProvider.getSnapshot(this._document),
    );
    const lastChangeNodeCID = this._lastSyncMessage?.changeId ?? '';
    const timestamp = Date.now();

    // Create a deterministic, unambiguous binary payload to sign.
    // Use _documentChangeCount (document-kind changes only) rather than
    // _hashes.size (which includes ACL nodes) to keep the semantic consistent.
    // Binary layout with length prefixes avoids ambiguity and is efficient
    // for large state blobs (no JSON/Array.from overhead). The count is
    // advisory metadata, and an adopted remote snapshot can raise it to the
    // uint32 limit, so clamp it rather than let a later snapshot fail.
    const compactedCount = Math.min(
      this._documentChangeCount,
      MAX_SNAPSHOT_COMPACTED_COUNT,
    );
    const stateBytes = this._changesSerializer.serializeChanges(state);
    const includes = await this._snapshotsHeld();
    const signPayload = this._buildSnapshotSignPayload(
      stateBytes, lastChangeNodeCID, timestamp, compactedCount, includes,
    );
    const id = snapshotIdentity(signPayload);
    let signature: Uint8Array;
    if (this._isSigningEnabled()) {
      signature = await this._authProvider.sign(signPayload, this._userKey);
      throwIfLoadAborted(signal);
    } else {
      signature = new Uint8Array(0);
    }

    const snapshotNode: CRDTSnapshotNode<ChangesType> = {
      state,
      lastChangeNodeCID,
      compactedCount,
      ...(includes.length > 0 ? { includes } : {}),
      signature,
      timestamp,
    };
    snapshotIds.set(snapshotNode, id);
    await id;

    this._latestSnapshot = snapshotNode;
    this._includedSnapshots = includes;
    this._snapshotMergePending = false;
    this._snapshotCovered = new Set(this._hashes);
    this._changesSinceSnapshot = 0;

    // Prune old change nodes from the in-memory sync tree if configured.
    // The snapshot is NOT stored on _lastSyncMessage -- it is only included
    // in load/snapshot-load responses via _latestSnapshot, to avoid bloating
    // every incremental pubsub sync message with the full snapshot state.
    if (
      this._lastSyncMessage &&
      (this._compactionConfig.pruneAfterSnapshot || depthBound)
    ) {
      // A depth-bound prune keeps a fixed window of inline changes: enough
      // for lagging peers to heal from live traffic, and room to grow again.
      const prunedCIDs = this._pruneChanges(
        depthBound ? boundedKeepCount : this._compactionConfig.keepRecentNodes,
        depthBound,
      );
      // Every later frame carries the retained tree beside a change that may
      // use half a frame, so a tree still larger than that keeps only the
      // newest change.
      if (
        depthBound &&
        this._lastSyncMessage.changes !== undefined &&
        this._nodeFrameBytes(this._lastSyncMessage.changes) >
          RETAINED_TREE_HIGH_BYTES
      )
        for (const cid of this._pruneChanges(1, true)) prunedCIDs.add(cid);
      // The snapshot covers a pruned remote tip, so no later change carries
      // its history back into the tree.
      for (const cid of prunedCIDs) this._tipNodes?.delete(cid);

      // Delete pruned blocks from the Helia blockstore asynchronously, but only
      // when explicitly opted-in via `gcAfterPrune`. Filter out any CIDs that
      // remain reachable from the post-prune sync tree (e.g. ACL nodes that
      // were re-attached as leaves) and the snapshot boundary CID itself.
      // Fire-and-forget: GC errors are logged but don't block snapshot creation.
      if (
        this._compactionConfig.gcAfterPrune &&
        this._compactionConfig.pruneAfterSnapshot &&
        this._lastSyncMessage?.changes &&
        this._lastSyncMessage.changeId
      ) {
        this._gcPrunedBlocks(prunedCIDs, gcLifecycle).catch((error) => {
          console.error(
            `Document block garbage collection failed: ${describeGcFailure(error)}`,
          );
        });
      }
    }

    console.log(
      `Created snapshot for ${this.documentPath}: ${snapshotNode.compactedCount} nodes compacted`,
    );
    this._lastSnapshotMs = Date.now() - started;

    this._trimKnownChanges();
    return snapshotNode;
  }

  /**
   * Get list of writers.
   *
   * @return List of public keys with write access.
   */
  public async getWriters(): Promise<PublicKey[]> {
    if (this._coordinated) return this._coordinated.publicKeys(true);
    this._assertNoIncompleteBootstrapLoad();
    const writers = await retryACLConflict(() => this._writers.users());
    this._assertNoIncompleteBootstrapLoad();
    return writers;
  }

  /**
   * Grant write authorization to an existing explicit reader. Users are
   * identified by their public keys. The target must already be a reader,
   * normally through a `reader` invitation, so a later `removeWriter()` can
   * safely return them to read-only access without misrepresenting retained
   * document-key access as revocation.
   *
   * Promotion also requires the target's identity-bound reader KEM public key
   * and a matching live BeeKEM leaf. The founder document records that binding
   * when the invitation onboards the reader, and its checkpoints carry it
   * across restarts. Requires `AuthProvider.serializePublicKey`.
   *
   * The local ACL commits only after GossipSub publication resolves. A rejected
   * publish rolls back local DAG bookkeeping, but transport rejection is
   * delivery-ambiguous: a remote peer may already have received the delta.
   * This is a local publication boundary, not a distributed transaction.
   *
   * @param writer User's public key
   */
  public async addWriter(writer: PublicKey) {
    this._assertNoIncompleteBootstrapLoad();
    const snapshot = this._startMembershipPublicKeySnapshot(
      writer,
      'Writer addition',
    );
    return this._runStateMutation(async () => {
      const {
        publicKey: stableWriter,
        serialized: serializedWriter,
      } = await snapshot;
      return this._addWriterUnlocked(stableWriter, serializedWriter);
    });
  }

  private async _addWriterUnlocked(
    stableWriter: PublicKey,
    serializedWriter: string,
    beginMutation?: () => void,
  ): Promise<void> {
    await this._ensureCurrentUserCanWrite();

    if (
      typeof serializedWriter !== 'string' ||
      serializedWriter.length === 0
    ) {
      throw new TypeError(
        'Writer promotion requires a non-empty canonical public-key encoding',
      );
    }
    if (
      (await retryACLConflict(() =>
        this._readers.check(stableWriter),
      )) !== true
    ) {
      throw new Error(
        `Cannot add writer to "${this.documentPath}": the target must first ` +
          'be added to the explicit readers ACL and have a locally registered ' +
          'BeeKEM leaf.',
      );
    }

    if (!this._beekemInitialized || !this._beekem) {
      throw new Error(
        `Cannot add writer to "${this.documentPath}": the local BeeKEM tree ` +
          'has not been initialized, so the target\'s live reader membership ' +
          'cannot be verified.',
      );
    }

    const recordedKemPublicKey =
      this._readerKemPublicKeys.get(serializedWriter);
    if (
      !recordedKemPublicKey ||
      recordedKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH
    ) {
      throw new Error(
        `Cannot add writer to "${this.documentPath}": the target has no valid ` +
          'identity-bound reader KEM public key recorded locally. Register ' +
          'the reader\'s BeeKEM leaf before promotion.',
      );
    }

    const liveLeafIndex = await this._beekem.findLeafByPublicKey(
      new Uint8Array(recordedKemPublicKey),
    );
    if (liveLeafIndex === undefined) {
      throw new Error(
        `Cannot add writer to "${this.documentPath}": the target\'s recorded ` +
          'KEM public key does not resolve to exactly one live, non-blanked ' +
          'BeeKEM leaf.',
      );
    }

    if (liveLeafIndex === this._beekem.myLeafIndex) {
      throw new Error(
        `Cannot add writer to "${this.documentPath}": the identity-bound ` +
          'KEM key resolves to the local BeeKEM leaf, not a remote member.',
      );
    }

    const cachedLeafIndex = this._readerLeafIndices.get(serializedWriter);
    if (
      cachedLeafIndex !== undefined &&
      cachedLeafIndex !== liveLeafIndex
    ) {
      throw new Error(
        `Cannot add writer to "${this.documentPath}": the target\'s cached ` +
          'BeeKEM leaf does not match the live tree. Refusing promotion from ' +
          'divergent membership state.',
      );
    }
    // Run every onboarding check above even when the ACL already lists the
    // target as a writer. A no-op must not bless malformed state.
    if (
      (await retryACLConflict(() =>
        this._writers.check(stableWriter),
      )) === true
    ) {
      return;
    }

    // Construct a detached writer ACL change. The invitation admission guard
    // runs immediately before the first live/DAG mutation, not during staging.
    const prepared = await this._prepareWriterAdd(stableWriter);
    beginMutation?.();
    await this._publishPreparedWriterChange(prepared, 'addWriter');
    if (cachedLeafIndex === undefined) {
      this._readerLeafIndices.set(serializedWriter, liveLeafIndex);
    }
  }

  /**
   * Remove a user's explicit write authorization while preserving their
   * explicit reader authorization. A writer without explicit reader
   * membership is rejected: this operation does not rotate document keys, so
   * silently removing its only ACL row would misrepresent retained read access
   * as full revocation.
   * To fully revoke an editor, first downgrade it here, then call
   * `removeReader` so the reader-removal flow rotates the BeeKEM epoch.
   *
   * The local ACL commits only after GossipSub publication resolves. A rejected
   * publish rolls back local DAG bookkeeping, but transport rejection is
   * delivery-ambiguous: a remote peer may already have received the delta.
   * This is a local publication boundary, not a distributed transaction.
   *
   * @param writer User's public key
   * @param options Set `requireRemainingWriter` to reject removal of the last
   * writer with {@link LastWriterRemovalError}.
   */
  public async removeWriter(writer: PublicKey, options?: RemoveWriterOptions) {
    this._assertNoIncompleteBootstrapLoad();
    const requireRemainingWriter = options?.requireRemainingWriter;
    if (
      requireRemainingWriter !== undefined &&
      typeof requireRemainingWriter !== 'boolean'
    ) {
      throw new TypeError(
        'removeWriter option requireRemainingWriter must be a boolean',
      );
    }
    const writerSnapshot = this._startMembershipPublicKeySnapshot(
      writer,
      'Writer removal',
    );
    const localWriterSnapshot = this._startMembershipPublicKeySnapshot(
      this._userPublicKey,
      'Writer removal local identity',
    );
    return this._runStateMutation(async () => {
      const {
        publicKey: stableWriter,
        serialized: serializedWriter,
      } = await writerSnapshot;
      return this._removeWriterUnlocked(
        stableWriter,
        serializedWriter,
        requireRemainingWriter === true,
        localWriterSnapshot,
      );
    });
  }

  private async _removeWriterUnlocked(
    stableWriter: PublicKey,
    serializedWriter: string,
    requireRemainingWriter: boolean,
    localWriterSnapshot: Promise<{
      publicKey: PublicKey;
      serialized: string;
    }>,
  ): Promise<void> {
    await this._ensureCurrentUserCanWrite();

    if (
      (await retryACLConflict(() =>
        this._writers.check(stableWriter),
      )) !== true
    ) {
      return;
    }

    if (
      requireRemainingWriter &&
      !(await this._hasOtherWriter(serializedWriter))
    ) {
      throw new LastWriterRemovalError(this.documentPath);
    }
    if (serializedWriter === (await localWriterSnapshot).serialized) {
      throw new Error(
        `Cannot remove the local writer from "${this.documentPath}". ` +
          'Another authorized writer must perform that role transition.',
      );
    }
    if (
      (await retryACLConflict(() =>
        this._readers.check(stableWriter),
      )) !== true
    ) {
      throw new Error(
        `Cannot remove writer from "${this.documentPath}": the target must ` +
          'remain explicitly authorized as a reader. Add or repair its ' +
          'reader membership before downgrading it.',
      );
    }

    // Keep live authorization unchanged until the ACL delta is published.
    const prepared = await this._prepareWriterRemove(stableWriter);
    await this._publishPreparedWriterChange(prepared, 'removeWriter');
  }

  private async _hasOtherWriter(serializedWriter: string): Promise<boolean> {
    const writers = await retryACLConflict(() => this._writers.users());
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'Writer removal',
    );
    for (const candidate of writers) {
      const identity = await serializePublicKey(candidate);
      assertCanonicalACLIdentity(identity);
      if (identity !== serializedWriter) return true;
    }
    return false;
  }

  /**
   * Returns a list of all public keys with read access.
   *
   * Deduplicates users that appear in both reader and writer ACLs,
   * which can occur due to concurrent edits or manual addition to both lists.
   *
   * @return List of public keys with read access.
   */
  public async getReaders(): Promise<PublicKey[]> {
    if (this._coordinated) return this._coordinated.publicKeys(false);
    this._assertNoIncompleteBootstrapLoad();
    const [readers, writers] = await Promise.all([
      retryACLConflict(() => this._readers.users()),
      retryACLConflict(() => this._writers.users()),
    ]);
    if (writers.length === 0) {
      this._assertNoIncompleteBootstrapLoad();
      return [...readers];
    }
    if (readers.length === 0) {
      this._assertNoIncompleteBootstrapLoad();
      return [...writers];
    }
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'Reader listing',
    );
    const readerIdentities = new Set<string>();
    // Keep identity-codec work bounded to one in-flight call. Custom auth
    // providers are not required to support unbounded parallel invocation.
    for (const reader of readers) {
      const identity = await serializePublicKey(reader);
      assertCanonicalACLIdentity(identity);
      readerIdentities.add(identity);
    }
    const filteredWriters: PublicKey[] = [];
    for (const writer of writers) {
      const identity = await serializePublicKey(writer);
      assertCanonicalACLIdentity(identity);
      if (!readerIdentities.has(identity)) filteredWriters.push(writer);
    }
    this._assertNoIncompleteBootstrapLoad();
    return [...readers, ...filteredWriters];
  }

  /**
   * Resend the BeeKEM Welcome to an identity that is already an explicit
   * reader. Users are identified by their public keys.
   *
   * `addReader` cannot onboard a new identity. A recipient that has only a KEM
   * key pair cannot authenticate a broadcast Welcome or decrypt the reader ACL
   * row that would admit it, so it could never open the document, while its
   * row would occupy the single collaborator slot. Any identity that is not
   * already a reader is therefore rejected before ACL or BeeKEM state changes.
   * Share a document with another identity through `createInvitation()` and
   * the recipient's `Peerborne.acceptInvitation()`.
   *
   * For an existing reader, this re-sends the cached recipient-bound Welcome
   * with the keychain changes appropriate for the document's
   * `historyVisibility` setting and the current epoch ID. The Welcome is
   * delivered via the `beekemWelcomeV2` protocol to every currently-connected
   * peer; the receiving document ignores Welcomes addressed to a different
   * reader.
   *
   * CONFIDENTIALITY: the Welcome's keychain delta is sealed with ECIES
   * (P-256 ECDH + AES-256-GCM) under `readerKemPublicKey`, so only the
   * intended recipient can decrypt it. The recipient binding
   * (`welcomeRecipient`) is the **authorization** gate; the sealed
   * payload is the **confidentiality** gate. See `_sendBeeKEMWelcome`
   * for the full construction.
   *
   * @param reader An existing reader's identity (signing) public key.
   * @param readerKemPublicKey Raw SEC1-uncompressed P-256 ECDH public key
   *   (65 bytes) bound to that reader when it joined. The reader must hold
   *   the matching private key (see `setKemKeyPair`). The Welcome is sealed
   *   to this key; the library never broadcasts an un-sealed Welcome.
   * @returns The BeeKEM Welcome used for this reader.
   * @throws If `reader` is not already an explicit reader.
   */
  public async addReader(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
  ): Promise<BeeKEMWelcomeV2> {
    this._assertNoIncompleteBootstrapLoad();
    const stableReaderKemPublicKey =
      snapshotReaderKemPublicKey(readerKemPublicKey);
    const snapshot = this._startMembershipPublicKeySnapshot(
      reader,
      'BeeKEM reader onboarding',
    );
    return this._runStateMutation(async () => {
      const {
        publicKey: stableReader,
        serialized: serializedReader,
      } = await snapshot;
      return this._addReaderUnlocked(
        stableReader,
        serializedReader,
        stableReaderKemPublicKey,
      );
    });
  }

  private async _addReaderUnlocked(
    stableReader: PublicKey,
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
    broadcastWelcome = true,
    beginMutation?: () => void,
  ): Promise<BeeKEMWelcomeV2> {
    await this._ensureCurrentUserCanWrite();

    if (
      broadcastWelcome &&
      (await retryACLConflict(() => this._readers.check(stableReader))) !== true
    ) {
      throw new Error(
        `[${this.documentPath}] addReader cannot onboard a new identity: ` +
          'the recipient could neither authenticate the Welcome nor decrypt ' +
          'the reader ACL that admits it, so it could never open the ' +
          'document. Share it with createInvitation() and have the recipient ' +
          'call acceptInvitation(). addReader only resends the Welcome to an ' +
          'existing reader.',
      );
    }

    if (this._beekemInitialized !== (this._beekem !== null)) {
      throw new Error(
        `[${this.documentPath}] addReader: BeeKEM initialization state is ` +
          'internally inconsistent; discard this document instance.',
      );
    }

    // Validate prerequisites BEFORE mutating any ACL state. The founder
    // (writer who created the document) MUST have called `setKemKeyPair`
    // before they can seed the BeeKEM tree. The leaf key pair must be a
    // real ECDH key pair the founder controls so future joiners that
    // decrypt path-key encryptions against this node land on consistent
    // key material. A founder that calls `addReader` before
    // `setKemKeyPair` is misconfigured -- surface the error before any
    // ACL change is committed, so a half-applied state (ACL row added
    // but no BeeKEM seeding / Welcome sent) is impossible.
    if (!this._beekemInitialized && !this._kemKeyPair) {
      throw new Error(
        `[${this.documentPath}] addReader: cannot seed the BeeKEM ratchet ` +
          `tree because the local user has not installed a KEM key pair ` +
          `via setKemKeyPair. Call setKemKeyPair with a P-256 ECDH key ` +
          `pair before adding readers.`,
      );
    }

    // Snapshot and validate the complete P-256 point before committing an ACL
    // row. Length alone is insufficient: WebCrypto also rejects off-curve
    // points, and discovering that after `_makeChange` would permanently
    // occupy the founder-plus-one slot without a usable BeeKEM leaf.
    const validatedReaderKemPublicKey = new Uint8Array(readerKemPublicKey);
    if (
      validatedReaderKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH
    ) {
      throw new Error(
        `[${this.documentPath}] addReader: readerKemPublicKey must be ` +
          `${ECIES_P256_PUBLIC_KEY_LENGTH} bytes (SEC1-uncompressed P-256), ` +
          `got ${validatedReaderKemPublicKey.byteLength}`,
      );
    }
    await importEciesPublicKey(validatedReaderKemPublicKey);

    // Founder-vs-joined-writer gate. The BeeKEM tree is rooted in
    // exactly one of two ways (see the long comment on `_beekem`):
    //   - **Founder**: a writer who CREATED the document. `open()` records
    //     that provenance explicitly in `_createdLocally` before onboarding
    //     prepares a tree seeded with their local KEM key pair at leaf 0.
    //   - **Joined writer**: a writer who was added to an existing
    //     document by another writer. They MUST receive a BeeKEM
    //     Welcome (which bootstraps their tree via `processWelcome`)
    //     before they can manipulate the tree.
    //
    // Without this gate, a joined writer whose `_beekemInitialized` is still
    // false (no Welcome received yet) could prepare and install a divergent
    // founder tree from non-empty document state. Their later PathUpdates and
    // Welcomes would come from a tree shape that no other peer shares.
    //
    // Change count cannot identify founders: normal `open()` has already
    // replicated the founder-writer ACL before the first addReader call.
    // Use the explicit creation provenance instead.
    if (!this._beekemInitialized && !this._createdLocally) {
      throw new Error(
        `[${this.documentPath}] addReader: cannot register a reader -- ` +
          `this writer has document state but no BeeKEM tree bootstrapped ` +
          `from a Welcome. A joined writer must complete the signed ` +
          `invitation bootstrap before they can add or remove readers ` +
          `cryptographically. Initializing a fresh founder tree here would ` +
          `silently diverge from every other peer's tree state.`,
      );
    }

    // Idempotent on the ACL side: an exact retry for an existing reader still
    // prepares and emits the recipient-bound Welcome.
    const alreadyReader =
      (await retryACLConflict(() => this._readers.check(stableReader))) === true;
    if (
      !alreadyReader &&
      (await retryACLConflict(() => this._readers.users())).length > 0
    ) {
      throw new Error(
        `[${this.documentPath}] addReader: the initial release supports ` +
          `one active collaborator per document (founder plus one reader). ` +
          `Adding another reader would require an add-side BeeKEM PathUpdateV2 ` +
          `that is not implemented yet.`,
      );
    }
    if (!alreadyReader && (this._invitationBeeKEMMemberCount() ?? 0) > 1) {
      throw new Error(
        `[${this.documentPath}] addReader: a replacement reader can join only ` +
          'after the founder has revoked every remote BeeKEM leaf.',
      );
    }
    if (!alreadyReader) {
      await this._assertKemPublicKeyAvailableForNewLeaf(
        validatedReaderKemPublicKey,
      );
    }

    // Freeze the visibility-filtered keychain payload before changing the ACL
    // or BeeKEM tree. Some providers cannot safely project an isolated current
    // key once the keychain has more than one epoch; discovering that only
    // while sending the Welcome would leave an authorized reader without key
    // material. Invitation bootstrap performs its own complete capacity
    // preflight and supplies the Welcome in its signed response.
    let preparedWelcomeKeychain: Uint8Array | undefined;
    if (broadcastWelcome) {
      const keychainChanges = await this._keychainChangesForWelcome();
      const serializedKeychain =
        this._changesSerializer.serializeChanges(keychainChanges);
      assertSharedProtocolRequestSize(
        serializedKeychain.byteLength,
        'BeeKEM Welcome keychain preflight',
      );
      preparedWelcomeKeychain = new Uint8Array(serializedKeychain);
      const envelopeWithoutBeeKEM = welcomeKeychainEnvelopeBytes(
        preparedWelcomeKeychain.byteLength,
      );
      assertProjectedInitialInvitationWelcomeCapacity(
        envelopeWithoutBeeKEM,
        this.documentPath,
      );
    }
    // Prepare the BeeKEM registration on a detached tree before staging the
    // ACL change. A crypto/import/tree failure therefore cannot leave live
    // authorization ahead of the key-distribution state needed to revoke the
    // reader later.
    const preparedRegistration = await this._prepareBeeKEMReaderRegistration(
      serializedReader,
      validatedReaderKemPublicKey,
    );

    // Record the new reader in the BeeKEM ratchet tree so:
    //   a) a future `removeReader` call can cryptographically revoke
    //      them (their leaf is blanked and the path re-keyed), and
    //   b) the inviter can ship the resulting BeeKEM `Welcome` (the
    //      path keys encrypted under the joiner's leaf public key)
    //      inside the sealed Welcome payload so the joiner can
    //      bootstrap their local BeeKEM state and apply subsequent
    //      PathUpdates.
    //
    // The leaf is seeded with `readerKemPublicKey` -- the reader's own
    // KEM public key, also used as the ECIES recipient for the sealed
    // payload. The reader holds the matching private key, so they can
    // decrypt the path-key chain in the Welcome (see
    // `BeeKEM.processWelcome`).
    //
    // The ACL provider and BeeKEM tree now share one synchronous local commit
    // boundary. Obtain the ACL claim before publication, install the already
    // prepared BeeKEM snapshot first, and grant authorization last. All work
    // after publication resolves is limited to claimed finalization and
    // prebuilt reference swaps.
    if (!alreadyReader) {
      const preparedReader = await this._prepareReaderAdd(stableReader);
      const readerClaim = this._claimPreparedCommit(
        preparedReader.claimCommit,
        'Reader ACL commit claim',
      );
      beginMutation?.();
      await this._publishPreparedReaderChange(
        preparedReader,
        'add reader',
        () => {
          preparedRegistration.install?.();
          finalizePreparedCommitClaim(
            readerClaim,
            'Reader ACL commit claim',
          );
        },
      );
    } else if (preparedRegistration.install) {
      // Exact retries can repair a missing local cache/tree installation for
      // an ACL member. No provider claim is needed because authorization is
      // already live and this branch only swaps document-owned staged state.
      beginMutation?.();
      preparedRegistration.install();
    }
    const beekemWelcomeForJoiner = preparedRegistration.welcome;

    // The signed invitation acceptance carries this same recipient-bound
    // Welcome directly. Skip fan-out in that path: awaiting every
    // connected peer would let an unrelated non-draining stream stall the
    // membership lock and the invitation response.
    if (!broadcastWelcome) {
      return beekemWelcomeForJoiner;
    }

    if (!preparedWelcomeKeychain) {
      throw new Error('BeeKEM Welcome preflight was not completed');
    }

    // Send a BeeKEM Welcome with the visibility-filtered epoch keys + BeeKEM
    // bootstrap so the new reader can decrypt eligible epochs and apply future
    // PathUpdates. This does not redact retained operations within an epoch.
    // Failures are logged but do not abort because the ACL change has already
    // been broadcast. Recovery requires another recipient-bound Welcome or an
    // explicit key-recovery path; ordinary load responses use the current key.
    try {
      await this._sendBeeKEMWelcome(
        stableReader,
        validatedReaderKemPublicKey,
        beekemWelcomeForJoiner,
        preparedWelcomeKeychain,
      );
    } catch (err) {
      console.warn(
        `Failed to send BeeKEM Welcome for ${this.documentPath}:`,
        err,
      );
    }
    return beekemWelcomeForJoiner;
  }

  /**
   * Identifies the changes this instance holds: it changes whenever a change
   * is recorded, so a checkpoint exported after it was read holds every
   * change a response captured while it is unchanged.
   *
   * @internal
   */
  public invitationCheckpointMark(): string {
    return JSON.stringify([this._currentFrontier().sort(), this._hashes.size]);
  }

  /**
   * Grant an invitation recipient access and construct the encrypted material
   * returned by the invitation join protocol. The caller is responsible for
   * signing the outer acceptance and enforcing single-use offer semantics.
   * Membership work is not transactional: an error after mutation begins can
   * leave partial or complete recipient membership without a returned bundle.
   * Only an exact, same-process retry is eligible to complete and attest that
   * state. It publishes only the membership deltas that are still missing;
   * committed ACL nodes reach the recipient through the signed bootstrap tree.
   * `assertCanMutate` guards the first membership mutation. `assertCanContinue`
   * guards the remaining checkpoints and defaults to `assertCanMutate`, so a
   * retry whose membership is already committed can use a weaker guard.
   * `retention` keeps the stored blocks the bootstrap cites without their
   * changes from garbage collection until `untilMs`, for the join request it
   * answers, so the recipient can still fetch them after a later prune.
   *
   * @internal
   */
  public async buildInvitationBootstrap(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
    role: 'reader' | 'editor',
    assertCanMutate?: () => void,
    assertCanContinue: (() => void) | undefined = assertCanMutate,
    retention?: InvitationBootstrapBlockRetention,
  ): Promise<InvitationBootstrapBundle> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    this._assertNoIncompleteBootstrapLoad();
    const stableReaderKemPublicKey =
      snapshotReaderKemPublicKey(readerKemPublicKey);
    const snapshot = this._startMembershipPublicKeySnapshot(
      reader,
      'Public invitations',
    );
    return this._runStateMutation(async () => {
      const {
        publicKey: stableReader,
        serialized: serializedReader,
      } = await snapshot;
      return this._buildInvitationBootstrapUnlocked(
        stableReader,
        serializedReader,
        stableReaderKemPublicKey,
        role,
        assertCanMutate,
        assertCanContinue,
        retention,
      );
    });
  }

  private async _initialInvitationMembershipState(
    recipient: PublicKey,
  ): Promise<InitialInvitationMembershipState> {
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'Public invitations',
    );
    const [founder, serializedRecipient, readers, writers] = await Promise.all([
      serializePublicKey(this._userPublicKey),
      serializePublicKey(recipient),
      retryACLConflict(() => this._readers.users()),
      retryACLConflict(() => this._writers.users()),
    ]);
    const [serializedReaders, serializedWriters] = await Promise.all([
      Promise.all(readers.map((readerKey) => serializePublicKey(readerKey))),
      Promise.all(writers.map((writerKey) => serializePublicKey(writerKey))),
    ]);
    return {
      createdLocally: this._createdLocally,
      founder,
      recipient: serializedRecipient,
      readers: serializedReaders,
      writers: serializedWriters,
    };
  }

  private async _buildInvitationBootstrapUnlocked(
    reader: PublicKey,
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
    role: 'reader' | 'editor',
    assertCanMutate?: () => void,
    assertCanContinue?: () => void,
    retention?: InvitationBootstrapBlockRetention,
  ): Promise<InvitationBootstrapBundle> {
    assertCanContinue?.();
    assertInitialInvitationHistoryVisibility(this._historyVisibility);
    if (role !== 'reader' && role !== 'editor') {
      throw new Error(`Unsupported invitation role: ${String(role)}`);
    }

    // The recipient obtains every change from this replica, the only peer it
    // reaches before acceptance, and cannot converge without all of them.
    const unservable = await this._coverUnservableChangesUnlocked(true);
    if (unservable > 0) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} cannot be served: this replica ` +
          `cannot convey ${unservable} of its changes, and no snapshot could cover them`,
      );
    }
    assertCanContinue?.();

    const capacityPlan = await this._prepareInvitationBootstrapCapacity(reader);

    const beginMutation = createInvitationMutationAdmission(assertCanMutate);

    const kemPublicKey = new Uint8Array(readerKemPublicKey);
    const beekemWelcome = await prepareInitialInvitationMembership({
      role,
      getState: () => this._initialInvitationMembershipState(reader),
      // The public wrappers use this same queue, so internal composition must
      // call the unlocked helpers to avoid a reentrant wait on our own slot.
      addReader: async () => {
        // Recheck after asynchronous capacity and topology preflight. The
        // one-shot guard passed below checks again immediately before the
        // first ACL or BeeKEM state writer, then admits the rest of that commit.
        assertCanContinue?.();
        return this._addReaderUnlocked(
          reader,
          serializedReader,
          kemPublicKey,
          false,
          beginMutation,
        );
      },
      addWriter: () =>
        this._addWriterUnlocked(reader, serializedReader, beginMutation),
    });

    const [welcomeEpochId, documentKey] = await this._keychain.current();
    const keychainChanges = capacityPlan.keychainChanges;
    const sealedPayload = encodeWelcomeSealedPayloadV2({
      keychainChanges:
        this._changesSerializer.serializeChanges(keychainChanges),
      beekemWelcome,
    });
    const sealedWelcome = await eciesSeal(
      sealedPayload,
      await importEciesPublicKey(kemPublicKey),
    );
    if (
      sealedWelcome.byteLength - capacityPlan.welcomeWithoutBeeKEMBytes >
      INITIAL_INVITATION_MAX_SEALED_WELCOME_GROWTH_BYTES
    ) {
      throw new Error(
        `Invitation Welcome for ${this.documentPath} exceeded the declared attested-profile growth bound`,
      );
    }
    assertInvitationOpaquePayloadCapacity(
      sealedWelcome,
      'Welcome',
      this.documentPath,
    );

    const bootstrapMessage = this._createSyncMessage('invitation-bootstrap-v1');
    bootstrapMessage.keychainChanges = keychainChanges;
    if (capacityPlan.snapshot) {
      bootstrapMessage.snapshot = capacityPlan.snapshot;
    }
    bootstrapMessage.tips = computeServedFrontier(
      bootstrapMessage.changeId,
      bootstrapMessage.changes,
      capacityPlan.snapshot?.lastChangeNodeCID,
    );
    bootstrapMessage.signature =
      await this._signAsWriterUnconditional(bootstrapMessage);
    if (
      Base64.toUint8Array(bootstrapMessage.signature).byteLength >
      INITIAL_INVITATION_MAX_SIGNATURE_BYTES
    ) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} exceeded the declared signature bound`,
      );
    }
    const bootstrapPlaintext =
      this._syncMessageSerializer.serializeSyncMessage(bootstrapMessage);
    if (
      bootstrapPlaintext.byteLength -
        capacityPlan.serializedBootstrapBaselineBytes >
      INITIAL_INVITATION_MAX_MEMBERSHIP_GROWTH_BYTES
    ) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} exceeded the declared attested-profile membership-growth bound`,
      );
    }
    const encrypted = await this._authProvider.encrypt(
      bootstrapPlaintext,
      documentKey,
      this._payloadAAD(welcomeEpochId, 'invitation-bootstrap'),
    );
    if (!encrypted.nonce) {
      throw new Error(
        `Cannot build invitation bootstrap for ${this.documentPath}: ` +
          'encryption returned no nonce',
      );
    }

    const encryptedBootstrap = concatBytes([
      welcomeEpochId,
      encrypted.nonce,
      encrypted.data,
    ]);
    if (
      encryptedBootstrap.byteLength - bootstrapPlaintext.byteLength >
      INITIAL_INVITATION_MAX_ENCRYPTED_BOOTSTRAP_OVERHEAD_BYTES
    ) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} exceeded the declared encryption bound`,
      );
    }
    assertInvitationOpaquePayloadCapacity(
      encryptedBootstrap,
      'bootstrap',
      this.documentPath,
    );
    if (retention !== undefined) {
      (this._invitationBootstrapRetention ??=
        new InvitationBootstrapRetention()).retain(
        retention.request,
        bootstrapMessage.changes === undefined
          ? []
          : citedWithoutChanges(
              bootstrapMessage.changeId,
              bootstrapMessage.changes,
            ).filter((cid) => this._ownBlocks.has(cid)),
        retention.untilMs,
        this._readerRevocationCount,
      );
    }

    return {
      welcomeEpochId: new Uint8Array(welcomeEpochId),
      sealedWelcome,
      encryptedBootstrap,
    };
  }

  /** Freeze and size the complete bootstrap before changing ACL/BeeKEM state. */
  private async _prepareInvitationBootstrapCapacity(
    reader: PublicKey,
  ): Promise<
    InvitationBootstrapCapacityPlan<ChangesType>
  > {
    this._assertInitialInvitationCapacityProfile();

    // Detach provider-owned and caller-supplied aliases synchronously before
    // the first await. The queue excludes Peerborne API writers; these round
    // trips also keep a previously supplied sync tree or returned snapshot
    // reference from changing the bytes underneath the capacity projection.
    const frozenCurrentMessage =
      this._syncMessageSerializer.deserializeSyncMessage(
        this._syncMessageSerializer.serializeSyncMessage(
          this._createSyncMessage('ordinary-sync-v1'),
        ),
      );
    this._lastSyncMessage = frozenCurrentMessage;
    const snapshot = this._latestSnapshot
      ? {
          ...this._latestSnapshot,
          state: this._changesSerializer.deserializeChanges(
            this._changesSerializer.serializeChanges(
              this._latestSnapshot.state,
            ),
          ),
          signature: new Uint8Array(this._latestSnapshot.signature),
        }
      : undefined;
    const frozenTips = computeServedFrontier(
      frozenCurrentMessage.changeId,
      frozenCurrentMessage.changes,
      snapshot?.lastChangeNodeCID,
    );

    const readerAlreadyPresent =
      (await retryACLConflict(() => this._readers.check(reader))) === true;
    let hasRetryLeaf = false;
    let hasRetryWelcome = false;
    if (this._beekem?.memberCount === 2 && readerAlreadyPresent) {
      const serializePublicKey = requireSerializePublicKey(
        this._authProvider,
        'Invitation BeeKEM retry validation',
      );
      const serializedReader = await serializePublicKey(reader);
      const leafIndex = this._readerLeafIndices.get(serializedReader);
      hasRetryLeaf = leafIndex !== undefined;
      hasRetryWelcome =
        leafIndex !== undefined && this._beekemWelcomeByLeaf.has(leafIndex);
    }
    assertInitialInvitationBeeKEMCapacity(
      this._invitationBeeKEMMemberCount(),
      readerAlreadyPresent,
      this.documentPath,
      hasRetryLeaf,
      hasRetryWelcome,
    );
    assertInitialInvitationHistoryVisibility(this._historyVisibility);

    const [rawKeychainChanges, rawFullKeychainChanges] = await Promise.all([
      this._keychainChangesForWelcome(),
      this._keychain.history(),
    ]);
    const keychainChanges = this._changesSerializer.deserializeChanges(
      this._changesSerializer.serializeChanges(rawKeychainChanges),
    );
    const fullKeychainChanges = this._changesSerializer.deserializeChanges(
      this._changesSerializer.serializeChanges(rawFullKeychainChanges),
    );
    const projection = projectInitialInvitationBootstrapCapacity({
      currentMessage: frozenCurrentMessage,
      keychainChanges: fullKeychainChanges,
      snapshot,
      tips: frozenTips,
      serializer: this._syncMessageSerializer,
    });
    assertProjectedInitialInvitationBootstrapCapacity(
      projection,
      this.documentPath,
    );

    const welcomeWithoutBeeKEM = welcomeKeychainEnvelopeBytes(
      this._changesSerializer.serializeChanges(keychainChanges).byteLength,
    );
    assertProjectedInitialInvitationWelcomeCapacity(
      welcomeWithoutBeeKEM,
      this.documentPath,
    );
    return {
      keychainChanges,
      snapshot,
      serializedBootstrapBaselineBytes: projection.serializedBaselineBytes,
      welcomeWithoutBeeKEMBytes: welcomeWithoutBeeKEM,
    };
  }

  private async _assertAcceptedInvitationMembership(
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    signal?: AbortSignal,
  ): Promise<void> {
    throwIfLoadAborted(signal);
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'Public invitations',
    );
    const [issuer, recipient, readers, writers] = await awaitLoadWork(
      Promise.all([
        serializePublicKey(issuerPublicKey),
        serializePublicKey(this._userPublicKey),
        retryLoadACLConflict(() => this._readers.users(), signal),
        retryLoadACLConflict(() => this._writers.users(), signal),
      ]),
      signal,
    );
    const [serializedReaders, serializedWriters] = await awaitLoadWork(
      Promise.all([
        Promise.all(readers.map((readerKey) => serializePublicKey(readerKey))),
        Promise.all(writers.map((writerKey) => serializePublicKey(writerKey))),
      ]),
      signal,
    );
    throwIfLoadAborted(signal);
    assertAcceptedInvitationMembershipTopology(
      {
        issuer,
        recipient,
        readers: serializedReaders,
        writers: serializedWriters,
      },
      role,
    );
  }

  /**
   * Refuse to open an invitation whose bootstrap and catch-up together left
   * delivered changes waiting for history, which only a snapshot this
   * replica rejected or a founder withheld would convey. The bootstrap alone
   * may wait on history its catch-up delivers, so this runs after both.
   */
  private _assertInvitationStateComplete(): void {
    const waiting = new Set([
      ...(this._waiting?.entries.keys() ?? []),
      ...(this._missingChanges ?? []),
    ]).size;
    if (
      waiting > 0 ||
      this._crdtProvider.hasPendingChanges?.(this._document) === true
    )
      throw new InvitationStateIncompleteError(this.documentPath, waiting);
  }

  private async _activateAcceptedInvitationBootstrap(
    founderAddress: string,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    bootstrapContinuation: InvitationBootstrapContinuation,
  ): Promise<void> {
    try {
      const existing = await this._open(bootstrapContinuation);
      if (!existing) {
        throw new Error('Invitation bootstrap attempted to create a new document');
      }
      if (
        !(await this._loadInvitationCatchUp(
          founderAddress,
          issuerPublicKey,
          role,
          bootstrapContinuation,
        ))
      ) {
        throw new Error('Invitation bootstrap catch-up load failed');
      }
      this._assertInvitationStateComplete();
      // The catch-up stream deadline has ended. Bound the remaining ACL and
      // finalization awaits separately so a hung provider cannot retain the
      // invitation transaction's `_mutationQueue` slot indefinitely.
      const finalization = new AbortController();
      const finalizationTimer = setTimeout(
        () =>
          finalization.abort(
            new Error('Invitation bootstrap finalization deadline exceeded'),
          ),
        INVITATION_STREAM_TIMEOUT_MS,
      );
      try {
        await this._assertAcceptedInvitationMembership(
          issuerPublicKey,
          role,
          finalization.signal,
        );
        if (
          !this._isActiveInvitationBootstrapContinuation(bootstrapContinuation)
        ) {
          throw new Error(
            'Invitation bootstrap continuation is no longer active',
          );
        }
        // No continuation path is needed beyond this point. Retire the exact
        // capability while state is still pending so completion can publish a
        // healthy document to synchronous handlers and reentrant public reads.
        // If finalization fails, the pending marker remains the durable gate.
        this._activeInvitationBootstrapContinuation = undefined;
        await this._completeBootstrapStateApplicationUnlocked(
          undefined,
          finalization.signal,
        );
      } finally {
        clearTimeout(finalizationTimer);
      }
    } catch (error) {
      this._invitationBootstrapReady = false;
      // The invitation remains pending throughout open and catch-up. Cleanup
      // never publishes a transient complete state, so synchronous getters,
      // observers, and queued public mutations remain fail-closed.
      if (this._bootstrapLoadApplicationState !== 'pending') {
        this._markBootstrapStateApplicationPending();
      }
      await this._cleanupFailedOpen(true);
      throw error;
    }
  }

  /**
   * Apply a recipient-bound invitation bootstrap and activate the document
   * without invoking normal first-load/new-document detection.
   *
   * The outer invitation acceptance must be verified against
   * `issuerPublicKey` before this method is called. This method independently
   * verifies the enclosed bootstrap signature against that exact key. It may
   * only run on the reserved candidate created by `Peerborne.acceptInvitation`;
   * failures discard that unexposed instance rather than returning partial
   * provider state to application code.
   *
   * @internal
   */
  public async acceptInvitationBootstrap(
    bundle: InvitationBootstrapBundle,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    founderAddress: string,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    if (this._bootstrapLoadApplicationState !== 'pristine') {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} requires a pristine document instance`,
      );
    }
    if (!this.swarm.isPendingInvitationDocument(this.documentPath, this)) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} requires Peerborne's reserved candidate`,
      );
    }
    if (role !== 'reader' && role !== 'editor') {
      throw new Error(`Unsupported invitation role: ${String(role)}`);
    }
    if (this._hashes.size > 0 || this._subscribed) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} requires a fresh document instance`,
      );
    }
    const kemKeyPair = this._kemKeyPair;
    if (!kemKeyPair || !this._kemPublicKeyRaw) {
      throw new Error(
        `Invitation bootstrap for ${this.documentPath} requires a KEM key pair ` +
          'installed via setKemKeyPair',
      );
    }
    const invitationKemPublicKeyRaw = new Uint8Array(this._kemPublicKeyRaw);
    const keyIDLength = this._keychainProvider.keyIDLength;
    const nonceLength = this._authProvider.nonceBytes;
    if (
      !Number.isSafeInteger(keyIDLength) ||
      keyIDLength <= 0 ||
      !Number.isSafeInteger(nonceLength) ||
      nonceLength <= 0 ||
      !Number.isSafeInteger(keyIDLength + nonceLength + 1) ||
      keyIDLength + nonceLength + 1 > MAX_INVITATION_MESSAGE_BYTES
    ) {
      throw new Error(
        'Invitation bootstrap has invalid provider framing widths',
      );
    }
    const invitationKeychain = this._keychainProvider.initialize();
    if (invitationKeychain === this._keychain) {
      throw new Error(
        'Invitation bootstrap requires an isolated keychain instance',
      );
    }
    const prepareMerge = invitationKeychain.prepareMerge;
    if (typeof prepareMerge !== 'function') {
      throw new Error(
        'Invitation bootstrap requires transactional keychain merge support',
      );
    }

    let invitationBundle: Readonly<InvitationBootstrapBundle>;
    try {
      invitationBundle = snapshotInvitationBootstrapBundle(
        bundle,
        keyIDLength,
        nonceLength,
      );
    } catch {
      throw new Error('Invitation bootstrap bundle is malformed');
    }
    const invitationEpoch = new Uint8Array(invitationBundle.welcomeEpochId);

    let welcomeEnvelope;
    try {
      welcomeEnvelope = decodeWelcomeSealedPayloadV2(
        await eciesOpen(
          invitationBundle.sealedWelcome,
          kemKeyPair.privateKey,
        ),
      );
    } catch {
      throw new Error('Invitation sealed Welcome could not be opened');
    }
    if (!welcomeEnvelope.beekemWelcome) {
      throw new Error('Invitation sealed Welcome is missing BeeKEM bootstrap state');
    }

    assertInitialInvitationBeeKEMWelcomeShape(
      welcomeEnvelope.beekemWelcome,
    );

    const beekem = new BeeKEM();
    try {
      // The bootstrap keychain carries the document key; discard the root.
      (
        await beekem.processWelcome(
          welcomeEnvelope.beekemWelcome,
          kemKeyPair.privateKey,
          kemKeyPair.publicKey,
        )
      ).fill(0);
    } catch {
      throw new Error('Invitation BeeKEM bootstrap could not be processed');
    }
    if (beekem.memberCount !== 2 || beekem.myLeafIndex !== 2) {
      throw new Error(
        'Invitation BeeKEM bootstrap did not produce the founder-plus-one recipient state',
      );
    }

    const keychainChanges = this._changesSerializer.deserializeChanges(
      welcomeEnvelope.keychainChanges,
    );
    // This method is reachable only on Peerborne's reserved, unexposed
    // invitation candidate. Provider CRDTs and ACLs may mutate in place, so
    // failure atomicity comes from discarding that whole candidate rather than
    // pretending its internal references can be rolled back. Keep compaction
    // disabled until issuer-pinned catch-up and the final topology check have
    // completed; a rejected candidate must not publish or garbage-collect a
    // snapshot before Peerborne drops it.
    const compactionWasInProgress = this._compactionInProgress;
    this._compactionInProgress = true;
    try {
      await this._runInvitationBootstrapStateApplication(
        async (beginStateApplication, signal) => {
          const preparedKeychain = prepareMerge.call(
            invitationKeychain,
            keychainChanges,
          );
          const stagedCurrentKeyId = preparedKeychain.currentKeyId;
          if (
            stagedCurrentKeyId === undefined ||
            !equalBytes(
              stagedCurrentKeyId,
              invitationBundle.welcomeEpochId,
            )
          ) {
            throw new Error(
              'Invitation Welcome did not install its advertised epoch as the current key',
            );
          }
          await awaitLoadWork(preparedKeychain.hydrateKeys(), signal);
          const epochPresent = preparedKeychain.keyIds.some((keyId) =>
            equalBytes(keyId, invitationBundle.welcomeEpochId),
          );
          if (
            !epochPresent ||
            !preparedKeychain.getKey(invitationBundle.welcomeEpochId)
          ) {
            throw new Error(
              'Invitation Welcome did not install its advertised epoch as the current key',
            );
          }

          const headerLength = keyIDLength + nonceLength;
          if (invitationBundle.encryptedBootstrap.byteLength <= headerLength) {
            throw new Error('Invitation encrypted bootstrap is truncated');
          }
          const bootstrapKeyId = invitationBundle.encryptedBootstrap.subarray(
            0,
            keyIDLength,
          );
          assertInvitationBootstrapEpochBinding(
            invitationBundle.welcomeEpochId,
            bootstrapKeyId,
          );
          const bootstrapKey = preparedKeychain.getKey(bootstrapKeyId);
          if (!bootstrapKey) {
            throw new Error('Invitation encrypted bootstrap uses an unknown key');
          }
          const nonce = invitationBundle.encryptedBootstrap.subarray(
            keyIDLength,
            headerLength,
          );
          const ciphertext =
            invitationBundle.encryptedBootstrap.subarray(headerLength);
          let bootstrapPlaintext: Uint8Array;
          try {
            bootstrapPlaintext = copyUnsharedUint8Array(
              await awaitLoadWork(
                this._authProvider.decrypt(
                  ciphertext,
                  bootstrapKey,
                  nonce,
                  this._payloadAAD(bootstrapKeyId, 'invitation-bootstrap'),
                ),
                signal,
              ),
              1,
              MAX_INVITATION_MESSAGE_BYTES,
              'Invitation bootstrap plaintext',
            );
          } catch {
            throwIfLoadAborted(signal);
            throw new Error(
              'Invitation encrypted bootstrap could not be decrypted',
            );
          }

          let bootstrapMessage: CRDTSyncMessage<ChangesType>;
          try {
            bootstrapMessage = snapshotSyncMessageForContext<ChangesType>(
              this._syncMessageSerializer.deserializeSyncMessage(
                bootstrapPlaintext,
              ),
              'invitation-bootstrap-v1',
            );
          } catch {
            throw new Error(
              'Invitation bootstrap contains malformed or cross-context fields',
            );
          }
          if (bootstrapMessage.documentId !== this.documentPath) {
            throw new Error('Invitation bootstrap document binding does not match');
          }
          if (
            !Array.isArray(bootstrapMessage.tips) ||
            bootstrapMessage.tips.some((tip) => typeof tip !== 'string')
          ) {
            throw new Error('Invitation bootstrap is missing required tips');
          }
          if (!bootstrapMessage.signature) {
            throw new Error('Invitation bootstrap is missing its issuer signature');
          }
          let signatureBytes: Uint8Array;
          try {
            signatureBytes = this._deserializeSignature(
              bootstrapMessage.signature,
            );
          } catch {
            throw new Error('Invitation bootstrap signature is malformed');
          }
          const unsignedBootstrap = this._serializeUnsignedForVerification(
            bootstrapMessage,
            'invitation-bootstrap-v1',
            bootstrapPlaintext.length,
          );
          if (unsignedBootstrap === undefined) {
            throw new Error('Invitation bootstrap serialization is unstable');
          }
          if (
            (await awaitLoadWork(
              this._authProvider.verify(
                new Uint8Array(unsignedBootstrap.raw),
                issuerPublicKey,
                new Uint8Array(signatureBytes),
              ),
              signal,
            )) !== true
          ) {
            throw new Error(
              'Invitation bootstrap signature does not match the offer issuer',
            );
          }
          if (!unsignedBootstrap.unchanged()) {
            throw new Error('Invitation bootstrap serialization is unstable');
          }

          if (
            bootstrapMessage.keychainChanges === undefined ||
            !equalBytes(
              this._changesSerializer.serializeChanges(
                bootstrapMessage.keychainChanges,
              ),
              welcomeEnvelope.keychainChanges,
            )
          ) {
            throw new Error(
              'Invitation bootstrap keychain does not match its sealed Welcome',
            );
          }
          const messageToApply = snapshotSyncMessageForContext<ChangesType>(
            bootstrapMessage,
            'invitation-bootstrap-v1',
          );
          // The sealed Welcome is the authoritative keychain bootstrap and was
          // staged above. Do not merge the duplicate message field through the
          // live sync path, where a later failure could strand a
          // partially-installed keychain. The field remains covered by the
          // verified issuer signature and must equal the sealed Welcome delta.
          delete messageToApply.keychainChanges;
          if (messageToApply.changes) {
            // Reject malformed/over-budget trees before activating staged key
            // state or reserving this fresh instance.
            this._collectACLFromTree(
              messageToApply.changes,
              messageToApply.changeId,
            );
          }

          // Staged keys live in an isolated keychain until the whole
          // bootstrap is applied. A provider commit that mutates and then
          // throws leaves that keychain indeterminate, so reserve the instance
          // first; the pending marker keeps it discard-only on every failure.
          beginStateApplication();
          preparedKeychain.commit();
          if (
            !(await this._syncInvitationBootstrapWithKeychain(
              messageToApply,
              invitationKeychain,
              beekem,
              {
                signal,
                maxBlockBytes: MAX_INVITATION_MESSAGE_BYTES,
                maxAggregateBlockBytes: MAX_INVITATION_MESSAGE_BYTES,
                getKey: (keyID) => preparedKeychain.getKey(keyID),
              },
            ))
          ) {
            throw new Error('Invitation bootstrap state was rejected');
          }
          await awaitLoadWork(
            this._assertAcceptedInvitationMembership(
              issuerPublicKey,
              role,
              signal,
            ),
            signal,
          );
          if (typeof this._authProvider.serializePublicKey === 'function') {
            const serializedIssuer = await awaitLoadWork(
              this._authProvider.serializePublicKey(issuerPublicKey),
              signal,
            );
            throwIfLoadAborted(signal);
            this._readerLeafIndices?.set(serializedIssuer, 0);
          } else {
            throwIfLoadAborted(signal);
          }

          this._invitationEpoch = invitationEpoch;
          this._loadResponseKeysVersion = (this._loadResponseKeysVersion ?? 0) + 1;
          this._invitationBootstrapReady = true;
        },
        () => {
          const currentKemKeyPair = this._kemKeyPair;
          const currentKemPublicKeyRaw = this._kemPublicKeyRaw;
          if (
            !currentKemKeyPair ||
            currentKemKeyPair.privateKey !== kemKeyPair.privateKey ||
            currentKemKeyPair.publicKey !== kemKeyPair.publicKey ||
            !currentKemPublicKeyRaw ||
            !equalBytes(
              currentKemPublicKeyRaw,
              invitationKemPublicKeyRaw,
            )
          ) {
            throw new Error(
              `Invitation bootstrap for ${this.documentPath} requires the KEM key pair to remain unchanged`,
            );
          }
        },
        (bootstrapContinuation) =>
          this._activateAcceptedInvitationBootstrap(
            founderAddress,
            issuerPublicKey,
            role,
            bootstrapContinuation,
          ),
      );
    } finally {
      this._compactionInProgress = compactionWasInProgress;
    }
  }

  /**
   * Build and send a BeeKEM Welcome message to a newly-added reader.
   *
   * The Welcome payload is a `CRDTSyncMessage` carrying:
   * - `welcomeEpochId`: the current keychain key ID, which the recipient
   *   records as their `_invitationEpoch` for later `since_invited` history
   *   filtering.
   * - `welcomeRecipient`: serialized public key of the intended recipient.
   *   The inviter cannot identify which connected peer is the new reader,
   *   so Welcomes are broadcast to every peer; the recipient binding
   *   ensures a *well-behaved* non-target peer drops the Welcome rather
   *   than installing the document key. The binding is covered by the
   *   writer signature, so a non-writer cannot redirect a Welcome to a
   *   different recipient.
   * - `welcomeRecipientKemPublicKey`: raw SEC1 P-256 ECDH public key of
   *   the recipient. Also covered by the writer signature -- the writer
   *   commits to a specific encryption key for a specific identity, so
   *   an attacker that owns one of those two values alone cannot
   *   redirect the sealed payload.
   * - `eciesSealed`: the inviter-side serialized keychain delta
   *   encrypted under the recipient's ECDH key via ECIES (see
   *   `ecies.ts`). This is the confidentiality control: a
   *   non-recipient peer that receives the broadcast cannot decrypt
   *   the keychain delta. The keychain plaintext is filtered per the
   *   document's `historyVisibility` **from the recipient's
   *   perspective** (see `_keychainChangesForWelcome()`).
   * - `signature`: writer signature over the message so the receiver can
   *   confirm a legitimate writer is the inviter (and ignore forgeries).
   *   Crucially, the signature covers the **sealed** bytes, not the
   *   plaintext, so a replayed or tampered sealed payload fails
   *   signature verification.
   *
   * Confidentiality: the keychain delta is end-to-end encrypted to the
   * recipient at the application layer. libp2p's Noise/TLS transport
   * still protects on-wire bytes against off-path observers, but the
   * application-layer ECIES seal is the primary confidentiality
   * guarantee against on-path connected peers.
   *
   * Wire format:
   *   [4-byte BE doc-path length] [UTF-8 doc-path] [serialized sync message]
   */
  private async _sendBeeKEMWelcome(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
    beekemWelcome: BeeKEMWelcomeV2,
    keychainPlaintextBytes: Uint8Array,
  ): Promise<void> {
    // Validate the recipient KEM public key length up front so a
    // malformed caller fails fast at the call site rather than deep
    // inside the WebCrypto import.
    if (readerKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH) {
      throw new Error(
        `BeeKEM Welcome for ${this.documentPath}: readerKemPublicKey ` +
          `must be ${ECIES_P256_PUBLIC_KEY_LENGTH} raw SEC1 bytes (P-256 ` +
          `uncompressed), got ${readerKemPublicKey.byteLength}`,
      );
    }

    // Defensive copy: snapshot the recipient's KEM public key bytes once
    // at the entry point so a caller that reuses or mutates the same
    // buffer (or shares it across async tasks) after `addReader` returns
    // cannot corrupt the in-flight Welcome. Both the signed message
    // field (`welcomeRecipientKemPublicKey`) and the WebCrypto import
    // must observe the *same* byte sequence; otherwise the receiver
    // would see a signature/payload mismatch.
    const kemPub = new Uint8Array(readerKemPublicKey);

    // Build the welcome message.
    const welcomeMessage: CRDTSyncMessage<ChangesType> = {
      documentId: this.documentPath,
      signatureContext: 'beekem-welcome-v2',
    };

    // The invitation epoch is the *current* keychain key ID at the time
    // of invitation -- the boundary between "before I joined" and "from
    // when I joined". `_keychain.current()` throws on an empty keychain;
    // in practice that cannot happen here because the inviter is in the
    // group (and so has at least one key), but if it ever does we surface
    // the error to the caller of `addReader` rather than silently sending
    // a Welcome with no epoch ID.
    const [currentKeyID] = await this._keychain.current();
    welcomeMessage.welcomeEpochId = currentKeyID;

    // Recipient binding: serialize the new reader's public key so
    // recipients that aren't this reader can drop the broadcast Welcome.
    // The signed payload covers this field, so only an authorized writer
    // can claim a specific recipient.
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'BeeKEM Welcome onboarding',
    );
    welcomeMessage.welcomeRecipient = await serializePublicKey(reader);
    welcomeMessage.welcomeRecipientKemPublicKey = kemPub;

    // Visibility-filtered keychain so the new reader receives the selected
    // epoch-key window. This does not redact retained CRDT operations. Note:
    // this uses
    // `_keychainChangesForWelcome()` (recipient's perspective), NOT
    // `_keychainChangesForVisibility()` (sender's perspective) -- the
    // latter would, in `since_invited` mode, leak the inviter's
    // post-invite slice (or, for founders, the full history) to a
    // reader whose invitation epoch starts at this moment.
    const sealedPayloadBytes = encodeWelcomeSealedPayloadV2({
      keychainChanges: keychainPlaintextBytes,
      beekemWelcome,
    });
    assertWelcomeSealedPlaintextSize(
      sealedPayloadBytes.byteLength,
      'BeeKEM Welcome sealed payload',
    );

    // Seal the envelope to the recipient's ECDH public key. Only the
    // recipient holding the matching ECDH private key can recover the
    // plaintext; every other connected peer that observes the
    // broadcast sees only opaque ciphertext + ephemeral public key +
    // nonce + AES-GCM tag.
    const recipientKemKey = await importEciesPublicKey(kemPub);
    welcomeMessage.eciesSealed = await eciesSeal(
      sealedPayloadBytes,
      recipientKemKey,
    );

    // Sign so the receiver can verify the inviter is an authorized
    // writer. Welcomes are ALWAYS writer-authenticated, regardless of
    // the swarm-wide `enableSigning` toggle that gates normal
    // sync-message signing (see SECURITY NOTE in
    // `beekem-welcome-handler.ts`). The signature covers the sealed
    // bytes (`eciesSealed`) and the recipient bindings
    // (`welcomeRecipient` + `welcomeRecipientKemPublicKey`), so an
    // attacker cannot redirect or substitute the sealed payload
    // without invalidating the signature.
    welcomeMessage.signature = await this._signWelcomeAsWriter(welcomeMessage);

    const serialized =
      this._syncMessageSerializer.serializeSyncMessage(welcomeMessage);

    // Build the path-prefixed payload that the shared handler routes.
    const payload = this._buildPathPrefixedFrame(
      'BeeKEM Welcome V2',
      serialized,
    );

    // Best-effort fan-out to all connected peers. Each peer will either
    // process the Welcome (if it identifies as the new reader) or drop it.
    // We do not have a way to know which peer is the new reader from the
    // libp2p connection alone, so broadcasting is the conservative choice.
    const peers = this.swarm.heliaNode.libp2p
      .getConnections()
      ?.map((x) => x.remoteAddr) ?? [];

    const failedPeers: string[] = [];
    for (const peer of peers) {
      try {
        const stream = await this.libp2p.dialProtocol(peer, [beekemWelcomeV2], {
            runOnLimitedConnection: true,
          });
        await writeStream(stream, [payload]);
      } catch (err) {
        failedPeers.push(peer.toString());
        console.warn(
          `Failed to send BeeKEM Welcome to peer:`,
          peer.toString(),
          err,
        );
      }
    }

    if (failedPeers.length > 0) {
      console.warn(
        `BeeKEM Welcome for ${this.documentPath} failed to reach ${failedPeers.length} peer(s):`,
        failedPeers,
      );
    }
  }

  /**
   * Handles an incoming BeeKEM Welcome message with pre-read payload. Called
   * by the shared protocol handler in Peerborne after the document path
   * header has been stripped and the document looked up in the registry.
   *
   * Verifies the writer signature on the message, merges the included
   * keychain changes so future blocks can be decrypted, and records the
   * `welcomeEpochId` as `_invitationEpoch` so subsequent `since_invited`
   * history responses are correctly filtered.
   *
   * @internal
   * @param payload The serialized sync message (without the document path
   *   header that the shared handler already stripped).
   */
  public async handleBeeKEMWelcomeRequestData(
    payload: Uint8Array,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    return this._runStateMutation(async () => {
      if (!isSharedProtocolHandlerActive(admission)) return;
      await this._handleBeeKEMWelcomeRequestDataUnlocked(
        payload,
        admission,
      );
    });
  }

  private async _handleBeeKEMWelcomeRequestDataUnlocked(
    payload: Uint8Array,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    try {
      const stablePayload = copyUnsharedUint8Array(
        payload,
        1,
        MAX_SHARED_PROTOCOL_REQUEST_BYTES,
        'BeeKEM Welcome message',
      );
      const message = this._syncMessageSerializer.deserializeSyncMessage(
        stablePayload,
      );
      await this._evaluateAndApplyBeeKEMWelcome(
        message,
        { fromBuffer: false },
        admission,
      );
    } catch {
      console.error('Shared BeeKEM Welcome handling failed');
    }
  }

  /** Whether this replica has no key, ratchet tree, or invitation epoch. */
  private async _acceptsBeeKEMWelcome(): Promise<boolean> {
    return (
      this._beekem === null &&
      !this._beekemInitialized &&
      this._invitationEpoch === undefined &&
      (await this._keychain.keys()).length === 0
    );
  }

  /**
   * Shared receive-path body for both freshly-arrived Welcomes (called
   * from `handleBeeKEMWelcomeRequestData`) and Welcomes replayed from the
   * pending-welcomes buffer (called from `_drainPendingWelcomesUnlocked` after a
   * readers-ACL update unblocks a previously-dropped Welcome).
   *
   * @param message The deserialized sync message.
   * @param opts.fromBuffer When `true`, the message is being replayed from
   *   the pending-welcomes buffer; we suppress re-buffering on
   *   `not-in-readers-acl` to avoid an infinite drain loop and instead
   *   leave the entry in place for the next drain cycle (or TTL
   *   eviction).
   * @returns `applied` after a complete state commit, `terminal` when an
   *   authenticated replay or permanently invalid transition is safe to
   *   discard, and `retry` when a buffered Welcome may become applicable
   *   after local state changes.
   *
   * @internal
   */
  private async _evaluateAndApplyBeeKEMWelcome(
    message: CRDTSyncMessage<ChangesType>,
    opts: {
      fromBuffer: boolean;
      failClosedOnCommitError?: boolean;
      signal?: AbortSignal;
    },
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<BeeKEMWelcomeApplicationOutcome> {
    // Run the pure validation gates (extracted to
    // `beekem-welcome-handler.ts` so they can be unit-tested without
    // a full libp2p/Helia stack). On `accept` we apply the keychain
    // merge + invitation-epoch assignment below. `serializePublicKey`
    // is required on the AuthProvider for the recipient-binding gate;
    // we surface a clear error instead of silently dropping
    // every Welcome for misconfigured providers.
    const serializePublicKey = requireSerializePublicKey(
      this._authProvider,
      'BeeKEM Welcome onboarding',
    );
    this._serializedUserPublicKey ??= serializePublicKey(
      this._userPublicKey,
    ).catch((err: unknown) => {
      this._serializedUserPublicKey = undefined;
      throw err;
    });
    const localSerializedPublicKey = await this._serializedUserPublicKey;
    const writerKeysVersion = this._writerKeysVersion;
    const verifiedWelcomeWriter: { signer?: PublicKey } = {};
    const decision = await evaluateBeeKEMWelcome(message, {
      documentPath: this.documentPath,
      localUserPublicKey: this._userPublicKey,
      localSerializedPublicKey,
      isReader: (pk) =>
        retryACLConflict(() => this._readers.check(pk)),
      // Welcomes always require writer-auth, independent of the
      // swarm-wide `enableSigning` toggle -- wire the unconditional
      // verifier so the validator can't be downgraded by config.
      verifyWriterSignature: (raw, signature) =>
        this._verifyMembershipWriterSignature(
          raw,
          signature,
          verifiedWelcomeWriter,
        ),
      syncMessageSerializer: this._syncMessageSerializer,
    });
    if (!isSharedProtocolHandlerActive(admission)) return 'retry';
    if (this._writerKeysVersion !== writerKeysVersion) return 'retry';

    if (decision.kind !== 'accept') {
      switch (decision.kind) {
        case 'drop-not-for-us':
          // Legitimate Welcome to another peer flowing past our
          // connection -- silently ignore.
          return 'terminal';
        case 'drop-malformed':
          console.warn('Dropping malformed BeeKEM Welcome');
          return 'terminal';
        case 'drop-unauthorized':
          // If the Welcome was dropped solely because the local user is
          // not yet a reader (ACL update + Welcome can reorder;
          // `_sendBeeKEMWelcome` is fire-and-forget), park the Welcome
          // in a small bounded buffer and replay it after the next
          // readers-ACL merge. Without this buffer, a transiently-late
          // ACL update would permanently wedge onboarding.
          if (
            decision.reason === 'not-in-readers-acl' &&
            !opts.fromBuffer &&
            decision.message?.welcomeEpochId !== undefined &&
            decision.message.welcomeEpochId.byteLength === EPOCH_ID_LENGTH
          ) {
            const pendingWelcome = decision.message;
            const authenticated = decision.authenticated === true;
            const buffered = await runSharedProtocolMutation(
              admission,
              () => this._bufferPendingWelcome(pendingWelcome, authenticated),
            );
            if (!buffered.admitted) return 'retry';
          } else if (
            opts.fromBuffer &&
            decision.reason === 'not-in-readers-acl'
          ) {
            // A buffered Welcome that is still blocked by
            // `not-in-readers-acl` on a drain cycle is the expected
            // steady state until the readers-ACL catches up. The
            // first-arrival case (above) already logged via
            // `_bufferPendingWelcome`; emitting `console.warn` on every
            // subsequent drain produces noisy spam (and is
            // attacker-triggerable via repeated ACL merges). Use
            // `console.debug` so operators can still trace if needed.
            console.debug('Buffered BeeKEM Welcome is still unauthorized');
          } else {
            console.warn('Dropping unauthorized BeeKEM Welcome');
          }
          return 'retry';
      }
    }

    // Continue only with the detached canonical message whose exact bytes the
    // validator authenticated, never the caller-owned serializer result.
    message = decision.message;

    // Any writer can sign a Welcome, so it may only bootstrap a replica with
    // no key or tree. Otherwise it could append a key or plant a leaf that
    // reads this replica's later rotations.
    if (!(await this._acceptsBeeKEMWelcome())) {
      console.warn('Ignoring BeeKEM Welcome for a replica that holds keys');
      return 'terminal';
    }

    // Open the sealed keychain delta. We must hold the matching ECDH
    // private key (see `setKemKeyPair`); without it, even a Welcome
    // that addresses us by identity and KEM public key cannot be
    // applied. Drop in that case; the recipient must install its KEM key pair
    // and obtain a fresh Welcome or use another explicit recovery path.
    //
    // Defense in depth: if the writer-signed `welcomeRecipientKemPublicKey`
    // does NOT match the local installed KEM public key, the writer
    // is claiming a different encryption key than the one we hold.
    // Refuse to attempt decryption: this prevents an attacker who
    // somehow registered a fake KEM key (e.g. via a parallel
    // out-of-band channel) from getting us to silently install
    // keychain state under a key we don't actually control. A
    // legitimate writer who follows the documented onboarding flow
    // will always echo back the recipient's own KEM public key.
    if (!this._kemKeyPair || !this._kemPublicKeyRaw) {
      console.warn('Dropping BeeKEM Welcome without a local KEM key pair');
      return 'retry';
    }
    // Use the eagerly-cached raw bytes from `setKemKeyPair` rather
    // than re-exporting on every Welcome.
    const localKemPublicRaw = this._kemPublicKeyRaw;
    const messageKemPublic = message.welcomeRecipientKemPublicKey;
    if (
      !messageKemPublic ||
      messageKemPublic.byteLength !== localKemPublicRaw.byteLength ||
      !equalBytes(messageKemPublic, localKemPublicRaw)
    ) {
      console.warn('Dropping BeeKEM Welcome for a different KEM public key');
      return 'retry';
    }

    const newEpochId = copyUnsharedUint8Array(
      message.welcomeEpochId,
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
      'BeeKEM Welcome epoch ID',
    );

    let keychainPlaintext: ChangesType;
    let bootstrapWelcome: BeeKEMWelcomeV2;
    try {
      const sealed = message.eciesSealed as Uint8Array;
      const plaintextBytes = await eciesOpen(
        sealed,
        this._kemKeyPair.privateKey,
      );
      const envelope = decodeWelcomeSealedPayloadV2(plaintextBytes);
      keychainPlaintext = this._changesSerializer.deserializeChanges(
        envelope.keychainChanges,
      );
      bootstrapWelcome = envelope.beekemWelcome;
      if (!bootstrapWelcome) throw new Error('Welcome tree is required');
    } catch {
      console.warn('Failed to open sealed BeeKEM Welcome payload');
      return 'terminal';
    }

    let preparedKeychainMerge: CapturedPreparedKeychainMerge;
    try {
      const prepareMerge = capturePreparedDataMethod(
        this._keychain,
        'prepareMerge',
        'Welcome keychain prepareMerge',
      );
      const prepared = documentReflectApply(
        prepareMerge.method,
        prepareMerge.receiver,
        [keychainPlaintext],
      );
      preparedKeychainMerge = capturePreparedKeychainMerge(prepared);

      if (!equalBytes(preparedKeychainMerge.currentKeyId, newEpochId)) {
        console.warn(
          'Dropping BeeKEM Welcome whose epoch is not the staged current key',
        );
        return 'terminal';
      }

      const hydrated = await documentReflectApply(
        preparedKeychainMerge.hydrateKeys.method,
        preparedKeychainMerge.hydrateKeys.receiver,
        emptyCommitArguments,
      );
      if (!hasCompleteHydratedKeychain(hydrated, preparedKeychainMerge.keyIds)) {
        console.warn('Dropping BeeKEM Welcome with incomplete hydrated history');
        return 'retry';
      }
      for (const keyId of preparedKeychainMerge.keyIds) {
        const hydratedKey = documentReflectApply(
          preparedKeychainMerge.getKey.method,
          preparedKeychainMerge.getKey.receiver,
          [new Uint8Array(keyId)],
        );
        if (hydratedKey === undefined) {
          console.warn('Dropping BeeKEM Welcome with unavailable history keys');
          return 'retry';
        }
      }
    } catch {
      console.warn('Failed to stage BeeKEM Welcome keychain state');
      return 'retry';
    }

    let stagedBeeKEM: BeeKEM;
    try {
      stagedBeeKEM = new BeeKEM();
      // The sealed keychain carries the document key; discard the root.
      (
        await stagedBeeKEM.processWelcome(
          bootstrapWelcome,
          this._kemKeyPair.privateKey,
          this._kemKeyPair.publicKey,
        )
      ).fill(0);
    } catch {
      console.warn('Dropping BeeKEM Welcome with invalid bootstrap state');
      return 'terminal';
    }

    throwIfLoadAborted(opts.signal);
    let serializedWelcomeSigner: string | undefined;
    if (
      stagedBeeKEM.memberCount === 2 &&
      stagedBeeKEM.myLeafIndex === 2 &&
      verifiedWelcomeWriter.signer !== undefined &&
      typeof this._authProvider.serializePublicKey === 'function'
    ) {
      try {
        serializedWelcomeSigner = await this._authProvider.serializePublicKey(
          verifiedWelcomeWriter.signer,
        );
      } catch {
        serializedWelcomeSigner = undefined;
      }
    }
    throwIfLoadAborted(opts.signal);
    try {
      const committed = await runSharedProtocolMutation(
        admission,
        () => {
          if (this._writerKeysVersion !== writerKeysVersion) {
            throw new Error('Writer ACL changed before Welcome commit');
          }
          if (
            this._beekem !== null ||
            this._beekemInitialized ||
            this._invitationEpoch !== undefined
          ) {
            return false;
          }
          const keychainCommit = this._claimPreparedCommit(
            preparedKeychainMerge.claimCommit,
            'Welcome keychain commit claim',
          );
          try {
            finalizePreparedCommitClaim(
              keychainCommit,
              'Welcome keychain commit claim',
            );
            this._beekem = stagedBeeKEM;
            this._beekemInitialized = true;
            if (serializedWelcomeSigner !== undefined) {
              this._readerLeafIndices.set(serializedWelcomeSigner, 0);
            }
            this._invitationEpoch = newEpochId;
            this._loadResponseKeysVersion = (this._loadResponseKeysVersion ?? 0) + 1;
          } catch (error) {
            this._markDocumentStatePoisoned();
            throw error;
          }
          return true;
        },
      );
      if (!committed.admitted) return 'retry';
      if (!committed.value) {
        console.warn('Deferring BeeKEM Welcome after receiver state changed');
        return 'retry';
      }
    } catch (error) {
      console.error('Failed to commit BeeKEM Welcome state');
      if (opts.failClosedOnCommitError) {
        throw error;
      }
      return 'retry';
    }
    console.log('Recorded BeeKEM Welcome invitation epoch');
    return 'applied';
  }

  /**
   * Buffer a Welcome that was dropped solely because the local user is
   * not yet in the readers ACL. The entry is keyed by
   * `hex(welcomeEpochId)` so duplicate Welcomes for the same epoch
   * coalesce automatically. The canonical serialized body is capped at
   * `PENDING_WELCOME_MAX_BODY_BYTES`; retained bodies are bounded by both
   * entry count and `PENDING_WELCOMES_MAX_RETAINED_BYTES`. Unverified
   * arrivals can evict only unverified entries; authenticated arrivals
   * evict those first before the oldest authenticated entry.
   * Buffered bytes are replayed by `_drainPendingWelcomesUnlocked()` after
   * the next readers-ACL merge.
   *
   * Idempotent and safe to call repeatedly with the same epoch ID --
   * the buffer is conceptually a set keyed on epoch ID.
   *
   * @internal
   */
  private _bufferPendingWelcome(
    message: CRDTSyncMessage<ChangesType>,
    authenticated: boolean,
  ): void {
    const epochId = message.welcomeEpochId;
    if (!epochId || epochId.byteLength !== EPOCH_ID_LENGTH) return;
    const key = bytesToHex(epochId);
    let stored: boolean;
    try {
      // Retain bytes rather than the decoded object graph. This makes byte
      // accounting exact, prevents aliases from changing parked state, and
      // forces every replay through deserialization and writer authentication.
      const result = this._pendingWelcomes.storeMessage(
        key,
        message,
        this._syncMessageSerializer,
        this._now(),
        authenticated,
      );
      stored = result.stored;
      if (result.evictedKeys.length > 0) {
        console.warn(
          'Pending BeeKEM Welcome buffer reached its count or byte limit; ' +
            `evicting ${result.evictedKeys.length} entr${
              result.evictedKeys.length === 1 ? 'y' : 'ies'
            }`,
        );
      }
    } catch (error) {
      if (!(error instanceof PendingWelcomeBodyLimitError)) throw error;
      console.warn(
        'Dropping BeeKEM Welcome that cannot fit the pending ' +
          `buffer's ${PENDING_WELCOME_MAX_BODY_BYTES}-byte body limit`,
      );
      return;
    }
    if (!stored) return;
    console.log('Buffered BeeKEM Welcome pending readers-ACL update');
  }

  /**
   * Replay buffered BeeKEM Welcomes whose recipient is now in the
   * readers ACL. Called after every readers-ACL `merge` so a Welcome
   * that arrived ahead of the ACL update on this node is unblocked as
   * soon as the ACL catches up. Each drain prunes entries whose observed
   * age exceeds `PENDING_WELCOMES_TTL_MS` before copying their bodies.
   *
   * Each accepted Welcome is removed from the buffer; entries that
   * still return `not-in-readers-acl` (e.g. the ACL merge didn't
   * add this user; the merge added someone else) stay in the buffer
   * until they either resolve or expire.
   *
   * @internal
   */
  private async _drainPendingWelcomesUnlocked(
    failClosedOnCommitError = false,
    signal?: AbortSignal,
  ): Promise<void> {
    if (this._pendingWelcomes.size === 0) return;
    throwIfLoadAborted(signal);
    const expired = this._pendingWelcomes.pruneExpired(this._now());
    if (expired.length !== 0) {
      console.warn('Discarding stale buffered BeeKEM Welcomes', {
        count: expired.length,
      });
    }
    // Prune expired entries before copying one detached replay body at a time.
    const keys = this._pendingWelcomes.keysSnapshot();
    for (const key of keys) {
      throwIfLoadAborted(signal);
      const entry = this._pendingWelcomes.get(key);
      if (entry === undefined) continue;
      let message: CRDTSyncMessage<ChangesType>;
      try {
        message = this._syncMessageSerializer.deserializeSyncMessage(
          entry.body,
        );
      } catch {
        this._pendingWelcomes.delete(key);
        console.warn('Discarding undecodable buffered BeeKEM Welcome');
        continue;
      }
      const outcome = await this._evaluateAndApplyBeeKEMWelcome(message, {
        fromBuffer: true,
        failClosedOnCommitError,
        signal,
      });
      if (this._bootstrapLoadApplicationState === 'poisoned') return;
      throwIfLoadAborted(signal);
      if (outcome !== 'retry') {
        this._pendingWelcomes.delete(key);
        if (outcome === 'applied') {
          console.log(
            `Replayed buffered BeeKEM Welcome for ${this.documentPath} ` +
              `after readers-ACL update`,
          );
        } else {
          console.debug(
            `Discarded terminal buffered BeeKEM Welcome for ${this.documentPath}`,
          );
        }
      }
    }
  }

  /** Indirection so unit tests can stub the wall clock. */
  private _now(): number {
    return Date.now();
  }

  /**
   * Test/inspection helper: number of BeeKEM Welcomes currently parked
   * in the pending-welcomes buffer awaiting a readers-ACL update.
   *
   * @internal exposed only for unit tests.
   */
  public get pendingWelcomesCount(): number {
    this._assertBeeKEMForkSetup();
    return this._pendingWelcomes.size;
  }

  /**
   * Test/inspection helper: exact number of serialized Welcome bytes
   * retained by the pending-welcomes buffer.
   *
   * @internal exposed only for unit tests.
   */
  public get pendingWelcomesRetainedBytes(): number {
    this._assertBeeKEMForkSetup();
    return this._pendingWelcomes.retainedBytes;
  }

  /**
   * Test/inspection helper: returns a copy of the recorded invitation
   * epoch, or `undefined` if no Welcome has been processed (e.g.
   * founding member). The returned `Uint8Array` is a defensive copy so
   * external callers cannot mutate the document's internal state and
   * alter subsequent `since_invited` filtering behavior.
   */
  public get invitationEpoch(): Uint8Array | undefined {
    this._assertNoIncompleteBootstrapLoad();
    return this._invitationEpoch === undefined
      ? undefined
      : new Uint8Array(this._invitationEpoch);
  }

  /**
   * Remove a user as a valid reader. Users are identified by their public keys.
   *
   * The target must first be downgraded from writer. Revocation resolves the
   * target's identity-bound KEM key to one unique live BeeKEM leaf, stages any
   * reader-ACL delta, and performs the tree rotation on a clone. An already
   * absent ACL row does not suppress a still-live leaf: the cryptographic
   * removal proceeds.
   *
   * The new local epoch key is staged before publication. Every participating
   * provider must supply a commit claim: all fallible work finishes before
   * publication, then captured nonthrowing finalizers install ACL, keychain,
   * tree, and identity-cache state in one synchronous turn. A publication
   * failure after valid claims leaves compliant providers on their original
   * state. An invoked claim that throws or returns a malformed/asynchronous
   * record, or a finalizer that throws or returns a value, violates the provider
   * contract and poisons this document instance because partial application
   * cannot be ruled out.
   *
   * PathUpdateV2 delivery remains best effort after the local transition. A
   * surviving member that misses it needs an explicit recipient-bound recovery
   * or re-invitation; an ordinary load is encrypted under the unknown new key.
   * BeeKEM state is not persisted across restarts. These are cooperative
   * local-API invariants. Incoming raw ACL deltas are not yet checked against
   * replicated identity/KEM transition records.
   *
   * @param reader User's public key.
   * @throws If the BeeKEM tree has no record of this reader (e.g.
   *   `addReader` did not seed a leaf for them, or BeeKEM membership
   *   was lost). Callers must surface this rather than silently
   *   degrading: a removeReader that "succeeded" without rotating the
   *   key would leave the removed reader with full ongoing access.
   * @throws If identity/KEM/tree state is missing or divergent, a required
   *   commit claim is unavailable, or ACL publication fails.
   * @throws If the target is not an explicit reader and has no identity-bound
   *   KEM or leaf record, unless the live BeeKEM tree holds only the local
   *   leaf. Removing a non-member is not a no-op while any remote leaf
   *   remains, because the absent records cannot prove it was revoked.
   */
  public async removeReader(reader: PublicKey) {
    this._assertNoIncompleteBootstrapLoad();
    const snapshot = this._startMembershipPublicKeySnapshot(
      reader,
      'BeeKEM reader revocation',
    );
    return this._runStateMutation(async () => {
      const {
        publicKey: stableReader,
        serialized: serializedReader,
      } = await snapshot;
      return this._removeReaderUnlocked(stableReader, serializedReader);
    });
  }

  private async _removeReaderUnlocked(
    stableReader: PublicKey,
    serializedReader: string,
  ) {
    await this._ensureCurrentUserCanWrite();

    // Writers are implicit readers and must be downgraded first.
    if (
      (await retryACLConflict(() =>
        this._writers.check(stableReader),
      )) === true
    ) {
      throw new Error(
        `Cannot remove reader from "${this.documentPath}" while the target ` +
          'is still an authorized writer. Call removeWriter first, then ' +
          'removeReader to revoke read access and rotate the BeeKEM epoch.',
      );
    }

    const isExplicitReader =
      (await retryACLConflict(() =>
        this._readers.check(stableReader),
      )) === true;
    const recordedKemPublicKey =
      this._readerKemPublicKeys.get(serializedReader);
    const cachedLeafIndex = this._readerLeafIndices.get(serializedReader);

    // A completed prior removal clears both identity-bound caches. Preserve an
    // idempotent no-op only when the ACL and local cryptographic membership
    // evidence agree that there is nothing left to revoke.
    if (
      !isExplicitReader &&
      recordedKemPublicKey === undefined &&
      cachedLeafIndex === undefined
    ) {
      if (
        !this._beekemInitialized ||
        !this._beekem ||
        !this._beekem.hasOnlyLocalLiveLeaf()
      ) {
        throw new Error(
          `Cannot remove reader from "${this.documentPath}": the ACL and ` +
            'identity-bound BeeKEM caches are absent, but the live tree does ' +
            'not prove that every remote leaf has already been revoked.',
        );
      }
      return;
    }

    if (!this._beekemInitialized || !this._beekem) {
      throw new Error(
        `Cannot remove reader from "${this.documentPath}": BeeKEM tree has ` +
          `not been initialized. This is only possible if the local user is ` +
          `neither the founder nor has received a BeeKEM Welcome -- in either ` +
          `case the user should not be calling removeReader.`,
      );
    }
    const beekem = this._beekem;

    if (
      !recordedKemPublicKey ||
      recordedKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH
    ) {
      throw new Error(
        `Cannot remove reader from "${this.documentPath}": no valid ` +
          'identity-bound reader KEM public key is recorded locally, so ' +
          'cryptographic membership cannot be revoked safely.',
      );
    }

    const leafIndex = await beekem.findLeafByPublicKey(
      new Uint8Array(recordedKemPublicKey),
    );
    if (leafIndex === undefined) {
      throw new Error(
        `Cannot remove reader from "${this.documentPath}": the recorded KEM ` +
          'public key does not resolve to exactly one live, non-blanked ' +
          'BeeKEM leaf. Use an explicit recipient-bound recovery or ' +
          're-invitation flow to repair local membership state.',
      );
    }
    if (leafIndex === beekem.myLeafIndex) {
      throw new Error(
        `Cannot remove reader from "${this.documentPath}": the identity-bound ` +
          'KEM key resolves to the local BeeKEM leaf, not a remote member.',
      );
    }
    if (
      cachedLeafIndex !== undefined &&
      cachedLeafIndex !== leafIndex
    ) {
      throw new Error(
        `Cannot remove reader from "${this.documentPath}": the cached BeeKEM ` +
          'leaf does not match the unique live identity-bound leaf.',
      );
    }

    const preparedReaderRemoval = isExplicitReader
      ? await this._prepareReaderRemove(stableReader)
      : undefined;
    const stagedBeeKEM = beekem.clone();

    // 1. Blank the leaf and re-key our path. `removeMember` re-derives
    //    key material along the entire path and returns the
    //    `PathUpdateV2` to broadcast plus the new root secret. We use
    //    those return values directly -- no follow-up `update()` is
    //    needed (it would only discard `removeMember`'s fresh
    //    material in favour of yet-another rotation).
    const { pathUpdate, rootSecret } =
      await stagedBeeKEM.removeMember(leafIndex);

    // 2. Derive the new document key + 32-byte epoch ID from the root
    //    secret. **Hold these locally; do NOT install in the keychain
    //    yet.** Installing now would flip `_keychain.current()` to the
    //    new key, and the ACL-change broadcast in step 3 (which goes
    //    through `_makeChange`) would then encrypt the readers-ACL
    //    removal under the **new** key. Surviving readers would not
    //    yet have the new key (they get it from the PathUpdateV2 in
    //    step 4, delivered separately and possibly out of order
    //    relative to the gossipsub-broadcast ACL change), and so
    //    would be unable to decrypt the ACL change.
    //
    //    The full 32-byte ID is both what we put on the wire AND what
    //    the keychain stores: `keyIDLength` is 32 in the shipped
    //    providers (matches `deriveEpochIdFromRootSecret`), so there is
    //    no truncation step.
    const [newKey, derivedEpochId32] = await Promise.all([
      deriveDocumentKeyFromRootSecret(rootSecret),
      deriveEpochIdFromRootSecret(rootSecret),
    ]);

    const epochClaimCommit = await this._prepareReaderRevocationEpoch(
      derivedEpochId32,
      newKey as unknown as DocumentKey,
    );

    // Build every document-owned replacement before claiming either provider.
    // The commit turn below performs only captured finalizers and reference
    // swaps, so compliant providers cannot expose a fallible prefix.
    const committedReaderLeafIndices = new Map(this._readerLeafIndices);
    committedReaderLeafIndices.delete(serializedReader);
    const committedReaderKemPublicKeys = new Map(
      this._readerKemPublicKeys,
    );
    committedReaderKemPublicKeys.delete(serializedReader);
    const committedWelcomes = new Map(this._beekemWelcomeByLeaf);
    committedWelcomes.delete(leafIndex);
    const installBeeKEMRemoval = () => {
      this._beekem = stagedBeeKEM;
      this._readerLeafIndices = committedReaderLeafIndices;
      this._readerKemPublicKeys = committedReaderKemPublicKeys;
      this._beekemWelcomeByLeaf = committedWelcomes;
      this._readerRevocationCount++;
    };

    // Both method identities and their receivers were captured from data
    // properties before invocation. A custom provider cannot replace a method
    // between claim and finalization, and accessor-backed or async-shaped
    // claims are rejected without assimilating a hostile thenable.
    const readerCommit = preparedReaderRemoval
      ? this._claimPreparedCommit(
          preparedReaderRemoval.claimCommit,
          'Reader ACL commit claim',
        )
      : undefined;
    const epochCommit = this._claimPreparedCommit(
      epochClaimCommit,
      'Reader-revocation epoch commit claim',
    );
    const finalizeLocalRevocation = () => {
      this._loadResponseKeysVersion = (this._loadResponseKeysVersion ?? 0) + 1;
      if (readerCommit) {
        finalizePreparedCommitClaim(readerCommit, 'Reader ACL commit claim');
      }
      finalizePreparedCommitClaim(
        epochCommit,
        'Reader-revocation epoch commit claim',
      );
      installBeeKEMRemoval();
    };

    if (preparedReaderRemoval) {
      // Publish the ACL delta under the previous epoch. Once publication
      // resolves, `_makeChange` runs the composed finalizer before exposing the
      // new DAG head to local observers and poisons the instance if a custom
      // provider violates its nonthrowing finalizer contract.
      await this._publishPreparedReaderChange(
        preparedReaderRemoval,
        'removeReader',
        finalizeLocalRevocation,
      );
    } else {
      // The ACL row may already be absent while its BeeKEM leaf remains live.
      // There is no publication boundary in that recovery case, but epoch,
      // tree, and identity-cache state still finalize in one synchronous turn.
      try {
        finalizeLocalRevocation();
      } catch (error) {
        this._markDocumentStatePoisoned();
        throw error;
      }
    }

    // PathUpdateV2 delivery is best effort after the complete local transition.
    // A survivor that misses it needs recipient-bound recovery or a fresh
    // invitation; an ordinary load is encrypted under the unknown new key.
    try {
      await this._distributeBeeKEMPathUpdate(pathUpdate, derivedEpochId32);
    } catch {
      console.warn(
        'removeReader: PathUpdateV2 broadcast failed; ' +
          'BeeKEM state and the new key committed locally. Affected readers ' +
          'need explicit recipient-bound recovery or re-invitation.',
      );
    }
  }

  /**
   * @internal Revoke an invitation claimant whose acceptance was never
   * produced. It never received the document key from that invitation, so the
   * revocation frees the collaborator slot. Only a claimant that this replica
   * onboarded is touched: it must hold a local KEM binding that resolves to a
   * live remote leaf of this replica's tree, and every removal precondition
   * is checked before the demotion, in the same queued operation.
   */
  public async revokeUnacceptedInvitationMember(
    recipient: PublicKey,
  ): Promise<void> {
    this._assertNoIncompleteBootstrapLoad();
    const snapshot = this._startMembershipPublicKeySnapshot(
      recipient,
      'Invitation rollback',
    );
    const localWriterSnapshot = this._startMembershipPublicKeySnapshot(
      this._userPublicKey,
      'Invitation rollback local identity',
    );
    return this._runStateMutation(async () => {
      const { publicKey, serialized } = await snapshot;
      const kemPublicKey = this._readerKemPublicKeys.get(serialized);
      if (
        kemPublicKey === undefined ||
        !this._beekemInitialized ||
        this._beekem === null ||
        serialized === (await localWriterSnapshot).serialized
      ) {
        return;
      }
      const leafIndex = await this._beekem.findLeafByPublicKey(
        new Uint8Array(kemPublicKey),
      );
      const cachedLeafIndex = this._readerLeafIndices.get(serialized);
      if (
        leafIndex === undefined ||
        leafIndex === this._beekem.myLeafIndex ||
        (cachedLeafIndex !== undefined && cachedLeafIndex !== leafIndex)
      ) {
        return;
      }
      const [isReader, isWriter] = await Promise.all([
        retryACLConflict(() => this._readers.check(publicKey)),
        retryACLConflict(() => this._writers.check(publicKey)),
      ]);
      if (isWriter === true) {
        if (isReader !== true) return;
        await this._removeWriterUnlocked(
          publicKey,
          serialized,
          false,
          localWriterSnapshot,
        );
      }
      await this._removeReaderUnlocked(publicKey, serialized);
    });
  }

  private async _assertKemPublicKeyAvailableForNewLeaf(
    readerKemPublicKey: Uint8Array,
  ): Promise<void> {
    if (this._beekemInitialized && !this._canReplaceRevokedFounderTree()) {
      if (!this._beekem) {
        throw new Error(
          `[${this.documentPath}] addReader: BeeKEM is marked initialized ` +
            'but the live tree is unavailable, so KEM leaf uniqueness cannot ' +
            'be verified.',
        );
      }
      if (
        await this._beekem.hasLiveLeafWithPublicKey(
          new Uint8Array(readerKemPublicKey),
        )
      ) {
        throw new Error(
          `[${this.documentPath}] addReader: readerKemPublicKey is already ` +
            'owned by a live BeeKEM leaf. Each member must use a unique KEM ' +
            'public key.',
        );
      }
      return;
    }

    if (!this._kemPublicKeyRaw) {
      throw new Error(
        `[${this.documentPath}] addReader: the founder KEM public key is ` +
          'unavailable, so KEM leaf uniqueness cannot be verified.',
      );
    }
    if (equalBytes(this._kemPublicKeyRaw, readerKemPublicKey)) {
      throw new Error(
        `[${this.documentPath}] addReader: readerKemPublicKey matches the ` +
          'founder\'s BeeKEM leaf. Each member must use a unique KEM public key.',
      );
    }
  }

  /**
   * Prepare a reader registration on detached BeeKEM and cache state.
   *
   * The returned installer performs only reference swaps and runs at the
   * staged reader-ACL publication boundary. Until then, crypto or tree
   * failures leave live membership unchanged. The returned Welcome can be
   * sent inside the recipient-sealed envelope after the local commit.
   *
   * **Idempotency / re-send**: if the same reader is registered
   * again (`addReader` invoked twice with the same KEM key), the
   * method does NOT re-call `BeeKEM.addMember` (which would mutate
   * the tree and produce a Welcome that no longer matches the
   * joiner's actual leaf index). Instead it returns the cached
   * Welcome from `_beekemWelcomeByLeaf`, so `addReader` can re-send
   * the same Welcome bytes. If the cache is empty for the existing
   * leaf (writer restarted), `null` is returned and the caller falls
   * back to the existing "no BeeKEM bootstrap available" path, where
   * the recipient needs another recipient-bound Welcome or explicit
   * out-of-band recovery; an ordinary load cannot deliver the key.
   *
   * The path update produced by `BeeKEM.addMember` is not broadcast here.
   * Existing members therefore cannot safely track a second active joiner.
   * `addReader` enforces the initial-release founder-plus-one limit before
   * mutating the ACL; lifting that limit requires a verified add-side
   * PathUpdateV2 delivery and convergence path.
   */
  private async _prepareBeeKEMReaderRegistration(
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
  ): Promise<PreparedBeeKEMReaderRegistration> {
    // Validate the recipient KEM public key length BEFORE any state
    // mutation. Without this gate a malformed buffer would still be
    // recorded in `_readerKemPublicKeys` and seeded into the BeeKEM
    // leaf (via `crypto.subtle.importKey`), at which point WebCrypto
    // surfaces a low-signal `DataError` after we have already mutated
    // identity-keyed state. Fail fast here so callers (and `addReader`)
    // see a precise, actionable error before any commitment.
    if (readerKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH) {
      throw new Error(
        `[${this.documentPath}] _prepareBeeKEMReaderRegistration: readerKemPublicKey ` +
          `must be ${ECIES_P256_PUBLIC_KEY_LENGTH} bytes (SEC1-uncompressed ` +
          `P-256), got ${readerKemPublicKey.byteLength}`,
      );
    }

    const previousKemPublicKey =
      this._readerKemPublicKeys.get(serializedReader);
    if (
      previousKemPublicKey &&
      !equalBytes(previousKemPublicKey, readerKemPublicKey)
    ) {
      throw new Error(
        `[${this.documentPath}] _prepareBeeKEMReaderRegistration: this reader is ` +
          `already bound to a different KEM public key`,
      );
    }

    // Idempotency: if a leaf is already recorded (e.g. addReader was
    // re-invoked because the initial Welcome was dropped), we do NOT
    // call `BeeKEM.addMember` again -- that would mutate the tree
    // and produce a Welcome that no longer matches the joiner's
    // actual leaf index. Instead we return the cached Welcome (if
    // any) so the caller can re-send.
    const existingLeaf = this._readerLeafIndices.get(serializedReader);
    if (existingLeaf !== undefined) {
      if (!previousKemPublicKey) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: the existing reader ` +
            'leaf has no recoverable KEM binding',
        );
      }
      if (!this._beekemInitialized || !this._beekem) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: the cached reader ` +
            'leaf exists but the live BeeKEM tree is unavailable',
        );
      }
      const liveLeaf = await this._beekem.findLeafByPublicKey(
        new Uint8Array(readerKemPublicKey),
      );
      if (liveLeaf === this._beekem.myLeafIndex) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: cannot ` +
            'register a remote reader at the local BeeKEM leaf',
        );
      }
      if (liveLeaf !== existingLeaf) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: the cached reader ` +
            'leaf does not match the unique live KEM-key owner',
        );
      }
      const cachedWelcome = this._beekemWelcomeByLeaf.get(existingLeaf);
      if (!cachedWelcome) {
        throw new Error('Cannot resend BeeKEM Welcome without the complete cached tree');
      }
      return {
        welcome: copyBeeKEMWelcome(cachedWelcome),
      };
    }

    // The index map is only a cache. If the identity-to-KEM binding and live
    // tree still agree, recover the unique leaf before running the new-leaf
    // duplicate gate. This keeps an exact retry from rejecting its own leaf.
    if (previousKemPublicKey) {
      if (!this._beekemInitialized || !this._beekem) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: the existing reader ` +
            'KEM binding cannot be resolved because the live BeeKEM tree is ' +
            'unavailable',
        );
      }
      const recoveredLeaf = await this._beekem.findLeafByPublicKey(
        new Uint8Array(readerKemPublicKey),
      );
      if (recoveredLeaf === undefined) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: the existing reader ` +
            'KEM binding does not resolve to exactly one live BeeKEM leaf',
        );
      }
      if (recoveredLeaf === this._beekem.myLeafIndex) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: cannot ` +
            'register a remote reader at the local BeeKEM leaf',
        );
      }
      const committedReaderLeafIndices = new Map(this._readerLeafIndices);
      committedReaderLeafIndices.set(serializedReader, recoveredLeaf);
      const cachedWelcome = this._beekemWelcomeByLeaf.get(recoveredLeaf);
      if (!cachedWelcome) {
        throw new Error('Cannot resend BeeKEM Welcome without the complete cached tree');
      }
      return {
        welcome: copyBeeKEMWelcome(cachedWelcome),
        install: () => {
          this._readerLeafIndices = committedReaderLeafIndices;
        },
      };
    }

    // A KEM key is a unique live-leaf identifier. The onboarding path
    // performs the same check before its ACL mutation; this second gate covers
    // retries where the ACL row exists but no identity cache survived.
    await this._assertKemPublicKeyAvailableForNewLeaf(readerKemPublicKey);

    // Bootstrap the local BeeKEM tree if needed. On the founder's first
    // onboarding, or the first after every remote leaf was revoked, this
    // initializes leaf 0 with the founder's KEM key pair. On a non-founder
    // writer this branch is invalid (writers other than the founder must
    // themselves have been bootstrapped via a Welcome before they can
    // register readers).
    //
    // Defense-in-depth gate: the caller path through `addReader`
    // already rejects a joined writer before running `_makeChange`, so by
    // the time we reach here `_createdLocally` must identify the genuine
    // founder. A future caller that invokes this preparation helper
    // outside `addReader` without that provenance would silently
    // create a divergent founder tree on a peer that already has
    // shared state. Throw rather than spawn the rogue tree; the
    // upstream `addReader` gate's recovery message points at the
    // right path.
    let beekem: BeeKEM;
    if (!this._beekemInitialized || this._canReplaceRevokedFounderTree()) {
      if (!this._createdLocally) {
        throw new Error(
          `[${this.documentPath}] _prepareBeeKEMReaderRegistration: cannot ` +
            `initialize a fresh founder BeeKEM tree because the local ` +
            `replica did not create this document locally. A ` +
            `joined writer must bootstrap via a signed invitation acceptance ` +
            `before they can register ` +
            `readers cryptographically.`,
        );
      }
      if (!this._kemKeyPair) {
        throw new Error(
          `[${this.documentPath}] BeeKEM founder initialization requires a ` +
            'KEM key pair installed via setKemKeyPair.',
        );
      }
      beekem = new BeeKEM();
      await beekem.initialize(
        this._kemKeyPair.privateKey,
        this._kemKeyPair.publicKey,
      );
    } else {
      if (!this._beekem) {
        throw new Error(
          `[${this.documentPath}] BeeKEM tree is not initialized; ` +
            'cannot register a new reader.',
        );
      }
      beekem = this._beekem.clone();
    }
    if (beekem.memberCount >= 2) {
      throw new Error(
        `[${this.documentPath}] _prepareBeeKEMReaderRegistration: cannot add another ` +
          'leaf when the exact existing reader Welcome is unavailable',
      );
    }

    // Import the reader's own KEM public key as their leaf. This is
    // critical for joiner-side decryption: `BeeKEM.processWelcome`
    // uses the leaf private key (held by the joiner) to decrypt the
    // first path-key encryption in the Welcome. If the leaf were
    // seeded with a placeholder key the joiner could never bootstrap.
    //
    // Imported as `extractable=true`: BeeKEM's tree-hash computation
    // (`_computeTreeHashV2`) calls `exportKey('raw', publicKey)` over
    // every non-blanked tree node, so a non-extractable leaf public
    // key would crash subsequent `addMember` / `removeMember` calls.
    // `importEciesPublicKey` defaults to non-extractable for ECIES
    // recipient-key use, where extractability is wasted; for BeeKEM
    // leaf use we need the extractable variant.
    const memberPublicKey = await crypto.subtle.importKey(
      'raw',
      readerKemPublicKey as unknown as BufferSource,
      { name: 'ECDH', namedCurve: 'P-256' },
      true, // extractable
      [],
    );
    const result = await beekem.addMember(memberPublicKey);
    const committedReaderKemPublicKeys = new Map(
      this._readerKemPublicKeys,
    );
    committedReaderKemPublicKeys.set(
      serializedReader,
      new Uint8Array(readerKemPublicKey),
    );
    // `BeeKEMWelcomeV2.leafIndex` is the node index of the new leaf
    // (even-numbered slot in the tree-math layout), which is exactly
    // what `removeMember` consumes.
    const committedReaderLeafIndices = new Map(this._readerLeafIndices);
    committedReaderLeafIndices.set(
      serializedReader,
      result.welcome.leafIndex,
    );
    // Cache the Welcome under its leaf index so a subsequent
    // `addReader` re-invocation can re-emit it without mutating the
    // tree. Keyed by leaf index (not identity) so revocation can
    // clear the cache atomically when the leaf is blanked.
    const committedWelcomes = new Map(this._beekemWelcomeByLeaf);
    committedWelcomes.set(
      result.welcome.leafIndex,
      copyBeeKEMWelcome(result.welcome),
    );
    const welcomeForCaller = copyBeeKEMWelcome(result.welcome);
    return {
      welcome: welcomeForCaller,
      install: () => {
        this._beekem = beekem;
        this._beekemInitialized = true;
        this._readerKemPublicKeys = committedReaderKemPublicKeys;
        this._readerLeafIndices = committedReaderLeafIndices;
        this._beekemWelcomeByLeaf = committedWelcomes;
      },
    };
  }

  /**
   * Broadcast a BeeKEM `PathUpdateV2` to every connected peer over the
   * `beekemPathUpdateV2` protocol. Used by `removeReader` after a
   * successful `removeMember` rotation (the leaf-blank + path re-key
   * are both performed inside `removeMember`; no follow-up
   * `BeeKEM.update()` call is involved).
   *
   * Wire format starts with a 4-byte big-endian
   * document-path length, the UTF-8 path bytes, then the serialized
   * sync message body (which carries the `pathUpdate` /
   * `pathUpdateEpochId` / `signature` fields). The message is
   * **writer-signed unconditionally** (independent of the swarm-wide
   * `enableSigning` toggle) so a malicious peer cannot inject a
   * forged PathUpdateV2 that steers surviving readers onto an
   * attacker-controlled ratchet state.
   *
   * Best-effort fan-out: each failed dial is logged but does not
   * abort the broadcast. A surviving reader that misses the
   * PathUpdateV2 cannot recover the new epoch with an ordinary load;
   * recovery requires a recipient-bound re-invitation or explicit
   * key-recovery flow.
   */
  private async _distributeBeeKEMPathUpdate(
    pathUpdate: PathUpdateV2,
    pathUpdateEpochId: Uint8Array,
  ): Promise<void> {
    const message: CRDTSyncMessage<ChangesType> = {
      documentId: this.documentPath,
      signatureContext: 'beekem-path-update-v2',
      pathUpdate: serializePathUpdateV2ForWire(pathUpdate),
      pathUpdateEpochId,
    };

    // Always writer-sign (mirrors the BeeKEM Welcome flow). Signing
    // is mandatory here: an unsigned PathUpdateV2 would let any
    // connected peer rewrite every surviving reader's BeeKEM state.
    message.signature = await this._signAsWriterUnconditional(message);

    const serialized = this._syncMessageSerializer.serializeSyncMessage(message);

    const payload = this._buildPathPrefixedFrame(
      'BeeKEM PathUpdateV2',
      serialized,
    );

    const peers =
      this.swarm.heliaNode.libp2p
        .getConnections()
        ?.map((x) => x.remoteAddr) ?? [];

    const failedPeers: string[] = [];
    for (const peer of peers) {
      try {
        const stream = await this.libp2p.dialProtocol(peer, [beekemPathUpdateV2], {
            runOnLimitedConnection: true,
          });
        await writeStream(stream, [payload]);
      } catch (err) {
        failedPeers.push(peer.toString());
        console.warn(
          `Failed to send BeeKEM PathUpdateV2 to peer:`,
          peer.toString(),
          err,
        );
      }
    }

    if (failedPeers.length > 0) {
      console.warn(
        `BeeKEM PathUpdateV2 failed to reach ${failedPeers.length} peer(s).`,
        'Affected peers cannot decrypt subsequent messages until they receive a recipient-bound re-invitation or other explicit recovery; reloading the document does not deliver the key.',
      );
    }
  }

  /**
   * Handle an inbound `beekemPathUpdateV2` payload (already
   * de-framed of the path-prefix header by the shared handler in
   * `peerborne.ts`).
   *
   * Validates the writer signature, deserializes the carried
   * `PathUpdateV2`, applies it to the local BeeKEM tree via
   * `processPathUpdate`, and installs the resulting document key
   * under the supplied epoch ID. Mirrors the wire framing used by
   * `handleBeeKEMWelcomeRequestData`.
   *
   * SECURITY: the writer signature is **always** verified, regardless
   * of the swarm-wide `enableSigning` toggle. An unsigned or
   * invalid-signature PathUpdateV2 is dropped without applying any
   * state change. The receiver also validates that the epoch ID it
   * derives locally matches the sender's `pathUpdateEpochId` -- a
   * mismatch indicates either a peer with stale local BeeKEM state
   * or a tampered payload, and is treated as a hard error.
   *
   * @internal Invoked by the shared protocol handler in `peerborne.ts`.
   */
  public async handleBeeKEMPathUpdateRequestData(
    payload: Uint8Array,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    if (this._coordinated)
      throw new Error('Legacy document operations are unavailable in coordinated mode');
    return this._runStateMutation(async () => {
      if (!isSharedProtocolHandlerActive(admission)) return;
      await this._handleBeeKEMPathUpdateRequestDataUnlocked(
        payload,
        admission,
      );
    });
  }

  private async _handleBeeKEMPathUpdateRequestDataUnlocked(
    payload: Uint8Array,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    try {
      if (this._isStateApplicationBlocked()) return;
      let message: CRDTSyncMessage<ChangesType>;
      try {
        const stablePayload = copyUnsharedUint8Array(
          payload,
          1,
          MAX_SHARED_PROTOCOL_REQUEST_BYTES,
          'BeeKEM PathUpdateV2 message',
        );
        message = snapshotSyncMessageForContext<ChangesType>(
          this._syncMessageSerializer.deserializeSyncMessage(stablePayload),
          'beekem-path-update-v2',
        );
      } catch {
        console.warn('Dropping malformed BeeKEM PathUpdateV2');
        return;
      }

      // Defense-in-depth against misrouted payloads (the shared
      // handler already routes by document path).
      if (message.documentId !== this.documentPath) {
        console.warn('Ignoring BeeKEM PathUpdateV2 for the wrong document');
        return;
      }

      if (!message.pathUpdate) {
        console.warn('Dropping BeeKEM PathUpdateV2 without an update payload');
        return;
      }
      let senderEpochId32: Uint8Array;
      try {
        senderEpochId32 = copyUnsharedUint8Array(
          message.pathUpdateEpochId,
          EPOCH_ID_LENGTH,
          EPOCH_ID_LENGTH,
          'BeeKEM PathUpdateV2 epoch ID',
        );
      } catch {
        console.warn('Dropping BeeKEM PathUpdateV2 with a missing or invalid epoch ID');
        return;
      }

      // Writer signature is mandatory.
      const authentication = await this._authenticateMembershipMessage(
        message,
        'beekem-path-update-v2',
      );
      if (authentication.kind !== 'authenticated') {
        console.warn(
          {
            'missing-signature': 'Dropping BeeKEM PathUpdateV2 without a signature',
            malformed: 'Dropping malformed BeeKEM PathUpdateV2',
            'invalid-signature': 'Dropping BeeKEM PathUpdateV2 with an invalid signature',
            changed: 'Dropping BeeKEM PathUpdateV2 after payload or writer ACL changed during verification',
          }[authentication.kind],
        );
        return;
      }
      const { writerKeysVersion } = authentication;

      let pathUpdate: PathUpdateV2;
      try {
        pathUpdate = deserializePathUpdateV2FromWire(message.pathUpdate);
      } catch {
        console.warn('Dropping malformed authenticated BeeKEM PathUpdateV2');
        return;
      }

      // Apply the path update to the local BeeKEM tree. Two failure
      // modes need different handling here:
      //
      //  - **No local BeeKEM state at all**: this peer has not gone
      //    through founder bootstrap or processed a Welcome yet, so
      //    initializing a fresh founder tree on the fly would only
      //    produce a different root than the sender's. The
      //    epoch-ID gate further down would reject it, but that
      //    would also do unnecessary cryptographic work and (worse)
      //    leave a stranded fresh tree behind for the next
      //    PathUpdateV2 to confuse. Drop the message explicitly and
      //    log. A document load cannot recover the key because the
      //    load response is encrypted under it; the peer needs a
      //    recipient-bound Welcome or another explicit key-recovery
      //    path.
      //
      //  - **Stale local state**: `processPathUpdate` throws (the
      //    sender's path doesn't intersect our blanked path, or
      //    our tree state has drifted). Surface the failure but
      //    do not crash the inbound handler.
      if (!this._beekemInitialized || !this._beekem) {
        console.warn(
          'Dropping BeeKEM PathUpdateV2 without initialized local BeeKEM state',
        );
        return;
      }
      let signedBySenderLeafOwner: boolean;
      try {
        signedBySenderLeafOwner = await this._isSignedBySenderLeafOwner(
          pathUpdate.senderLeafIndex,
          authentication,
        );
      } catch {
        signedBySenderLeafOwner = false;
      }
      if (!signedBySenderLeafOwner) {
        console.warn(
          'Dropping BeeKEM PathUpdateV2 not signed by its sender leaf owner',
        );
        return;
      }
      const parentBeeKEM = this._beekem;
      const parentGeneration = parentBeeKEM.generation;
      const beekem = parentBeeKEM.clone();
      let rootSecret: Uint8Array;
      let disposition: 'applied' | 'duplicate';
      try {
        // Members join only through this replica's own addMember and leave
        // only through its own removeReader. A remote update that adds or
        // blanks a leaf could plant one its signer controls, and one that
        // replaces the signer's leaf key would hide that leaf from the
        // identity-bound lookup removeReader uses to revoke it.
        ({ rootSecret, disposition } =
          await beekem.processPathUpdateTransactionally(
            pathUpdate,
            async (appliedRoot, appliedDisposition) => ({
              rootSecret: appliedRoot,
              disposition: appliedDisposition,
            }),
            { fixedLeaves: true },
          ));
      } catch (error) {
        if (error instanceof BeeKEMCompetingEpochError) {
          const stop = () => {
            if (
              this._bootstrapLoadApplicationState === 'pending' ||
              this._bootstrapLoadApplicationState === 'poisoned' ||
              this._beekem !== parentBeeKEM ||
              parentBeeKEM.generation !== parentGeneration ||
              this._writerKeysVersion !== writerKeysVersion
            ) {
              return;
            }
            this._competingBeeKEMGeneration = error.generation;
            this._markDocumentStatePoisoned();
            console.warn(
              'Stopped document after an authenticated competing BeeKEM epoch',
            );
            if (this._beekemForkGuard) {
              const persisted = this._beekemForkGuard.quarantine(error.generation);
              // Close drains this queue and therefore must run outside its slot.
              void this.close().catch(() => {});
              return persisted.catch(() => {
                console.warn('Unable to confirm the durable BeeKEM fork stop');
              });
            }
          };
          if (this._beekemForkGuard) {
            // This frame entered the queue while the stream was active. Its
            // authenticated local safety stop survives later stream expiry.
            await stop();
          } else {
            await runSharedProtocolMutation(admission, stop);
          }
        } else {
          console.warn('Failed to apply BeeKEM PathUpdateV2');
        }
        return;
      }
      if (this._writerKeysVersion !== writerKeysVersion) {
        console.warn('Dropping BeeKEM PathUpdate after writer ACL changed');
        return;
      }

      // Validate the sender's epoch ID against our locally-derived
      // value. The wire carries the FULL 32-byte HKDF output and the
      // keychain installs under the same 32-byte ID -- no truncation
      // step on either side, so the wire-format and storage key are
      // byte-identical to what both ends will key on for future
      // encrypted-block lookups.
      const localEpochId32 = await deriveEpochIdFromRootSecret(rootSecret);
      if (!equalBytes(localEpochId32, senderEpochId32)) {
        console.warn('Dropping BeeKEM PathUpdateV2 with a mismatched epoch ID');
        return;
      }
      // The committed tree already applied this exact update together with
      // its epoch key, so a redelivery has nothing left to install.
      if (disposition === 'duplicate') {
        console.debug('Ignoring duplicate BeeKEM PathUpdateV2');
        return;
      }

      const newKey = await deriveDocumentKeyFromRootSecret(rootSecret);
      let epochClaimCommit: CapturedDataMethod;
      try {
        const prepareEpochKey = capturePreparedDataMethod(
          this._keychain,
          'prepareEpochKey',
          'PathUpdateV2 keychain prepareEpochKey',
        );
        const preparedEpoch = await documentReflectApply(
          prepareEpochKey.method,
          prepareEpochKey.receiver,
          [localEpochId32, newKey as unknown as DocumentKey],
        );
        epochClaimCommit = capturePreparedDataMethod(
          preparedEpoch,
          'claimCommit',
          'Prepared PathUpdateV2 epoch claimCommit',
        );
      } catch {
        console.error('Failed to stage BeeKEM-derived epoch key');
        return;
      }
      if (this._writerKeysVersion !== writerKeysVersion) {
        console.warn('Dropping BeeKEM PathUpdate after writer ACL changed');
        return;
      }

      try {
        const committed = await runSharedProtocolMutation(admission, () => {
          const currentGeneration = this._beekem?.generation;
          const incomingGeneration = beekem.generation;
          if (
            currentGeneration == null ||
            incomingGeneration == null ||
            !canCommitBeeKEMPathUpdate(
              currentGeneration,
              incomingGeneration,
              this._beekem === parentBeeKEM && currentGeneration === parentGeneration,
              this._writerKeysVersion === writerKeysVersion,
            )
          ) {
            throw new Error('BeeKEM parent or writer ACL changed before PathUpdate commit');
          }
          const epochCommit = this._claimPreparedCommit(
            epochClaimCommit,
            'PathUpdateV2 epoch commit claim',
          );
          try {
            finalizePreparedCommitClaim(
              epochCommit,
              'PathUpdateV2 epoch commit claim',
            );
            this._beekem = beekem;
          } catch (error) {
            this._markDocumentStatePoisoned();
            throw error;
          }
        });
        if (!committed.admitted) return;
      } catch {
        console.error('Failed to install BeeKEM-derived epoch key');
        return;
      }

      console.log('Installed BeeKEM-derived epoch key via PathUpdateV2');
    } catch {
      console.error('Shared BeeKEM PathUpdateV2 handling failed');
    }
  }

}
