import {
  CoordinatedDocument,
  type CoordinatedAuthorityUpdateResult,
  type CoordinatedDocumentOptions,
} from './coordinated-document.js';
import {
  CATCH_UP_MIN_RETRY_MS,
  CoordinatedTransportSession,
  gossipSender,
  unrefTimer,
  type SecurityPublicationReport,
} from './coordinated-transport-session.js';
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
import {
  MAX_SNAPSHOT_INCLUDES,
  buildSnapshotSignaturePayload,
  snapshotIdentity,
} from './snapshot-signature-payload.js';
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
  isSnapshotBoundary,
  type CheckpointChanges,
  type CheckpointDocumentForm,
  type DocumentCheckpoint,
  type DocumentCheckpointState,
} from './document-checkpoint.js';
import {
  awaitLoadWork,
  consumeDocumentChangeFetchBytes,
  retryLoadACLConflict,
  throwIfLoadAborted,
  type BeeKEMWelcomeApplicationOutcome,
  type CapturedCommitFinalizer,
  type CapturedDataMethod,
  type CapturedPreparedReaderChange,
  type CapturedPreparedWriterChange,
  type DocumentChangeFetchBudget,
  type InvitationBootstrapCapacityPlan,
  type LoadResponseState,
  type PostPublishCommit,
  type PreparedBeeKEMReaderRegistration,
} from './document-prepared-commit.js';
import {
  decodeEncryptedDocumentBlock,
  decryptDocumentBlock,
  getEncryptedDocumentBlock,
  payloadAAD,
  putEncryptedDocumentBlock,
  readEncryptedDocumentBlock,
  type DocumentBlockStoreHost,
} from './document-block-store.js';
import {
  buildCheckpointDocument,
  exportDocumentCheckpoint,
  exportEncryptedDocumentCheckpoint,
  exportPlaintextDocumentCheckpoint,
  restoreEncryptedDocumentCheckpoint,
  restorePlaintextDocumentCheckpoint,
  type DocumentCheckpointHost,
} from './document-checkpoint-session.js';
import {
  InvitationStateIncompleteError,
  acceptDocumentInvitationBootstrap,
  activateAcceptedDocumentInvitationBootstrap,
  assertAcceptedDocumentInvitationMembership,
  assertCanCreateInitialDocumentInvitation,
  assertDocumentInitialInvitationCapacityProfile,
  assertDocumentInvitationStateComplete,
  buildDocumentInvitationBootstrap,
  buildDocumentInvitationBootstrapUnlocked,
  canReplaceRevokedFounderTree,
  documentInvitationCheckpointMark,
  initialDocumentInvitationMembershipState,
  invitationBeeKEMMemberCount,
  prepareDocumentInvitationBootstrapCapacity,
  type DocumentInvitationBootstrapHost,
  type InvitationBootstrapBlockRetention,
  type InvitationBootstrapBundle,
} from './document-invitation-bootstrap.js';
import {
  acceptsDocumentBeeKEMWelcome,
  assertDocumentKemPublicKeyAvailableForNewLeaf,
  bufferDocumentPendingWelcome,
  distributeDocumentBeeKEMPathUpdate,
  drainDocumentPendingWelcomesUnlocked,
  evaluateAndApplyDocumentBeeKEMWelcome,
  handleDocumentBeeKEMPathUpdateRequestDataUnlocked,
  handleDocumentBeeKEMWelcomeRequestDataUnlocked,
  prepareDocumentBeeKEMReaderRegistration,
  sendDocumentBeeKEMWelcome,
  setDocumentKemKeyPairUnlocked,
  type DocumentBeeKEMSessionHost,
} from './document-beekem-session.js';
import {
  admitDocumentACLChange,
  admitDocumentACLEntries,
  admitDocumentAuthoredChange,
  admitDocumentAuthoredChanges,
  attachDocumentSnapshotActors,
  authorDocumentACLChange,
  authorDocumentLocalChange,
  bareDocumentSnapshotState,
  bindDocumentACLActor,
  createNewDocumentLocalActor,
  deriveDocumentActorBindings,
  getAdmittedACLOutcome,
  getChangeAuthorKey,
  getCurrentWriterAuthorities,
  getDocumentACLBindings,
  getDocumentActorBinding,
  getLocalSignerAuthority,
  prepareDocumentLocalActor,
  recordDocumentActorBindings,
  rememberDocumentACLAdmission,
  reserveDocumentActor,
  restoreDocumentACLActorBindings,
  stageDocumentACLChange,
  verifyDocumentACLChange,
  verifyDocumentActorRegistration,
  verifyDocumentAuthoredChange,
  verifyDocumentSnapshotActors,
  type DocumentActorAuthorshipHost,
} from './document-actor-authorship.js';
import {
  LastWriterRemovalError,
  addDocumentReader,
  addDocumentReaderUnlocked,
  addDocumentWriter,
  addDocumentWriterUnlocked,
  captureDocumentPreparedWriterChange,
  claimDocumentPreparedCommit,
  getDocumentReaders,
  getDocumentWriterKeys,
  getDocumentWriters,
  hasOtherDocumentWriter,
  mergeDocumentWriters,
  prepareDocumentReaderAdd,
  prepareDocumentReaderRemove,
  prepareDocumentReaderRevocationEpoch,
  prepareDocumentWriterAdd,
  prepareDocumentWriterRemove,
  publishDocumentPreparedReaderChange,
  publishDocumentPreparedWriterChange,
  removeDocumentReader,
  removeDocumentReaderUnlocked,
  removeDocumentWriter,
  removeDocumentWriterUnlocked,
  revokeUnacceptedDocumentInvitationMember,
  runDocumentWriterMutation,
  snapshotDocumentMembershipPublicKey,
  startDocumentMembershipPublicKeySnapshot,
  type DocumentMembershipHost,
  type RemoveWriterOptions,
} from './document-membership-manager.js';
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
import {
  type DocumentCompactionHost,
  documentCompactionUnservableChanges,
  documentCompactionCaptureLoadResponseState,
  documentCompactionCoverUnservableChangesUnlocked,
  documentCompactionCoverLoadResponsesUnlocked,
  documentCompactionCoversLoadInline,
  documentCompactionRequestLoadCoverageUnlocked,
  documentCompactionStartLoadCoverage,
  documentCompactionUncarriedACLTips,
  documentCompactionMaybeCompact,
  documentCompactionChangeFrameBytes,
  documentCompactionNodeFrameBytes,
  documentCompactionSizeBoundKeepCount,
  documentCompactionCompactRetainedTree,
  documentCompactionPruneChanges,
  documentCompactionGcPrunedBlocks,
  documentCompactionBuildSnapshotSignPayload,
  documentCompactionSnapshotId,
  documentCompactionHoldsSnapshotState,
  documentCompactionSnapshotsHeld,
  documentCompactionSnapshot,
  documentCompactionCollectGarbage,
  documentCompactionSnapshotUnlocked,
} from './document-compaction.js';
import {
  type DocumentSyncRequestsHost,
  documentSyncRequestsSubscribeToAntiEntropy,
  documentSyncRequestsUnsubscribeFromAntiEntropy,
  documentSyncRequestsLocalPeerId,
  documentSyncRequestsHoldsChange,
  documentSyncRequestsStartAntiEntropy,
  documentSyncRequestsEmitAntiEntropy,
  documentSyncRequestsRequestSync,
  documentSyncRequestsPublishSyncRequest,
  documentSyncRequestsObserveSyncRequestClock,
  documentSyncRequestsSyncRequestCanBeAdmitted,
  documentSyncRequestsVerifySyncRequest,
  documentSyncRequestsCanLoadFromSoleWriter,
  documentSyncRequestsIsSoleWriter,
  documentSyncRequestsSyncRequestRole,
  documentSyncRequestsObserveSyncRequest,
  documentSyncRequestsHandleSyncRequest,
  documentSyncRequestsServableLatestSnapshotUnlocked,
  documentSyncRequestsPublishLoadNotice,
  documentSyncRequestsLoadNoticeAllowed,
  documentSyncRequestsLoadNoticeRole,
  documentSyncRequestsLoadNoticeAnswersOwnRequest,
  documentSyncRequestsHandleLoadNotice,
  documentSyncRequestsIsHead,
  documentSyncRequestsUnheldTip,
  documentSyncRequestsCarriedTip,
  documentSyncRequestsHoldFrame,
  documentSyncRequestsHeldFrameFor,
  documentSyncRequestsServeHeldFrame,
  documentSyncRequestsPublishSyncBytes,
} from './document-sync-requests.js';
import {
  type DocumentLoadResponderHost,
  documentLoadResponderMayServeDocumentLoad,
  documentLoadResponderLoadResponseRevision,
  documentLoadResponderLoadResponseFootprint,
  documentLoadResponderAdvertisedLoadResponses,
  documentLoadResponderAdvertisedLoadResponse,
  documentLoadResponderCreateLoadResponsePlan,
  documentLoadResponderLoadResponseManifestHash,
  documentLoadResponderHandleLoadRequestData,
  documentLoadResponderHandleInvitationCatchUpRequestData,
  documentLoadResponderIsLoadRequestAddressedHere,
  documentLoadResponderIsLoadRequesterAuthorized,
  documentLoadResponderLoadRequester,
  documentLoadResponderSendAuthorizedLoadResponse,
  documentLoadResponderHandleLoadRequestDataInternal,
  documentLoadResponderHandleSnapshotLoadRequestData,
  documentLoadResponderHandleSecurityAdvertiseRequestData,
  documentLoadResponderLoadResponseSnapshotBytes,
  documentLoadResponderLoadResponseSnapshotFits,
  documentLoadResponderLoadResponseFits,
  documentLoadResponderServedSnapshotVerifies,
  documentLoadResponderIsSnapshotServable,
  documentLoadResponderIsServedSnapshotSignedByServedWriter,
} from './document-load-responder.js';
export { MAX_DOCUMENT_LOAD_RESPONSE_SIZE } from './document-load-responder.js';
import {
  type DocumentLoadClientHost,
  documentLoadClientShuffledPeers,
  documentLoadClientCaptureLoadSession,
  documentLoadClientAddressLoadSession,
  documentLoadClientSerializeInitialLoadRequest,
  documentLoadClientAssertLoadWriterVersion,
  documentLoadClientWritersEstablishedByLoadResponse,
  documentLoadClientCitedACLNodes,
  documentLoadClientSendLoadRequestAndSync,
  documentLoadClientProbeSecurityAdvertise,
  documentLoadClientRaceSecurityAdvertiseProbe,
  documentLoadClientPeerIdOf,
  documentLoadClientLoadInvitationCatchUp,
  documentLoadClientLoad,
  documentLoadClientLoadAuthenticated,
} from './document-load-client.js';
import {
  type DocumentDagSyncHost,
  type DocumentChangeFetchOptions,
  type QueuedGossipFrame,
  type PlannedGossipFrame,
  type RemoteChangeBatch,
  documentDagSyncMergeSyncTree,
  documentDagSyncHoldsBlock,
  documentDagSyncHasIntegrated,
  documentDagSyncIsWaiting,
  documentDagSyncHasDiscarded,
  documentDagSyncHoldsWaitingChange,
  documentDagSyncIsDelivered,
  documentDagSyncNoteWaiting,
  documentDagSyncNoteRefusedChange,
  documentDagSyncNoteMissingChange,
  documentDagSyncStopWaitingFor,
  documentDagSyncBlocksReferences,
  documentDagSyncRecordRemoteChange,
  documentDagSyncRecordIntegratedWaitingChanges,
  documentDagSyncRememberWaitingNodes,
  documentDagSyncAdoptWaitingNode,
  documentDagSyncSettleDeliveredTree,
  documentDagSyncRefreshServedTree,
  documentDagSyncApplyRemoteChanges,
  documentDagSyncEndRemoteBatch,
  documentDagSyncSettleRemoteBatch,
  documentDagSyncRebuildRemoteBatch,
  documentDagSyncRevertRemoteBatchFrame,
  documentDagSyncTrimKnownChanges,
  documentDagSyncSyncDocumentChanges,
  documentDagSyncRefreshLastSyncMessageFromSync,
  documentDagSyncCollectACLFromTree,
  documentDagSyncApplyCollectedACL,
  documentDagSyncMergeRemoteACL,
  documentDagSyncMergeACL,
  documentDagSyncHoldACLChange,
  documentDagSyncMergeReadyHeldACL,
  documentDagSyncApplyACLFromTree,
  documentDagSyncMergeReaders,
  documentDagSyncSync,
  documentDagSyncSyncGossipMessage,
  documentDagSyncQueueGossipFrame,
  documentDagSyncClaimQueuedGossipFrames,
  documentDagSyncApplyGossipFrames,
  documentDagSyncAdmitsQueuedGossipFrame,
  documentDagSyncSettleGossipFrame,
  documentDagSyncApplyGossipFrame,
  documentDagSyncPlanRemoteBatch,
  documentDagSyncApplyRemoteBatch,
  documentDagSyncVerifyOrdinarySyncSignature,
  documentDagSyncUnknownDeferredCids,
  documentDagSyncOrdersAfterLatestSnapshot,
  documentDagSyncSyncValidatedProtocolMessage,
  documentDagSyncSyncInvitationBootstrapWithKeychain,
  documentDagSyncHoldsSnapshotFrom,
  documentDagSyncSerializeUnsignedForVerification,
  documentDagSyncCountChangesAppliedAboveSnapshot,
  documentDagSyncSyncUnlocked,
} from './document-dag-sync.js';
export { MAX_WAITING_REMOTE_CHANGES } from './document-dag-sync.js';
import {
  type DocumentLocalChangesHost,
  type DocumentUpdateNotification,
  documentLocalChangesDispatchUpdateHandlers,
  documentLocalChangesPrepareRemoteUpdateNotification,
  documentLocalChangesAppendRemoteUpdateNotificationTask,
  documentLocalChangesEnqueueRemoteUpdateNotification,
  documentLocalChangesFireRemoteUpdateHandlers,
  documentLocalChangesFireOrDeferRemoteUpdateHandlers,
  documentLocalChangesPrepareDeferredBootstrapRemoteUpdateNotification,
  documentLocalChangesFireLocalUpdateHandlers,
  documentLocalChangesReportLocalUpdateHandlerFailure,
  documentLocalChangesMakeChange,
  documentLocalChangesMakeChangeOnce,
  documentLocalChangesReportDeliveryFailure,
  documentLocalChangesSetDeliveryFailure,
  documentLocalChangesConfirmDelivery,
  documentLocalChangesNoteMemberPeer,
  documentLocalChangesConfirmDeliveryByMessage,
  documentLocalChangesStartChange,
  documentLocalChangesAddChange,
  documentLocalChangesEndChange,
  documentLocalChangesEndChangeUnlocked,
  documentLocalChangesChange,
  documentLocalChangesChangeUnlocked,
  documentLocalChangesCommitLocalChange,
  documentLocalChangesRestoreDocumentBeforeChange,
  documentLocalChangesRetireAfterUnrecoverableRollback,
  documentLocalChangesRetireAfterOversizedLocalChange,
  documentLocalChangesApplyLocalChange,
  documentLocalChangesHistorySize,
  documentLocalChangesLoadChangeBlock,
  documentLocalChangesHasChange,
} from './document-local-changes.js';
export type { HistoryVisibility } from './invitation-policy.js';

export type { SecurityPublicationReport };

export {
  InvitationStateIncompleteError,
  type InvitationBootstrapBlockRetention,
  type InvitationBootstrapBundle,
} from './document-invitation-bootstrap.js';
export {
  LastWriterRemovalError,
  type RemoveWriterOptions,
} from './document-membership-manager.js';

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

const invitationBootstrapContinuationBrand = Symbol(
  'invitation-bootstrap-continuation-brand',
);

export interface InvitationBootstrapContinuation {
  readonly [invitationBootstrapContinuationBrand]: true;
}

function createInvitationBootstrapContinuation(): InvitationBootstrapContinuation {
  return Object.freeze({
    [invitationBootstrapContinuationBrand]: true as const,
  });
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
    return setDocumentKemKeyPairUnlocked(
      this as unknown as DocumentBeeKEMSessionHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      keyPair,
    );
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
    return assertCanCreateInitialDocumentInvitation(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
    );
  }

  private _canReplaceRevokedFounderTree(): boolean {
    return canReplaceRevokedFounderTree(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
    );
  }

  private _invitationBeeKEMMemberCount(): number | undefined {
    return invitationBeeKEMMemberCount(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
    );
  }

  /**
   * @internal Number of completed reader revocations. Invitation offers
   * issued before a revocation cannot claim the collaborator slot it frees.
   */
  public get readerRevocationCount(): number {
    return this._readerRevocationCount;
  }

  private _assertInitialInvitationCapacityProfile(): void {
    assertDocumentInitialInvitationCapacityProfile(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
    );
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
  // inline. At most one change frame's worth is kept, preferring the newest
  // of the histories no other history describes.
  private _waitingNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  // Encrypted frames whose roots are heads here or wait for a dependency, with
  // their serialized signers, oldest first, for writers that reopen without
  // them.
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
  // delivered. A waiting document change delivered inline keeps the
  // `parents` its node cites, which it references once recorded.
  private _waiting?: {
    readonly entries: Map<
      string,
      {
        readonly kind: CRDTChangeNodeKind;
        readonly changes?: ChangesType;
        readonly unmerged?: true;
        readonly parents?: readonly string[];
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
  private _subscribedPubsub: GossipSub | undefined;
  private readonly _coordinatedTransport?: CoordinatedTransportSession<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >;
  private get _redeliveryTimer(): ReturnType<typeof setTimeout> | undefined {
    return this._coordinatedTransport?.redeliveryTimer;
  }
  private get _redeliveryDue(): number {
    return this._coordinatedTransport?.redeliveryDue ?? 0;
  }
  private get _redeliverySentAt(): number {
    return this._coordinatedTransport?.redeliverySentAt ?? -Infinity;
  }
  private get _catchUpBackoff(): number {
    return this._coordinatedTransport?.catchUpBackoff ?? CATCH_UP_MIN_RETRY_MS;
  }
  private set _catchUpBackoff(value: number) {
    if (this._coordinatedTransport)
      this._coordinatedTransport.catchUpBackoff = value;
  }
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
      this._coordinatedTransport = new CoordinatedTransportSession(
        this._coordinated,
        {
          documentPath: this.documentPath,
          getTopic: () => this._topic,
          isSubscribed: () => this._subscribed,
          setSubscribed: (value) => {
            this._subscribed = value;
          },
          isClosed: () => this._gcClosed,
          isPreOpenAuthorityPathReserved: () =>
            this._preOpenAuthorityPathReserved,
          setPreOpenAuthorityPathReserved: (value) => {
            this._preOpenAuthorityPathReserved = value;
          },
          isActivationInProgress: () => this._activationInProgress,
          setActivationInProgress: (value) => {
            this._activationInProgress = value;
          },
          validateDocumentPath: async () =>
            this.swarm.validateDocumentPath
              ? (await this.swarm.validateDocumentPath(
                  this.documentPath,
                  this._userPublicKey,
                )) === true
              : true,
          registerDocument: () => {
            this.swarm.registerDocument(this.documentPath, this);
          },
          getPubsub: () =>
            this.swarm.heliaNode.libp2p.services.pubsub as GossipSub,
          getLibp2p: () =>
            this.swarm.heliaNode.libp2p as {
              peerId?: { toString(): string };
              addEventListener?: (type: string, listener: EventListener) => void;
              removeEventListener?: (
                type: string,
                listener: EventListener,
              ) => void;
            },
          getLocalPeerId: () => this._localPeerId(),
          closeDocument: () => this.close(),
          fireStrictRemoteHandlers: (rosterIsCurrent) =>
            this._fireStrictCoordinatedUpdateHandlers(
              Object.values(this._remoteHandlers),
              rosterIsCurrent,
            ),
          fireNonStrictRemoteHandlers: async (document) => {
            this._document = document;
            const readers = await this.getReaders(),
              writers = await this.getWriters();
            this._dispatchUpdateHandlers({
              handlers: Object.values(this._remoteHandlers),
              document: this._document,
              readers,
              writers,
              hashes: [],
            });
          },
          fireStrictLocalHandlers: (rosterIsCurrent) => {
            void this._fireStrictCoordinatedUpdateHandlers(
              Object.values(this._localHandlers),
              rosterIsCurrent,
              () => this._reportLocalUpdateHandlerFailure(undefined, true),
            ).catch(() => this._reportLocalUpdateHandlerFailure());
          },
          fireNonStrictLocalHandlers: (document) => {
            this._document = document;
            void this._fireLocalUpdateHandlers([]).catch(() =>
              this._reportLocalUpdateHandlerFailure(),
            );
          },
        },
      );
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

  private async _shuffledPeers(onlyPeer?: string, signal?: AbortSignal) {
    return documentLoadClientShuffledPeers(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, onlyPeer, signal);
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
    signal?: AbortSignal,
  ): Promise<boolean> {
    return documentLoadResponderMayServeDocumentLoad(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, connection, signal);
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
    return payloadAAD(this.documentPath, keyID, kind);
  }

  private async _decryptBlock(
    blockKeyID: Uint8Array,
    nonce: Uint8Array,
    data: Uint8Array,
    kind: DocumentPayloadKind,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ) {
    return decryptDocumentBlock(
      this as unknown as DocumentBlockStoreHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      blockKeyID,
      nonce,
      data,
      kind,
      getKey,
    );
  }

  private async _readBlock(
    hash: CID,
    options?: DocumentBlockReadOptions,
  ): Promise<Uint8Array> {
    return readEncryptedDocumentBlock(
      this as unknown as DocumentBlockStoreHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      hash,
      options,
    );
  }

  private async _decodeBlock(
    hash: CID,
    block: Uint8Array,
    signal?: AbortSignal,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ): Promise<ChangesType> {
    return decodeEncryptedDocumentBlock(
      this as unknown as DocumentBlockStoreHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      hash,
      block,
      signal,
      getKey,
    );
  }

  private async _getBlock(
    hash: CID,
    options?: DocumentBlockReadOptions,
    getKey?: (keyID: Uint8Array) => DocumentKey | undefined,
  ): Promise<ChangesType> {
    return getEncryptedDocumentBlock(
      this as unknown as DocumentBlockStoreHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      hash,
      options,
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
    return putEncryptedDocumentBlock(
      this as unknown as DocumentBlockStoreHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      block,
      kind,
    );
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
    return documentDagSyncMergeSyncTree(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, remoteRootId, remoteRoot, localRootId, localHashes);
  }

  private _dispatchUpdateHandlers(
    notification: DocumentUpdateNotification<DocType, PublicKey>,
    onFailure = () =>
      console.error(`Remote update handler failed for ${this.documentPath}`),
  ): void {
    documentLocalChangesDispatchUpdateHandlers(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, notification, onFailure);
  }

  private async _prepareRemoteUpdateNotification(
    hashes: string[],
    handlers = Object.values(this._remoteHandlers),
  ): Promise<DocumentUpdateNotification<DocType, PublicKey>> {
    return documentLocalChangesPrepareRemoteUpdateNotification(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, hashes, handlers);
  }

  private _appendRemoteUpdateNotificationTask(
    task: () => void | Promise<void>,
  ): void {
    documentLocalChangesAppendRemoteUpdateNotificationTask(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, task);
  }

  private _enqueueRemoteUpdateNotification(
    hashes: string[],
    handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[],
    initialConflict?: ACLOperationInProgressError,
  ): void {
    documentLocalChangesEnqueueRemoteUpdateNotification(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, hashes, handlers, initialConflict);
  }

  private async _fireRemoteUpdateHandlers(hashes: string[]): Promise<void> {
    return documentLocalChangesFireRemoteUpdateHandlers(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, hashes);
  }

  private async _fireOrDeferRemoteUpdateHandlers(hashes: string[]) {
    return documentLocalChangesFireOrDeferRemoteUpdateHandlers(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, hashes);
  }

  private async _prepareDeferredBootstrapRemoteUpdateNotification(): Promise<
    DocumentUpdateNotification<DocType, PublicKey> | undefined
  > {
    return documentLocalChangesPrepareDeferredBootstrapRemoteUpdateNotification(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /** Run every local handler, then throw the first failure or all of them. */
  private async _fireLocalUpdateHandlers(
    hashes: string[],
    postPublishOperation?: string,
  ) {
    return documentLocalChangesFireLocalUpdateHandlers(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, hashes, postPublishOperation);
  }

  private _reportLocalUpdateHandlerFailure(
    postPublishOperation?: string,
    asynchronous = false,
  ): void {
    documentLocalChangesReportLocalUpdateHandlerFailure(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, postPublishOperation, asynchronous);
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
    return documentCompactionUnservableChanges(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, complete, state);
  }

  /**
   * The state a load response serves, captured at one instant so that its
   * tree, snapshot and the changes checked against them agree.
   */
  private _captureLoadResponseState(): LoadResponseState<ChangesType> {
    return documentCompactionCaptureLoadResponseState(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentCompactionCoverUnservableChangesUnlocked(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, complete);
  }

  /**
   * Cover what load responses cannot serve with a snapshot in the caller's
   * state transition. The next such snapshot waits four times as long as
   * this one took, and at least 1 s, so requests cannot keep this replica
   * snapshotting. The caller holds `_mutationQueue`.
   */
  private async _coverLoadResponsesUnlocked(): Promise<void> {
    return documentCompactionCoverLoadResponsesUnlocked(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /**
   * Whether a load request that started at `startedAt` has time to take the
   * snapshot that covers what it cannot serve: once the spacing after the
   * last such snapshot has passed, when the time the request has already
   * taken and this replica's last snapshot together come to at most 1 s,
   * well within the load deadline.
   */
  private _coversLoadInline(startedAt: number): boolean {
    return documentCompactionCoversLoadInline(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, startedAt);
  }

  /**
   * Ask, if this replica is a writer that can snapshot, for the background
   * snapshot that covers the `unservable` changes load responses cannot
   * serve. The caller holds `_mutationQueue`.
   */
  private async _requestLoadCoverageUnlocked(
    unservable: number,
  ): Promise<void> {
    return documentCompactionRequestLoadCoverageUnlocked(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, unservable);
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
    documentCompactionStartLoadCoverage(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentCompactionUncarriedACLTips(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /** Whether this replica stores the block `cid` names, so peers can fetch it. */
  private async _holdsBlock(cid: string): Promise<boolean> {
    return documentDagSyncHoldsBlock(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  private _hasIntegrated(changes: ChangesType): boolean {
    return documentDagSyncHasIntegrated(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changes);
  }

  private _isWaiting(cid: string): boolean {
    return documentDagSyncIsWaiting(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  private _hasDiscarded(document: DocType, changes: ChangesType): boolean {
    return documentDagSyncHasDiscarded(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, document, changes);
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
    return documentDagSyncHoldsWaitingChange(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, document, cid, changes);
  }

  private _isDelivered(cid: string): boolean {
    return documentDagSyncIsDelivered(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  private _noteWaiting(
    cid: string,
    kind: CRDTChangeNodeKind,
    changes?: ChangesType,
    unmerged?: true,
    parents?: readonly string[],
  ): void {
    documentDagSyncNoteWaiting(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid, kind, changes, unmerged, parents);
  }

  /**
   * Hold a document change refused by actor binding as waiting, without its
   * changes, so nodes that reference it wait too and later trees are walked
   * down to it again. It is applied if a later delivery is admitted.
   */
  private _noteRefusedChange(cid: string): void {
    documentDagSyncNoteRefusedChange(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  /**
   * A delivered tree cited `cid` without its change and its block could not
   * be fetched. Nodes that reference it wait, so later trees are walked down
   * to it again and catch-up keeps asking for it.
   */
  private _noteMissingChange(cid: string): void {
    documentDagSyncNoteMissingChange(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  /**
   * An applied snapshot covers `cids`, so they are no longer missing and the
   * nodes that waited only because they reference one are released. Changes
   * the CRDT holds and ACL changes held outside the ACL keep waiting.
   */
  private _stopWaitingFor(cids: ReadonlySet<string>): void {
    documentDagSyncStopWaitingFor(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cids);
  }

  /** Whether a node referencing `cid` in a delivered tree must wait for it. */
  private _blocksReferences(cid: string): boolean {
    return documentDagSyncBlocksReferences(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  private _recordRemoteChange(cid: string, kind: CRDTChangeNodeKind): void {
    documentDagSyncRecordRemoteChange(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid, kind);
  }

  /**
   * Record the waiting document changes the CRDT has integrated since they
   * were applied, whichever message supplied the dependency, and stop waiting
   * for those it discarded. Each waiting change is checked once, and once
   * recorded hides the parents it cites as heads. Changes wait newest first
   * only within the message that delivered them, so the changes with a kept
   * delivered history that no other recorded change's history cites become
   * tips last, and stay recent tips that carry that history. A change whose
   * own history was not kept takes its part of the history kept for a
   * change that still waits.
   */
  private _recordIntegratedWaitingChanges(): string[] {
    return documentDagSyncRecordIntegratedWaitingChanges(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /**
   * Keep the delivered history of the document changes `nodes` carry, which
   * one tree delivered and which wait for a dependency, within one change
   * frame in all.
   */
  private _rememberWaitingNodes(
    nodes: ReadonlyMap<string, CRDTChangeNode<ChangesType>>,
  ): void {
    documentDagSyncRememberWaitingNodes(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, nodes);
  }

  /** Make `history`, of a waiting change recorded now, its tip's. */
  private _adoptWaitingNode(
    cid: string,
    history: {
      readonly node: CRDTChangeNode<ChangesType>;
      readonly bytes: number;
    },
  ): void {
    documentDagSyncAdoptWaitingNode(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid, history);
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
    return documentDagSyncSettleDeliveredTree(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, rootId, root, candidates);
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
    return documentDagSyncRefreshServedTree(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, rootId, root);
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
    return documentDagSyncApplyRemoteChanges(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, document, cid, changes);
  }

  /**
   * Stop applying ahead. When the batch planned changes its frames did not
   * apply, rebuild the document they did apply from the batch's base.
   */
  private _endRemoteBatch(
    batch: RemoteChangeBatch<DocType, ChangesType>,
  ): void {
    documentDagSyncEndRemoteBatch(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, batch);
  }

  /**
   * Install the document `settle` returns and stop applying ahead. A failure
   * leaves the document indeterminate, so the instance is poisoned.
   */
  private _settleRemoteBatch(
    batch: RemoteChangeBatch<DocType, ChangesType>,
    settle: () => DocType,
  ): void {
    documentDagSyncSettleRemoteBatch(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, batch, settle);
  }

  /**
   * A new copy of the batch's base holding the changes its first `frames`
   * frames applied. The base itself is never returned or consumed.
   */
  private _rebuildRemoteBatch(
    batch: RemoteChangeBatch<DocType, ChangesType>,
    frames = batch.applied.length,
  ): DocType {
    return documentDagSyncRebuildRemoteBatch(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, batch, frames);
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
    documentDagSyncRevertRemoteBatchFrame(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, batch);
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
    documentDagSyncTrimKnownChanges(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  private async _syncDocumentChanges(
    changeId: string | undefined,
    changes: CRDTChangeNode<ChangesType>,
    fetchOptions: DocumentChangeFetchOptions<DocumentKey> = {},
  ) {
    return documentDagSyncSyncDocumentChanges(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeId, changes, fetchOptions);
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
    documentDagSyncRefreshLastSyncMessageFromSync(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, receivedChangeId, receivedChanges);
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
    prefetchedACLChanges?: ReadonlyMap<string, ChangesType>,
  ): {
    readonly aclEntries: BoundedChangeTreeEntry<ChangesType>[];
    readonly hasACLNodes: boolean;
    readonly changes: CRDTChangeNode<ChangesType>;
  } {
    return documentDagSyncCollectACLFromTree(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, node, rootId, prefetchedACLChanges);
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
    mergedCids?: string[],
  ): Promise<void> {
    return documentDagSyncApplyCollectedACL(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, entries, assertStillActive, signal, signer, mergedCids);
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
    return documentDagSyncMergeRemoteACL(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, kind, cid, changes, signer, assertStillActive, signal);
  }

  private _mergeACL(
    kind: HeldACLKind,
    changes: ChangesType,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<boolean | void> {
    return documentDagSyncMergeACL(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, kind, changes, assertStillActive, signal);
  }

  private _holdACLChange(
    kind: HeldACLKind,
    cid: string,
    changes: ChangesType,
    signer: string | undefined,
    ready: (() => boolean) | undefined,
  ): void {
    documentDagSyncHoldACLChange(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, kind, cid, changes, signer, ready);
  }

  /** Merge held changes of `kind` whose dependencies may have arrived. */
  private async _mergeReadyHeldACL(
    kind: HeldACLKind,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<void> {
    return documentDagSyncMergeReadyHeldACL(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, kind, assertStillActive, signal);
  }

  private _applyACLFromTree(
    node: CRDTChangeNode<ChangesType>,
  ): Promise<void> {
    return documentDagSyncApplyACLFromTree(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, node);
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
    return documentDagSyncMergeReaders(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changes, assertStillActive, signal);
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
    return documentLoadClientCaptureLoadSession(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, issuer);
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
    return documentLoadClientAddressLoadSession(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, session, responder);
  }

  private async _serializeInitialLoadRequest(session: InitialLoadSession<PublicKey>): Promise<Uint8Array> {
    return documentLoadClientSerializeInitialLoadRequest(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, session);
  }

  private _assertLoadWriterVersion(writerVersion: number): void {
    documentLoadClientAssertLoadWriterVersion(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, writerVersion);
  }

  /**
   * Identifies the reader and writer ACLs, distributed keys and bootstrap
   * state a load response is authorized against, or `undefined` while either
   * ACL is changing or state application is blocked. Every change to them
   * moves it.
   */
  private _loadResponseRevision(): string | undefined {
    return documentLoadResponderLoadResponseRevision(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentLoadResponderLoadResponseFootprint(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, state);
  }

  private _advertisedLoadResponses(): AdvertisedLoadResponses {
    return documentLoadResponderAdvertisedLoadResponses(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /**
   * The load response this document advertised to exactly this request, if
   * its ACLs, keys and application security state are unchanged. While an ACL
   * change is in flight, it waits for the running state transition first.
   */
  private async _advertisedLoadResponse(
    request: CRDTLoadRequest,
  ): Promise<AdvertisedLoadResponse | undefined> {
    return documentLoadResponderAdvertisedLoadResponse(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request);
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
    return documentLoadResponderCreateLoadResponsePlan(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, context, startedAt, onCapture);
  }

  private async _loadResponseManifestHash(
    message: CRDTSyncMessage<ChangesType>,
    snapshotBytes?: Uint8Array,
  ): Promise<Uint8Array> {
    return documentLoadResponderLoadResponseManifestHash(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, snapshotBytes);
  }

  public async handleLoadRequestData(
    message: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void> {
    return documentLoadResponderHandleLoadRequestData(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, stream, admission);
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
    return documentLoadResponderHandleInvitationCatchUpRequestData(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, stream, admission, beforeResponse);
  }

  /**
   * Whether a load request names this node's libp2p PeerId as its responder.
   * A peer that relays someone else's signed request cannot obtain an answer
   * from a writer the request was not addressed to.
   */
  private _isLoadRequestAddressedHere(message: CRDTLoadRequest): boolean {
    return documentLoadResponderIsLoadRequestAddressedHere(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
  }

  private async _isLoadRequesterAuthorized(
    message: CRDTLoadRequest,
    retryConflicts = true,
  ): Promise<boolean> {
    return documentLoadResponderIsLoadRequesterAuthorized(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, retryConflicts);
  }

  /** The reader or writer key that signed a load request addressed here. */
  private async _loadRequester(
    message: CRDTLoadRequest,
    retryConflicts = true,
  ): Promise<PublicKey | undefined> {
    return documentLoadResponderLoadRequester(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, retryConflicts);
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
    return documentLoadResponderSendAuthorizedLoadResponse(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, stream, data, bootstrapRevision, admission, capturedRevision);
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
    return getDocumentWriterKeys(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  /** Bump the writer-keys version so any in-flight `_getWriterKeys` aborts
   *  its assignment, and clear the cache for the next caller. */
  private _invalidateWriterKeyCache(): void {
    this._cachedWriterKeys = null;
    this._writerKeysVersion++;
  }

  private async _runWriterMutation<T>(op: () => Promise<T> | T): Promise<T> {
    return runDocumentWriterMutation(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      op,
    );
  }

  private async _mergeWriters(
    changes: ChangesType,
    assertStillActive?: () => void,
    signal?: AbortSignal,
  ): Promise<boolean | void> {
    return mergeDocumentWriters(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      changes,
      assertStillActive,
      signal,
    );
  }

  private async _prepareWriterAdd(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedWriterChange<ChangesType>> {
    return prepareDocumentWriterAdd(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      publicKey,
    );
  }

  private async _prepareWriterRemove(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedWriterChange<ChangesType>> {
    return prepareDocumentWriterRemove(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      publicKey,
    );
  }

  private _capturePreparedWriterChange(
    prepared: unknown,
    changeName: 'addition' | 'removal',
  ): CapturedPreparedWriterChange<ChangesType> {
    return captureDocumentPreparedWriterChange<ChangesType>(
      prepared,
      changeName,
    );
  }

  private async _prepareReaderAdd(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedReaderChange<ChangesType>> {
    return prepareDocumentReaderAdd(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      publicKey,
    );
  }

  private async _prepareReaderRemove(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedReaderChange<ChangesType>> {
    return prepareDocumentReaderRemove(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      publicKey,
    );
  }

  private async _prepareReaderRevocationEpoch(
    epochId: Uint8Array,
    documentKey: DocumentKey,
  ): Promise<CapturedDataMethod> {
    return prepareDocumentReaderRevocationEpoch(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      epochId,
      documentKey,
    );
  }

  private _claimPreparedCommit(
    claimCommit: CapturedDataMethod,
    label: string,
  ): CapturedCommitFinalizer {
    return claimDocumentPreparedCommit(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      claimCommit,
      label,
    );
  }

  private async _publishPreparedWriterChange(
    prepared: CapturedPreparedWriterChange<ChangesType>,
    operation: string,
  ): Promise<void> {
    return publishDocumentPreparedWriterChange(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      prepared,
      operation,
    );
  }

  private async _publishPreparedReaderChange(
    prepared: CapturedPreparedReaderChange<ChangesType>,
    operation: string,
    commit: () => void,
  ): Promise<void> {
    return publishDocumentPreparedReaderChange(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      prepared,
      operation,
      commit,
    );
  }

  private async _snapshotMembershipPublicKey(
    publicKey: PublicKey,
    featureName: string,
    serializePublicKey: (publicKey: PublicKey) => Promise<string>,
    deserializePublicKey: (serialized: string) => Promise<PublicKey>,
  ): Promise<{ publicKey: PublicKey; serialized: string }> {
    return snapshotDocumentMembershipPublicKey(
      publicKey,
      featureName,
      serializePublicKey,
      deserializePublicKey,
    );
  }

  private _startMembershipPublicKeySnapshot(
    publicKey: PublicKey,
    featureName: string,
  ): Promise<{ publicKey: PublicKey; serialized: string }> {
    return startDocumentMembershipPublicKeySnapshot(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      publicKey,
      featureName,
    );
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
    return documentLoadResponderServedSnapshotVerifies(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, snapshot, signal);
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
    return documentLoadResponderIsSnapshotServable(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, snapshot);
  }

  private async _isServedSnapshotSignedByServedWriter(
    session: InitialLoadSession<PublicKey>,
    message: CRDTSyncMessage<ChangesType>,
    prefetchedBlocks: ReadonlyMap<string, Uint8Array>,
    signal?: AbortSignal,
    options?: { seedExistingWriters?: boolean; knownBeforeSync?: ReadonlySet<string> },
  ): Promise<boolean> {
    return documentLoadResponderIsServedSnapshotSignedByServedWriter(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, session, message, prefetchedBlocks, signal, options);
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
    options?: { seedExistingWriters?: boolean; knownBeforeSync?: ReadonlySet<string> },
  ): Promise<PublicKey[]> {
    return documentLoadClientWritersEstablishedByLoadResponse(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, prefetchedBlocks, signal, options);
  }

  /** The ACL nodes the tree at `rootId` cites and nowhere carries inline. */
  private _citedACLNodes(
    rootId: string | undefined,
    root: CRDTChangeNode<ChangesType>,
  ): string[] {
    return documentLoadClientCitedACLNodes(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, rootId, root);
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
    return documentLocalChangesMakeChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changes, kind, postPublishCommit);
  }

  private async _makeChangeOnce(
    changes: ChangesType,
    kind: CRDTChangeNodeKind,
    postPublishCommit?: PostPublishCommit,
  ) {
    return documentLocalChangesMakeChangeOnce(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changes, kind, postPublishCommit);
  }

  private _reportDeliveryFailure(changeId: string, error: unknown): void {
    documentLocalChangesReportDeliveryFailure(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeId, error);
  }

  private _setDeliveryFailure(next: ChangeDeliveryFailure | undefined): void {
    documentLocalChangesSetDeliveryFailure(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, next);
  }

  /** A member holds, or was sent, the state that `covered` was undelivered in. */
  private _confirmDelivery(covered: ChangeDeliveryFailure | undefined): void {
    documentLocalChangesConfirmDelivery(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, covered);
  }

  /** `peer` published a sync request signed by a member's key that names it. */
  private _noteMemberPeer(peer: string): void {
    documentLocalChangesNoteMemberPeer(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, peer);
  }

  /** A verified writer's message that names the undelivered change delivers it. */
  private _confirmDeliveryByMessage(
    message: CRDTSyncMessage<ChangesType>,
  ): void {
    documentLocalChangesConfirmDeliveryByMessage(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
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
    return documentCompactionMaybeCompact(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, signal, frameBytes, uncovered);
  }

  /** Serialized size of a frame carrying only `changes`. */
  private _changeFrameBytes(
    changes: ChangesType,
    kind: CRDTChangeNodeKind,
  ): number {
    return documentCompactionChangeFrameBytes(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changes, kind);
  }

  /** Serialized size of a frame carrying only `node`. */
  private _nodeFrameBytes(node: CRDTChangeNode<ChangesType>): number {
    return documentCompactionNodeFrameBytes(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, node);
  }

  /**
   * How many inline changes, counted in `_pruneChanges` depth-bound order,
   * fit `RETAINED_TREE_KEEP_BYTES`. The newest change is always kept. Only the
   * tree's content decides, so every writer holding it prunes it alike.
   */
  private _sizeBoundKeepCount(): number {
    return documentCompactionSizeBoundKeepCount(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /** Size-bound compaction before a change is retried; true if it ran. */
  private async _compactRetainedTree(): Promise<boolean> {
    return documentCompactionCompactRetainedTree(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentCompactionPruneChanges(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, keepCount, depthBound);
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
    return documentCompactionGcPrunedBlocks(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, prunedCIDs, lifecycle);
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
    return documentLoadResponderHandleLoadRequestDataInternal(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, stream, context, admission, beforeResponse);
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
    return documentLoadResponderHandleSnapshotLoadRequestData(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, stream, admission);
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
    return documentLoadResponderHandleSecurityAdvertiseRequestData(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, stream, admission);
  }

  /** The serialized state of the snapshot `message` serves, if any. */
  private _loadResponseSnapshotBytes(
    message: CRDTSyncMessage<ChangesType>,
  ): Uint8Array | undefined {
    return documentLoadResponderLoadResponseSnapshotBytes(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
  }

  /**
   * Whether a load response's snapshot can be hashed and served. One over the
   * manifest's payload bound is far over the load limit, so it is refused
   * with the load limit's warning before any hashing.
   */
  private _loadResponseSnapshotFits(snapshotBytes: Uint8Array | undefined): boolean {
    return documentLoadResponderLoadResponseSnapshotFits(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, snapshotBytes);
  }

  /**
   * Whether a load response of `byteLength` bytes fits the load limit. One
   * that does not is refused with a warning, which `measured` qualifies.
   */
  private _loadResponseFits(byteLength: number, measured = ''): boolean {
    return documentLoadResponderLoadResponseFits(this as unknown as DocumentLoadResponderHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, byteLength, measured);
  }

  private _buildSnapshotSignPayload(
    stateBytes: Uint8Array,
    lastChangeNodeCID: string,
    timestamp: number,
    compactedCount: number,
    includes?: readonly string[],
  ): Uint8Array {
    return documentCompactionBuildSnapshotSignPayload(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, stateBytes, lastChangeNodeCID, timestamp, compactedCount, includes);
  }

  private _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string> {
    return documentCompactionSnapshotId(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, snapshot);
  }

  /**
   * Whether this replica holds the state of the snapshot with identity `id`,
   * as far as identities already computed show.
   */
  private _holdsSnapshotState(id: string): boolean {
    return documentCompactionHoldsSnapshotState(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, id);
  }

  /** Identities of the snapshots whose state this replica holds, newest first. */
  private async _snapshotsHeld(): Promise<string[]> {
    return documentCompactionSnapshotsHeld(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentLoadClientSendLoadRequestAndSync(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, session, stream, serializedRequest, expectedTipsHashHex, maxResponseBytes, requireCompleteCids, configuredResponseTimeoutMs, beforeBootstrapComplete, signal, bootstrapContinuation, transferCapAt);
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
    return documentLoadClientProbeSecurityAdvertise(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, session, peer, serializedRequest, signal);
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
    signal?: AbortSignal,
  ): Promise<SignerAttributedLoadQuorumVote | null> {
    return documentLoadClientRaceSecurityAdvertiseProbe(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, session, peer, serializedRequest, timeoutMs, signal);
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
    return documentLoadClientPeerIdOf(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, peer);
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
    return documentLoadClientLoadInvitationCatchUp(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, founderAddress, issuerPublicKey, role, bootstrapContinuation);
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
    return documentLoadClientLoad(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, preferredPeer, signal);
  }

  private async _loadAuthenticated(
    preferredPeer?: PeerId | string,
    signal?: AbortSignal,
    soleWriter?: SoleWriterAdvertisement,
    catchUp = false,
  ): Promise<boolean> {
    return documentLoadClientLoadAuthenticated(this as unknown as DocumentLoadClientHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, preferredPeer, signal, soleWriter, catchUp);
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
    documentSyncRequestsSubscribeToAntiEntropy(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, handlerId, handler);
  }

  public unsubscribeFromAntiEntropy(handlerId: string): void {
    documentSyncRequestsUnsubscribeFromAntiEntropy(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, handlerId);
  }

  private _localPeerId(): string | undefined {
    return documentSyncRequestsLocalPeerId(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /**
   * Whether `cid` is held or covered by held state: recorded, referenced as
   * a parent by a held change, or covered by the latest snapshot. A cited
   * change whose block could not be fetched is not held.
   */
  private _holdsChange(cid: string): boolean {
    return documentSyncRequestsHoldsChange(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  /**
   * Start automatic catch-up once the document is subscribed. Coordinated
   * documents, unsigned swarms and nodes without a libp2p identity skip it.
   */
  private _startAntiEntropy(pubsub: GossipSub): void {
    documentSyncRequestsStartAntiEntropy(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, pubsub);
  }

  private _emitAntiEntropy(
    antiEntropy: AntiEntropy,
    event: AntiEntropyEvent,
  ): void {
    documentSyncRequestsEmitAntiEntropy(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, antiEntropy, event);
  }

  /**
   * Ask current members for missed updates using the existing authenticated
   * local membership. Automatic catch-up (`antiEntropy` in the Peerborne
   * config) sends the same request without an application call.
   */
  public async requestSync(): Promise<void> {
    return documentSyncRequestsRequestSync(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  private async _publishSyncRequest(
    strict: boolean,
  ): Promise<AntiEntropyRequestOutcome> {
    return documentSyncRequestsPublishSyncRequest(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, strict);
  }

  private _observeSyncRequestClock(): number | undefined {
    return documentSyncRequestsObserveSyncRequestClock(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  private _syncRequestCanBeAdmitted(
    request: SyncRequest,
    now: number,
  ): boolean {
    return documentSyncRequestsSyncRequestCanBeAdmitted(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, now);
  }

  private async _verifySyncRequest(
    request: SyncRequest,
    role = this._syncRequestRole(request),
  ): Promise<boolean> {
    return documentSyncRequestsVerifySyncRequest(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, role);
  }

  private _canLoadFromSoleWriter(writer: SoleWriterAdvertisement): boolean {
    return documentSyncRequestsCanLoadFromSoleWriter(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, writer);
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
    return documentSyncRequestsIsSoleWriter(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, writers, index);
  }

  /** The verified requester's current role, or undefined if unauthenticated. */
  private async _syncRequestRole(
    request: SyncRequest,
  ): Promise<'sole-writer' | 'writer' | 'reader' | undefined> {
    return documentSyncRequestsSyncRequestRole(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request);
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
    return documentSyncRequestsObserveSyncRequest(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, now, role, isCurrent);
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
    return documentSyncRequestsHandleSyncRequest(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, isCurrent, sender);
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
    return documentSyncRequestsServableLatestSnapshotUnlocked(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentSyncRequestsPublishLoadNotice(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, snapshot, isCurrent);
  }

  /**
   * Whether a load notice may answer `requesterPeer` now: at most one per
   * requester every 2 s, and at most four to all requesters together.
   */
  private _loadNoticeAllowed(requesterPeer: string, now: number): boolean {
    return documentSyncRequestsLoadNoticeAllowed(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, requesterPeer, now);
  }

  /**
   * The notice's signer, if it is a current writer whose signature verifies:
   * `'own-key'` when it is this replica's own key, signed by another of its
   * devices, and `'sole-writer'` when no other writer could corroborate it.
   */
  private async _loadNoticeRole(
    notice: LoadNotice,
  ): Promise<'own-key' | 'sole-writer' | 'writer' | undefined> {
    return documentSyncRequestsLoadNoticeRole(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, notice);
  }

  /**
   * Whether a load notice publishes a fresh answer to one of this replica's
   * own requests that it has not seen before.
   */
  private async _loadNoticeAnswersOwnRequest(
    notice: LoadNotice,
    now: number,
  ): Promise<boolean> {
    return documentSyncRequestsLoadNoticeAnswersOwnRequest(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, notice, now);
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
    return documentSyncRequestsHandleLoadNotice(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, notice, isCurrent, sender);
  }

  /** Whether `cid` is a recorded change that no recorded change references. */
  private _isHead(cid: string): boolean {
    return documentSyncRequestsIsHead(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
  }

  /**
   * The newest recent tip, other than this writer's served root, that is one
   * of its heads, that the requester does not name, and whose delivered
   * history this writer keeps. Only a requester whose head this writer holds
   * can be known to lack it.
   */
  private _unheldTip(request: SyncRequest, served: string): string | undefined {
    return documentSyncRequestsUnheldTip(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, served);
  }

  /**
   * A tip's delivered history, citing without their changes the CIDs the
   * served tree describes, which a requester that holds its root holds.
   */
  private async _carriedTip(
    cid: string,
    served: CRDTSyncMessage<ChangesType>,
  ): Promise<CRDTChangeNode<ChangesType>> {
    return documentSyncRequestsCarriedTip(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid, served);
  }

  /**
   * Keep the frame that delivered `message`, byte for byte, while its root
   * is one of this replica's heads or waits for a dependency, so the writer
   * that signed it can recover the change after reopening from an earlier
   * checkpoint.
   */
  private async _holdFrame(
    message: CRDTSyncMessage<ChangesType>,
    frame: Uint8Array,
    signer: PublicKey,
  ): Promise<void> {
    return documentSyncRequestsHoldFrame(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, frame, signer);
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
    return documentSyncRequestsHeldFrameFor(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, keyId);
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
    return documentSyncRequestsServeHeldFrame(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, request, role, isCurrent);
  }

  /** Returns the GossipSub publication, or undefined when nothing was sent. */
  private async _publishSyncBytes(
    bytes: Uint8Array,
    isCurrent?: () => boolean,
  ): Promise<unknown> {
    return documentSyncRequestsPublishSyncBytes(this as unknown as DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, bytes, isCurrent);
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
    return exportEncryptedDocumentCheckpoint(
      this as unknown as DocumentCheckpointHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      storageKey,
    );
  }

  public async exportPlaintextCheckpoint(): Promise<DocumentCheckpoint> {
    return exportPlaintextDocumentCheckpoint(
      this as unknown as DocumentCheckpointHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  private async _exportCheckpoint<T>(
    finish: (checkpoint: DocumentCheckpoint) => Promise<T>,
  ): Promise<T> {
    return exportDocumentCheckpoint(
      this as unknown as DocumentCheckpointHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      finish,
    );
  }

  private _checkpointDocument(
    snapshot: CRDTSnapshotNode<ChangesType> | undefined,
  ): [CheckpointDocumentForm, CheckpointChanges] {
    return buildCheckpointDocument(
      this as unknown as DocumentCheckpointHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      snapshot,
    );
  }

  public async restoreEncryptedCheckpoint(
    sealed: Uint8Array,
    storageKey: CryptoKey,
    expectedCommitment?: Uint8Array,
  ): Promise<void> {
    return restoreEncryptedDocumentCheckpoint(
      this as unknown as DocumentCheckpointHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      sealed,
      storageKey,
      expectedCommitment,
    );
  }

  public async restorePlaintextCheckpoint(
    checkpoint: DocumentCheckpoint,
    expectedCommitment?: Uint8Array,
  ): Promise<void> {
    return restorePlaintextDocumentCheckpoint(
      this as unknown as DocumentCheckpointHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      checkpoint,
      expectedCommitment,
    );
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
    return this._coordinatedTransport!.open();
  }

  /** Accept only the encrypted, signed coordinator document format. */
  public async receiveSecurityFrame(frame: Uint8Array): Promise<boolean> {
    if (!this._coordinatedTransport)
      throw new Error('Document does not use coordinated security');
    return this._coordinatedTransport.receiveSecurityFrame(frame);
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
    if (!this._coordinatedTransport)
      throw new Error('Coordinated document is not open');
    return this._coordinatedTransport.requestSecurityCatchUp();
  }

  /**
   * Topic catch-up requests sealed under the current epoch key and ignored
   * because their issue time was more than 60 s from this node's clock.
   */
  public get securityCatchUpStaleRequests(): number {
    return this._coordinatedTransport?.securityCatchUpStaleRequests ?? 0;
  }

  /** Create an encrypted request for the current controller to relay through the application. */
  public async createSecurityCatchUpRequest(): Promise<Uint8Array> {
    if (!this._coordinatedTransport)
      throw new Error('Coordinated document is not open');
    return this._coordinatedTransport.createSecurityCatchUpRequest();
  }

  /** Answer an authenticated current member's request with an encrypted checkpoint. */
  public async createSecurityCatchUpCheckpoint(
    request: Uint8Array,
  ): Promise<Uint8Array> {
    if (!this._coordinatedTransport)
      throw new Error('Coordinated document is not open');
    return this._coordinatedTransport.createSecurityCatchUpCheckpoint(request);
  }

  /** Durably merge a solicited current-controller checkpoint with accepted local state. */
  public async applySecurityCatchUpCheckpoint(
    checkpoint: Uint8Array,
  ): Promise<void> {
    if (!this._coordinatedTransport)
      throw new Error('Coordinated document is not open');
    return this._coordinatedTransport.applySecurityCatchUpCheckpoint(checkpoint);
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
    if (!this._coordinatedTransport)
      throw new Error('Document does not use coordinated security');
    return this._coordinatedTransport.applySecurityAuthorityUpdate(encoded);
  }

  /**
   * Apply a controller-signed role update matching the authenticated group
   * state before opening a fresh strict coordinated document. The instance
   * reserves its local document path until it closes.
   */
  public async applySecurityAuthorityUpdateBeforeOpen(
    encoded: Uint8Array,
  ): Promise<void> {
    if (!this._coordinatedTransport)
      throw new Error('Document does not use coordinated security');
    return this._coordinatedTransport.applySecurityAuthorityUpdateBeforeOpen(
      encoded,
    );
  }

  /**
   * Redelivery requests sealed under the current epoch key and ignored because
   * their issue time was more than 60 s from this node's clock. Redelivery
   * needs clocks within that range.
   */
  public get securityRedeliveryStaleRequests(): number {
    return this._coordinatedTransport?.securityRedeliveryStaleRequests ?? 0;
  }

  /**
   * Ask peers to resend the frames this replica lacks after its accepted heads.
   * Requests are also sent automatically on open, when a peer subscribes,
   * shortly after a frame applies, while frames wait for predecessors, and
   * every 30-60 s. The request is bound to this node's libp2p PeerId, which
   * GossipSub signs as its sender, and its heads show each frame's author
   * which of its frames this member holds.
   */
  public async requestSecurityRedelivery(): Promise<void> {
    if (!this._coordinatedTransport)
      throw new Error('Coordinated document is not open');
    return this._coordinatedTransport.requestSecurityRedelivery();
  }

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
    if (!this._coordinatedTransport)
      throw new Error('Coordinated document is not open');
    return this._coordinatedTransport.retrySecurityPublications();
  }

  private async _changeCoordinated(
    change: ChangeFnType,
    message?: string,
  ): Promise<void> {
    return this._coordinatedTransport!.change(change, message);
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
      this._subscribedPubsub = pubsub;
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
    this._coordinatedTransport?.closeTimers();
    if (this._loadCoverageTimer !== undefined) clearTimeout(this._loadCoverageTimer);
    this._loadCoverageTimer = undefined;
    const coordinatedClose = this._coordinated?.close();
    await this._gcInProgress?.catch(() => {});
    await coordinatedClose;
    // Use the cached topic for cleanup; it is initialized in the constructor.
    const topic = this._topic;

    let closePubsub = this._subscribedPubsub;
    if (!closePubsub) {
      try {
        closePubsub = this.swarm.heliaNode.libp2p.services.pubsub as GossipSub;
      } catch {
        closePubsub = undefined;
      }
    }
    if (closePubsub) {
      this._coordinatedTransport?.detachListeners(closePubsub, topic);
    }

    if (this._pubsubHandler) {
      const pubsub = closePubsub;

      // Only unsubscribe if this instance actually subscribed. If open()
      // failed before pubsub.subscribe() completed, unsubscribing here
      // would remove a subscription belonging to another instance.
      if (this._subscribed) {
        pubsub?.unsubscribe(topic);
        this._subscribed = false;
      }

      // Cast required: see addEventListener comment above
      pubsub?.removeEventListener('message', this._pubsubHandler as EventListener);

      if (
        this._topicValidator &&
        pubsub?.topicValidators?.get(topic) === this._topicValidator
      ) {
        pubsub.topicValidators.delete(topic);
      }
      this._topicValidator = undefined;
      this._pubsubHandler = undefined;
      this._subscribedPubsub = undefined;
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
    return documentDagSyncSync(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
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
    return documentDagSyncSyncGossipMessage(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, isActive, frameBytes, frame);
  }

  /**
   * Apply `queued` in its own `_mutationQueue` slot. When the provider applies
   * remote changes in batches, a slot also applies the frames queued directly
   * behind it that join its batch, and their slots return their results.
   */
  private async _queueGossipFrame(
    queued: QueuedGossipFrame<ChangesType>,
  ): Promise<boolean> {
    return documentDagSyncQueueGossipFrame(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, queued);
  }

  /** `first` and the frames whose slots wait directly behind it. */
  private _claimQueuedGossipFrames(
    first: QueuedGossipFrame<ChangesType>,
  ): QueuedGossipFrame<ChangesType>[] {
    return documentDagSyncClaimQueuedGossipFrames(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, first);
  }

  /**
   * Apply the first of consecutive queued frames, with the frames after it
   * that join its batch, and return the rest to their own slots, so work
   * queued ahead of those slots runs between batches.
   */
  private async _applyGossipFrames(
    frames: readonly QueuedGossipFrame<ChangesType>[],
  ): Promise<void> {
    return documentDagSyncApplyGossipFrames(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, frames);
  }

  private _admitsQueuedGossipFrame(): boolean {
    return documentDagSyncAdmitsQueuedGossipFrame(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  private async _settleGossipFrame(
    queued: QueuedGossipFrame<ChangesType>,
  ): Promise<void> {
    return documentDagSyncSettleGossipFrame(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, queued);
  }

  private async _applyGossipFrame(
    queued: QueuedGossipFrame<ChangesType>,
  ): Promise<boolean> {
    return documentDagSyncApplyGossipFrame(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, queued);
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
    return documentDagSyncPlanRemoteBatch(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, frames);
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
    return documentDagSyncApplyRemoteBatch(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, plan);
  }

  private async _verifyOrdinarySyncSignature(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<boolean> {
    return documentDagSyncVerifyOrdinarySyncSignature(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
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
    return documentDagSyncUnknownDeferredCids(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, validate);
  }

  /**
   * Whether a replica that cannot merge snapshots prefers `incoming` to its
   * latest one when neither includes the other.
   */
  private _ordersAfterLatestSnapshot(
    incoming: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
  ): boolean {
    return documentDagSyncOrdersAfterLatestSnapshot(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, incoming);
  }

  private async _syncValidatedProtocolMessage(
    message: CRDTSyncMessage<ChangesType>,
    context: Extract<
      SyncMessageContext,
      'load-response-v4' | 'invitation-bootstrap-v1' | 'invitation-catch-up-v1'
    >,
    expectedWriterKeysVersion?: number,
  ): Promise<boolean> {
    return documentDagSyncSyncValidatedProtocolMessage(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, context, expectedWriterKeysVersion);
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
    return documentDagSyncSyncInvitationBootstrapWithKeychain(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, invitationKeychain, beekem, changeFetchOptions);
  }

  private _holdsSnapshotFrom(
    message: CRDTSyncMessage<ChangesType>,
  ): boolean {
    return documentDagSyncHoldsSnapshotFrom(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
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
    return documentDagSyncSerializeUnsignedForVerification(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, context, maxBytes);
  }

  /** Apply a sync message after any required membership-queue admission. */
  private _countChangesAppliedAboveSnapshot(
    message: CRDTSyncMessage<ChangesType>,
    hashesBefore: ReadonlySet<string>,
  ): number {
    return documentDagSyncCountChangesAppliedAboveSnapshot(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, hashesBefore);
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
    return documentDagSyncSyncUnlocked(this as unknown as DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message, verifySignature, context, onStateApplicationStart, continuePendingBootstrapApplication, changeFetchOptions, verified);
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
    return documentLocalChangesStartChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /**
   * Queue a change function within an active transaction.
   * Must be called between `startChange()` and `endChange()`.
   */
  public addChange(changeFn: ChangeFnType) {
    return documentLocalChangesAddChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeFn);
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
    return documentLocalChangesEndChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
  }

  private async _endChangeUnlocked(message?: string) {
    return documentLocalChangesEndChangeUnlocked(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, message);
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
    return documentLocalChangesChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeFn, message);
  }

  private async _changeUnlocked(changeFn: ChangeFnType, message?: string) {
    return documentLocalChangesChangeUnlocked(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeFn, message);
  }

  /**
   * Apply and publish a local change, discarding it when it fails before it
   * reaches the retained tree. The state queue keeps remote syncs out of the
   * attempt, and Sets iterate in insertion order, so the CIDs past each Set's
   * earlier size are the attempt's own.
   */
  private async _commitLocalChange(changeFn: ChangeFnType, message?: string) {
    return documentLocalChangesCommitLocalChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeFn, message);
  }

  /**
   * Return to `original` after a discarded local change, or retire the
   * instance when no faithful copy exists. Returns the error to throw.
   */
  private _restoreDocumentBeforeChange(
    original: DocType,
    thrown: unknown,
  ): unknown {
    return documentLocalChangesRestoreDocumentBeforeChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, original, thrown);
  }

  /**
   * A failed local change that the provider cannot roll back, because it
   * edits in place (Yjs, Loro) or a copy would lose Automerge changes waiting
   * for missing dependencies, stays in the document unpublished. A later
   * change would depend on it, so the instance is retired and must be
   * reopened from accepted state.
   */
  private _retireAfterUnrecoverableRollback(cause: unknown): Error {
    return documentLocalChangesRetireAfterUnrecoverableRollback(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cause);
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
    return documentLocalChangesRetireAfterOversizedLocalChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, error);
  }

  private _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined {
    return getDocumentActorBinding(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  private _localSignerAuthority(): Promise<string> {
    return getLocalSignerAuthority(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  private async _prepareLocalActor(): Promise<void> {
    return prepareDocumentLocalActor(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  private async _newLocalActor(
    binding: CRDTActorBinding<DocType, ChangesType>,
  ): Promise<{ actor: string; registration: CRDTSignedActorRegistration }> {
    return createNewDocumentLocalActor(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      binding,
    );
  }

  public async reserveActor(): Promise<string | undefined> {
    return reserveDocumentActor(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  /** Stop accepting local changes under an actor from `reserveActor()`. */
  public releaseActor(actor: string): void {
    this._reservedActors.delete(actor);
  }

  private async _authorLocalChange(changes: ChangesType): Promise<ChangesType> {
    return authorDocumentLocalChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      changes,
    );
  }

  private _currentWriterAuthorities(): Promise<ReadonlySet<string>> {
    return getCurrentWriterAuthorities(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  private async _recordBindings(
    entries: readonly (readonly [string, CRDTSignedActorRegistration])[],
    bindings: CRDTActorBindings = this._actorBindings,
  ): Promise<void> {
    return recordDocumentActorBindings(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      entries,
      bindings,
    );
  }

  private _changeAuthorKey(signer: string): Promise<PublicKey> {
    return getChangeAuthorKey(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      signer,
    );
  }

  private async _verifyRegistration(
    actor: string,
    registration: CRDTSignedActorRegistration,
    bindings: CRDTActorBindings = this._actorBindings,
  ): Promise<void> {
    return verifyDocumentActorRegistration(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      actor,
      registration,
      bindings,
    );
  }

  private async _verifyAuthoredChange(changes: ChangesType): Promise<{
    readonly changes: ChangesType;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }> {
    return verifyDocumentAuthoredChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      changes,
    );
  }

  private async _admitAuthoredChange(
    changes: ChangesType,
  ): Promise<ChangesType> {
    return admitDocumentAuthoredChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      changes,
    );
  }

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
    return admitDocumentAuthoredChanges(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      rootId,
      entries,
      signal,
    );
  }

  private _aclOf(kind: HeldACLKind): ACL<ChangesType, PublicKey> {
    return kind === crdtWriterChangeNode ? this._writers : this._readers;
  }

  private _aclActorBinding(
    acl: ACL<ChangesType, PublicKey> | undefined,
  ): ACLActorBinding<ChangesType> | undefined {
    return this._coordinated ? undefined : acl?.actorBinding;
  }

  private _aclBindings(kind: HeldACLKind): CRDTActorBindings {
    return getDocumentACLBindings(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
    );
  }

  private async _bindACLActor(kind: HeldACLKind, fresh = false): Promise<void> {
    return bindDocumentACLActor(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
      fresh,
    );
  }

  private async _stageACLChange<T>(
    kind: HeldACLKind,
    stage: () => Promise<T>,
  ): Promise<T> {
    return stageDocumentACLChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
      stage,
    );
  }

  private async _authorACLChange(
    kind: HeldACLKind,
    changes: ChangesType,
  ): Promise<ChangesType> {
    return authorDocumentACLChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
      changes,
    );
  }

  private async _verifyACLChange(
    kind: HeldACLKind,
    acl: ACL<ChangesType, PublicKey>,
    changes: ChangesType,
  ): Promise<{
    readonly changes: ChangesType;
    readonly signer: string;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }> {
    return verifyDocumentACLChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
      acl,
      changes,
    );
  }

  private async _admitACLChange(
    kind: HeldACLKind,
    changes: ChangesType,
  ): Promise<{ readonly changes: ChangesType; readonly signer: string }> {
    return admitDocumentACLChange(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
      changes,
    );
  }

  private _admittedACLOutcome(changes: ChangesType) {
    return getAdmittedACLOutcome(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      changes,
    );
  }

  private _rememberACLAdmission(
    changes: ChangesType,
    outcome:
      | { readonly changes: ChangesType; readonly signer: string }
      | { readonly refusal: unknown },
  ): void {
    rememberDocumentACLAdmission(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      changes,
      outcome,
    );
  }

  private async _admitACLEntries(
    rootId: string | undefined,
    entries: readonly BoundedChangeTreeEntry<ChangesType>[],
    signal?: AbortSignal,
  ): Promise<void> {
    return admitDocumentACLEntries(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      rootId,
      entries,
      signal,
    );
  }

  private async _verifySnapshotActors(state: ChangesType): Promise<{
    readonly state: ChangesType;
    readonly bindings: readonly (readonly [
      string,
      CRDTSignedActorRegistration,
    ])[];
  }> {
    return verifyDocumentSnapshotActors(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      state,
    );
  }

  private async _deriveActorBindings(
    binding: CRDTActorBinding<DocType, ChangesType>,
    registrations: readonly CRDTSignedActorRegistration[],
  ): Promise<(readonly [string, CRDTSignedActorRegistration])[]> {
    return deriveDocumentActorBindings(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      binding,
      registrations,
    );
  }

  private async _restoreACLActorBindings(
    kind: HeldACLKind,
    acl: ACL<ChangesType, PublicKey>,
    encoded: Uint8Array,
  ): Promise<CRDTActorBindings> {
    return restoreDocumentACLActorBindings(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      kind,
      acl,
      encoded,
    );
  }

  private _attachSnapshotActors(state: ChangesType): ChangesType {
    return attachDocumentSnapshotActors(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      state,
    );
  }

  private _bareSnapshotState(state: ChangesType): ChangesType {
    return bareDocumentSnapshotState(
      this as unknown as DocumentActorAuthorshipHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      state,
    );
  }

  /** Publish a partial in-place edit before its change function's error is rethrown. */
  private _applyLocalChange(
    changeFn: ChangeFnType,
    message?: string,
  ): { changes: ChangesType; failure?: { error: unknown } } {
    return documentLocalChangesApplyLocalChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, changeFn, message);
  }

  /**
   * Returns the total number of change nodes (including ACL nodes) tracked
   * in the current document history. This is a count of all known CIDs,
   * not the depth of the longest path in the DAG.
   */
  public historySize(): number {
    return documentLocalChangesHistorySize(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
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
    return documentLocalChangesLoadChangeBlock(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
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
    return documentLocalChangesHasChange(this as unknown as DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, cid);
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
    return documentCompactionSnapshot(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  /** Retry bounded local GC work without creating a new snapshot. */
  public async collectGarbage(): Promise<Readonly<{ pending: number }>> {
    return documentCompactionCollectGarbage(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>);
  }

  private async _snapshotUnlocked(
    signal?: AbortSignal,
    depthBound = false,
    boundedKeepCount = CHANGE_TREE_COMPACTION_KEEP,
  ): Promise<CRDTSnapshotNode<ChangesType> | undefined> {
    return documentCompactionSnapshotUnlocked(this as unknown as DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>, signal, depthBound, boundedKeepCount);
  }

  /**
   * Get list of writers.
   *
   * @return List of public keys with write access.
   */
  public async getWriters(): Promise<PublicKey[]> {
    return getDocumentWriters(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  public async addWriter(writer: PublicKey) {
    return addDocumentWriter(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      writer,
    );
  }

  private async _addWriterUnlocked(
    stableWriter: PublicKey,
    serializedWriter: string,
    beginMutation?: () => void,
  ): Promise<void> {
    return addDocumentWriterUnlocked(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      stableWriter,
      serializedWriter,
      beginMutation,
    );
  }

  public async removeWriter(writer: PublicKey, options?: RemoveWriterOptions) {
    return removeDocumentWriter(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      writer,
      options,
    );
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
    return removeDocumentWriterUnlocked(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      stableWriter,
      serializedWriter,
      requireRemainingWriter,
      localWriterSnapshot,
    );
  }

  private async _hasOtherWriter(serializedWriter: string): Promise<boolean> {
    return hasOtherDocumentWriter(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      serializedWriter,
    );
  }

  public async getReaders(): Promise<PublicKey[]> {
    return getDocumentReaders(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
    );
  }

  public async addReader(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
  ): Promise<BeeKEMWelcomeV2> {
    return addDocumentReader(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      reader,
      readerKemPublicKey,
    );
  }

  private async _addReaderUnlocked(
    stableReader: PublicKey,
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
    broadcastWelcome = true,
    beginMutation?: () => void,
  ): Promise<BeeKEMWelcomeV2> {
    return addDocumentReaderUnlocked(
      this as unknown as DocumentMembershipHost<
        ChangesType,
        PrivateKey,
        PublicKey,
        DocumentKey
      >,
      stableReader,
      serializedReader,
      readerKemPublicKey,
      broadcastWelcome,
      beginMutation,
    );
  }

  /**
   * Identifies the changes this instance holds: it changes whenever a change
   * is recorded, so a checkpoint exported after it was read holds every
   * change a response captured while it is unchanged.
   *
   * @internal
   */
  /** @internal */
  public invitationCheckpointMark(): string {
    return documentInvitationCheckpointMark(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
    );
  }

  /** @internal */
  public async buildInvitationBootstrap(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
    role: 'reader' | 'editor',
    assertCanMutate?: () => void,
    assertCanContinue: (() => void) | undefined = assertCanMutate,
    retention?: InvitationBootstrapBlockRetention,
  ): Promise<InvitationBootstrapBundle> {
    return buildDocumentInvitationBootstrap(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      reader,
      readerKemPublicKey,
      role,
      assertCanMutate,
      assertCanContinue,
      retention,
    );
  }

  private async _initialInvitationMembershipState(
    recipient: PublicKey,
  ): Promise<InitialInvitationMembershipState> {
    return initialDocumentInvitationMembershipState(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      recipient,
    );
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
    return buildDocumentInvitationBootstrapUnlocked(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      reader,
      serializedReader,
      readerKemPublicKey,
      role,
      assertCanMutate,
      assertCanContinue,
      retention,
    );
  }

  private async _prepareInvitationBootstrapCapacity(
    reader: PublicKey,
  ): Promise<InvitationBootstrapCapacityPlan<ChangesType>> {
    return prepareDocumentInvitationBootstrapCapacity(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      reader,
    );
  }

  private async _assertAcceptedInvitationMembership(
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    signal?: AbortSignal,
  ): Promise<void> {
    return assertAcceptedDocumentInvitationMembership(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      issuerPublicKey,
      role,
      signal,
    );
  }

  private _assertInvitationStateComplete(): void {
    assertDocumentInvitationStateComplete(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
    );
  }

  private async _activateAcceptedInvitationBootstrap(
    founderAddress: string,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    bootstrapContinuation: InvitationBootstrapContinuation,
  ): Promise<void> {
    return activateAcceptedDocumentInvitationBootstrap(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      founderAddress,
      issuerPublicKey,
      role,
      bootstrapContinuation,
    );
  }

  /** @internal */
  public async acceptInvitationBootstrap(
    bundle: InvitationBootstrapBundle,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    founderAddress: string,
  ): Promise<void> {
    return acceptDocumentInvitationBootstrap(
      this as unknown as DocumentInvitationBootstrapHost<
        DocType,
        ChangesType,
        ChangeFnType,
        PrivateKey,
        PublicKey,
        DocumentKey,
        InvitationBootstrapContinuation
      >,
      bundle,
      issuerPublicKey,
      role,
      founderAddress,
    );
  }

  private async _sendBeeKEMWelcome(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
    beekemWelcome: BeeKEMWelcomeV2,
    keychainPlaintextBytes: Uint8Array,
  ): Promise<void> {
    return sendDocumentBeeKEMWelcome(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      reader,
      readerKemPublicKey,
      beekemWelcome,
      keychainPlaintextBytes,
    );
  }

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
    return handleDocumentBeeKEMWelcomeRequestDataUnlocked(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      payload,
      admission,
    );
  }

  private async _acceptsBeeKEMWelcome(): Promise<boolean> {
    return acceptsDocumentBeeKEMWelcome(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
    );
  }

  private async _evaluateAndApplyBeeKEMWelcome(
    message: CRDTSyncMessage<ChangesType>,
    opts: {
      fromBuffer: boolean;
      failClosedOnCommitError?: boolean;
      signal?: AbortSignal;
    },
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<BeeKEMWelcomeApplicationOutcome> {
    return evaluateAndApplyDocumentBeeKEMWelcome(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      message,
      opts,
      admission,
    );
  }

  private _bufferPendingWelcome(
    message: CRDTSyncMessage<ChangesType>,
    authenticated: boolean,
  ): void {
    bufferDocumentPendingWelcome(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      message,
      authenticated,
    );
  }

  private async _drainPendingWelcomesUnlocked(
    failClosedOnCommitError = false,
    signal?: AbortSignal,
  ): Promise<void> {
    return drainDocumentPendingWelcomesUnlocked(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      failClosedOnCommitError,
      signal,
    );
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

  public async removeReader(reader: PublicKey) {
    return removeDocumentReader(
      this as unknown as DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      reader,
    );
  }

  private async _removeReaderUnlocked(
    stableReader: PublicKey,
    serializedReader: string,
  ) {
    return removeDocumentReaderUnlocked(
      this as unknown as DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      stableReader,
      serializedReader,
    );
  }

  public async revokeUnacceptedInvitationMember(
    recipient: PublicKey,
  ): Promise<void> {
    return revokeUnacceptedDocumentInvitationMember(
      this as unknown as DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      recipient,
    );
  }

  private async _assertKemPublicKeyAvailableForNewLeaf(
    readerKemPublicKey: Uint8Array,
  ): Promise<void> {
    return assertDocumentKemPublicKeyAvailableForNewLeaf(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      readerKemPublicKey,
    );
  }

  private async _prepareBeeKEMReaderRegistration(
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
  ): Promise<PreparedBeeKEMReaderRegistration> {
    return prepareDocumentBeeKEMReaderRegistration(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      serializedReader,
      readerKemPublicKey,
    );
  }

  private async _distributeBeeKEMPathUpdate(
    pathUpdate: PathUpdateV2,
    pathUpdateEpochId: Uint8Array,
  ): Promise<void> {
    return distributeDocumentBeeKEMPathUpdate(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      pathUpdate,
      pathUpdateEpochId,
    );
  }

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
    return handleDocumentBeeKEMPathUpdateRequestDataUnlocked(
      this as unknown as DocumentBeeKEMSessionHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
      payload,
      admission,
    );
  }

}
