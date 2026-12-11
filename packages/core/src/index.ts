import {
  DEFAULT_INVITATION_TTL_MS,
  Peerborne,
  PeerbornePeersHandler,
} from './peerborne.js';
import {
  PeerborneConfig,
  DefaultConfigOptions,
  DEFAULT_INBOUND_CONNECTION_THRESHOLD,
  DEFAULT_WEBRTC_ICE_SERVERS,
  IceServer,
  defaultConfig,
  defaultBootstrapConfig,
  getDefaultConfig,
} from './peerborne-config.js';
import {
  ChangeDeliveryFailure,
  PeerborneDocument,
  PeerborneDocumentChangeHandler,
  PeerborneDocumentDeliveryFailureHandler,
  PeerborneDocumentDeliveryStateHandler,
  HistoryVisibility,
  InvitationStateIncompleteError,
  LastWriterRemovalError,
  RemoveWriterOptions,
} from './peerborne-document.js';
import {
  CRDTSyncMessage,
  isSyncMessageSignatureContext,
} from './crdt-sync-message.js';
// PeerborneNode is intentionally excluded from this barrel export.
// It is a Node-only module (imports `fs`, `@libp2p/mdns` which depends on
// `dgram`) and must not be bundled by browser consumers. Import it from the
// dedicated Node subpath export:
//   import { PeerborneNode, defaultNodeConfig } from '@peerborne/core/node';
import { CRDTProvider, PartialLocalChangeError } from './crdt-provider.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { ChangesSerializer } from './changes-serializer.js';
import {
  EncodedChangesJSONSerializer,
  JSONSerializer,
} from './json-serializer.js';
import { SubtleCrypto } from './auth-subtlecrypto.js';
import { assertCanonicalP384PublicKeyEncoding } from './serialized-public-key.js';
import { ACLProvider } from './acl-provider.js';
import { KeychainProvider } from './keychain-provider.js';
import {
  ACL,
  ACLActorBinding,
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMergeRejectedError,
  ACLMutationQueue,
  ACLOperationInProgressError,
  type CreatePreparedACLChangeOptions,
  createPreparedACLChange,
  importCachedACLUsers,
  mergeACLChanges,
  PreparedACLChange,
  retryACLConflict,
  wrapACLStagedMerge,
} from './acl.js';
import {
  Keychain,
  PreparedKeychainAddition,
  PreparedKeychainEpoch,
  PreparedKeychainMerge,
  KeychainAppendIntent,
  MAX_KEYCHAIN_EPOCHS,
  computeKeychainStateCommitment,
} from './keychain.js';
export type { PreparedCommitClaim } from './prepared-commit.js';
import {
  requireDeserializePublicKey,
  requireSerializePublicKey,
} from './auth-provider.js';
import {
  LoadMessageSerializer,
  LoadRequestCompletionDetector,
} from './load-request-serializer.js';
import {
  CRDTChangeNodeKind,
  CRDTChangeNodeDeferred,
  CRDTChangeNode,
  crdtChangeNodeDeferred,
} from './crdt-change-node.js';
import {
  CRDTChangeNodeWire,
  MAX_MERKLE_DAG_DEPTH,
  describeValue,
  serializeChangeNodeForJSON,
  deserializeChangeNodeFromJSON,
} from './merkle-dag-serialization.js';
import { EPOCH_ID_LENGTH } from './epoch.js';
import {
  CAP_DOC_ADMIN,
  CAP_DOC_WRITE,
  CAP_DOC_READ,
  CAP_DOC_HISTORY,
  CAPABILITY_HIERARCHY,
  NON_HIERARCHICAL_CAPABILITIES,
  capabilityImplies,
  isFieldCapability,
  getFieldPath,
} from './capabilities.js';
import {
  createUCAN,
  verifyUCANSignature,
  validateUCANChain,
  serializeUCAN,
  deserializeUCAN,
} from './ucan.js';
import {
  MAX_UCAN_ACL_LISTING_IDENTITIES,
  UCANACL,
  UCANACLProvider,
} from './ucan-acl.js';
import {
  ACLChain,
  canonicalEntryPayload,
  computeEntryHash,
} from './acl-chain.js';
import { NetworkStats } from './network-stats.js';
import { LRUCache } from './lru-cache.js';
import {
  beekemPathUpdateV2,
  beekemWelcomeV2,
  searchIndexAdvertiseV1,
  searchQueryV1,
  invitationJoinV1,
} from './wire-protocols.js';
import {
  DOC_KEY_INFO,
  deriveDocumentKeyFromRootSecret,
  deriveEpochIdFromRootSecret,
} from './derive-doc-key.js';
import {
  deserializePathUpdateV2FromWire,
  serializePathUpdateV2ForWire,
} from './path-update-wire.js';
import {
  deserializeBeeKEMWelcomeV2FromWire,
  serializeBeeKEMWelcomeV2ForWire,
} from './beekem-welcome-wire.js';
import {
  decodeWelcomeSealedPayloadV2,
  encodeWelcomeSealedPayloadV2,
} from './welcome-sealed-payload.js';
import { TIPS_HASH_LENGTH } from './tips-hash.js';
import { bytesToHex } from './internal/hex.js';
import {
  decideLoadQuorum,
  effectiveK,
  DEFAULT_LOAD_QUORUM_K,
  LoadQuorumFailedError,
  validateLoadQuorumConfig,
} from './load-quorum.js';
import {
  documentTopic,
  DEFAULT_COORDINATED_TOPIC_PREFIX,
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  DEFAULT_PEER_DISCOVERY_TOPIC,
} from './document-topic.js';
import type { CRDTSnapshotNode } from './snapshot-node.js';
import type { CompactionConfig } from './compaction-config.js';
import {
  defaultCompactionConfig,
  mergeCompactionConfig,
} from './compaction-config.js';

export * from './beekem/index.js';
export { denyLocalNetworkDial, isLocalNetworkAddress } from './dial-policy.js';
export * from './crdt-actor-binding.js';
export * from './invitation-capacity.js';
export * from './invitation-wire.js';
export * from './invitation-replay-guard.js';
export * from './ecies.js';
export * from './welcome-sealed-payload.js';
export * from './group-security-provider.js';
export * from './membership-control-record.js';
export * from './group-state-store.js';
export * from './group-security-rollback-anchor.js';
export * from './group-security-store-commitment.js';
export * from './group-security-durable-acceptance.js';
export * from './group-security-coordinator.js';
export * from './document-crdt-session.js';
export {
  GroupDocumentOperationError,
  type GroupDocumentOperationOptions,
  type GroupDocumentOperationFailure,
  type PreparedGroupDocumentOperation,
} from './group-document-operation.js';
export * from './group-security-transition-record.js';
export * from './webcrypto-group-state-protector.js';

export {
  ACL,
  ACLActorBinding,
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMergeRejectedError,
  ACLMutationQueue,
  ACLOperationInProgressError,
  createPreparedACLChange,
  importCachedACLUsers,
  mergeACLChanges,
  PreparedACLChange,
  retryACLConflict,
  wrapACLStagedMerge,
  ACLProvider,
  SubtleCrypto,
  Peerborne,
  PeerbornePeersHandler,
  DEFAULT_INVITATION_TTL_MS,
  PeerborneConfig,
  DefaultConfigOptions,
  ChangeDeliveryFailure,
  PeerborneDocument,
  PeerborneDocumentChangeHandler,
  PeerborneDocumentDeliveryFailureHandler,
  PeerborneDocumentDeliveryStateHandler,
  HistoryVisibility,
  InvitationStateIncompleteError,
  LastWriterRemovalError,
  RemoveWriterOptions,
  CRDTChangeNodeKind,
  CRDTChangeNodeDeferred,
  CRDTChangeNode,
  crdtChangeNodeDeferred,
  CRDTChangeNodeWire,
  MAX_MERKLE_DAG_DEPTH,
  describeValue,
  serializeChangeNodeForJSON,
  deserializeChangeNodeFromJSON,
  CRDTSyncMessage,
  isSyncMessageSignatureContext,
  CRDTProvider,
  PartialLocalChangeError,
  ChangesSerializer,
  EPOCH_ID_LENGTH,
  bytesToHex as toHex,
  Keychain,
  PreparedKeychainAddition,
  PreparedKeychainEpoch,
  PreparedKeychainMerge,
  KeychainAppendIntent,
  MAX_KEYCHAIN_EPOCHS,
  computeKeychainStateCommitment,
  KeychainProvider,
  requireDeserializePublicKey,
  requireSerializePublicKey,
  SyncMessageSerializer,
  LoadMessageSerializer,
  LoadRequestCompletionDetector,
  EncodedChangesJSONSerializer,
  JSONSerializer,
  defaultConfig,
  defaultBootstrapConfig,
  getDefaultConfig,
  DEFAULT_INBOUND_CONNECTION_THRESHOLD,
  DEFAULT_WEBRTC_ICE_SERVERS,
  IceServer,
  // Capabilities
  CAP_DOC_ADMIN,
  CAP_DOC_WRITE,
  CAP_DOC_READ,
  CAP_DOC_HISTORY,
  CAPABILITY_HIERARCHY,
  NON_HIERARCHICAL_CAPABILITIES,
  capabilityImplies,
  isFieldCapability,
  getFieldPath,
  // UCAN
  createUCAN,
  verifyUCANSignature,
  validateUCANChain,
  serializeUCAN,
  deserializeUCAN,
  // UCAN ACL
  MAX_UCAN_ACL_LISTING_IDENTITIES,
  UCANACL,
  UCANACLProvider,
  // ACL chain-of-trust
  ACLChain,
  canonicalEntryPayload,
  computeEntryHash,
  // Wire protocols
  beekemWelcomeV2,
  beekemPathUpdateV2,
  searchIndexAdvertiseV1,
  searchQueryV1,
  invitationJoinV1,
  // BeeKEM document-key derivation
  DOC_KEY_INFO,
  deriveDocumentKeyFromRootSecret,
  deriveEpochIdFromRootSecret,
  // BeeKEM PathUpdate wire serialization
  serializePathUpdateV2ForWire,
  deserializePathUpdateV2FromWire,
  serializeBeeKEMWelcomeV2ForWire,
  deserializeBeeKEMWelcomeV2FromWire,
  encodeWelcomeSealedPayloadV2,
  decodeWelcomeSealedPayloadV2,
  // Initial-load quorum (#189 §5.4.2)
  TIPS_HASH_LENGTH,
  decideLoadQuorum,
  effectiveK,
  DEFAULT_LOAD_QUORUM_K,
  LoadQuorumFailedError,
  validateLoadQuorumConfig,
  // Compaction
  defaultCompactionConfig,
  mergeCompactionConfig,
  // Network statistics
  NetworkStats,
  // Utilities
  documentTopic,
  DEFAULT_COORDINATED_TOPIC_PREFIX,
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  DEFAULT_PEER_DISCOVERY_TOPIC,
  LRUCache,
  assertCanonicalP384PublicKeyEncoding,
};

export type { CreatePreparedACLChangeOptions };
export type { NetworkStatsSnapshot } from './network-stats.js';
export type { ConnectOptions, ConnectionProgress, ConnectionErrorType } from './connection.js';
export type { CreateInvitationOptions } from './peerborne.js';
export type {
  InvitationBootstrapBundle,
  SecurityPublicationReport,
} from './peerborne-document.js';
export type {
  PeerLoadQuorumVote,
  LoadQuorumDecision,
  LoadQuorumFailedReason,
} from './load-quorum.js';

// Re-export types
export type {
  AuthProvider,
  AesAlgorithmName,
  EncryptionResult,
} from './auth-provider.js';
export type { SubtleCryptoEncryptionResult } from './auth-subtlecrypto.js';
export type { CRDTLoadRequest } from './crdt-load-request.js';
export type {
  OrdinarySyncMessage,
  SyncMessageSignatureContext,
} from './crdt-sync-message.js';
export type {
  CRDTDocumentChangeNode,
  CRDTWriterChangeNode,
  CRDTReaderChangeNode,
} from './crdt-change-node.js';
export type {
  SerializedEncryptedPathKeyBundle,
  SerializedPathNodeUpdateV2,
  SerializedPathTreeNodePublicKey,
  SerializedPathUpdateV2,
} from './path-update-wire.js';
export type {
  SerializedBeeKEMWelcomeV2,
  SerializedWelcomeNodePublicKey,
  SerializedWelcomePathNodeUpdate,
} from './beekem-welcome-wire.js';
export type {
  WelcomeSealedPayloadV2,
} from './welcome-sealed-payload.js';
export type { DocumentCapability } from './capabilities.js';
export type { UCAN, UCANCapability, UCANPayload } from './ucan.js';
export type { UCANACLEntry } from './ucan-acl.js';
export type { CRDTSnapshotNode } from './snapshot-node.js';
export type { CompactionConfig } from './compaction-config.js';
export {
  defaultAntiEntropyConfig,
  resolveAntiEntropyConfig,
} from './anti-entropy.js';
export type {
  AntiEntropyConfig,
  AntiEntropyEvent,
  AntiEntropyHandler,
  AntiEntropyLoadOutcome,
  AntiEntropyRequestOutcome,
  AntiEntropyStatus,
  AntiEntropyTrigger,
} from './anti-entropy.js';
export {
  LOAD_SECURITY_STATE_VERSION,
  LOAD_SECURITY_HASH_LENGTH,
  MAX_LOAD_SECURITY_GROUP_ID_BYTES,
  MAX_LOAD_SECURITY_EPOCH,
  TrustedLoadSecurityCommitmentsError,
  captureTrustedLoadSecurityCommitments,
  cloneLoadSecurityCommitments,
  encodeLoadSecurityState,
  loadSecurityCommitmentsEqual,
  loadSecurityStateHash,
  loadSecurityStateHashToHex,
  validateLoadSecurityCommitments,
  validateLoadSecurityState,
} from './load-security-state.js';
export type {
  LoadSecurityCommitments,
  LoadSecurityCommitmentsResolver,
  LoadSecurityState,
} from './load-security-state.js';
export {
  serializeLoadSecurityCommitmentsForWire,
  deserializeLoadSecurityCommitmentsFromWire,
} from './load-security-state-wire.js';
export type { LoadSecurityCommitmentsWire } from './load-security-state-wire.js';
export {
  loadAdvertisementHash,
  loadAdvertisementHashToHex,
} from './load-advertisement-hash.js';
export {
  LOAD_RESPONSE_MANIFEST_HASH_LENGTH,
  MAX_LOAD_RESPONSE_MANIFEST_EDGES,
  MAX_LOAD_RESPONSE_MANIFEST_ID_BYTES,
  MAX_LOAD_RESPONSE_MANIFEST_NODES,
  MAX_LOAD_RESPONSE_MANIFEST_OCCURRENCES,
  MAX_LOAD_RESPONSE_MANIFEST_PAYLOAD_BYTES,
  loadResponseManifestHash,
} from './load-response-manifest.js';
export type {
  LoadResponseManifestInput,
  LoadResponseManifestSnapshot,
} from './load-response-manifest.js';
export {
  MAX_INITIAL_LOAD_AUTHENTICATION_PAYLOAD_BYTES,
  MAX_INITIAL_LOAD_AUTHENTICATION_SIGNATURE_BYTES,
  MAX_INITIAL_LOAD_AUTHENTICATION_ATTEMPTS,
  MAX_INITIAL_LOAD_AUTHENTICATION_WORK_BYTES,
  InitialLoadAuthenticationBudget,
  identifyInitialLoadSigner,
  verifyInitialLoadAuthentication,
} from './initial-load-auth.js';
export {
  captureInitialLoadSignerAuthorities,
  createInitialLoadSignerLookup,
  MAX_INITIAL_LOAD_BOOTSTRAP_WRITER_KEYS,
  MAX_INITIAL_LOAD_SIGNER_AUTHORITY_ID_BYTES,
  validateInitialLoadSignerAuthority,
} from './initial-load-trust.js';
export type {
  InitialLoadSignerAuthority,
  InitialLoadSignerLookup,
  CaptureInitialLoadSignerAuthoritiesOptions,
} from './initial-load-trust.js';
export type {
  IdentifiedInitialLoadSigner,
  InitialLoadAuthenticationOptions,
} from './initial-load-auth.js';
export {
  INITIAL_LOAD_CHALLENGE_LENGTH,
  MAX_INITIAL_LOAD_CHALLENGE_DOCUMENT_ID_BYTES,
  MAX_INITIAL_LOAD_RESPONDER_BYTES,
  cloneInitialLoadChallenge,
  createInitialLoadChallenge,
  deserializeInitialLoadChallengeFromWire,
  initialLoadChallengeEquals,
  initialLoadRequestSignaturePayload,
  serializeInitialLoadChallengeForWire,
  validateInitialLoadChallenge,
  validateInitialLoadResponder,
} from './initial-load-challenge.js';
export {
  documentLoadV4,
  snapshotLoadV4,
  securityAdvertiseV1,
  invitationCatchUpV1,
} from './wire-protocols.js';
export type {
  ACLChainConfig,
  ACLChainOps,
  ACLChainVerifyError,
  ACLChainVerifyResult,
  ACLEntry,
  ACLState,
  SerializePublicKey,
} from './acl-chain.js';
export { snapshotDeepEnumerableData } from './internal/data-snapshot.js';

export type { DeepDataSnapshotLimits } from './internal/data-snapshot.js';
export {
  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
  assertSharedProtocolRequestSize,
} from './shared-protocol-request.js';
export { copyUnsharedUint8Array } from './internal/bytes.js';
export { bytesToHex as tipsHashToHex } from './internal/hex.js';
export { NoDeliveryPeersError } from './delivery-evidence.js';
export {
  GossipFrameLimitError,
  MAX_CHANGE_FRAME_BYTES,
  MAX_GOSSIP_SYNC_MESSAGE_BYTES,
} from './gossip-frame.js';

export { canonicalKeychain } from './keychain-canonical.js';
export type {
  CanonicalKeychainEntry,
  CanonicalAppendIntent,
} from './keychain-canonical.js';
export {
  documentCheckpointCommitment,
  DocumentCheckpointLimitError,
  MAX_DOCUMENT_CHECKPOINT_BYTES,
} from './document-checkpoint.js';
export type { DocumentCheckpoint } from './document-checkpoint.js';
export type {
  BeeKEMForkRecord,
  BeeKEMForkScope,
  DurableBeeKEMForkStore,
} from './beekem-fork-quarantine.js';
export * from './document-recovery.js';

export * from './coordinated-document.js';
export { DocumentOperationTargets, assertDocumentOperationsAllowed } from './document-field-authorization.js';
export type { DocumentFieldPath, DocumentWritePaths } from './document-field-authorization.js';
export * from './document-authority-log.js';
export * from './document-replay-journal.js';
export * from './document-journal-store.js';
