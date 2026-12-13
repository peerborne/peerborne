import { Base64 } from 'js-base64';
import { retryACLConflict, type ACL } from './acl.js';
import type { ACLProvider } from './acl-provider.js';
import {
  requireSerializePublicKey,
  type AuthProvider,
} from './auth-provider.js';
import { BeeKEM } from './beekem/beekem.js';
import type { BeeKEMWelcomeV2 } from './beekem/types.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { CRDTChangeNode } from './crdt-change-node.js';
import type { CRDTProvider } from './crdt-provider.js';
import type { CRDTSnapshotNode } from './snapshot-node.js';
import type { CRDTSyncMessage } from './crdt-sync-message.js';
import {
  snapshotSyncMessageForContext,
  type SyncMessageContext,
} from './sync-message-context.js';
import type { DocumentPayloadKind } from './document-payload-aad.js';
import {
  awaitLoadWork,
  retryLoadACLConflict,
  snapshotReaderKemPublicKey,
  throwIfLoadAborted,
  type InvitationBootstrapCapacityPlan,
} from './document-prepared-commit.js';
import { eciesOpen, eciesSeal, importEciesPublicKey } from './ecies.js';
import {
  citedWithoutChanges,
  computeServedFrontier,
} from './merkle-cross-links.js';
import { copyUnsharedUint8Array, concatBytes, equalBytes } from './internal/bytes.js';
import { snapshotInvitationBootstrapBundle } from './internal/invitation-bootstrap.js';
import { InvitationBootstrapRetention } from './invitation-bootstrap-retention.js';
import {
  INITIAL_INVITATION_MAX_ENCRYPTED_BOOTSTRAP_OVERHEAD_BYTES,
  INITIAL_INVITATION_MAX_MEMBERSHIP_GROWTH_BYTES,
  INITIAL_INVITATION_MAX_SEALED_WELCOME_GROWTH_BYTES,
  INITIAL_INVITATION_MAX_SIGNATURE_BYTES,
  assertInitialInvitationBeeKEMCapacity,
  assertInitialInvitationBeeKEMWelcomeShape,
  assertInitialInvitationCapacityProfile,
  assertInvitationOpaquePayloadCapacity,
  assertProjectedInitialInvitationBootstrapCapacity,
  assertProjectedInitialInvitationWelcomeCapacity,
  projectInitialInvitationBootstrapCapacity,
} from './invitation-capacity.js';
import {
  assertAcceptedInvitationMembershipTopology,
  createInvitationMutationAdmission,
  prepareInitialInvitationMembership,
  type InitialInvitationMembershipState,
} from './invitation-membership.js';
import {
  assertInitialInvitationHistoryVisibility,
  INVITATION_STREAM_TIMEOUT_MS,
  type HistoryVisibility,
} from './invitation-policy.js';
import {
  assertInvitationBootstrapEpochBinding,
  MAX_INVITATION_MESSAGE_BYTES,
} from './invitation-wire.js';
import type { Keychain } from './keychain.js';
import type { KeychainProvider } from './keychain-provider.js';
import type { SyncMessageSerializer } from './sync-message-serializer.js';
import {
  decodeWelcomeSealedPayloadV2,
  encodeWelcomeSealedPayloadV2,
  welcomeKeychainEnvelopeBytes,
} from './welcome-sealed-payload.js';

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

export interface DocumentInvitationBootstrapHost<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
> {
  readonly documentPath: string;
  readonly swarm: {
    isPendingInvitationDocument(documentPath: string, document: unknown): boolean;
  };
  readonly _coordinated?: unknown;
  readonly _userKey: PrivateKey;
  readonly _userPublicKey: PublicKey;
  readonly _crdtProvider: CRDTProvider<DocType, ChangesType, ChangeFnType>;
  readonly _authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly _aclProvider: ACLProvider<ChangesType, PublicKey>;
  readonly _keychainProvider: KeychainProvider<ChangesType, DocumentKey>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _document: DocType;
  _readers: ACL<ChangesType, PublicKey>;
  _writers: ACL<ChangesType, PublicKey>;
  _keychain: Keychain<ChangesType, DocumentKey>;
  _createdLocally: boolean;
  _beekemInitialized: boolean;
  _beekem: BeeKEM | null;
  _kemKeyPair: CryptoKeyPair | undefined;
  _kemPublicKeyRaw: Uint8Array | undefined;
  _readerKemPublicKeys: Map<string, Uint8Array>;
  _readerLeafIndices: Map<string, number>;
  _beekemWelcomeByLeaf: Map<number, BeeKEMWelcomeV2>;
  _readerRevocationCount: number;
  _historyVisibility: HistoryVisibility;
  _invitationEpoch: Uint8Array | undefined;
  _hashes: Set<string>;
  _ownBlocks: Set<string>;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _waiting?: { readonly entries: ReadonlyMap<string, unknown> };
  _missingChanges?: Set<string>;
  _subscribed: boolean;
  _compactionInProgress: boolean;
  _bootstrapLoadApplicationState: 'pristine' | 'pending' | 'complete' | 'poisoned';
  _activeInvitationBootstrapContinuation?: BootstrapContinuation;
  _invitationBootstrapReady: boolean;
  _loadResponseKeysVersion: number;
  _invitationBootstrapRetention?: InvitationBootstrapRetention;
  _assertNoIncompleteBootstrapLoad(allowSetup?: boolean): void;
  _assertInitialInvitationCapacityProfile(): void;
  _ensureCurrentUserCanWrite(): Promise<void>;
  _canReplaceRevokedFounderTree(): boolean;
  _invitationBeeKEMMemberCount(): number | undefined;
  _currentFrontier(): string[];
  _startMembershipPublicKeySnapshot(
    key: PublicKey,
    feature: string,
  ): Promise<{ readonly publicKey: PublicKey; readonly serialized: string }>;
  _runStateMutation<T>(operation: () => Promise<T> | T): Promise<T>;
  _buildInvitationBootstrapUnlocked(
    reader: PublicKey,
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
    role: 'reader' | 'editor',
    assertCanMutate?: () => void,
    assertCanContinue?: () => void,
    retention?: InvitationBootstrapBlockRetention,
  ): Promise<InvitationBootstrapBundle>;
  _initialInvitationMembershipState(
    recipient: PublicKey,
  ): Promise<InitialInvitationMembershipState>;
  _coverUnservableChangesUnlocked(forceSnapshot?: boolean): Promise<number>;
  _prepareInvitationBootstrapCapacity(
    reader: PublicKey,
  ): Promise<InvitationBootstrapCapacityPlan<ChangesType>>;
  _addReaderUnlocked(
    reader: PublicKey,
    serializedReader: string,
    readerKemPublicKey?: Uint8Array,
    sendWelcome?: boolean,
    beforeMutation?: () => void,
  ): Promise<BeeKEMWelcomeV2>;
  _addWriterUnlocked(
    writer: PublicKey,
    serializedWriter: string,
    beforeMutation?: () => void,
  ): Promise<void>;
  _createSyncMessage(
    context: SyncMessageContext,
  ): CRDTSyncMessage<ChangesType>;
  _signAsWriterUnconditional(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<string>;
  _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind): Uint8Array;
  _keychainChangesForWelcome(): Promise<ChangesType>;
  _assertAcceptedInvitationMembership(
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    signal?: AbortSignal,
  ): Promise<void>;
  _assertInvitationStateComplete(): void;
  _open(
    bootstrapContinuation?: BootstrapContinuation,
  ): Promise<boolean>;
  _loadInvitationCatchUp(
    founderAddress: string,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    bootstrapContinuation: BootstrapContinuation,
  ): Promise<boolean>;
  _isActiveInvitationBootstrapContinuation(
    continuation: BootstrapContinuation,
  ): boolean;
  _completeBootstrapStateApplicationUnlocked(
    revision?: number,
    signal?: AbortSignal,
  ): Promise<void>;
  _markBootstrapStateApplicationPending(): void;
  _cleanupFailedOpen(insideInvitationQueue: boolean): Promise<void>;
  _deserializeSignature(signature: string): Uint8Array;
  _serializeUnsignedForVerification(
    message: CRDTSyncMessage<ChangesType>,
    context: SyncMessageContext,
    maxBytes?: number,
  ): { readonly raw: Uint8Array; unchanged(): boolean } | undefined;
  _collectACLFromTree(
    root: CRDTChangeNode<ChangesType>,
    rootId?: string,
  ): unknown;
  _syncInvitationBootstrapWithKeychain(
    message: CRDTSyncMessage<ChangesType>,
    keychain: Keychain<ChangesType, DocumentKey>,
    beekem: BeeKEM,
    options: {
      signal?: AbortSignal;
      maxBlockBytes: number;
      maxAggregateBlockBytes: number;
      getKey: (keyID: Uint8Array) => DocumentKey | undefined;
    },
  ): Promise<boolean>;
  _runInvitationBootstrapStateApplication(
    apply: (
      beginStateApplication: () => void,
      signal: AbortSignal,
    ) => Promise<void>,
    validateKemUnchanged: () => void,
    activate: (continuation: BootstrapContinuation) => Promise<void>,
  ): Promise<void>;
  _activateAcceptedInvitationBootstrap(
    founderAddress: string,
    issuerPublicKey: PublicKey,
    role: 'reader' | 'editor',
    bootstrapContinuation: BootstrapContinuation,
  ): Promise<void>;
}

export async function assertCanCreateInitialDocumentInvitation<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
): Promise<void> {
  if (doc._coordinated)
    throw new Error(
      'Legacy document operations are unavailable in coordinated mode',
    );
  doc._assertNoIncompleteBootstrapLoad();
  doc._assertInitialInvitationCapacityProfile();
  await doc._ensureCurrentUserCanWrite();
  if (!doc._createdLocally) {
    throw new Error(
      `Invitation creation for ${doc.documentPath} is limited to the ` +
        'founding identity that created or restored the document',
    );
  }
  const [readers, writers] = await Promise.all([
    retryACLConflict(() => doc._readers.users()),
    retryACLConflict(() => doc._writers.users()),
  ]);
  if (writers.length !== 1) {
    throw new Error(
      `Invitation creation for ${doc.documentPath} requires exactly one ` +
        'founder writer before onboarding',
    );
  }
  if (readers.length > 0) {
    throw new Error(
      `Invitation creation for ${doc.documentPath} requires an empty ` +
        'reader slot; the initial release supports one active collaborator',
    );
  }
  assertInitialInvitationBeeKEMCapacity(
    doc._invitationBeeKEMMemberCount(),
    false,
    doc.documentPath,
  );
}

export function canReplaceRevokedFounderTree<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
): boolean {
  return (
    doc._createdLocally &&
    doc._beekemInitialized &&
    doc._beekem !== null &&
    doc._beekem.memberCount > 1 &&
    doc._beekem.hasOnlyLocalLiveLeaf() &&
    doc._readerKemPublicKeys.size === 0 &&
    doc._readerLeafIndices.size === 0 &&
    doc._beekemWelcomeByLeaf.size === 0
  );
}

export function invitationBeeKEMMemberCount<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
): number | undefined {
  return doc._canReplaceRevokedFounderTree() ? 1 : doc._beekem?.memberCount;
}

export function assertDocumentInitialInvitationCapacityProfile<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
): void {
  assertInitialInvitationCapacityProfile({
    crdtProvider: doc._crdtProvider,
    aclProvider: doc._aclProvider,
    keychainProvider: doc._keychainProvider,
    changesSerializer: doc._changesSerializer,
    syncMessageSerializer: doc._syncMessageSerializer,
    authProvider: doc._authProvider,
    privateKey: doc._userKey,
    publicKey: doc._userPublicKey,
  });
}

export function documentInvitationCheckpointMark<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
): string {
  return JSON.stringify([doc._currentFrontier().sort(), doc._hashes.size]);
}

export async function buildDocumentInvitationBootstrap<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  reader: PublicKey,
  readerKemPublicKey: Uint8Array,
  role: 'reader' | 'editor',
  assertCanMutate?: () => void,
  assertCanContinue: (() => void) | undefined = assertCanMutate,
  retention?: InvitationBootstrapBlockRetention,
): Promise<InvitationBootstrapBundle> {
  if (doc._coordinated)
    throw new Error(
      'Legacy document operations are unavailable in coordinated mode',
    );
  doc._assertNoIncompleteBootstrapLoad();
  const stableReaderKemPublicKey =
    snapshotReaderKemPublicKey(readerKemPublicKey);
  const snapshot = doc._startMembershipPublicKeySnapshot(
    reader,
    'Public invitations',
  );
  return doc._runStateMutation(async () => {
    const { publicKey: stableReader, serialized: serializedReader } =
      await snapshot;
    return doc._buildInvitationBootstrapUnlocked(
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

export async function initialDocumentInvitationMembershipState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  recipient: PublicKey,
): Promise<InitialInvitationMembershipState> {
  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    'Public invitations',
  );
  const [founder, serializedRecipient, readers, writers] = await Promise.all([
    serializePublicKey(doc._userPublicKey),
    serializePublicKey(recipient),
    retryACLConflict(() => doc._readers.users()),
    retryACLConflict(() => doc._writers.users()),
  ]);
  const [serializedReaders, serializedWriters] = await Promise.all([
    Promise.all(readers.map((readerKey: PublicKey) => serializePublicKey(readerKey))),
    Promise.all(writers.map((writerKey: PublicKey) => serializePublicKey(writerKey))),
  ]);
  return {
    createdLocally: doc._createdLocally,
    founder,
    recipient: serializedRecipient,
    readers: serializedReaders,
    writers: serializedWriters,
  };
}

export async function buildDocumentInvitationBootstrapUnlocked<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  reader: PublicKey,
  serializedReader: string,
  readerKemPublicKey: Uint8Array,
  role: 'reader' | 'editor',
  assertCanMutate?: () => void,
  assertCanContinue?: () => void,
  retention?: InvitationBootstrapBlockRetention,
): Promise<InvitationBootstrapBundle> {
  assertCanContinue?.();
  assertInitialInvitationHistoryVisibility(doc._historyVisibility);
  if (role !== 'reader' && role !== 'editor') {
    throw new Error(`Unsupported invitation role: ${String(role)}`);
  }

  const unservable = await doc._coverUnservableChangesUnlocked(true);
  if (unservable > 0) {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} cannot be served: this replica ` +
        `cannot convey ${unservable} of its changes, and no snapshot could cover them`,
    );
  }
  assertCanContinue?.();

  const capacityPlan = await doc._prepareInvitationBootstrapCapacity(reader);

  const beginMutation = createInvitationMutationAdmission(assertCanMutate);

  const kemPublicKey = new Uint8Array(readerKemPublicKey);
  const beekemWelcome = await prepareInitialInvitationMembership({
    role,
    getState: () => doc._initialInvitationMembershipState(reader),
    addReader: async () => {
      assertCanContinue?.();
      return doc._addReaderUnlocked(
        reader,
        serializedReader,
        kemPublicKey,
        false,
        beginMutation,
      );
    },
    addWriter: () =>
      doc._addWriterUnlocked(reader, serializedReader, beginMutation),
  });

  const [welcomeEpochId, documentKey] = await doc._keychain.current();
  const keychainChanges = capacityPlan.keychainChanges;
  const sealedPayload = encodeWelcomeSealedPayloadV2({
    keychainChanges:
      doc._changesSerializer.serializeChanges(keychainChanges),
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
      `Invitation Welcome for ${doc.documentPath} exceeded the declared attested-profile growth bound`,
    );
  }
  assertInvitationOpaquePayloadCapacity(
    sealedWelcome,
    'Welcome',
    doc.documentPath,
  );

  const bootstrapMessage = doc._createSyncMessage('invitation-bootstrap-v1');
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
    await doc._signAsWriterUnconditional(bootstrapMessage);
  if (
    Base64.toUint8Array(bootstrapMessage.signature).byteLength >
    INITIAL_INVITATION_MAX_SIGNATURE_BYTES
  ) {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} exceeded the declared signature bound`,
    );
  }
  const bootstrapPlaintext =
    doc._syncMessageSerializer.serializeSyncMessage(bootstrapMessage);
  if (
    bootstrapPlaintext.byteLength -
      capacityPlan.serializedBootstrapBaselineBytes >
    INITIAL_INVITATION_MAX_MEMBERSHIP_GROWTH_BYTES
  ) {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} exceeded the declared attested-profile membership-growth bound`,
    );
  }
  const encrypted = await doc._authProvider.encrypt(
    bootstrapPlaintext,
    documentKey,
    doc._payloadAAD(welcomeEpochId, 'invitation-bootstrap'),
  );
  if (!encrypted.nonce) {
    throw new Error(
      `Cannot build invitation bootstrap for ${doc.documentPath}: ` +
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
      `Invitation bootstrap for ${doc.documentPath} exceeded the declared encryption bound`,
    );
  }
  assertInvitationOpaquePayloadCapacity(
    encryptedBootstrap,
    'bootstrap',
    doc.documentPath,
  );
  if (retention !== undefined) {
    (doc._invitationBootstrapRetention ??=
      new InvitationBootstrapRetention()).retain(
      retention.request,
      bootstrapMessage.changes === undefined
        ? []
        : citedWithoutChanges(
            bootstrapMessage.changeId,
            bootstrapMessage.changes,
          ).filter((cid: string) => doc._ownBlocks.has(cid)),
      retention.untilMs,
      doc._readerRevocationCount,
    );
  }

  return {
    welcomeEpochId: new Uint8Array(welcomeEpochId),
    sealedWelcome,
    encryptedBootstrap,
  };
}

export async function prepareDocumentInvitationBootstrapCapacity<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  reader: PublicKey,
): Promise<InvitationBootstrapCapacityPlan<ChangesType>> {
  doc._assertInitialInvitationCapacityProfile();

  const frozenCurrentMessage =
    doc._syncMessageSerializer.deserializeSyncMessage(
      doc._syncMessageSerializer.serializeSyncMessage(
        doc._createSyncMessage('ordinary-sync-v1'),
      ),
    );
  doc._lastSyncMessage = frozenCurrentMessage;
  const snapshot = doc._latestSnapshot
    ? {
        ...doc._latestSnapshot,
        state: doc._changesSerializer.deserializeChanges(
          doc._changesSerializer.serializeChanges(doc._latestSnapshot.state),
        ),
        signature: new Uint8Array(doc._latestSnapshot.signature),
      }
    : undefined;
  const frozenTips = computeServedFrontier(
    frozenCurrentMessage.changeId,
    frozenCurrentMessage.changes,
    snapshot?.lastChangeNodeCID,
  );

  const readerAlreadyPresent =
    (await retryACLConflict(() => doc._readers.check(reader))) === true;
  let hasRetryLeaf = false;
  let hasRetryWelcome = false;
  if (doc._beekem?.memberCount === 2 && readerAlreadyPresent) {
    const serializePublicKey = requireSerializePublicKey(
      doc._authProvider,
      'Invitation BeeKEM retry validation',
    );
    const serializedReader = await serializePublicKey(reader);
    const leafIndex = doc._readerLeafIndices.get(serializedReader);
    hasRetryLeaf = leafIndex !== undefined;
    hasRetryWelcome =
      leafIndex !== undefined && doc._beekemWelcomeByLeaf.has(leafIndex);
  }
  assertInitialInvitationBeeKEMCapacity(
    doc._invitationBeeKEMMemberCount(),
    readerAlreadyPresent,
    doc.documentPath,
    hasRetryLeaf,
    hasRetryWelcome,
  );
  assertInitialInvitationHistoryVisibility(doc._historyVisibility);

  const [rawKeychainChanges, rawFullKeychainChanges] = await Promise.all([
    doc._keychainChangesForWelcome(),
    doc._keychain.history(),
  ]);
  const keychainChanges = doc._changesSerializer.deserializeChanges(
    doc._changesSerializer.serializeChanges(rawKeychainChanges),
  );
  const fullKeychainChanges = doc._changesSerializer.deserializeChanges(
    doc._changesSerializer.serializeChanges(rawFullKeychainChanges),
  );
  const projection = projectInitialInvitationBootstrapCapacity({
    currentMessage: frozenCurrentMessage,
    keychainChanges: fullKeychainChanges,
    snapshot,
    tips: frozenTips,
    serializer: doc._syncMessageSerializer,
  });
  assertProjectedInitialInvitationBootstrapCapacity(
    projection,
    doc.documentPath,
  );

  const welcomeWithoutBeeKEM = welcomeKeychainEnvelopeBytes(
    doc._changesSerializer.serializeChanges(keychainChanges).byteLength,
  );
  assertProjectedInitialInvitationWelcomeCapacity(
    welcomeWithoutBeeKEM,
    doc.documentPath,
  );
  return {
    keychainChanges,
    snapshot,
    serializedBootstrapBaselineBytes: projection.serializedBaselineBytes,
    welcomeWithoutBeeKEMBytes: welcomeWithoutBeeKEM,
  };
}

export async function assertAcceptedDocumentInvitationMembership<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  issuerPublicKey: PublicKey,
  role: 'reader' | 'editor',
  signal?: AbortSignal,
): Promise<void> {
  throwIfLoadAborted(signal);
  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    'Public invitations',
  );
  const [issuer, recipient, readers, writers] = await awaitLoadWork(
    Promise.all([
      serializePublicKey(issuerPublicKey),
      serializePublicKey(doc._userPublicKey),
      retryLoadACLConflict(() => doc._readers.users(), signal),
      retryLoadACLConflict(() => doc._writers.users(), signal),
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

export function assertDocumentInvitationStateComplete<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
): void {
  const waiting = new Set([
    ...(doc._waiting?.entries.keys() ?? []),
    ...(doc._missingChanges ?? []),
  ]).size;
  if (
    waiting > 0 ||
    doc._crdtProvider.hasPendingChanges?.(doc._document) === true
  )
    throw new InvitationStateIncompleteError(doc.documentPath, waiting);
}

export async function activateAcceptedDocumentInvitationBootstrap<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  founderAddress: string,
  issuerPublicKey: PublicKey,
  role: 'reader' | 'editor',
  bootstrapContinuation: BootstrapContinuation,
): Promise<void> {
  try {
    const existing = await doc._open(bootstrapContinuation);
    if (!existing) {
      throw new Error(
        'Invitation bootstrap attempted to create a new document',
      );
    }
    if (
      !(await doc._loadInvitationCatchUp(
        founderAddress,
        issuerPublicKey,
        role,
        bootstrapContinuation,
      ))
    ) {
      throw new Error('Invitation bootstrap catch-up load failed');
    }
    doc._assertInvitationStateComplete();
    const finalization = new AbortController();
    const finalizationTimer = setTimeout(
      () =>
        finalization.abort(
          new Error('Invitation bootstrap finalization deadline exceeded'),
        ),
      INVITATION_STREAM_TIMEOUT_MS,
    );
    try {
      await doc._assertAcceptedInvitationMembership(
        issuerPublicKey,
        role,
        finalization.signal,
      );
      if (
        !doc._isActiveInvitationBootstrapContinuation(bootstrapContinuation)
      ) {
        throw new Error(
          'Invitation bootstrap continuation is no longer active',
        );
      }
      doc._activeInvitationBootstrapContinuation = undefined;
      await doc._completeBootstrapStateApplicationUnlocked(
        undefined,
        finalization.signal,
      );
    } finally {
      clearTimeout(finalizationTimer);
    }
  } catch (error) {
    doc._invitationBootstrapReady = false;
    if (doc._bootstrapLoadApplicationState !== 'pending') {
      doc._markBootstrapStateApplicationPending();
    }
    await doc._cleanupFailedOpen(true);
    throw error;
  }
}

export async function acceptDocumentInvitationBootstrap<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  BootstrapContinuation,
>(
  doc: DocumentInvitationBootstrapHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey,
    BootstrapContinuation
  >,
  bundle: InvitationBootstrapBundle,
  issuerPublicKey: PublicKey,
  role: 'reader' | 'editor',
  founderAddress: string,
): Promise<void> {
  if (doc._coordinated)
    throw new Error(
      'Legacy document operations are unavailable in coordinated mode',
    );
  if (doc._bootstrapLoadApplicationState !== 'pristine') {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} requires a pristine document instance`,
    );
  }
  if (!doc.swarm.isPendingInvitationDocument(doc.documentPath, doc)) {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} requires Peerborne's reserved candidate`,
    );
  }
  if (role !== 'reader' && role !== 'editor') {
    throw new Error(`Unsupported invitation role: ${String(role)}`);
  }
  if (doc._hashes.size > 0 || doc._subscribed) {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} requires a fresh document instance`,
    );
  }
  const kemKeyPair = doc._kemKeyPair;
  if (!kemKeyPair || !doc._kemPublicKeyRaw) {
    throw new Error(
      `Invitation bootstrap for ${doc.documentPath} requires a KEM key pair ` +
        'installed via setKemKeyPair',
    );
  }
  const invitationKemPublicKeyRaw = new Uint8Array(doc._kemPublicKeyRaw);
  const keyIDLength = doc._keychainProvider.keyIDLength;
  const nonceLength = doc._authProvider.nonceBytes;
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
  const invitationKeychain = doc._keychainProvider.initialize();
  if (invitationKeychain === doc._keychain) {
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
    throw new Error(
      'Invitation sealed Welcome is missing BeeKEM bootstrap state',
    );
  }

  assertInitialInvitationBeeKEMWelcomeShape(welcomeEnvelope.beekemWelcome);

  const beekem = new BeeKEM();
  try {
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

  const keychainChanges = doc._changesSerializer.deserializeChanges(
    welcomeEnvelope.keychainChanges,
  );
  const compactionWasInProgress = doc._compactionInProgress;
  doc._compactionInProgress = true;
  try {
    await doc._runInvitationBootstrapStateApplication(
      async (beginStateApplication, signal) => {
        const preparedKeychain = prepareMerge.call(
          invitationKeychain,
          keychainChanges,
        );
        const stagedCurrentKeyId = preparedKeychain.currentKeyId;
        if (
          stagedCurrentKeyId === undefined ||
          !equalBytes(stagedCurrentKeyId, invitationBundle.welcomeEpochId)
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
          throw new Error(
            'Invitation encrypted bootstrap uses an unknown key',
          );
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
              doc._authProvider.decrypt(
                ciphertext,
                bootstrapKey,
                nonce,
                doc._payloadAAD(bootstrapKeyId, 'invitation-bootstrap'),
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
            doc._syncMessageSerializer.deserializeSyncMessage(
              bootstrapPlaintext,
            ),
            'invitation-bootstrap-v1',
          );
        } catch {
          throw new Error(
            'Invitation bootstrap contains malformed or cross-context fields',
          );
        }
        if (bootstrapMessage.documentId !== doc.documentPath) {
          throw new Error(
            'Invitation bootstrap document binding does not match',
          );
        }
        if (
          !Array.isArray(bootstrapMessage.tips) ||
          bootstrapMessage.tips.some((tip) => typeof tip !== 'string')
        ) {
          throw new Error('Invitation bootstrap is missing required tips');
        }
        if (!bootstrapMessage.signature) {
          throw new Error(
            'Invitation bootstrap is missing its issuer signature',
          );
        }
        let signatureBytes: Uint8Array;
        try {
          signatureBytes = doc._deserializeSignature(
            bootstrapMessage.signature,
          );
        } catch {
          throw new Error('Invitation bootstrap signature is malformed');
        }
        const unsignedBootstrap = doc._serializeUnsignedForVerification(
          bootstrapMessage,
          'invitation-bootstrap-v1',
          bootstrapPlaintext.length,
        );
        if (unsignedBootstrap === undefined) {
          throw new Error('Invitation bootstrap serialization is unstable');
        }
        if (
          (await awaitLoadWork(
            doc._authProvider.verify(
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
            doc._changesSerializer.serializeChanges(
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
        delete messageToApply.keychainChanges;
        if (messageToApply.changes) {
          doc._collectACLFromTree(
            messageToApply.changes,
            messageToApply.changeId,
          );
        }

        beginStateApplication();
        preparedKeychain.commit();
        if (
          !(await doc._syncInvitationBootstrapWithKeychain(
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
          doc._assertAcceptedInvitationMembership(
            issuerPublicKey,
            role,
            signal,
          ),
          signal,
        );
        if (typeof doc._authProvider.serializePublicKey === 'function') {
          const serializedIssuer = await awaitLoadWork(
            doc._authProvider.serializePublicKey(issuerPublicKey),
            signal,
          );
          throwIfLoadAborted(signal);
          doc._readerLeafIndices?.set(serializedIssuer, 0);
        } else {
          throwIfLoadAborted(signal);
        }

        doc._invitationEpoch = invitationEpoch;
        doc._loadResponseKeysVersion = (doc._loadResponseKeysVersion ?? 0) + 1;
        doc._invitationBootstrapReady = true;
      },
      () => {
        const currentKemKeyPair = doc._kemKeyPair;
        const currentKemPublicKeyRaw = doc._kemPublicKeyRaw;
        if (
          !currentKemKeyPair ||
          currentKemKeyPair.privateKey !== kemKeyPair.privateKey ||
          currentKemKeyPair.publicKey !== kemKeyPair.publicKey ||
          !currentKemPublicKeyRaw ||
          !equalBytes(currentKemPublicKeyRaw, invitationKemPublicKeyRaw)
        ) {
          throw new Error(
            `Invitation bootstrap for ${doc.documentPath} requires the KEM key pair to remain unchanged`,
          );
        }
      },
      (bootstrapContinuation) =>
        doc._activateAcceptedInvitationBootstrap(
          founderAddress,
          issuerPublicKey,
          role,
          bootstrapContinuation,
        ),
    );
  } finally {
    doc._compactionInProgress = compactionWasInProgress;
  }
}
