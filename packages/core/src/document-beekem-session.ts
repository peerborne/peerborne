import type { Libp2p } from 'libp2p';
import { retryACLConflict, type ACL } from './acl.js';
import {
  requireSerializePublicKey,
  type AuthProvider,
} from './auth-provider.js';
import {
  BeeKEM,
  BeeKEMCompetingEpochError,
} from './beekem/beekem.js';
import type { BeeKEMWelcomeV2, PathUpdateV2 } from './beekem/types.js';
import type { BeeKEMForkQuarantine } from './beekem-fork-quarantine.js';
import {
  deserializePathUpdateV2FromWire,
  serializePathUpdateV2ForWire,
} from './path-update-wire.js';
import { evaluateBeeKEMWelcome } from './beekem-welcome-handler.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { CRDTSyncMessage } from './crdt-sync-message.js';
import {
  snapshotSyncMessageForContext,
  type SyncMessageContext,
} from './sync-message-context.js';
import {
  deriveDocumentKeyFromRootSecret,
  deriveEpochIdFromRootSecret,
} from './derive-doc-key.js';
import {
  capturePreparedDataMethod,
  capturePreparedKeychainMerge,
  copyBeeKEMWelcome,
  finalizePreparedCommitClaim,
  hasCompleteHydratedKeychain,
  throwIfLoadAborted,
  type BeeKEMWelcomeApplicationOutcome,
  type CapturedCommitFinalizer,
  type CapturedDataMethod,
  type CapturedPreparedKeychainMerge,
  type PreparedBeeKEMReaderRegistration,
} from './document-prepared-commit.js';
import {
  ECIES_P256_PUBLIC_KEY_LENGTH,
  eciesOpen,
  eciesSeal,
  importEciesPublicKey,
} from './ecies.js';
import { EPOCH_ID_LENGTH } from './epoch.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';
import { validateAndExportKemKeyPair } from './kem-key-pair.js';
import type { Keychain } from './keychain.js';
import {
  PENDING_WELCOME_MAX_BODY_BYTES,
  PendingWelcomeBodyLimitError,
  type PendingWelcomeBuffer,
} from './pending-welcome-buffer.js';
import { canCommitBeeKEMPathUpdate } from './policy/beekem-transition.js';
import {
  isSharedProtocolHandlerActive,
  runSharedProtocolMutation,
  type SharedProtocolHandlerAdmission,
} from './shared-protocol-admission.js';
import { MAX_SHARED_PROTOCOL_REQUEST_BYTES } from './shared-protocol-request.js';
import { writeStream } from './stream-write.js';
import type { SyncMessageSerializer } from './sync-message-serializer.js';
import {
  assertWelcomeSealedPlaintextSize,
  decodeWelcomeSealedPayloadV2,
  encodeWelcomeSealedPayloadV2,
} from './welcome-sealed-payload.js';
import { beekemPathUpdateV2, beekemWelcomeV2 } from './wire-protocols.js';

const reflectApply = Reflect.apply;
const emptyArgs: never[] = [];

export type MembershipAuthenticationResult<PublicKey> =
  | {
      readonly kind: 'authenticated';
      readonly writerKeysVersion: number;
      readonly signer?: PublicKey;
    }
  | {
      readonly kind:
        | 'missing-signature'
        | 'malformed'
        | 'invalid-signature'
        | 'changed';
    };

export interface DocumentBeeKEMSessionHost<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly documentPath: string;
  readonly libp2p: Libp2p;
  readonly swarm: {
    readonly heliaNode: {
      readonly libp2p: Libp2p;
    };
  };
  readonly _userPublicKey: PublicKey;
  readonly _authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  readonly _beekemForkGuard?: BeeKEMForkQuarantine;
  _readers: ACL<ChangesType, PublicKey>;
  _keychain: Keychain<ChangesType, DocumentKey>;
  _serializedUserPublicKey: Promise<string> | undefined;
  _pendingWelcomes: PendingWelcomeBuffer;
  _kemKeyPair: CryptoKeyPair | undefined;
  _kemPublicKeyRaw: Uint8Array | undefined;
  _beekem: BeeKEM | null;
  _beekemInitialized: boolean;
  _readerLeafIndices: Map<string, number>;
  _readerKemPublicKeys: Map<string, Uint8Array>;
  _beekemWelcomeByLeaf: Map<number, BeeKEMWelcomeV2>;
  _invitationEpoch: Uint8Array | undefined;
  _writerKeysVersion: number;
  _loadResponseKeysVersion: number;
  _createdLocally: boolean;
  _competingBeeKEMGeneration: number | undefined;
  _bootstrapLoadApplicationState:
    | 'pristine'
    | 'pending'
    | 'complete'
    | 'poisoned';
  _now(): number;
  _isStateApplicationBlocked(): boolean;
  _markDocumentStatePoisoned(): void;
  _canReplaceRevokedFounderTree(): boolean;
  _signWelcomeAsWriter(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<string>;
  _signAsWriterUnconditional(
    message: CRDTSyncMessage<ChangesType>,
  ): Promise<string>;
  _buildPathPrefixedFrame(label: string, serialized: Uint8Array): Uint8Array;
  _verifyMembershipWriterSignature(
    raw: Uint8Array,
    signature: string,
    verifiedWriter?: { signer?: PublicKey },
  ): Promise<boolean>;
  _authenticateMembershipMessage(
    message: CRDTSyncMessage<ChangesType>,
    context: SyncMessageContext,
  ): Promise<MembershipAuthenticationResult<PublicKey>>;
  _isSignedBySenderLeafOwner(
    senderLeafIndex: number,
    authentication: Extract<
      MembershipAuthenticationResult<PublicKey>,
      { kind: 'authenticated' }
    >,
  ): Promise<boolean>;
  _acceptsBeeKEMWelcome(): Promise<boolean>;
  _evaluateAndApplyBeeKEMWelcome(
    message: CRDTSyncMessage<ChangesType>,
    opts: {
      fromBuffer: boolean;
      failClosedOnCommitError?: boolean;
      signal?: AbortSignal;
    },
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<BeeKEMWelcomeApplicationOutcome>;
  _bufferPendingWelcome(
    message: CRDTSyncMessage<ChangesType>,
    authenticated: boolean,
  ): void;
  _claimPreparedCommit(
    claimCommit: CapturedDataMethod,
    label: string,
  ): CapturedCommitFinalizer;
  _assertKemPublicKeyAvailableForNewLeaf(
    readerKemPublicKey: Uint8Array,
  ): Promise<void>;
  close(): Promise<void>;
}

export async function setDocumentKemKeyPairUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  keyPair: CryptoKeyPair | undefined,
): Promise<void> {
  if (keyPair === undefined) {
    doc._kemKeyPair = undefined;
    doc._kemPublicKeyRaw = undefined;
    return;
  }

  const rawPublic = await validateAndExportKemKeyPair(keyPair);

  doc._kemKeyPair = keyPair;
  doc._kemPublicKeyRaw = new Uint8Array(rawPublic);
}

export async function sendDocumentBeeKEMWelcome<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  reader: PublicKey,
  readerKemPublicKey: Uint8Array,
  beekemWelcome: BeeKEMWelcomeV2,
  keychainPlaintextBytes: Uint8Array,
): Promise<void> {
  if (readerKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH) {
    throw new Error(
      `BeeKEM Welcome for ${doc.documentPath}: readerKemPublicKey ` +
        `must be ${ECIES_P256_PUBLIC_KEY_LENGTH} raw SEC1 bytes (P-256 ` +
        `uncompressed), got ${readerKemPublicKey.byteLength}`,
    );
  }

  const kemPub = new Uint8Array(readerKemPublicKey);

  const welcomeMessage: CRDTSyncMessage<ChangesType> = {
    documentId: doc.documentPath,
    signatureContext: 'beekem-welcome-v2',
  };

  const [currentKeyID] = await doc._keychain.current();
  welcomeMessage.welcomeEpochId = currentKeyID;

  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    'BeeKEM Welcome onboarding',
  );
  welcomeMessage.welcomeRecipient = await serializePublicKey(reader);
  welcomeMessage.welcomeRecipientKemPublicKey = kemPub;

  const sealedPayloadBytes = encodeWelcomeSealedPayloadV2({
    keychainChanges: keychainPlaintextBytes,
    beekemWelcome,
  });
  assertWelcomeSealedPlaintextSize(
    sealedPayloadBytes.byteLength,
    'BeeKEM Welcome sealed payload',
  );

  const recipientKemKey = await importEciesPublicKey(kemPub);
  welcomeMessage.eciesSealed = await eciesSeal(
    sealedPayloadBytes,
    recipientKemKey,
  );

  welcomeMessage.signature = await doc._signWelcomeAsWriter(welcomeMessage);

  const serialized =
    doc._syncMessageSerializer.serializeSyncMessage(welcomeMessage);

  const payload = doc._buildPathPrefixedFrame(
    'BeeKEM Welcome V2',
    serialized,
  );

  const peers =
    doc.swarm.heliaNode.libp2p
      .getConnections()
      ?.map((x) => x.remoteAddr) ?? [];

  const failedPeers: string[] = [];
  for (const peer of peers) {
    try {
      const stream = await doc.libp2p.dialProtocol(peer, [beekemWelcomeV2], {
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
      `BeeKEM Welcome for ${doc.documentPath} failed to reach ${failedPeers.length} peer(s):`,
      failedPeers,
    );
  }
}

export async function handleDocumentBeeKEMWelcomeRequestDataUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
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
    const message =
      doc._syncMessageSerializer.deserializeSyncMessage(stablePayload);
    await doc._evaluateAndApplyBeeKEMWelcome(
      message,
      { fromBuffer: false },
      admission,
    );
  } catch {
    console.error('Shared BeeKEM Welcome handling failed');
  }
}

export async function acceptsDocumentBeeKEMWelcome<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): Promise<boolean> {
  return (
    doc._beekem === null &&
    !doc._beekemInitialized &&
    doc._invitationEpoch === undefined &&
    (await doc._keychain.keys()).length === 0
  );
}

export async function evaluateAndApplyDocumentBeeKEMWelcome<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  message: CRDTSyncMessage<ChangesType>,
  opts: {
    fromBuffer: boolean;
    failClosedOnCommitError?: boolean;
    signal?: AbortSignal;
  },
  admission?: SharedProtocolHandlerAdmission,
): Promise<BeeKEMWelcomeApplicationOutcome> {
  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    'BeeKEM Welcome onboarding',
  );
  doc._serializedUserPublicKey ??= serializePublicKey(
    doc._userPublicKey,
  ).catch((err: unknown) => {
    doc._serializedUserPublicKey = undefined;
    throw err;
  });
  const localSerializedPublicKey = await doc._serializedUserPublicKey;
  const writerKeysVersion = doc._writerKeysVersion;
  const verifiedWelcomeWriter: { signer?: PublicKey } = {};
  const decision = await evaluateBeeKEMWelcome(message, {
    documentPath: doc.documentPath,
    localUserPublicKey: doc._userPublicKey,
    localSerializedPublicKey,
    isReader: (pk) => retryACLConflict(() => doc._readers.check(pk)),
    verifyWriterSignature: (raw, signature) =>
      doc._verifyMembershipWriterSignature(
        raw,
        signature,
        verifiedWelcomeWriter,
      ),
    syncMessageSerializer: doc._syncMessageSerializer,
  });
  if (!isSharedProtocolHandlerActive(admission)) return 'retry';
  if (doc._writerKeysVersion !== writerKeysVersion) return 'retry';

  if (decision.kind !== 'accept') {
    switch (decision.kind) {
      case 'drop-not-for-us':
        return 'terminal';
      case 'drop-malformed':
        console.warn('Dropping malformed BeeKEM Welcome');
        return 'terminal';
      case 'drop-unauthorized':
        if (
          decision.reason === 'not-in-readers-acl' &&
          !opts.fromBuffer &&
          decision.message?.welcomeEpochId !== undefined &&
          decision.message.welcomeEpochId.byteLength === EPOCH_ID_LENGTH
        ) {
          const pendingWelcome = decision.message;
          const authenticated = decision.authenticated === true;
          const buffered = await runSharedProtocolMutation(admission, () =>
            doc._bufferPendingWelcome(pendingWelcome, authenticated),
          );
          if (!buffered.admitted) return 'retry';
        } else if (
          opts.fromBuffer &&
          decision.reason === 'not-in-readers-acl'
        ) {
          console.debug('Buffered BeeKEM Welcome is still unauthorized');
        } else {
          console.warn('Dropping unauthorized BeeKEM Welcome');
        }
        return 'retry';
    }
  }

  message = decision.message;

  if (!(await doc._acceptsBeeKEMWelcome())) {
    console.warn('Ignoring BeeKEM Welcome for a replica that holds keys');
    return 'terminal';
  }

  if (!doc._kemKeyPair || !doc._kemPublicKeyRaw) {
    console.warn('Dropping BeeKEM Welcome without a local KEM key pair');
    return 'retry';
  }
  const localKemPublicRaw = doc._kemPublicKeyRaw;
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
    const plaintextBytes = await eciesOpen(sealed, doc._kemKeyPair.privateKey);
    const envelope = decodeWelcomeSealedPayloadV2(plaintextBytes);
    keychainPlaintext = doc._changesSerializer.deserializeChanges(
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
      doc._keychain,
      'prepareMerge',
      'Welcome keychain prepareMerge',
    );
    const prepared = reflectApply(prepareMerge.method, prepareMerge.receiver, [
      keychainPlaintext,
    ]);
    preparedKeychainMerge = capturePreparedKeychainMerge(prepared);

    if (!equalBytes(preparedKeychainMerge.currentKeyId, newEpochId)) {
      console.warn(
        'Dropping BeeKEM Welcome whose epoch is not the staged current key',
      );
      return 'terminal';
    }

    const hydrated = await reflectApply(
      preparedKeychainMerge.hydrateKeys.method,
      preparedKeychainMerge.hydrateKeys.receiver,
      emptyArgs,
    );
    if (!hasCompleteHydratedKeychain(hydrated, preparedKeychainMerge.keyIds)) {
      console.warn('Dropping BeeKEM Welcome with incomplete hydrated history');
      return 'retry';
    }
    for (const keyId of preparedKeychainMerge.keyIds) {
      const hydratedKey = reflectApply(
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
    (
      await stagedBeeKEM.processWelcome(
        bootstrapWelcome,
        doc._kemKeyPair.privateKey,
        doc._kemKeyPair.publicKey,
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
    typeof doc._authProvider.serializePublicKey === 'function'
  ) {
    try {
      serializedWelcomeSigner = await doc._authProvider.serializePublicKey(
        verifiedWelcomeWriter.signer,
      );
    } catch {
      serializedWelcomeSigner = undefined;
    }
  }
  throwIfLoadAborted(opts.signal);
  try {
    const committed = await runSharedProtocolMutation(admission, () => {
      if (doc._writerKeysVersion !== writerKeysVersion) {
        throw new Error('Writer ACL changed before Welcome commit');
      }
      if (
        doc._beekem !== null ||
        doc._beekemInitialized ||
        doc._invitationEpoch !== undefined
      ) {
        return false;
      }
      const keychainCommit = doc._claimPreparedCommit(
        preparedKeychainMerge.claimCommit,
        'Welcome keychain commit claim',
      );
      try {
        finalizePreparedCommitClaim(
          keychainCommit,
          'Welcome keychain commit claim',
        );
        doc._beekem = stagedBeeKEM;
        doc._beekemInitialized = true;
        if (serializedWelcomeSigner !== undefined) {
          doc._readerLeafIndices.set(serializedWelcomeSigner, 0);
        }
        doc._invitationEpoch = newEpochId;
        doc._loadResponseKeysVersion = (doc._loadResponseKeysVersion ?? 0) + 1;
      } catch (error) {
        doc._markDocumentStatePoisoned();
        throw error;
      }
      return true;
    });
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

export function bufferDocumentPendingWelcome<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  message: CRDTSyncMessage<ChangesType>,
  authenticated: boolean,
): void {
  const epochId = message.welcomeEpochId;
  if (!epochId || epochId.byteLength !== EPOCH_ID_LENGTH) return;
  const key = bytesToHex(epochId);
  let stored: boolean;
  try {
    const result = doc._pendingWelcomes.storeMessage(
      key,
      message,
      doc._syncMessageSerializer,
      doc._now(),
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

export async function drainDocumentPendingWelcomesUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  failClosedOnCommitError = false,
  signal?: AbortSignal,
): Promise<void> {
  if (doc._pendingWelcomes.size === 0) return;
  throwIfLoadAborted(signal);
  const expired = doc._pendingWelcomes.pruneExpired(doc._now());
  if (expired.length !== 0) {
    console.warn('Discarding stale buffered BeeKEM Welcomes', {
      count: expired.length,
    });
  }
  const keys = doc._pendingWelcomes.keysSnapshot();
  for (const key of keys) {
    throwIfLoadAborted(signal);
    const entry = doc._pendingWelcomes.get(key);
    if (entry === undefined) continue;
    let message: CRDTSyncMessage<ChangesType>;
    try {
      message = doc._syncMessageSerializer.deserializeSyncMessage(entry.body);
    } catch {
      doc._pendingWelcomes.delete(key);
      console.warn('Discarding undecodable buffered BeeKEM Welcome');
      continue;
    }
    const outcome = await doc._evaluateAndApplyBeeKEMWelcome(message, {
      fromBuffer: true,
      failClosedOnCommitError,
      signal,
    });
    if (doc._bootstrapLoadApplicationState === 'poisoned') return;
    throwIfLoadAborted(signal);
    if (outcome !== 'retry') {
      doc._pendingWelcomes.delete(key);
      if (outcome === 'applied') {
        console.log(
          `Replayed buffered BeeKEM Welcome for ${doc.documentPath} ` +
            `after readers-ACL update`,
        );
      } else {
        console.debug(
          `Discarded terminal buffered BeeKEM Welcome for ${doc.documentPath}`,
        );
      }
    }
  }
}

export async function assertDocumentKemPublicKeyAvailableForNewLeaf<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  readerKemPublicKey: Uint8Array,
): Promise<void> {
  if (doc._beekemInitialized && !doc._canReplaceRevokedFounderTree()) {
    if (!doc._beekem) {
      throw new Error(
        `[${doc.documentPath}] addReader: BeeKEM is marked initialized ` +
          'but the live tree is unavailable, so KEM leaf uniqueness cannot ' +
          'be verified.',
      );
    }
    if (
      await doc._beekem.hasLiveLeafWithPublicKey(
        new Uint8Array(readerKemPublicKey),
      )
    ) {
      throw new Error(
        `[${doc.documentPath}] addReader: readerKemPublicKey is already ` +
          'owned by a live BeeKEM leaf. Each member must use a unique KEM ' +
          'public key.',
      );
    }
    return;
  }

  if (!doc._kemPublicKeyRaw) {
    throw new Error(
      `[${doc.documentPath}] addReader: the founder KEM public key is ` +
        'unavailable, so KEM leaf uniqueness cannot be verified.',
    );
  }
  if (equalBytes(doc._kemPublicKeyRaw, readerKemPublicKey)) {
    throw new Error(
      `[${doc.documentPath}] addReader: readerKemPublicKey matches the ` +
        "founder's BeeKEM leaf. Each member must use a unique KEM public key.",
    );
  }
}

export async function prepareDocumentBeeKEMReaderRegistration<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  serializedReader: string,
  readerKemPublicKey: Uint8Array,
): Promise<PreparedBeeKEMReaderRegistration> {
  if (readerKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH) {
    throw new Error(
      `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: readerKemPublicKey ` +
        `must be ${ECIES_P256_PUBLIC_KEY_LENGTH} bytes (SEC1-uncompressed ` +
        `P-256), got ${readerKemPublicKey.byteLength}`,
    );
  }

  const previousKemPublicKey = doc._readerKemPublicKeys.get(serializedReader);
  if (
    previousKemPublicKey &&
    !equalBytes(previousKemPublicKey, readerKemPublicKey)
  ) {
    throw new Error(
      `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: this reader is ` +
        `already bound to a different KEM public key`,
    );
  }

  const existingLeaf = doc._readerLeafIndices.get(serializedReader);
  if (existingLeaf !== undefined) {
    if (!previousKemPublicKey) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: the existing reader ` +
          'leaf has no recoverable KEM binding',
      );
    }
    if (!doc._beekemInitialized || !doc._beekem) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: the cached reader ` +
          'leaf exists but the live BeeKEM tree is unavailable',
      );
    }
    const liveLeaf = await doc._beekem.findLeafByPublicKey(
      new Uint8Array(readerKemPublicKey),
    );
    if (liveLeaf === doc._beekem.myLeafIndex) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: cannot ` +
          'register a remote reader at the local BeeKEM leaf',
      );
    }
    if (liveLeaf !== existingLeaf) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: the cached reader ` +
          'leaf does not match the unique live KEM-key owner',
      );
    }
    const cachedWelcome = doc._beekemWelcomeByLeaf.get(existingLeaf);
    if (!cachedWelcome) {
      throw new Error(
        'Cannot resend BeeKEM Welcome without the complete cached tree',
      );
    }
    return {
      welcome: copyBeeKEMWelcome(cachedWelcome),
    };
  }

  if (previousKemPublicKey) {
    if (!doc._beekemInitialized || !doc._beekem) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: the existing reader ` +
          'KEM binding cannot be resolved because the live BeeKEM tree is ' +
          'unavailable',
      );
    }
    const recoveredLeaf = await doc._beekem.findLeafByPublicKey(
      new Uint8Array(readerKemPublicKey),
    );
    if (recoveredLeaf === undefined) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: the existing reader ` +
          'KEM binding does not resolve to exactly one live BeeKEM leaf',
      );
    }
    if (recoveredLeaf === doc._beekem.myLeafIndex) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: cannot ` +
          'register a remote reader at the local BeeKEM leaf',
      );
    }
    const committedReaderLeafIndices = new Map(doc._readerLeafIndices);
    committedReaderLeafIndices.set(serializedReader, recoveredLeaf);
    const cachedWelcome = doc._beekemWelcomeByLeaf.get(recoveredLeaf);
    if (!cachedWelcome) {
      throw new Error(
        'Cannot resend BeeKEM Welcome without the complete cached tree',
      );
    }
    return {
      welcome: copyBeeKEMWelcome(cachedWelcome),
      install: () => {
        doc._readerLeafIndices = committedReaderLeafIndices;
      },
    };
  }

  await doc._assertKemPublicKeyAvailableForNewLeaf(readerKemPublicKey);

  let beekem: BeeKEM;
  if (!doc._beekemInitialized || doc._canReplaceRevokedFounderTree()) {
    if (!doc._createdLocally) {
      throw new Error(
        `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: cannot ` +
          `initialize a fresh founder BeeKEM tree because the local ` +
          `replica did not create this document locally. A ` +
          `joined writer must bootstrap via a signed invitation acceptance ` +
          `before they can register ` +
          `readers cryptographically.`,
      );
    }
    if (!doc._kemKeyPair) {
      throw new Error(
        `[${doc.documentPath}] BeeKEM founder initialization requires a ` +
          'KEM key pair installed via setKemKeyPair.',
      );
    }
    beekem = new BeeKEM();
    await beekem.initialize(
      doc._kemKeyPair.privateKey,
      doc._kemKeyPair.publicKey,
    );
  } else {
    if (!doc._beekem) {
      throw new Error(
        `[${doc.documentPath}] BeeKEM tree is not initialized; ` +
          'cannot register a new reader.',
      );
    }
    beekem = doc._beekem.clone();
  }
  if (beekem.memberCount >= 2) {
    throw new Error(
      `[${doc.documentPath}] _prepareBeeKEMReaderRegistration: cannot add another ` +
        'leaf when the exact existing reader Welcome is unavailable',
    );
  }

  const memberPublicKey = await crypto.subtle.importKey(
    'raw',
    readerKemPublicKey as unknown as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    [],
  );
  const result = await beekem.addMember(memberPublicKey);
  const committedReaderKemPublicKeys = new Map(doc._readerKemPublicKeys);
  committedReaderKemPublicKeys.set(
    serializedReader,
    new Uint8Array(readerKemPublicKey),
  );
  const committedReaderLeafIndices = new Map(doc._readerLeafIndices);
  committedReaderLeafIndices.set(serializedReader, result.welcome.leafIndex);
  const committedWelcomes = new Map(doc._beekemWelcomeByLeaf);
  committedWelcomes.set(
    result.welcome.leafIndex,
    copyBeeKEMWelcome(result.welcome),
  );
  const welcomeForCaller = copyBeeKEMWelcome(result.welcome);
  return {
    welcome: welcomeForCaller,
    install: () => {
      doc._beekem = beekem;
      doc._beekemInitialized = true;
      doc._readerKemPublicKeys = committedReaderKemPublicKeys;
      doc._readerLeafIndices = committedReaderLeafIndices;
      doc._beekemWelcomeByLeaf = committedWelcomes;
    },
  };
}

export async function distributeDocumentBeeKEMPathUpdate<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  pathUpdate: PathUpdateV2,
  pathUpdateEpochId: Uint8Array,
): Promise<void> {
  const message: CRDTSyncMessage<ChangesType> = {
    documentId: doc.documentPath,
    signatureContext: 'beekem-path-update-v2',
    pathUpdate: serializePathUpdateV2ForWire(pathUpdate),
    pathUpdateEpochId,
  };

  message.signature = await doc._signAsWriterUnconditional(message);

  const serialized = doc._syncMessageSerializer.serializeSyncMessage(message);

  const payload = doc._buildPathPrefixedFrame(
    'BeeKEM PathUpdateV2',
    serialized,
  );

  const peers =
    doc.swarm.heliaNode.libp2p
      .getConnections()
      ?.map((x) => x.remoteAddr) ?? [];

  const failedPeers: string[] = [];
  for (const peer of peers) {
    try {
      const stream = await doc.libp2p.dialProtocol(
        peer,
        [beekemPathUpdateV2],
        {
          runOnLimitedConnection: true,
        },
      );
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

export async function handleDocumentBeeKEMPathUpdateRequestDataUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentBeeKEMSessionHost<
    ChangesType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  payload: Uint8Array,
  admission?: SharedProtocolHandlerAdmission,
): Promise<void> {
  try {
    if (doc._isStateApplicationBlocked()) return;
    let message: CRDTSyncMessage<ChangesType>;
    try {
      const stablePayload = copyUnsharedUint8Array(
        payload,
        1,
        MAX_SHARED_PROTOCOL_REQUEST_BYTES,
        'BeeKEM PathUpdateV2 message',
      );
      message = snapshotSyncMessageForContext<ChangesType>(
        doc._syncMessageSerializer.deserializeSyncMessage(stablePayload),
        'beekem-path-update-v2',
      );
    } catch {
      console.warn('Dropping malformed BeeKEM PathUpdateV2');
      return;
    }

    if (message.documentId !== doc.documentPath) {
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
      console.warn(
        'Dropping BeeKEM PathUpdateV2 with a missing or invalid epoch ID',
      );
      return;
    }

    const authentication = await doc._authenticateMembershipMessage(
      message,
      'beekem-path-update-v2',
    );
    if (authentication.kind !== 'authenticated') {
      console.warn(
        {
          'missing-signature':
            'Dropping BeeKEM PathUpdateV2 without a signature',
          malformed: 'Dropping malformed BeeKEM PathUpdateV2',
          'invalid-signature':
            'Dropping BeeKEM PathUpdateV2 with an invalid signature',
          changed:
            'Dropping BeeKEM PathUpdateV2 after payload or writer ACL changed during verification',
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

    if (!doc._beekemInitialized || !doc._beekem) {
      console.warn(
        'Dropping BeeKEM PathUpdateV2 without initialized local BeeKEM state',
      );
      return;
    }
    let signedBySenderLeafOwner: boolean;
    try {
      signedBySenderLeafOwner = await doc._isSignedBySenderLeafOwner(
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
    const parentBeeKEM = doc._beekem;
    const parentGeneration = parentBeeKEM.generation;
    const beekem = parentBeeKEM.clone();
    let rootSecret: Uint8Array;
    let disposition: 'applied' | 'duplicate';
    try {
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
            doc._bootstrapLoadApplicationState === 'pending' ||
            doc._bootstrapLoadApplicationState === 'poisoned' ||
            doc._beekem !== parentBeeKEM ||
            parentBeeKEM.generation !== parentGeneration ||
            doc._writerKeysVersion !== writerKeysVersion
          ) {
            return;
          }
          doc._competingBeeKEMGeneration = error.generation;
          doc._markDocumentStatePoisoned();
          console.warn(
            'Stopped document after an authenticated competing BeeKEM epoch',
          );
          if (doc._beekemForkGuard) {
            const persisted = doc._beekemForkGuard.quarantine(error.generation);
            void doc.close().catch(() => {});
            return persisted.catch(() => {
              console.warn('Unable to confirm the durable BeeKEM fork stop');
            });
          }
        };
        if (doc._beekemForkGuard) {
          await stop();
        } else {
          await runSharedProtocolMutation(admission, stop);
        }
      } else {
        console.warn('Failed to apply BeeKEM PathUpdateV2');
      }
      return;
    }
    try {
      if (doc._writerKeysVersion !== writerKeysVersion) {
        console.warn('Dropping BeeKEM PathUpdate after writer ACL changed');
        return;
      }

      const localEpochId32 = await deriveEpochIdFromRootSecret(rootSecret);
      if (!equalBytes(localEpochId32, senderEpochId32)) {
        console.warn('Dropping BeeKEM PathUpdateV2 with a mismatched epoch ID');
        return;
      }
      if (disposition === 'duplicate') {
        console.debug('Ignoring duplicate BeeKEM PathUpdateV2');
        return;
      }

      const newKey = await deriveDocumentKeyFromRootSecret(rootSecret);
      let epochClaimCommit: CapturedDataMethod;
      try {
        const prepareEpochKey = capturePreparedDataMethod(
          doc._keychain,
          'prepareEpochKey',
          'PathUpdateV2 keychain prepareEpochKey',
        );
        const preparedEpoch = await reflectApply(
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
      if (doc._writerKeysVersion !== writerKeysVersion) {
        console.warn('Dropping BeeKEM PathUpdate after writer ACL changed');
        return;
      }

      try {
        const committed = await runSharedProtocolMutation(admission, () => {
          const currentGeneration = doc._beekem?.generation;
          const incomingGeneration = beekem.generation;
          if (
            currentGeneration == null ||
            incomingGeneration == null ||
            !canCommitBeeKEMPathUpdate(
              currentGeneration,
              incomingGeneration,
              doc._beekem === parentBeeKEM &&
                currentGeneration === parentGeneration,
              doc._writerKeysVersion === writerKeysVersion,
            )
          ) {
            throw new Error(
              'BeeKEM parent or writer ACL changed before PathUpdate commit',
            );
          }
          const epochCommit = doc._claimPreparedCommit(
            epochClaimCommit,
            'PathUpdateV2 epoch commit claim',
          );
          try {
            finalizePreparedCommitClaim(
              epochCommit,
              'PathUpdateV2 epoch commit claim',
            );
            doc._beekem = beekem;
            doc._loadResponseKeysVersion =
              (doc._loadResponseKeysVersion ?? 0) + 1;
          } catch (error) {
            doc._markDocumentStatePoisoned();
            throw error;
          }
        });
        if (!committed.admitted) return;
      } catch {
        console.error('Failed to install BeeKEM-derived epoch key');
        return;
      }

      console.log('Installed BeeKEM-derived epoch key via PathUpdateV2');
    } finally {
      rootSecret.fill(0);
    }
  } catch {
    console.error('Shared BeeKEM PathUpdateV2 handling failed');
  }
}
