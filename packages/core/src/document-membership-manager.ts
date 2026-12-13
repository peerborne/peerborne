import { retryACLConflict, type ACL } from './acl.js';
import {
  requireDeserializePublicKey,
  requireSerializePublicKey,
  type AuthProvider,
} from './auth-provider.js';
import type { BeeKEM } from './beekem/beekem.js';
import type { BeeKEMWelcomeV2, PathUpdateV2 } from './beekem/types.js';
import type { ChangesSerializer } from './changes-serializer.js';
import {
  crdtReaderChangeNode,
  crdtWriterChangeNode,
  type CRDTChangeNodeKind,
} from './crdt-change-node.js';
import {
  deriveDocumentKeyFromRootSecret,
  deriveEpochIdFromRootSecret,
} from './derive-doc-key.js';
import {
  capturePreparedDataMethod,
  finalizePreparedCommitClaim,
  invokePreparedCommitClaim,
  preparedDataProperty,
  retryLoadACLConflict,
  snapshotReaderKemPublicKey,
  type CapturedCommitFinalizer,
  type CapturedDataMethod,
  type CapturedPreparedReaderChange,
  type CapturedPreparedWriterChange,
  type PostPublishCommit,
  type PreparedBeeKEMReaderRegistration,
} from './document-prepared-commit.js';
import {
  ECIES_P256_PUBLIC_KEY_LENGTH,
  importEciesPublicKey,
} from './ecies.js';
import type { HeldACLKind } from './held-acl-changes.js';
import { isWellFormedUtf16 } from './internal/canonical-encoding.js';
import { assertProjectedInitialInvitationWelcomeCapacity } from './invitation-capacity.js';
import type { Keychain } from './keychain.js';
import { assertSharedProtocolRequestSize } from './shared-protocol-request.js';
import { welcomeKeychainEnvelopeBytes } from './welcome-sealed-payload.js';

const reflectApply = Reflect.apply;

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

export function assertCanonicalACLIdentity(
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

export interface DocumentMembershipHost<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly documentPath: string;
  readonly _coordinated?: {
    publicKeys(writersOnly: boolean): Promise<PublicKey[]>;
  };
  readonly _userPublicKey: PublicKey;
  readonly _authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  _readers: ACL<ChangesType, PublicKey>;
  _writers: ACL<ChangesType, PublicKey>;
  _keychain: Keychain<ChangesType, DocumentKey>;
  _cachedWriterKeys: ReadonlyArray<PublicKey> | null;
  _writerKeysVersion: number;
  _writerMutationsInFlight: number;
  _writerPublicationsInFlight: number;
  _readerPublicationsInFlight: number;
  _readerACLVersion: number;
  _loadResponseKeysVersion: number;
  _beekem: BeeKEM | null;
  _beekemInitialized: boolean;
  _kemKeyPair: CryptoKeyPair | undefined;
  _createdLocally: boolean;
  _readerLeafIndices: Map<string, number>;
  _readerKemPublicKeys: Map<string, Uint8Array>;
  _beekemWelcomeByLeaf: Map<number, BeeKEMWelcomeV2>;
  _readerRevocationCount: number;
  _assertNoIncompleteBootstrapLoad(allowSetup?: boolean): void;
  _ensureCurrentUserCanWrite(): Promise<void>;
  _runStateMutation<T>(operation: () => Promise<T> | T): Promise<T>;
  _invalidateWriterKeyCache(): void;
  _runWriterMutation<T>(op: () => Promise<T> | T): Promise<T>;
  _awaitACLMerge<T>(
    merge: () => T | Promise<T>,
    signal?: AbortSignal,
    onApplied?: () => void,
  ): Promise<T>;
  _markDocumentStatePoisoned(): void;
  _stageACLChange<T>(kind: HeldACLKind, stage: () => Promise<T>): Promise<T>;
  _authorACLChange(
    kind: HeldACLKind,
    changes: ChangesType,
  ): Promise<ChangesType>;
  _makeChange(
    changes: ChangesType,
    kind: CRDTChangeNodeKind,
    postPublish?: PostPublishCommit,
  ): Promise<void>;
  _capturePreparedWriterChange(
    prepared: unknown,
    changeName: 'addition' | 'removal',
  ): CapturedPreparedWriterChange<ChangesType>;
  _prepareWriterAdd(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedWriterChange<ChangesType>>;
  _prepareWriterRemove(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedWriterChange<ChangesType>>;
  _prepareReaderAdd(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedReaderChange<ChangesType>>;
  _prepareReaderRemove(
    publicKey: PublicKey,
  ): Promise<CapturedPreparedReaderChange<ChangesType>>;
  _prepareReaderRevocationEpoch(
    epochId: Uint8Array,
    documentKey: DocumentKey,
  ): Promise<CapturedDataMethod>;
  _claimPreparedCommit(
    claimCommit: CapturedDataMethod,
    label: string,
  ): CapturedCommitFinalizer;
  _publishPreparedWriterChange(
    prepared: CapturedPreparedWriterChange<ChangesType>,
    operation: string,
  ): Promise<void>;
  _publishPreparedReaderChange(
    prepared: CapturedPreparedReaderChange<ChangesType>,
    operation: string,
    commit: () => void,
  ): Promise<void>;
  _snapshotMembershipPublicKey(
    publicKey: PublicKey,
    featureName: string,
    serializePublicKey: (publicKey: PublicKey) => Promise<string>,
    deserializePublicKey: (serialized: string) => Promise<PublicKey>,
  ): Promise<{ publicKey: PublicKey; serialized: string }>;
  _startMembershipPublicKeySnapshot(
    publicKey: PublicKey,
    featureName: string,
  ): Promise<{ publicKey: PublicKey; serialized: string }>;
  _addWriterUnlocked(
    stableWriter: PublicKey,
    serializedWriter: string,
    beginMutation?: () => void,
  ): Promise<void>;
  _removeWriterUnlocked(
    stableWriter: PublicKey,
    serializedWriter: string,
    requireRemainingWriter: boolean,
    localWriterSnapshot: Promise<{
      publicKey: PublicKey;
      serialized: string;
    }>,
  ): Promise<void>;
  _hasOtherWriter(serializedWriter: string): Promise<boolean>;
  _addReaderUnlocked(
    stableReader: PublicKey,
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
    broadcastWelcome?: boolean,
    beginMutation?: () => void,
  ): Promise<BeeKEMWelcomeV2>;
  _removeReaderUnlocked(
    stableReader: PublicKey,
    serializedReader: string,
  ): Promise<void>;
  _invitationBeeKEMMemberCount(): number | undefined;
  _assertKemPublicKeyAvailableForNewLeaf(
    readerKemPublicKey: Uint8Array,
  ): Promise<void>;
  _keychainChangesForWelcome(): Promise<ChangesType>;
  _prepareBeeKEMReaderRegistration(
    serializedReader: string,
    readerKemPublicKey: Uint8Array,
  ): Promise<PreparedBeeKEMReaderRegistration>;
  _sendBeeKEMWelcome(
    reader: PublicKey,
    readerKemPublicKey: Uint8Array,
    beekemWelcome: BeeKEMWelcomeV2,
    keychainPlaintextBytes: Uint8Array,
  ): Promise<void>;
  _distributeBeeKEMPathUpdate(
    pathUpdate: PathUpdateV2,
    pathUpdateEpochId: Uint8Array,
  ): Promise<void>;
}

export async function getDocumentWriterKeys<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
): Promise<ReadonlyArray<PublicKey>> {
  while (true) {
    if (
      doc._writerMutationsInFlight === 0 &&
      doc._cachedWriterKeys !== null
    ) {
      return doc._cachedWriterKeys;
    }
    const versionAtStart = doc._writerKeysVersion;
    const fetched = await retryACLConflict(() => doc._writers.users());
    if (
      doc._writerKeysVersion === versionAtStart &&
      doc._writerMutationsInFlight === 0
    ) {
      doc._cachedWriterKeys = fetched;
      return fetched;
    }
    if (doc._writerKeysVersion !== versionAtStart) {
      continue;
    }
    return fetched;
  }
}

export async function runDocumentWriterMutation<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  T,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  op: () => Promise<T> | T,
): Promise<T> {
  doc._writerMutationsInFlight++;
  doc._invalidateWriterKeyCache();
  try {
    return await op();
  } finally {
    doc._writerMutationsInFlight--;
    doc._invalidateWriterKeyCache();
  }
}

export async function mergeDocumentWriters<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  changes: ChangesType,
  assertStillActive?: () => void,
  signal?: AbortSignal,
): Promise<boolean | void> {
  let changed: boolean | void = true;
  let applied = false;
  doc._writerMutationsInFlight++;
  try {
    changed = await retryLoadACLConflict(async () => {
      if (doc._writerPublicationsInFlight > 0) {
        throw new Error(
          `Cannot merge a remote writer ACL change for ${doc.documentPath} ` +
            'while a staged local writer publication is in flight. Retry the ' +
            'sync through the document membership queue.',
        );
      }
      assertStillActive?.();
      return await doc._awaitACLMerge(
        () => doc._writers.merge(changes),
        signal,
        () => {
          applied = true;
        },
      );
    }, signal);
    assertStillActive?.();
  } catch (error) {
    if (applied) doc._markDocumentStatePoisoned();
    throw error;
  } finally {
    doc._writerMutationsInFlight--;
    if (changed !== false) doc._invalidateWriterKeyCache();
  }
  return changed;
}

export async function prepareDocumentWriterAdd<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  publicKey: PublicKey,
): Promise<CapturedPreparedWriterChange<ChangesType>> {
  const prepareAdd = capturePreparedDataMethod(
    doc._writers,
    'prepareAdd',
    'Writer ACL prepareAdd',
  );
  const prepared = await doc._stageACLChange(crdtWriterChangeNode, () =>
    retryACLConflict(() =>
      reflectApply(prepareAdd.method, prepareAdd.receiver, [publicKey]),
    ),
  );
  return doc._capturePreparedWriterChange(prepared, 'addition');
}

export async function prepareDocumentWriterRemove<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  publicKey: PublicKey,
): Promise<CapturedPreparedWriterChange<ChangesType>> {
  const prepareRemove = capturePreparedDataMethod(
    doc._writers,
    'prepareRemove',
    'Writer ACL prepareRemove',
  );
  const prepared = await doc._stageACLChange(crdtWriterChangeNode, () =>
    retryACLConflict(() =>
      reflectApply(prepareRemove.method, prepareRemove.receiver, [publicKey]),
    ),
  );
  return doc._capturePreparedWriterChange(prepared, 'removal');
}

export function captureDocumentPreparedWriterChange<ChangesType>(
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

export async function prepareDocumentReaderAdd<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  publicKey: PublicKey,
): Promise<CapturedPreparedReaderChange<ChangesType>> {
  const prepareAdd = capturePreparedDataMethod(
    doc._readers,
    'prepareAdd',
    'Reader ACL prepareAdd',
  );
  const prepared = await doc._stageACLChange(crdtReaderChangeNode, () =>
    retryACLConflict(() =>
      reflectApply(prepareAdd.method, prepareAdd.receiver, [publicKey]),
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

export async function prepareDocumentReaderRemove<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  publicKey: PublicKey,
): Promise<CapturedPreparedReaderChange<ChangesType>> {
  const prepareRemove = capturePreparedDataMethod(
    doc._readers,
    'prepareRemove',
    'Reader ACL prepareRemove',
  );
  const prepared = await doc._stageACLChange(crdtReaderChangeNode, () =>
    retryACLConflict(() =>
      reflectApply(prepareRemove.method, prepareRemove.receiver, [publicKey]),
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

export async function prepareDocumentReaderRevocationEpoch<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  epochId: Uint8Array,
  documentKey: DocumentKey,
): Promise<CapturedDataMethod> {
  const prepareProperty = preparedDataProperty(
    doc._keychain,
    'prepareEpochKey',
    'Reader revocation keychain prepareEpochKey',
  );
  if (!prepareProperty.found || typeof prepareProperty.value !== 'function') {
    throw new TypeError(
      `Cannot remove reader from "${doc.documentPath}": ` +
        'Keychain.prepareEpochKey must be a function',
    );
  }
  const prepared = await reflectApply(prepareProperty.value, doc._keychain, [
    epochId,
    documentKey,
  ]);
  return capturePreparedDataMethod(
    prepared,
    'claimCommit',
    'Prepared reader-revocation epoch claimCommit',
  );
}

export function claimDocumentPreparedCommit<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  claimCommit: CapturedDataMethod,
  label: string,
): CapturedCommitFinalizer {
  try {
    return invokePreparedCommitClaim(claimCommit, label);
  } catch (error) {
    doc._markDocumentStatePoisoned();
    throw error;
  }
}

export async function publishDocumentPreparedWriterChange<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  prepared: CapturedPreparedWriterChange<ChangesType>,
  operation: string,
): Promise<void> {
  doc._writerPublicationsInFlight++;
  try {
    const changes = await doc._authorACLChange(
      crdtWriterChangeNode,
      prepared.changes,
    );
    await doc._runWriterMutation(() =>
      doc._makeChange(changes, crdtWriterChangeNode, {
        operation,
        commit: () => {
          finalizePreparedCommitClaim(
            {
              receiver: prepared.commit.receiver,
              finalize: prepared.commit.method,
            },
            'Writer ACL staged commit',
          );
          doc._invalidateWriterKeyCache();
        },
      }),
    );
  } finally {
    doc._writerPublicationsInFlight--;
  }
}

export async function publishDocumentPreparedReaderChange<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  prepared: CapturedPreparedReaderChange<ChangesType>,
  operation: string,
  commit: () => void,
): Promise<void> {
  doc._readerPublicationsInFlight++;
  try {
    const changes = await doc._authorACLChange(
      crdtReaderChangeNode,
      prepared.changes,
    );
    await doc._makeChange(changes, crdtReaderChangeNode, {
      operation,
      commit,
    });
  } finally {
    doc._readerPublicationsInFlight--;
    doc._readerACLVersion = (doc._readerACLVersion ?? 0) + 1;
  }
}

export async function snapshotDocumentMembershipPublicKey<PublicKey>(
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

export function startDocumentMembershipPublicKeySnapshot<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  publicKey: PublicKey,
  featureName: string,
): Promise<{ publicKey: PublicKey; serialized: string }> {
  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    featureName,
  );
  const deserializePublicKey = requireDeserializePublicKey(
    doc._authProvider,
    featureName,
  );
  const snapshot = doc._snapshotMembershipPublicKey(
    publicKey,
    featureName,
    serializePublicKey,
    deserializePublicKey,
  );
  void snapshot.catch(() => undefined);
  return snapshot;
}

export async function getDocumentWriters<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
): Promise<PublicKey[]> {
  if (doc._coordinated) return doc._coordinated.publicKeys(true);
  doc._assertNoIncompleteBootstrapLoad();
  const writers = await retryACLConflict(() => doc._writers.users());
  doc._assertNoIncompleteBootstrapLoad();
  return writers;
}

export async function addDocumentWriter<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  writer: PublicKey,
): Promise<void> {
  doc._assertNoIncompleteBootstrapLoad();
  const snapshot = doc._startMembershipPublicKeySnapshot(
    writer,
    'Writer addition',
  );
  return doc._runStateMutation(async () => {
    const { publicKey: stableWriter, serialized: serializedWriter } =
      await snapshot;
    return doc._addWriterUnlocked(stableWriter, serializedWriter);
  });
}

export async function addDocumentWriterUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  stableWriter: PublicKey,
  serializedWriter: string,
  beginMutation?: () => void,
): Promise<void> {
  await doc._ensureCurrentUserCanWrite();

  if (typeof serializedWriter !== 'string' || serializedWriter.length === 0) {
    throw new TypeError(
      'Writer promotion requires a non-empty canonical public-key encoding',
    );
  }
  if (
    (await retryACLConflict(() => doc._readers.check(stableWriter))) !== true
  ) {
    throw new Error(
      `Cannot add writer to "${doc.documentPath}": the target must first ` +
        'be added to the explicit readers ACL and have a locally registered ' +
        'BeeKEM leaf.',
    );
  }

  if (!doc._beekemInitialized || !doc._beekem) {
    throw new Error(
      `Cannot add writer to "${doc.documentPath}": the local BeeKEM tree ` +
        "has not been initialized, so the target's live reader membership " +
        'cannot be verified.',
    );
  }

  const recordedKemPublicKey = doc._readerKemPublicKeys.get(serializedWriter);
  if (
    !recordedKemPublicKey ||
    recordedKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH
  ) {
    throw new Error(
      `Cannot add writer to "${doc.documentPath}": the target has no valid ` +
        'identity-bound reader KEM public key recorded locally. Register ' +
        "the reader's BeeKEM leaf before promotion.",
    );
  }

  const liveLeafIndex = await doc._beekem.findLeafByPublicKey(
    new Uint8Array(recordedKemPublicKey),
  );
  if (liveLeafIndex === undefined) {
    throw new Error(
      `Cannot add writer to "${doc.documentPath}": the target's recorded ` +
        'KEM public key does not resolve to exactly one live, non-blanked ' +
        'BeeKEM leaf.',
    );
  }

  if (liveLeafIndex === doc._beekem.myLeafIndex) {
    throw new Error(
      `Cannot add writer to "${doc.documentPath}": the identity-bound ` +
        'KEM key resolves to the local BeeKEM leaf, not a remote member.',
    );
  }

  const cachedLeafIndex = doc._readerLeafIndices.get(serializedWriter);
  if (cachedLeafIndex !== undefined && cachedLeafIndex !== liveLeafIndex) {
    throw new Error(
      `Cannot add writer to "${doc.documentPath}": the target's cached ` +
        'BeeKEM leaf does not match the live tree. Refusing promotion from ' +
        'divergent membership state.',
    );
  }
  if (
    (await retryACLConflict(() => doc._writers.check(stableWriter))) === true
  ) {
    return;
  }

  const prepared = await doc._prepareWriterAdd(stableWriter);
  beginMutation?.();
  await doc._publishPreparedWriterChange(prepared, 'addWriter');
  if (cachedLeafIndex === undefined) {
    doc._readerLeafIndices.set(serializedWriter, liveLeafIndex);
  }
}

export async function removeDocumentWriter<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  writer: PublicKey,
  options?: RemoveWriterOptions,
): Promise<void> {
  doc._assertNoIncompleteBootstrapLoad();
  const requireRemainingWriter = options?.requireRemainingWriter;
  if (
    requireRemainingWriter !== undefined &&
    typeof requireRemainingWriter !== 'boolean'
  ) {
    throw new TypeError(
      'removeWriter option requireRemainingWriter must be a boolean',
    );
  }
  const writerSnapshot = doc._startMembershipPublicKeySnapshot(
    writer,
    'Writer removal',
  );
  const localWriterSnapshot = doc._startMembershipPublicKeySnapshot(
    doc._userPublicKey,
    'Writer removal local identity',
  );
  return doc._runStateMutation(async () => {
    const { publicKey: stableWriter, serialized: serializedWriter } =
      await writerSnapshot;
    return doc._removeWriterUnlocked(
      stableWriter,
      serializedWriter,
      requireRemainingWriter === true,
      localWriterSnapshot,
    );
  });
}

export async function removeDocumentWriterUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  stableWriter: PublicKey,
  serializedWriter: string,
  requireRemainingWriter: boolean,
  localWriterSnapshot: Promise<{
    publicKey: PublicKey;
    serialized: string;
  }>,
): Promise<void> {
  await doc._ensureCurrentUserCanWrite();

  if (
    (await retryACLConflict(() => doc._writers.check(stableWriter))) !== true
  ) {
    return;
  }

  if (
    requireRemainingWriter &&
    !(await doc._hasOtherWriter(serializedWriter))
  ) {
    throw new LastWriterRemovalError(doc.documentPath);
  }
  if (serializedWriter === (await localWriterSnapshot).serialized) {
    throw new Error(
      `Cannot remove the local writer from "${doc.documentPath}". ` +
        'Another authorized writer must perform that role transition.',
    );
  }
  if (
    (await retryACLConflict(() => doc._readers.check(stableWriter))) !== true
  ) {
    throw new Error(
      `Cannot remove writer from "${doc.documentPath}": the target must ` +
        'remain explicitly authorized as a reader. Add or repair its ' +
        'reader membership before downgrading it.',
    );
  }

  const prepared = await doc._prepareWriterRemove(stableWriter);
  await doc._publishPreparedWriterChange(prepared, 'removeWriter');
}

export async function hasOtherDocumentWriter<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  serializedWriter: string,
): Promise<boolean> {
  const writers = await retryACLConflict(() => doc._writers.users());
  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    'Writer removal',
  );
  for (const candidate of writers) {
    const identity = await serializePublicKey(candidate);
    assertCanonicalACLIdentity(identity);
    if (identity !== serializedWriter) return true;
  }
  return false;
}

export async function getDocumentReaders<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
): Promise<PublicKey[]> {
  if (doc._coordinated) return doc._coordinated.publicKeys(false);
  doc._assertNoIncompleteBootstrapLoad();
  const [readers, writers] = await Promise.all([
    retryACLConflict(() => doc._readers.users()),
    retryACLConflict(() => doc._writers.users()),
  ]);
  if (writers.length === 0) {
    doc._assertNoIncompleteBootstrapLoad();
    return [...readers];
  }
  if (readers.length === 0) {
    doc._assertNoIncompleteBootstrapLoad();
    return [...writers];
  }
  const serializePublicKey = requireSerializePublicKey(
    doc._authProvider,
    'Reader listing',
  );
  const readerIdentities = new Set<string>();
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
  doc._assertNoIncompleteBootstrapLoad();
  return [...readers, ...filteredWriters];
}

export async function addDocumentReader<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  reader: PublicKey,
  readerKemPublicKey: Uint8Array,
): Promise<BeeKEMWelcomeV2> {
  doc._assertNoIncompleteBootstrapLoad();
  const stableReaderKemPublicKey =
    snapshotReaderKemPublicKey(readerKemPublicKey);
  const snapshot = doc._startMembershipPublicKeySnapshot(
    reader,
    'BeeKEM reader onboarding',
  );
  return doc._runStateMutation(async () => {
    const { publicKey: stableReader, serialized: serializedReader } =
      await snapshot;
    return doc._addReaderUnlocked(
      stableReader,
      serializedReader,
      stableReaderKemPublicKey,
    );
  });
}

export async function addDocumentReaderUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  stableReader: PublicKey,
  serializedReader: string,
  readerKemPublicKey: Uint8Array,
  broadcastWelcome = true,
  beginMutation?: () => void,
): Promise<BeeKEMWelcomeV2> {
  await doc._ensureCurrentUserCanWrite();

  if (
    broadcastWelcome &&
    (await retryACLConflict(() => doc._readers.check(stableReader))) !== true
  ) {
    throw new Error(
      `[${doc.documentPath}] addReader cannot onboard a new identity: ` +
        'the recipient could neither authenticate the Welcome nor decrypt ' +
        'the reader ACL that admits it, so it could never open the ' +
        'document. Share it with createInvitation() and have the recipient ' +
        'call acceptInvitation(). addReader only resends the Welcome to an ' +
        'existing reader.',
    );
  }

  if (doc._beekemInitialized !== (doc._beekem !== null)) {
    throw new Error(
      `[${doc.documentPath}] addReader: BeeKEM initialization state is ` +
        'internally inconsistent; discard this document instance.',
    );
  }

  if (!doc._beekemInitialized && !doc._kemKeyPair) {
    throw new Error(
      `[${doc.documentPath}] addReader: cannot seed the BeeKEM ratchet ` +
        `tree because the local user has not installed a KEM key pair ` +
        `via setKemKeyPair. Call setKemKeyPair with a P-256 ECDH key ` +
        `pair before adding readers.`,
    );
  }

  const validatedReaderKemPublicKey = new Uint8Array(readerKemPublicKey);
  if (
    validatedReaderKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH
  ) {
    throw new Error(
      `[${doc.documentPath}] addReader: readerKemPublicKey must be ` +
        `${ECIES_P256_PUBLIC_KEY_LENGTH} bytes (SEC1-uncompressed P-256), ` +
        `got ${validatedReaderKemPublicKey.byteLength}`,
    );
  }
  await importEciesPublicKey(validatedReaderKemPublicKey);

  if (!doc._beekemInitialized && !doc._createdLocally) {
    throw new Error(
      `[${doc.documentPath}] addReader: cannot register a reader -- ` +
        `this writer has document state but no BeeKEM tree bootstrapped ` +
        `from a Welcome. A joined writer must complete the signed ` +
        `invitation bootstrap before they can add or remove readers ` +
        `cryptographically. Initializing a fresh founder tree here would ` +
        `silently diverge from every other peer's tree state.`,
    );
  }

  const alreadyReader =
    (await retryACLConflict(() => doc._readers.check(stableReader))) === true;
  if (
    !alreadyReader &&
    (await retryACLConflict(() => doc._readers.users())).length > 0
  ) {
    throw new Error(
      `[${doc.documentPath}] addReader: the initial release supports ` +
        `one active collaborator per document (founder plus one reader). ` +
        `Adding another reader would require an add-side BeeKEM PathUpdateV2 ` +
        `that is not implemented yet.`,
    );
  }
  if (!alreadyReader && (doc._invitationBeeKEMMemberCount() ?? 0) > 1) {
    throw new Error(
      `[${doc.documentPath}] addReader: a replacement reader can join only ` +
        'after the founder has revoked every remote BeeKEM leaf.',
    );
  }
  if (!alreadyReader) {
    await doc._assertKemPublicKeyAvailableForNewLeaf(
      validatedReaderKemPublicKey,
    );
  }

  let preparedWelcomeKeychain: Uint8Array | undefined;
  if (broadcastWelcome) {
    const keychainChanges = await doc._keychainChangesForWelcome();
    const serializedKeychain =
      doc._changesSerializer.serializeChanges(keychainChanges);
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
      doc.documentPath,
    );
  }
  const preparedRegistration = await doc._prepareBeeKEMReaderRegistration(
    serializedReader,
    validatedReaderKemPublicKey,
  );

  if (!alreadyReader) {
    const preparedReader = await doc._prepareReaderAdd(stableReader);
    const readerClaim = doc._claimPreparedCommit(
      preparedReader.claimCommit,
      'Reader ACL commit claim',
    );
    beginMutation?.();
    await doc._publishPreparedReaderChange(
      preparedReader,
      'add reader',
      () => {
        preparedRegistration.install?.();
        finalizePreparedCommitClaim(readerClaim, 'Reader ACL commit claim');
      },
    );
  } else if (preparedRegistration.install) {
    beginMutation?.();
    preparedRegistration.install();
  }
  const beekemWelcomeForJoiner = preparedRegistration.welcome;

  if (!broadcastWelcome) {
    return beekemWelcomeForJoiner;
  }

  if (!preparedWelcomeKeychain) {
    throw new Error('BeeKEM Welcome preflight was not completed');
  }

  try {
    await doc._sendBeeKEMWelcome(
      stableReader,
      validatedReaderKemPublicKey,
      beekemWelcomeForJoiner,
      preparedWelcomeKeychain,
    );
  } catch (err) {
    console.warn(
      `Failed to send BeeKEM Welcome for ${doc.documentPath}:`,
      err,
    );
  }
  return beekemWelcomeForJoiner;
}

export async function removeDocumentReader<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  reader: PublicKey,
): Promise<void> {
  doc._assertNoIncompleteBootstrapLoad();
  const snapshot = doc._startMembershipPublicKeySnapshot(
    reader,
    'BeeKEM reader revocation',
  );
  return doc._runStateMutation(async () => {
    const { publicKey: stableReader, serialized: serializedReader } =
      await snapshot;
    return doc._removeReaderUnlocked(stableReader, serializedReader);
  });
}

export async function removeDocumentReaderUnlocked<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  stableReader: PublicKey,
  serializedReader: string,
): Promise<void> {
  await doc._ensureCurrentUserCanWrite();

  if (
    (await retryACLConflict(() => doc._writers.check(stableReader))) === true
  ) {
    throw new Error(
      `Cannot remove reader from "${doc.documentPath}" while the target ` +
        'is still an authorized writer. Call removeWriter first, then ' +
        'removeReader to revoke read access and rotate the BeeKEM epoch.',
    );
  }

  const isExplicitReader =
    (await retryACLConflict(() => doc._readers.check(stableReader))) === true;
  const recordedKemPublicKey = doc._readerKemPublicKeys.get(serializedReader);
  const cachedLeafIndex = doc._readerLeafIndices.get(serializedReader);

  if (
    !isExplicitReader &&
    recordedKemPublicKey === undefined &&
    cachedLeafIndex === undefined
  ) {
    if (
      !doc._beekemInitialized ||
      !doc._beekem ||
      !doc._beekem.hasOnlyLocalLiveLeaf()
    ) {
      throw new Error(
        `Cannot remove reader from "${doc.documentPath}": the ACL and ` +
          'identity-bound BeeKEM caches are absent, but the live tree does ' +
          'not prove that every remote leaf has already been revoked.',
      );
    }
    return;
  }

  if (!doc._beekemInitialized || !doc._beekem) {
    throw new Error(
      `Cannot remove reader from "${doc.documentPath}": BeeKEM tree has ` +
        `not been initialized. This is only possible if the local user is ` +
        `neither the founder nor has received a BeeKEM Welcome -- in either ` +
        `case the user should not be calling removeReader.`,
    );
  }
  const beekem = doc._beekem;

  if (
    !recordedKemPublicKey ||
    recordedKemPublicKey.byteLength !== ECIES_P256_PUBLIC_KEY_LENGTH
  ) {
    throw new Error(
      `Cannot remove reader from "${doc.documentPath}": no valid ` +
        'identity-bound reader KEM public key is recorded locally, so ' +
        'cryptographic membership cannot be revoked safely.',
    );
  }

  const leafIndex = await beekem.findLeafByPublicKey(
    new Uint8Array(recordedKemPublicKey),
  );
  if (leafIndex === undefined) {
    throw new Error(
      `Cannot remove reader from "${doc.documentPath}": the recorded KEM ` +
        'public key does not resolve to exactly one live, non-blanked ' +
        'BeeKEM leaf. Use an explicit recipient-bound recovery or ' +
        're-invitation flow to repair local membership state.',
    );
  }
  if (leafIndex === beekem.myLeafIndex) {
    throw new Error(
      `Cannot remove reader from "${doc.documentPath}": the identity-bound ` +
        'KEM key resolves to the local BeeKEM leaf, not a remote member.',
    );
  }
  if (cachedLeafIndex !== undefined && cachedLeafIndex !== leafIndex) {
    throw new Error(
      `Cannot remove reader from "${doc.documentPath}": the cached BeeKEM ` +
        'leaf does not match the unique live identity-bound leaf.',
    );
  }

  const preparedReaderRemoval = isExplicitReader
    ? await doc._prepareReaderRemove(stableReader)
    : undefined;
  const stagedBeeKEM = beekem.clone();

  const { pathUpdate, rootSecret } = await stagedBeeKEM.removeMember(leafIndex);

  const [newKey, derivedEpochId32] = await Promise.all([
    deriveDocumentKeyFromRootSecret(rootSecret),
    deriveEpochIdFromRootSecret(rootSecret),
  ]);

  const epochClaimCommit = await doc._prepareReaderRevocationEpoch(
    derivedEpochId32,
    newKey as unknown as DocumentKey,
  );

  const committedReaderLeafIndices = new Map(doc._readerLeafIndices);
  committedReaderLeafIndices.delete(serializedReader);
  const committedReaderKemPublicKeys = new Map(doc._readerKemPublicKeys);
  committedReaderKemPublicKeys.delete(serializedReader);
  const committedWelcomes = new Map(doc._beekemWelcomeByLeaf);
  committedWelcomes.delete(leafIndex);
  const installBeeKEMRemoval = () => {
    doc._beekem = stagedBeeKEM;
    doc._readerLeafIndices = committedReaderLeafIndices;
    doc._readerKemPublicKeys = committedReaderKemPublicKeys;
    doc._beekemWelcomeByLeaf = committedWelcomes;
    doc._readerRevocationCount++;
  };

  const readerCommit = preparedReaderRemoval
    ? doc._claimPreparedCommit(
        preparedReaderRemoval.claimCommit,
        'Reader ACL commit claim',
      )
    : undefined;
  const epochCommit = doc._claimPreparedCommit(
    epochClaimCommit,
    'Reader-revocation epoch commit claim',
  );
  const finalizeLocalRevocation = () => {
    doc._loadResponseKeysVersion = (doc._loadResponseKeysVersion ?? 0) + 1;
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
    await doc._publishPreparedReaderChange(
      preparedReaderRemoval,
      'removeReader',
      finalizeLocalRevocation,
    );
  } else {
    try {
      finalizeLocalRevocation();
    } catch (error) {
      doc._markDocumentStatePoisoned();
      throw error;
    }
  }

  try {
    await doc._distributeBeeKEMPathUpdate(pathUpdate, derivedEpochId32);
  } catch {
    console.warn(
      'removeReader: PathUpdateV2 broadcast failed; ' +
        'BeeKEM state and the new key committed locally. Affected readers ' +
        'need explicit recipient-bound recovery or re-invitation.',
    );
  }
}

export async function revokeUnacceptedDocumentInvitationMember<
  ChangesType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentMembershipHost<ChangesType, PrivateKey, PublicKey, DocumentKey>,
  recipient: PublicKey,
): Promise<void> {
  doc._assertNoIncompleteBootstrapLoad();
  const snapshot = doc._startMembershipPublicKeySnapshot(
    recipient,
    'Invitation rollback',
  );
  const localWriterSnapshot = doc._startMembershipPublicKeySnapshot(
    doc._userPublicKey,
    'Invitation rollback local identity',
  );
  return doc._runStateMutation(async () => {
    const { publicKey, serialized } = await snapshot;
    const kemPublicKey = doc._readerKemPublicKeys.get(serialized);
    if (
      kemPublicKey === undefined ||
      !doc._beekemInitialized ||
      doc._beekem === null ||
      serialized === (await localWriterSnapshot).serialized
    ) {
      return;
    }
    const leafIndex = await doc._beekem.findLeafByPublicKey(
      new Uint8Array(kemPublicKey),
    );
    const cachedLeafIndex = doc._readerLeafIndices.get(serialized);
    if (
      leafIndex === undefined ||
      leafIndex === doc._beekem.myLeafIndex ||
      (cachedLeafIndex !== undefined && cachedLeafIndex !== leafIndex)
    ) {
      return;
    }
    const [isReader, isWriter] = await Promise.all([
      retryACLConflict(() => doc._readers.check(publicKey)),
      retryACLConflict(() => doc._writers.check(publicKey)),
    ]);
    if (isWriter === true) {
      if (isReader !== true) return;
      await doc._removeWriterUnlocked(
        publicKey,
        serialized,
        false,
        localWriterSnapshot,
      );
    }
    await doc._removeReaderUnlocked(publicKey, serialized);
  });
}
