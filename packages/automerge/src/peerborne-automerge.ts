import {
  Doc,
  init,
  change,
  clone,
  decodeChange,
  encodeChange,
  getChanges,
  getConflicts,
  getActorId,
  getBackend,
  getObjectId,
  applyChanges,
  getMissingDeps,
  getChangesMetaSince,
  getHeads,
  hasHeads,
  Change as BinaryChange,
  getAllChanges,
  save,
  load,
  merge,
  free,
  stats,
} from '@automerge/automerge';

import {
  ACL,
  ACLActorBinding,
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMergeRejectedError,
  ACLOperationInProgressError,
  ACLProvider,
  PeerborneDocumentChangeHandler,
  PreparedACLChange,
  CRDTActorBinding,
  CRDTActorBindingError,
  CRDTChangeNodeWire,
  CRDTProvider,
  CRDTDocumentSession,
  DocumentCausalDependencyError,
  PreparedDocumentChange,
  DocumentPreparationOptions,
  DocumentWritePaths,
  preparedDocumentChange,
  CRDTSyncMessage,
  isSyncMessageSignatureContext,
  validateInitialLoadSignerAuthority,
  describeValue,
  deserializeChangeNodeFromJSON,
  deserializeInitialLoadChallengeFromWire,
  INITIAL_INVITATION_CAPACITY_PROFILE,
  deserializeLoadSecurityCommitmentsFromWire,
  JSONSerializer,
  Keychain,
  KeychainAppendIntent,
  PreparedKeychainAddition,
  PreparedKeychainEpoch,
  PreparedKeychainMerge,
  KeychainProvider,
  LRUCache,
  MAX_KEYCHAIN_EPOCHS,
  canonicalKeychain,
  CanonicalKeychainEntry,
  CanonicalAppendIntent,
  copyUnsharedUint8Array,
  serializeChangeNodeForJSON,
  serializeInitialLoadChallengeForWire,
  serializeLoadSecurityCommitmentsForWire,
  TIPS_HASH_LENGTH,
  assertCanonicalP384PublicKeyEncoding,
  isCRDTActorPrefix,
} from '@peerborne/core';
import { Base64 } from 'js-base64';
import { AutomergeOperationIndex } from './operation-targets.js';
import { sha256 } from './sha256.js';

const {
  toHex,
  compareBytes,
  equalBytes,
  serializeKey,
  deserializeKey,
  keyIdToCacheKey,
  cacheKeyToKeyId,
  assertAesGcmDocumentKey,
  validateCanonicalKeychainEntries,
  sameKeychainEntry,
  assertAppendOnlyTransition,
  isKeychainPrefix,
  snapshotAppendIntent,
  stateCommitment: automergeKeychainStateCommitment,
  createMergeClaim,
}: typeof canonicalKeychain = canonicalKeychain;

export { serializeKey, deserializeKey };

const assertSerializedDocumentKey: typeof canonicalKeychain.assertSerializedDocumentKey = canonicalKeychain.assertSerializedDocumentKey;

const assertCanonicalKeychainEntry: typeof canonicalKeychain.assertCanonicalKeychainEntry = canonicalKeychain.assertCanonicalKeychainEntry;

export type AutomergeDocumentChangeHandler<T = any> =
  PeerborneDocumentChangeHandler<Doc<T>, CryptoKey>;

const AUTOMERGE_MAGIC = [0x85, 0x6f, 0x4a, 0x83];
const AUTOMERGE_DOCUMENT_CHUNK = 0;
const AUTOMERGE_CHANGE_CHUNK = 1;
const AUTOMERGE_HASH_BYTES = 32;

function automergeChunkType(chunk: unknown): number | undefined {
  return chunk instanceof Uint8Array &&
    chunk.byteLength > 9 &&
    AUTOMERGE_MAGIC.every((byte, index) => chunk[index] === byte)
    ? chunk[8]
    : undefined;
}

/**
 * Read the body of a single uncompressed chunk with `read`, which returns
 * `undefined` for a layout it does not recognize.
 */
function readAutomergeChunk<T>(
  chunk: Uint8Array,
  read: (next: {
    uleb(): number | undefined;
    skip(bytes: number): boolean;
    hex(bytes: number): string | undefined;
  }) => T | undefined,
): T | undefined {
  let offset = 9;
  const uleb = (): number | undefined => {
    let value = 0;
    for (let shift = 0; shift < 35; shift += 7) {
      const byte = chunk[offset];
      offset += 1;
      if (byte === undefined) return undefined;
      value += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) return value;
    }
    return undefined;
  };
  const length = uleb();
  if (length === undefined || offset + length !== chunk.byteLength)
    return undefined;
  return read({
    uleb,
    skip(bytes) {
      if (offset + bytes > chunk.byteLength) return false;
      offset += bytes;
      return true;
    },
    hex(bytes) {
      if (bytes === 0 || offset + bytes > chunk.byteLength) return undefined;
      const value = toHex(chunk.subarray(offset, offset + bytes));
      offset += bytes;
      return value;
    },
  });
}

/** The length of the chunk that opens `bytes`, its header included. */
function automergeChunkLength(bytes: Uint8Array): number {
  let length = 0;
  for (let offset = 9, shift = 0; offset < bytes.byteLength; shift += 7) {
    const byte = bytes[offset++]!;
    length += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return Math.min(offset + length, bytes.byteLength);
  }
  return bytes.byteLength;
}

/**
 * The author of an uncompressed change chunk, read from its header: the
 * actor follows the dependency hashes. Every operation in the change has
 * this actor, so its operations need not be decoded.
 */
function automergeChangeActor(change: unknown): string {
  if (!(change instanceof Uint8Array))
    throw new CRDTActorBindingError('Automerge change must be bytes');
  const actor =
    automergeChunkType(change) === AUTOMERGE_CHANGE_CHUNK
      ? readAutomergeChunk(change, ({ uleb, skip, hex }) => {
          const deps = uleb();
          if (deps === undefined || !skip(deps * AUTOMERGE_HASH_BYTES))
            return undefined;
          const size = uleb();
          return size === undefined ? undefined : hex(size);
        })
      : undefined;
  return actor ?? decodeChange(change).actor;
}

interface AutomergeChangeHeader {
  readonly hash: string;
  readonly deps: readonly string[];
}

// Peerborne checks a waiting change again with the same bytes, so read each
// change once.
const automergeChangeHeaders = new WeakMap<
  BinaryChange,
  AutomergeChangeHeader
>();

function decodedChangeHeader(change: BinaryChange): AutomergeChangeHeader {
  const { hash, deps } = decodeChange(change);
  return { hash, deps };
}

/**
 * The hash and dependencies of an uncompressed change chunk. Automerge hashes
 * the chunk as the SHA-256 of everything after its checksum, which holds the
 * first four bytes of that hash; decodeChange() also decodes every operation.
 */
function uncompressedChangeHeader(
  change: BinaryChange,
): AutomergeChangeHeader | undefined {
  if (automergeChunkType(change) !== AUTOMERGE_CHANGE_CHUNK) return undefined;
  const deps = readAutomergeChunk(change, ({ uleb, hex }) => {
    const count = uleb();
    if (count === undefined) return undefined;
    const hashes: string[] = [];
    for (let index = 0; index < count; index++) {
      const dependency = hex(AUTOMERGE_HASH_BYTES);
      if (dependency === undefined) return undefined;
      hashes.push(dependency);
    }
    return hashes;
  });
  if (deps === undefined) return undefined;
  const hash = sha256(change.subarray(8));
  return equalBytes(hash.subarray(0, 4), change.subarray(4, 8))
    ? { hash: toHex(hash), deps }
    : undefined;
}

function automergeChangeHeader(change: BinaryChange): AutomergeChangeHeader {
  let header = automergeChangeHeaders.get(change);
  if (header === undefined) {
    header = uncompressedChangeHeader(change) ?? decodedChangeHeader(change);
    automergeChangeHeaders.set(change, header);
  }
  return header;
}

function automergeChangeHash(change: BinaryChange): string {
  return automergeChangeHeader(change).hash;
}

function isDecodableChange(change: BinaryChange): boolean {
  try {
    decodeChange(change);
    return true;
  } catch {
    return false;
  }
}

/**
 * hasHeads() rebuilds each change it looks up from the document's operations,
 * so look up only the metadata of each.
 */
function holdsChanges(
  document: Doc<unknown>,
  hashes: Iterable<string>,
): boolean {
  const backend = getBackend(document);
  for (const hash of hashes)
    if (!backend.getChangeMetaByHash(hash)) return false;
  return true;
}

// change() refuses an outdated document or a view, and makes no change when
// the callback makes none.
function isWritable(document: Doc<unknown>): boolean {
  try {
    change(document, () => {});
    return true;
  } catch {
    return false;
  }
}

/**
 * The actor table that opens a single saved document chunk. Every change in
 * the chunk names its actor by an index into this table, so it lists the
 * document's change authors without loading the document.
 */
function documentChunkActors(chunk: Uint8Array): string[] | undefined {
  return readAutomergeChunk(chunk, ({ uleb, hex }) => {
    const count = uleb();
    if (count === undefined) return undefined;
    const actors: string[] = [];
    for (let index = 0; index < count; index++) {
      const size = uleb();
      const actor = size === undefined ? undefined : hex(size);
      if (actor === undefined) return undefined;
      actors.push(actor);
    }
    return actors;
  });
}

/** The heads a single saved document chunk records after its actor table. */
function documentChunkHeads(chunk: unknown): string[] | undefined {
  if (automergeChunkType(chunk) !== AUTOMERGE_DOCUMENT_CHUNK) return undefined;
  return readAutomergeChunk(chunk as Uint8Array, ({ uleb, skip, hex }) => {
    const actors = uleb();
    if (actors === undefined) return undefined;
    for (let index = 0; index < actors; index++) {
      const size = uleb();
      if (size === undefined || !skip(size)) return undefined;
    }
    const count = uleb();
    if (count === undefined) return undefined;
    const heads: string[] = [];
    for (let index = 0; index < count; index++) {
      const head = hex(AUTOMERGE_HASH_BYTES);
      if (head === undefined) return undefined;
      heads.push(head);
    }
    return heads;
  });
}

function loadedDocumentActors(document: Doc<unknown>): Set<string> {
  return new Set(getChangesMetaSince(document, []).map(({ actor }) => actor));
}

function automergeStateActors(state: BinaryChange[]): ReadonlySet<string> {
  if (!Array.isArray(state))
    throw new CRDTActorBindingError('Automerge state must be a change list');
  const actors = new Set<string>();
  for (const chunk of state) {
    if (automergeChunkType(chunk) !== AUTOMERGE_DOCUMENT_CHUNK) {
      actors.add(automergeChangeActor(chunk));
      continue;
    }
    const table = documentChunkActors(chunk as Uint8Array);
    if (table !== undefined) {
      for (const actor of table) actors.add(actor);
      continue;
    }
    const loaded = load(chunk as Uint8Array);
    try {
      for (const actor of loadedDocumentActors(loaded)) actors.add(actor);
    } finally {
      free(loaded);
    }
  }
  return actors;
}

function automergeActorFromDigest(digest: Uint8Array): string {
  return toHex(digest.subarray(0, 16));
}

function attachAutomergeActorPrefix(
  changes: BinaryChange[],
  prefix: Uint8Array,
): BinaryChange[] {
  return [prefix as BinaryChange, ...changes];
}

function detachAutomergeActorPrefix(
  changes: BinaryChange[],
): readonly [Uint8Array, BinaryChange[]] {
  if (
    !Array.isArray(changes) ||
    changes.length === 0 ||
    !isCRDTActorPrefix(changes[0])
  )
    throw new CRDTActorBindingError('Missing actor binding prefix');
  return [changes[0], changes.slice(1)];
}

function automergeActorBinding<T>(): CRDTActorBinding<Doc<T>, BinaryChange[]> {
  return {
    actorFromDigest: automergeActorFromDigest,
    localActor: (document) => getActorId(document),
    setLocalActor: (document, actor) => clone(document, actor),
    changeActors(changes) {
      if (!Array.isArray(changes))
        throw new CRDTActorBindingError('Automerge changes must be a list');
      return new Set(changes.map(automergeChangeActor));
    },
    stateActors: automergeStateActors,
    attach: attachAutomergeActorPrefix,
    detach: detachAutomergeActorPrefix,
  };
}

// The canonical users-root seed is the same change on every replica, so it
// is authored by no signer.
function automergeACLChangeActors(
  changes: BinaryChange[],
): ReadonlySet<string> {
  if (!Array.isArray(changes))
    throw new CRDTActorBindingError('Automerge changes must be a list');
  const actors = new Set<string>();
  for (const binaryChange of changes) {
    const decoded = decodeChange(binaryChange);
    if (!isCanonicalAutomergeACLUsersRootSeed(binaryChange, decoded))
      actors.add(decoded.actor);
  }
  return actors;
}

export class AutomergeProvider<T = any>
  implements CRDTProvider<Doc<T>, BinaryChange[], (doc: T) => void>
{
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;

  readonly actorBinding: CRDTActorBinding<Doc<T>, BinaryChange[]> =
    automergeActorBinding<T>();

  readonly compactSnapshots = true;

  createDocumentSession(
    initial: Doc<T>,
  ): CRDTDocumentSession<Doc<T>, BinaryChange[], (doc: T) => void> {
    let document = initial;
    let active: PreparedDocumentChange<BinaryChange[]> | undefined;
    let closed = false;
    let actor: string | undefined = getActorId(initial);
    let preparing = false;
    let operationIndex: AutomergeOperationIndex | undefined;
    let unindexable = false;
    const stage = (
      apply: (base: Doc<T>) => [Doc<T>, BinaryChange[]],
      options?: DocumentPreparationOptions,
      isSnapshot = false,
    ) => {
      if (closed || active || preparing)
        throw new Error('Document session is closed or busy');
      preparing = true;
      try {
        const base = document;
        const owned =
          actor === undefined ? clone(base) : clone(base, { actor });
        actor = getActorId(owned);
        let next: Doc<T> | undefined;
        try {
          let delta: BinaryChange[];
          [next, delta] = apply(owned);
          if (closed)
            throw new Error('Document session closed during preparation');
          const changes = delta.map(
            (bytes) => new Uint8Array(bytes) as BinaryChange,
          );
          if (
            getMissingDeps(next, []).length !== 0 ||
            (!isSnapshot && !this.hasIntegrated(next, changes))
          )
            throw new DocumentCausalDependencyError();
          const staged = next;
          let paths: DocumentWritePaths | undefined;
          let nextIndex: AutomergeOperationIndex | undefined;
          let acceptInspection: (() => void) | undefined;
          if (isSnapshot) {
            if (operationIndex) {
              try {
                nextIndex = AutomergeOperationIndex.from(staged);
              } catch {
                nextIndex = undefined;
              }
            }
          } else if (options?.inspectOperations === true) {
            operationIndex ??= AutomergeOperationIndex.from(base);
            const inspected = operationIndex.inspect(base, changes);
            paths = inspected.paths;
            nextIndex = operationIndex;
            acceptInspection = inspected.accept;
          } else if (options?.inspectOperations === 'record') {
            try {
              if (unindexable)
                throw new RangeError('Automerge operation index is unavailable');
              if (!operationIndex) {
                try {
                  operationIndex = AutomergeOperationIndex.from(base);
                } catch (error) {
                  unindexable = true;
                  throw error;
                }
              }
              const inspected = operationIndex.inspect(base, changes);
              paths = inspected.paths;
              nextIndex = operationIndex;
              acceptInspection = inspected.accept;
            } catch {
              paths = [[]];
              try {
                const indexed = operationIndex?.extend(base, changes);
                nextIndex = indexed && operationIndex;
                acceptInspection = indexed?.accept;
              } catch {
                nextIndex = undefined;
              }
            }
          } else if (operationIndex) {
            try {
              const indexed = operationIndex.extend(base, changes);
              nextIndex = operationIndex;
              acceptInspection = indexed.accept;
            } catch {
              nextIndex = undefined;
            }
          }
          const plan: PreparedDocumentChange<BinaryChange[]> =
            preparedDocumentChange(
              changes,
              () => !closed && document === base && active === plan,
              () => {
                document = staged;
                acceptInspection?.();
                operationIndex = nextIndex;
                active = undefined;
              },
              () => {
                free(staged);
                active = undefined;
                actor = undefined;
              },
              () => this.getSnapshot(staged),
              paths === undefined ? undefined : () => paths!,
            );
          active = plan;
          return plan;
        } catch (error) {
          actor = undefined;
          free(next ?? owned);
          throw error;
        }
      } finally {
        preparing = false;
      }
    };
    const prepareSnapshot = (snapshot: BinaryChange[]) =>
      stage(
        (base) => {
          if (!Array.isArray(snapshot) || snapshot.length !== 1)
            throw new TypeError(
              'Document checkpoint must contain exactly one Automerge save',
            );
          const owned = snapshot.map(
            (bytes) => new Uint8Array(bytes) as BinaryChange,
          );
          return [this.applySnapshot(base, owned), owned];
        },
        undefined,
        true,
      );
    return {
      get document() {
        return document;
      },
      prepareLocal: (message, fn, options) =>
        stage((base) => this.localChange(base, message, fn), options),
      prepareRemote: (changes, options) => {
        // Name missing dependencies before cloning the document to stage them.
        if (!closed && !active && !preparing) {
          const hashes = new Set<string>(),
            dependencies = new Set<string>();
          for (const bytes of changes) {
            const decoded = decodeChange(bytes);
            if (decoded.hash !== undefined) hashes.add(decoded.hash);
            for (const dependency of decoded.deps) dependencies.add(dependency);
          }
          const missing = [...dependencies].filter(
            (dependency) =>
              !hashes.has(dependency) && !holdsChanges(document, [dependency]),
          );
          if (missing.length !== 0)
            throw new DocumentCausalDependencyError(
              () => !closed && holdsChanges(document, missing),
            );
        }
        return stage((base) => {
          const owned = changes.map(
            (bytes) => new Uint8Array(bytes) as BinaryChange,
          );
          return [this.remoteChange(base, owned), owned];
        }, options);
      },
      prepareSnapshot,
      prepareMergeSnapshot: prepareSnapshot,
      close: () => {
        active?.discard();
        closed = true;
      },
    };
  }

  newDocument(): Doc<T> {
    return init();
  }
  cloneDocument(document: Doc<T>): Doc<T> | undefined {
    // A clone forks at the heads `document` had, outdated or not, under a
    // new actor. It is rebuilt from history, which leaves out changes queued
    // for missing dependencies, so no copy is faithful while any are queued.
    return getMissingDeps(document, []).length === 0
      ? clone(document)
      : undefined;
  }
  localChange(
    document: Doc<T>,
    message: string,
    changeFn: (doc: T) => void,
  ): [Doc<T>, BinaryChange[]] {
    const newDocument = message
      ? change(document, message, changeFn)
      : change(document, changeFn);
    const changes = getChanges(document, newDocument);
    return [newDocument, changes];
  }
  remoteChange(document: Doc<T>, changes: BinaryChange[]): Doc<T> {
    const [newDoc] = applyChanges(document, changes);
    return newDoc;
  }
  remoteChangeBatch(
    document: Doc<T>,
    batch: readonly (readonly BinaryChange[][])[],
  ): readonly [Doc<T>, number] | undefined {
    // applyChanges() walks every object a call edits, so each call costs the
    // size of the objects, however few operations it adds.
    const buffered = new Set(getMissingDeps(document, []));
    const added = new Set<string>();
    const frames: BinaryChange[][] = [];
    for (const sets of batch) {
      const frame = sets.flat();
      let headers: AutomergeChangeHeader[];
      try {
        headers = frame.map(automergeChangeHeader);
      } catch {
        break;
      }
      const own = new Set(headers.map(({ hash }) => hash));
      const outside = new Set<string>();
      for (const { deps } of headers)
        for (const dependency of deps)
          if (!own.has(dependency) && !added.has(dependency))
            outside.add(dependency);
      if (
        [...own].some((hash) => buffered.has(hash)) ||
        !holdsChanges(document, outside)
      )
        break;
      for (const hash of own) added.add(hash);
      frames.push(frame);
    }
    if (frames.length === 0) return undefined;
    const copy = clone(document, { actor: getActorId(document) });
    let next: Doc<T>;
    try {
      [next] = applyChanges(copy, frames.flat());
    } catch {
      free(copy);
      // A header read without decoding can admit a change whose operations
      // do not parse; the batch ends before the frame that carries it.
      const valid = frames.findIndex(
        (frame) => !frame.every(isDecodableChange),
      );
      return valid > 0
        ? this.remoteChangeBatch(document, batch.slice(0, valid))
        : undefined;
    }
    if (!holdsChanges(next, added)) {
      free(next);
      return undefined;
    }
    return [next, frames.length];
  }
  hasIntegrated(document: Doc<T>, changes: BinaryChange[]): boolean {
    // applyChanges() queues a change whose dependencies are missing, and
    // getAllChanges() leaves the queue out. holdsChanges() looks up
    // applied history only, so this costs the same however long the queue is.
    return holdsChanges(document, changes.map(automergeChangeHash));
  }
  getHistory(document: Doc<T>): BinaryChange[] {
    return getAllChanges(document);
  }
  getSnapshot(document: Doc<T>): BinaryChange[] {
    // Automerge.save() produces a single compact binary blob containing
    // the full document state. This is much smaller than getAllChanges()
    // which returns every individual change. The save format is NOT
    // compatible with applyChanges(), so applySnapshot() must be used.
    // save() appends the changes queued for missing dependencies after the
    // document chunk; applySnapshot() leaves them out, so the snapshot holds
    // the history only.
    const saved = save(document);
    const length = automergeChunkLength(saved);
    return [
      (length === saved.byteLength
        ? saved
        : saved.slice(0, length)) as unknown as BinaryChange,
    ];
  }
  getChangesSinceSnapshot(
    document: Doc<T>,
    snapshot: BinaryChange[],
  ): BinaryChange[] | undefined {
    const heads =
      Array.isArray(snapshot) && snapshot.length === 1
        ? documentChunkHeads(snapshot[0])
        : undefined;
    if (heads === undefined || !holdsChanges(document, heads)) return undefined;
    // Applying a change costs several times what loading it from a save
    // does, so restore from a full save unless few changes follow. Automerge
    // rebuilds each change from the document's operations, so stop
    // rebuilding once they are too many.
    const limit = snapshot[0]!.length / 8;
    const backend = getBackend(document);
    const changes: BinaryChange[] = [];
    let bytes = 0;
    for (const { hash } of getChangesMetaSince(document, heads)) {
      const change = backend.getChangeByHash(hash)!;
      bytes += change.length;
      if (bytes > limit) return undefined;
      changes.push(change);
    }
    return changes;
  }
  applySnapshot(document: Doc<T>, snapshot: BinaryChange[]): Doc<T> {
    if (
      !Array.isArray(snapshot) ||
      snapshot.length !== 1 ||
      !(snapshot[0] instanceof Uint8Array)
    ) {
      throw new TypeError(
        'Automerge snapshot must contain exactly one Uint8Array save',
      );
    }
    // snapshot is [save(doc)] -- a single-element array containing a save buffer.
    // Load it under the document's actor and merge the two to preserve any
    // concurrent changes not included in the snapshot. An empty document
    // with nothing queued takes the loaded one instead.
    // Actor binding reads the snapshot's actors from its chunk header, so
    // merge only a document whose changes have exactly those actors.
    const loaded = load<T>(snapshot[0] as unknown as Uint8Array, {
      actor: getActorId(document),
    });
    let keepLoaded = false;
    try {
      const declared = automergeStateActors(snapshot);
      const actual = loadedDocumentActors(loaded);
      if (
        declared.size !== actual.size ||
        [...actual].some((actor) => !declared.has(actor))
      ) {
        throw new CRDTActorBindingError(
          'Automerge snapshot changes do not match its actor table',
        );
      }
      // A save ends with the changes its document queued for missing
      // dependencies, and load() queues them again without the actor table
      // listing their actors. merge() takes only the history of its second
      // document, so a loaded document with a queue only ever merges into the
      // document.
      if (getMissingDeps(loaded, []).length !== 0) return merge(document, loaded);
      const queued = getMissingDeps(document, []).length !== 0;
      if (!queued && getHeads(document).length === 0) {
        keepLoaded = true;
        return loaded;
      }
      // merge() applies the operations of the changes only its second document
      // holds, so merge the document with fewer operations into the other,
      // unless the document holds a queue or merge() refuses it as an outdated
      // document or a view.
      if (
        !queued &&
        isWritable(document) &&
        stats(document).numOps <= stats(loaded).numOps
      ) {
        keepLoaded = true;
        return merge(loaded, document);
      }
      return merge(document, loaded);
    } finally {
      if (!keepLoaded) free(loaded);
    }
  }
  hasPendingChanges(document: Doc<T>): boolean {
    return getMissingDeps(document, []).length > 0;
  }
  encodeVersion(document: Doc<T>): Uint8Array {
    const heads = getHeads(document);
    const version = new Uint8Array(heads.length * 32);
    for (const [index, head] of heads.entries())
      for (let offset = 0; offset < 32; offset++)
        version[index * 32 + offset] = parseInt(
          head.slice(offset * 2, offset * 2 + 2),
          16,
        );
    return version;
  }
  coversVersion(document: Doc<T>, version: Uint8Array): boolean {
    if (version.byteLength % 32 !== 0) return false;
    const heads: string[] = [];
    for (let offset = 0; offset < version.byteLength; offset += 32)
      heads.push(
        Array.from(version.subarray(offset, offset + 32), (byte) =>
          byte.toString(16).padStart(2, '0'),
        ).join(''),
      );
    try {
      return holdsChanges(document, heads);
    } catch {
      return false;
    }
  }
}

export type AutomergeACLDoc = Doc<{
  users?: { [hash: string]: true };
}>;

// Applied history is identified by its heads; queued changes only surface as
// missing dependencies, which also decide whether the ACL can be read.
function automergeACLMergeState(doc: AutomergeACLDoc): string {
  return JSON.stringify([
    [...getHeads(doc)].sort(),
    [...getMissingDeps(doc, [])].sort(),
  ]);
}

// A local change depends on every applied change, so its write to a member
// supersedes that member's whole causal frontier.
function withMembership(
  members: ReadonlySet<string>,
  member: string,
  present: boolean,
): ReadonlySet<string> {
  if (members.has(member) === present) return members;
  const next = new Set(members);
  if (present) next.add(member);
  else next.delete(member);
  return next;
}

// Bound full-history replay below the shared 10 MiB transport ceiling, leaving
// room for base64 expansion, encryption, and the surrounding sync envelope.
export const MAX_AUTOMERGE_ACL_CHANGE_BYTES = 1024 * 1024;
export const MAX_AUTOMERGE_ACL_HISTORY_BYTES = 4 * 1024 * 1024;
export const MAX_AUTOMERGE_ACL_CHANGES = 4096;
export const MAX_AUTOMERGE_ACL_OPERATIONS = 8192;
export const MAX_AUTOMERGE_ACL_MEMBERS = 4096;
// First 32 bits of SHA-256("peerborne:automerge-acl:prepared-users-root:v1").
const AUTOMERGE_ACL_STAGED_USERS_ROOT_ACTOR = '375c6f0a';
const AUTOMERGE_ACL_STAGED_USERS_ROOT_TIME = 0;
// The canonical users-root seed occupies one structural change without
// reducing the public membership/change capacity. It remains charged against
// the byte, operation, and retained-state limits.
const MAX_AUTOMERGE_ACL_CHANGES_WITH_USERS_ROOT_SEED =
  MAX_AUTOMERGE_ACL_CHANGES + 1;

type AutomergeACLChangeRecord = {
  readonly hash: string;
  readonly byteLength: number;
  readonly operationCount: number;
  readonly isCanonicalUsersRootSeed: boolean;
};

type AutomergeACLAdditionActorReservation = {
  readonly actor: string;
  release(): void;
};

type AutomergeACLKeyWrite = {
  readonly changeIndex: number;
  readonly effect: 'add' | 'remove';
};

type AutomergeACLPendingChange = {
  readonly memberKeys: readonly string[];
  readonly usersRootCreations: number;
};

function isCanonicalAutomergeACLUsersRootSeed(
  binaryChange: BinaryChange,
  decoded: DecodedAutomergeChange,
): boolean {
  const operation = decoded.ops[0];
  return (
    decoded.actor === AUTOMERGE_ACL_STAGED_USERS_ROOT_ACTOR &&
    decoded.seq === 1 &&
    decoded.startOp === 1 &&
    decoded.time === AUTOMERGE_ACL_STAGED_USERS_ROOT_TIME &&
    decoded.message === null &&
    decoded.deps.length === 0 &&
    decoded.ops.length === 1 &&
    operation?.action === 'makeMap' &&
    operation.obj === '_root' &&
    operation.key === 'users' &&
    operation.pred.length === 0 &&
    encodesOnlyDecodedAutomergeFields(binaryChange, decoded)
  );
}

function hasCanonicalAutomergeACLUsersRootSeed(
  changes: readonly BinaryChange[],
): boolean {
  return changes.some((binaryChange) =>
    isCanonicalAutomergeACLUsersRootSeed(binaryChange, decodeChange(binaryChange)),
  );
}

function copyAutomergeACLChanges(changes: unknown): BinaryChange[] {
  if (!Array.isArray(changes)) {
    throw new TypeError('Automerge ACL changes must be an array');
  }
  const changeCount = changes.length;
  if (!Number.isSafeInteger(changeCount) || changeCount < 0) {
    throw new TypeError('Invalid Automerge ACL change count');
  }
  if (changeCount > MAX_AUTOMERGE_ACL_CHANGES_WITH_USERS_ROOT_SEED) {
    throw new RangeError(
      `Automerge ACL changes exceed the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
    );
  }

  const stableChanges: BinaryChange[] = [];
  let totalChangeBytes = 0;
  for (let index = 0; index < changeCount; index++) {
    const stableChange = copyUnsharedUint8Array(
      changes[index],
      1,
      MAX_AUTOMERGE_ACL_CHANGE_BYTES,
      'Automerge ACL change',
    );
    if (
      stableChange.byteLength >
      MAX_AUTOMERGE_ACL_HISTORY_BYTES - totalChangeBytes
    ) {
      throw new RangeError(
        `Automerge ACL changes exceed the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte aggregate limit`,
      );
    }
    totalChangeBytes += stableChange.byteLength;
    stableChanges.push(stableChange as BinaryChange);
  }
  if (
    changeCount > MAX_AUTOMERGE_ACL_CHANGES &&
    !hasCanonicalAutomergeACLUsersRootSeed(stableChanges)
  ) {
    throw new RangeError(
      `Automerge ACL changes exceed the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
    );
  }
  return stableChanges;
}

function assertAutomergeACLResourceLimits(
  acl: AutomergeACLDoc,
  operation: string,
): void {
  const history = getAllChanges(acl);
  if (
    history.length > MAX_AUTOMERGE_ACL_CHANGES_WITH_USERS_ROOT_SEED ||
    (history.length > MAX_AUTOMERGE_ACL_CHANGES &&
      !hasCanonicalAutomergeACLUsersRootSeed(history))
  ) {
    throw new RangeError(
      `Cannot ${operation}: Automerge ACL history exceeds the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
    );
  }
  let historyBytes = 0;
  for (const binaryChange of history) {
    if (binaryChange.byteLength > MAX_AUTOMERGE_ACL_CHANGE_BYTES) {
      throw new RangeError(
        `Cannot ${operation}: Automerge ACL history contains an oversized change`,
      );
    }
    if (
      binaryChange.byteLength >
      MAX_AUTOMERGE_ACL_HISTORY_BYTES - historyBytes
    ) {
      throw new RangeError(
        `Cannot ${operation}: Automerge ACL history exceeds the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte limit`,
      );
    }
    historyBytes += binaryChange.byteLength;
  }
  if (save(acl).byteLength > MAX_AUTOMERGE_ACL_HISTORY_BYTES) {
    throw new RangeError(
      `Cannot ${operation}: Automerge ACL retained state exceeds the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte limit`,
    );
  }
  if (Object.keys(acl.users ?? {}).length > MAX_AUTOMERGE_ACL_MEMBERS) {
    throw new RangeError(
      `Cannot ${operation}: Automerge ACL exceeds the ${MAX_AUTOMERGE_ACL_MEMBERS}-member limit`,
    );
  }
}

export class AutomergeACL implements ACL<BinaryChange[], CryptoKey> {
  // The first staged addition installs the canonical users root.
  private _acl: AutomergeACLDoc = init();
  // Keys whose causal frontier of membership writes holds only additions. A
  // removal wins over concurrent additions it did not observe, which Automerge
  // alone would keep.
  private _members: ReadonlySet<string> = new Set();
  private _revision = 0;
  private _retainedChanges = new Map<
    string,
    AutomergeACLChangeRecord
  >();
  private _retainedChangeBytes = 0;
  private _retainedOperations = 0;
  private _retainedCanonicalUsersRootSeed = false;
  private readonly _keyCache = new LRUCache<string, CryptoKey>(1000);
  private _mutationTail: Promise<void> = Promise.resolve();
  private _pendingMutations = 0;
  private readonly _queuedRemovalCommits = new WeakSet<
    PreparedACLChange<BinaryChange[]>
  >();
  private readonly _queuedAdditionCommits = new WeakSet<
    PreparedACLChange<BinaryChange[]>
  >();
  // Once a prepared delta escapes, its actor must remain burned even if the
  // caller abandons it: an observer may already have received those operations.
  // The bounded reservation budget is per ACL instance.
  private readonly _stagedAdditionActors = new Set<string>();
  // Set once a document binds this ACL's changes to its signer. A bound ACL
  // continues that actor and never falls back to an unbound one.
  private _boundActor?: string;

  /** Actors are 16 bytes derived from the signer and an instance nonce. */
  readonly actorBinding: ACLActorBinding<BinaryChange[]> = {
    actorFromDigest: automergeActorFromDigest,
    setLocalActor: (actor) => {
      if (typeof actor !== 'string' || !/^[0-9a-f]{32}$/.test(actor)) {
        throw new TypeError('Automerge ACL actor must be 16 hex-encoded bytes');
      }
      this._boundActor = actor;
    },
    changeActors: automergeACLChangeActors,
    attach: attachAutomergeActorPrefix,
    detach: detachAutomergeActorPrefix,
  };

  private _runMutation<T>(operation: () => Promise<T>): Promise<T> {
    const previous = this._mutationTail;
    let release!: () => void;
    const turn = new Promise<void>((resolve) => {
      release = resolve;
    });
    this._mutationTail = turn;
    this._pendingMutations++;
    return (async () => {
      await previous;
      try {
        return await operation();
      } finally {
        this._pendingMutations--;
        release();
      }
    })();
  }

  private _commitQueuedRemoval(
    prepared: PreparedACLChange<BinaryChange[]>,
  ): void {
    this._queuedRemovalCommits.add(prepared);
    try {
      prepared.commit();
    } finally {
      this._queuedRemovalCommits.delete(prepared);
    }
  }

  private _commitQueuedAddition(
    prepared: PreparedACLChange<BinaryChange[]>,
  ): void {
    this._queuedAdditionCommits.add(prepared);
    try {
      prepared.commit();
    } finally {
      this._queuedAdditionCommits.delete(prepared);
    }
  }

  private _stagedAdditionBase(base: AutomergeACLDoc): AutomergeACLDoc {
    if (base.users !== undefined) return base;
    return change(
      clone(base, { actor: AUTOMERGE_ACL_STAGED_USERS_ROOT_ACTOR }),
      { time: AUTOMERGE_ACL_STAGED_USERS_ROOT_TIME },
      (doc) => {
        doc.users = {};
      },
    );
  }

  private _reserveStagedAdditionActor(
    base: AutomergeACLDoc,
  ): AutomergeACLAdditionActorReservation {
    if (this._stagedAdditionActors.size >= MAX_AUTOMERGE_ACL_CHANGES) {
      throw new RangeError(
        `Cannot stage an ACL addition: Automerge ACL exceeds the ${MAX_AUTOMERGE_ACL_CHANGES}-actor reservation limit`,
      );
    }
    const bound = this._boundActor;
    if (bound !== undefined) {
      // A staged change of the bound actor holds its next position until it
      // commits. Abandoned, that position may already be published.
      if (this._stagedAdditionActors.has(bound)) {
        throw new ACLActorUnavailableError();
      }
      this._stagedAdditionActors.add(bound);
      let active = true;
      return {
        actor: bound,
        release: () => {
          if (!active) return;
          active = false;
          this._stagedAdditionActors.delete(bound);
        },
      };
    }

    let attempts = 0;
    for (;;) {
      if (attempts++ >= 32) {
        throw new Error(
          'Could not reserve a distinct Automerge ACL addition actor',
        );
      }
      const actor = getActorId(clone(base));
      if (!this._stagedAdditionActors.has(actor)) {
        this._stagedAdditionActors.add(actor);
        let active = true;
        return {
          actor,
          release: () => {
            if (!active) return;
            active = false;
            this._stagedAdditionActors.delete(actor);
          },
        };
      }
    }
  }

  private _assertComplete(operation: string): void {
    if (getMissingDeps(this._acl, []).length > 0) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL has unresolved change ` +
          'dependencies. Replay the complete ACL history.',
      );
    }
  }

  private _assertSingleUsersRoot(
    acl: AutomergeACLDoc,
    operation: string,
  ): void {
    if (getConflicts(acl, 'users') !== undefined) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains conflicting users roots`,
      );
    }
  }

  /** Validate the users history and return its members. */
  private _validateUsersHistory(
    acl: AutomergeACLDoc,
    operation: string,
  ): ReadonlySet<string> {
    this._assertSingleUsersRoot(acl, operation);
    const users = acl.users as unknown;
    if (
      users !== undefined &&
      (typeof users !== 'object' || users === null || Array.isArray(users))
    ) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains an invalid users root`,
      );
    }

    const usersObjectId =
      users === undefined
        ? undefined
        : getObjectId(users as Record<string, true>) ?? undefined;
    const ancestryByHash = new Map<string, bigint>();
    const changeByOperation = new Map<string, number>();
    const writesByKey = new Map<string, AutomergeACLKeyWrite[]>();
    let usersRootCreations = 0;
    let canonicalUsersRoot = false;

    for (const binaryChange of getAllChanges(acl)) {
      const decoded = decodeChange(binaryChange);
      const changeIndex = ancestryByHash.size;
      let ancestry = 1n << BigInt(changeIndex);
      for (const dependency of decoded.deps) {
        ancestry |= ancestryByHash.get(dependency) ?? 0n;
      }
      ancestryByHash.set(decoded.hash, ancestry);
      for (let index = 0; index < decoded.ops.length; index++)
        changeByOperation.set(
          `${decoded.startOp + index}@${decoded.actor}`,
          changeIndex,
        );

      const writesInChange = new Map<
        string,
        AutomergeACLKeyWrite['effect']
      >();
      for (const operationEntry of decoded.ops) {
        if (
          operationEntry.obj === '_root' &&
          operationEntry.key === 'users'
        ) {
          if (operationEntry.action !== 'makeMap') {
            throw new Error(
              `Cannot ${operation}: Automerge ACL history mutates the users root`,
            );
          }
          usersRootCreations++;
          canonicalUsersRoot = isCanonicalAutomergeACLUsersRootSeed(
            binaryChange,
            decoded,
          );
        }
        if (
          usersObjectId !== undefined &&
          operationEntry.obj === usersObjectId
        ) {
          const key = operationEntry.key;
          this._assertValidMembershipOperation(operationEntry, operation);
          // Automerge applies a predecessor outside the dependencies only when
          // that operation arrived first, so accepting one depends on delivery
          // order.
          for (const predecessor of operationEntry.pred) {
            const owner = changeByOperation.get(predecessor);
            if (
              owner === undefined ||
              (ancestry & (1n << BigInt(owner))) === 0n
            )
              throw new Error(
                `Cannot ${operation}: Automerge ACL membership operation names a predecessor outside its dependencies`,
              );
          }
          writesInChange.set(
            key,
            operationEntry.action === 'del' ? 'remove' : 'add',
          );
        }
      }

      for (const [key, effect] of writesInChange) {
        const frontier = writesByKey.get(key) ?? [];
        const surviving = frontier.filter(
          ({ changeIndex: priorIndex }) =>
            (ancestry & (1n << BigInt(priorIndex))) === 0n,
        );
        surviving.push({ changeIndex, effect });
        writesByKey.set(key, surviving);
      }
    }

    if (usersRootCreations > 1) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains conflicting users roots`,
      );
    }
    const members = new Set<string>();
    if (users === undefined) return members;
    if (!canonicalUsersRoot) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history requires the canonical users root`,
      );
    }

    // Homogeneous additions and removals are idempotent. In a mixed frontier
    // the removal wins, so a concurrent or retried addition it did not observe
    // cannot undo a revocation. The frontier depends only on causal history.
    for (const [key, frontier] of writesByKey) {
      if (frontier.every(({ effect }) => effect === 'add')) members.add(key);
    }
    for (const [key, value] of Object.entries(users)) {
      assertCanonicalP384PublicKeyEncoding(key);
      if (value !== true) {
        throw new Error(
          `Cannot ${operation}: Automerge ACL membership values must be true`,
        );
      }
    }
    return members;
  }

  private _assertValidMembershipOperation(
    operationEntry: { key?: unknown; action: string; value?: unknown },
    operation: string,
  ): void {
    assertCanonicalP384PublicKeyEncoding(operationEntry.key);
    if (
      operationEntry.action !== 'del' &&
      (operationEntry.action !== 'set' || operationEntry.value !== true)
    ) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL membership values must be true`,
      );
    }
  }

  // Automerge retains changes with missing dependencies outside
  // getAllChanges(), and the object they write may be created by a change that
  // is still missing. Such an object could be the users root, so writes to an
  // object not known to be unrelated must be valid membership writes.
  private _assertValidIncomingUsersOperations(
    acl: AutomergeACLDoc,
    changes: readonly BinaryChange[],
    operation: string,
  ): void {
    const unrelatedObjectIds = new Set<string>();
    const incoming = changes.map((binaryChange) => decodeChange(binaryChange));
    const history = getAllChanges(acl).map((binaryChange) =>
      decodeChange(binaryChange),
    );
    for (const decoded of [...history, ...incoming]) {
      decoded.ops.forEach((operationEntry, index) => {
        if (
          operationEntry.action.startsWith('make') &&
          (operationEntry.obj !== '_root' || operationEntry.key !== 'users')
        ) {
          unrelatedObjectIds.add(`${decoded.startOp + index}@${decoded.actor}`);
        }
      });
    }
    for (const decoded of incoming) {
      for (const operationEntry of decoded.ops) {
        if (operationEntry.obj === '_root') {
          if (
            operationEntry.key === 'users' &&
            operationEntry.action !== 'makeMap'
          ) {
            throw new Error(
              `Cannot ${operation}: Automerge ACL history mutates the users root`,
            );
          }
        } else if (!unrelatedObjectIds.has(operationEntry.obj)) {
          this._assertValidMembershipOperation(operationEntry, operation);
        }
      }
    }
  }

  // Changes whose dependencies are missing are never merged, but reject those
  // that could never complete: bound the members and users roots they could
  // add once their dependencies arrive.
  private _assertPendingChangesFit(
    acl: AutomergeACLDoc,
    changes: readonly BinaryChange[],
    operation: string,
  ): void {
    const pending = new Map<string, AutomergeACLPendingChange>();
    for (const binaryChange of changes) {
      const decoded = decodeChange(binaryChange);
      if (pending.has(decoded.hash) || hasHeads(acl, [decoded.hash])) {
        continue;
      }
      const memberKeys: string[] = [];
      let usersRootCreations = 0;
      for (const operationEntry of decoded.ops) {
        if (operationEntry.obj === '_root') {
          if (operationEntry.key === 'users') usersRootCreations++;
        } else if (
          operationEntry.action === 'set' &&
          typeof operationEntry.key === 'string'
        ) {
          memberKeys.push(operationEntry.key);
        }
      }
      pending.set(decoded.hash, { memberKeys, usersRootCreations });
    }
    let usersRootCreations = acl.users === undefined ? 0 : 1;
    for (const pendingChange of pending.values()) {
      usersRootCreations += pendingChange.usersRootCreations;
    }
    if (usersRootCreations > 1) {
      throw new Error(
        `Cannot ${operation}: Automerge ACL history contains conflicting users roots`,
      );
    }
    const members = new Set(Object.keys(acl.users ?? {}));
    for (const { memberKeys } of pending.values()) {
      for (const key of memberKeys) {
        members.add(key);
        if (members.size > MAX_AUTOMERGE_ACL_MEMBERS) {
          throw new RangeError(
            `Cannot ${operation}: Automerge ACL exceeds the ${MAX_AUTOMERGE_ACL_MEMBERS}-member limit`,
          );
        }
      }
    }
  }

  private _prepareChangeAccounting(
    changes: readonly BinaryChange[],
  ): AutomergeACLChangeRecord[] {
    const records: AutomergeACLChangeRecord[] = [];
    const newHashes = new Set<string>();
    let retainedChangeCount =
      this._retainedChanges.size -
      (this._retainedCanonicalUsersRootSeed ? 1 : 0);
    let hasCanonicalUsersRootSeed = this._retainedCanonicalUsersRootSeed;
    let retainedBytes = this._retainedChangeBytes;
    let retainedOperations = this._retainedOperations;
    for (const binaryChange of changes) {
      const decoded = decodeChange(binaryChange);
      if (
        this._retainedChanges.has(decoded.hash) ||
        newHashes.has(decoded.hash)
      ) {
        continue;
      }
      const record: AutomergeACLChangeRecord = {
        hash: decoded.hash,
        byteLength: binaryChange.byteLength,
        operationCount: decoded.ops.length,
        isCanonicalUsersRootSeed: isCanonicalAutomergeACLUsersRootSeed(
          binaryChange,
          decoded,
        ),
      };
      const usesCanonicalSeedAllowance =
        record.isCanonicalUsersRootSeed && !hasCanonicalUsersRootSeed;
      if (
        !usesCanonicalSeedAllowance &&
        retainedChangeCount + 1 > MAX_AUTOMERGE_ACL_CHANGES
      ) {
        throw new RangeError(
          `Automerge ACL retained history exceeds the ${MAX_AUTOMERGE_ACL_CHANGES}-change limit (+1 canonical users-root seed allowed)`,
        );
      }
      if (
        record.byteLength >
        MAX_AUTOMERGE_ACL_HISTORY_BYTES - retainedBytes
      ) {
        throw new RangeError(
          `Automerge ACL retained history exceeds the ${MAX_AUTOMERGE_ACL_HISTORY_BYTES}-byte limit`,
        );
      }
      if (
        record.operationCount >
        MAX_AUTOMERGE_ACL_OPERATIONS - retainedOperations
      ) {
        throw new RangeError(
          `Automerge ACL retained history exceeds the ${MAX_AUTOMERGE_ACL_OPERATIONS}-operation limit`,
        );
      }
      if (usesCanonicalSeedAllowance) {
        hasCanonicalUsersRootSeed = true;
      } else {
        retainedChangeCount++;
      }
      newHashes.add(record.hash);
      records.push(record);
      retainedBytes += record.byteLength;
      retainedOperations += record.operationCount;
    }
    return records;
  }

  private _commitChangeAccounting(
    records: readonly AutomergeACLChangeRecord[],
  ): void {
    for (const record of records) {
      this._retainedChanges.set(record.hash, record);
      this._retainedChangeBytes += record.byteLength;
      this._retainedOperations += record.operationCount;
      if (record.isCanonicalUsersRootSeed) {
        this._retainedCanonicalUsersRootSeed = true;
      }
    }
  }

  private _prepareCommittedChangeAccounting(
    records: readonly AutomergeACLChangeRecord[],
  ): {
    readonly retainedChanges: Map<string, AutomergeACLChangeRecord>;
    readonly retainedChangeBytes: number;
    readonly retainedOperations: number;
    readonly retainedCanonicalUsersRootSeed: boolean;
  } {
    const retainedChanges = new Map(this._retainedChanges);
    let retainedChangeBytes = this._retainedChangeBytes;
    let retainedOperations = this._retainedOperations;
    let retainedCanonicalUsersRootSeed =
      this._retainedCanonicalUsersRootSeed;
    for (const record of records) {
      retainedChanges.set(record.hash, record);
      retainedChangeBytes += record.byteLength;
      retainedOperations += record.operationCount;
      if (record.isCanonicalUsersRootSeed) {
        retainedCanonicalUsersRootSeed = true;
      }
    }
    return {
      retainedChanges,
      retainedChangeBytes,
      retainedOperations,
      retainedCanonicalUsersRootSeed,
    };
  }

  async add(publicKey: CryptoKey): Promise<BinaryChange[]> {
    return this._runMutation(async () => {
      const prepared = await this.prepareAdd(publicKey);
      this._commitQueuedAddition(prepared);
      return prepared.changes;
    });
  }
  async prepareAdd(
    publicKey: CryptoKey,
  ): Promise<PreparedACLChange<BinaryChange[]>> {
    this._assertComplete('add an ACL member');
    const hash = await serializeKey(publicKey);
    assertCanonicalP384PublicKeyEncoding(hash);
    this._assertComplete('add an ACL member');
    const baseRevision = this._revision;
    const base = this._acl;
    assertAutomergeACLResourceLimits(base, 'stage an ACL addition');
    const members = this._members;
    const hadMember = members.has(hash);
    const stagingBase = hadMember ? undefined : this._stagedAdditionBase(base);
    let actorReservation: AutomergeACLAdditionActorReservation | undefined;
    try {
      const staged =
        stagingBase === undefined
          ? base
          : change(
              clone(stagingBase, {
                actor: (actorReservation =
                  this._reserveStagedAdditionActor(stagingBase)).actor,
              }),
              { time: undefined },
              (doc) => {
                // Replace a concurrently revoked assignment with a new one.
                if (doc.users![hash] !== undefined) delete doc.users![hash];
                doc.users![hash] = true;
              },
            );
      const stagedMembers = withMembership(members, hash, true);
      const privateChanges = getChanges(base, staged);
      const accounting = this._prepareChangeAccounting(privateChanges);
      assertAutomergeACLResourceLimits(staged, 'stage an ACL addition');
      const changes = privateChanges.map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      );
      let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
      let prepared!: PreparedACLChange<BinaryChange[]>;
      const claimCommit = () => {
        if (state !== 'prepared') {
          throw new Error(
            'Prepared ACL addition was already committed or claimed',
          );
        }
        if (
          this._pendingMutations !== 0 &&
          !this._queuedAdditionCommits.has(prepared)
        ) {
          throw new Error(
            'Prepared ACL addition cannot commit during a local ACL mutation',
          );
        }
        if (this._revision !== baseRevision || this._acl !== base) {
          throw new Error('ACL changed while addition was staged');
        }
        const committedAccounting =
          privateChanges.length === 0 ? undefined :
            this._prepareCommittedChangeAccounting(accounting);
        const claim = {
          finalize: () => {
            if (state === 'committed') return;
            if (committedAccounting !== undefined) {
              this._acl = staged;
              this._members = stagedMembers;
              this._retainedChanges = committedAccounting.retainedChanges;
              this._retainedChangeBytes =
                committedAccounting.retainedChangeBytes;
              this._retainedOperations =
                committedAccounting.retainedOperations;
              this._retainedCanonicalUsersRootSeed =
                committedAccounting.retainedCanonicalUsersRootSeed;
              this._revision = baseRevision + 1;
            }
            if (actorReservation?.actor === this._boundActor) {
              actorReservation?.release();
            }
            state = 'committed';
          },
        };
        state = 'claimed';
        return claim;
      };
      prepared = {
        changes,
        claimCommit,
        commit: () => claimCommit().finalize(),
      };
      return prepared;
    } catch (error) {
      actorReservation?.release();
      throw error;
    }
  }
  async remove(publicKey: CryptoKey): Promise<BinaryChange[]> {
    return this._runMutation(async () => {
      const prepared = await this.prepareRemove(publicKey);
      this._commitQueuedRemoval(prepared);
      return prepared.changes;
    });
  }
  async prepareRemove(
    publicKey: CryptoKey,
  ): Promise<PreparedACLChange<BinaryChange[]>> {
    this._assertComplete('remove an ACL member');
    const hash = await serializeKey(publicKey);
    assertCanonicalP384PublicKeyEncoding(hash);
    this._assertComplete('remove an ACL member');
    const baseRevision = this._revision;
    const base = this._acl;
    assertAutomergeACLResourceLimits(base, 'stage an ACL removal');
    const reservation =
      this._boundActor === undefined
        ? undefined
        : this._reserveStagedAdditionActor(base);
    let staged: AutomergeACLDoc;
    let privateChanges: BinaryChange[];
    let accounting: AutomergeACLChangeRecord[];
    try {
      staged = change(
        reservation === undefined
          ? clone(base)
          : clone(base, { actor: reservation.actor }),
        (doc) => {
          if (doc.users?.[hash] !== undefined) {
            delete doc.users[hash];
          }
        },
      );
      privateChanges = getChanges(base, staged);
      accounting = this._prepareChangeAccounting(privateChanges);
      assertAutomergeACLResourceLimits(staged, 'stage an ACL removal');
    } catch (error) {
      reservation?.release();
      throw error;
    }
    if (privateChanges.length === 0) reservation?.release();
    const stagedMembers = withMembership(this._members, hash, false);
    const changes = privateChanges.map(
      (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
    );
    let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
    let prepared!: PreparedACLChange<BinaryChange[]>;
    const claimCommit = () => {
      if (state !== 'prepared') {
        throw new Error(
          'Prepared ACL removal was already committed or claimed',
        );
      }
      if (
        this._pendingMutations !== 0 &&
        !this._queuedRemovalCommits.has(prepared)
      ) {
        throw new Error(
          'Prepared ACL removal cannot commit during a local ACL mutation',
        );
      }
      if (this._revision !== baseRevision || this._acl !== base) {
        throw new Error('ACL changed while removal was staged');
      }
      const committedAccounting =
        privateChanges.length === 0 ? undefined :
          this._prepareCommittedChangeAccounting(accounting);
      const claim = {
        finalize: () => {
          if (state === 'committed') return;
          if (committedAccounting !== undefined) {
            this._acl = staged;
            this._members = stagedMembers;
            this._retainedChanges = committedAccounting.retainedChanges;
            this._retainedChangeBytes =
              committedAccounting.retainedChangeBytes;
            this._retainedOperations = committedAccounting.retainedOperations;
            this._retainedCanonicalUsersRootSeed =
              committedAccounting.retainedCanonicalUsersRootSeed;
            this._revision = baseRevision + 1;
          }
          reservation?.release();
          state = 'committed';
        },
      };
      state = 'claimed';
      return claim;
    };
    prepared = {
      changes,
      claimCommit,
      commit: () => claimCommit().finalize(),
    };
    return prepared;
  }
  current(): BinaryChange[] {
    this._assertComplete('read the current ACL history');
    return getAllChanges(this._acl);
  }
  merge(change: BinaryChange[]): boolean {
    const base = this._acl;
    try {
      return this._mergeStaged(change);
    } catch (error) {
      if (
        error instanceof ACLOperationInProgressError ||
        error instanceof ACLMergeDependencyError ||
        this._acl !== base
      ) {
        throw error;
      }
      throw new ACLMergeRejectedError(error);
    }
  }
  private _mergeStaged(change: BinaryChange[]): boolean {
    if (this._pendingMutations !== 0) {
      throw new ACLOperationInProgressError('ACL merge', this._mutationTail);
    }
    // Detach caller-owned buffers before capturing the live baseline. Array
    // accessors and Proxy traps can invoke a prepared commit reentrantly; that
    // earlier transition must be included in this merge rather than overwritten
    // by a result derived from a stale document reference.
    const stableChanges = copyAutomergeACLChanges(change);
    if (this._pendingMutations !== 0) {
      throw new ACLOperationInProgressError('ACL merge', this._mutationTail);
    }
    const baseRevision = this._revision;
    const base = this._acl;
    assertAutomergeACLResourceLimits(base, 'merge ACL changes');
    const accounting = this._prepareChangeAccounting(stableChanges);
    const before = automergeACLMergeState(base);
    const cloned = clone(base);
    let doc: AutomergeACLDoc | undefined;
    let adopted = false;
    try {
      [doc] = applyChanges(cloned, stableChanges);
      const members = this._validateUsersHistory(doc, 'merge ACL changes');
      this._assertValidIncomingUsersOperations(
        doc,
        stableChanges,
        'merge ACL changes',
      );
      assertAutomergeACLResourceLimits(doc, 'merge ACL changes');
      this._assertPendingChangesFit(doc, stableChanges, 'merge ACL changes');
      if (this._revision !== baseRevision || this._acl !== base) {
        throw new Error('ACL changed while remote changes were being merged');
      }
      const missing = getMissingDeps(doc, []);
      if (missing.length > 0) {
        throw new ACLMergeDependencyError(() => hasHeads(this._acl, missing));
      }
      if (!hasHeads(doc, stableChanges.map(automergeChangeHash))) {
        throw new Error(
          'Cannot merge ACL changes: Automerge ACL update has an unapplied actor sequence gap',
        );
      }
      if (accounting.length === 0) return false;
      this._acl = doc;
      adopted = true;
      this._members = members;
      this._commitChangeAccounting(accounting);
      this._revision++;
      return automergeACLMergeState(doc) !== before;
    } finally {
      if (!adopted) free(doc ?? cloned);
    }
  }
  // AutomergeACL uses binary access control (user is either in the list or not).
  // The ACL interface passes a capability, but it is ignored here;
  // capability-based filtering is handled at the UCANACL wrapper level.
  async check(publicKey: CryptoKey, capability?: string): Promise<boolean> {
    this._assertComplete('check ACL membership');
    const hash = await serializeKey(publicKey);
    this._assertComplete('check ACL membership');
    return this._members.has(hash);
  }
  // The ACL interface passes a capability, but it is ignored here;
  // capability-based filtering is handled at the UCANACL wrapper level.
  async users(capability?: string): Promise<CryptoKey[]> {
    this._assertComplete('list ACL members');
    const baseRevision = this._revision;
    const base = this._acl;
    const members = this._members;
    // Parallel deserialization for cold cache performance.
    // Create importer once to avoid per-miss closure allocation.
    const importKey = deserializeKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      ['verify'],
    );
    const entries = Object.keys(base.users ?? {}).filter((serializedKey) =>
      members.has(serializedKey),
    );
    const users = await Promise.all(
      entries.map(async (serializedKey) => {
        let key = this._keyCache.get(serializedKey);
        if (!key) {
          key = await importKey(serializedKey);
          this._keyCache.set(serializedKey, key);
        }
        return key;
      }),
    );
    this._assertComplete('list ACL members');
    if (this._revision !== baseRevision || this._acl !== base) {
      throw new ACLOperationInProgressError(
        'ACL membership listing',
        Promise.resolve(),
      );
    }
    return users;
  }
}

export class AutomergeACLProvider
  implements ACLProvider<BinaryChange[], CryptoKey>
{
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;

  initialize(): AutomergeACL {
    return new AutomergeACL();
  }
}

export type AutomergeKeychainDoc = Doc<{
  keys: [string, string][];
}>;

const KEY_ID_LENGTH_BYTES = 32;
const MAX_KEYCHAIN_CHANGE_BYTES = 10 * 1024 * 1024;

/**
 * Deterministic Automerge actor used only for the *seed* change that
 * initializes the empty `keys: []` array in every keychain document.
 *
 * Automerge resolves conflicting writes on a root array by actor ID; if
 * every keychain instance (source and receiver) seeds the empty array
 * with the same actor and timestamp, the seed op is byte-identical and
 * merges cleanly.
 * Subsequent per-instance writes happen under a fresh random actor (via
 * `clone()`) so two keychains can independently append keys without
 * colliding op IDs.
 *
 * The value here is arbitrary but must be a valid Automerge actor (hex
 * string, even length, 1..64 bytes). It is *not* a security boundary —
 * peers do not trust each other's actor IDs.
 */
const KEYCHAIN_SEED_ACTOR = 'ababababababababababababababababababababab';
const KEYCHAIN_PROJECTION_ACTOR_DOMAIN =
  'peerborne:automerge-keychain-projection:v1\0';

/**
 * Build a fresh keychain document. The seed change (creating the empty
 * `keys` array) is written under {@link KEYCHAIN_SEED_ACTOR} so it is
 * identical across all keychain instances; the returned document then
 * uses a random per-instance actor for any subsequent changes. Shared seed
 * operations let actual keychain histories merge without a root-array actor
 * conflict; filtered exports must still preserve their existing operation IDs.
 */
function newKeychainDoc(): AutomergeKeychainDoc {
  const seeded = change(
    init<{ keys: [string, string][] }>(KEYCHAIN_SEED_ACTOR),
    { time: 0 },
    (doc) => {
      doc.keys = [];
    },
  );
  // clone() with no actor argument assigns a random per-instance actor.
  return clone(seeded);
}

// This independently rooted current-key view is reconciled by prepareMerge:
// a matching current tuple preserves the receiver's existing linear history
// without applying the projection's unrelated CRDT root operations.
let projectionTextEncoder: TextEncoder | undefined;

async function currentKeyProjectionActor(
  entry: CanonicalKeychainEntry,
): Promise<string> {
  const identity = (projectionTextEncoder ??= new TextEncoder()).encode(
    `${KEYCHAIN_PROJECTION_ACTOR_DOMAIN}${JSON.stringify(entry)}`,
  );
  return toHex(
    new Uint8Array(await crypto.subtle.digest('SHA-256', identity)),
  );
}

function appendKeychainEntry(
  base: AutomergeKeychainDoc,
  entry: CanonicalKeychainEntry,
  projectionActor?: string,
): AutomergeKeychainDoc {
  const push = (doc: { keys: [string, string][] }) => {
    doc.keys.push([entry[0], entry[1]]);
  };
  // A first key is authored under its projection identity so the live
  // one-key history and every current-only export of it share one lineage.
  return projectionActor === undefined
    ? change(clone(base), push)
    : change(clone(base, projectionActor), { time: 0 }, push);
}

function currentKeyProjection(
  entry: CanonicalKeychainEntry,
  actor: string,
): BinaryChange[] {
  const projection = appendKeychainEntry(newKeychainDoc(), entry, actor);
  validateAutomergeKeychain(projection);
  return getAllChanges(projection).map(
    (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
  );
}

/**
 * Re-encode only the fields Peerborne validates. Author, extra bytes, or any
 * other metadata Automerge preserves changes the encoding and fails the check.
 */
function encodesOnlyDecodedAutomergeFields(
  binaryChange: BinaryChange,
  decoded: DecodedAutomergeChange,
): boolean {
  const { actor, seq, startOp, time, message, deps, ops } = decoded;
  return equalBytes(
    binaryChange,
    encodeChange({ actor, author: null, seq, startOp, time, message, deps, ops }),
  );
}

function compareAutomergeHistories(
  left: AutomergeKeychainDoc,
  right: AutomergeKeychainDoc,
): number {
  const leftHistory = getAllChanges(left);
  const rightHistory = getAllChanges(right);
  const sharedLength = Math.min(leftHistory.length, rightHistory.length);
  for (let index = 0; index < sharedLength; index++) {
    const comparison = compareBytes(leftHistory[index], rightHistory[index]);
    if (comparison !== 0) return comparison;
  }
  return leftHistory.length - rightHistory.length;
}

function sameAutomergeHistory(
  changes: readonly Uint8Array[],
  doc: AutomergeKeychainDoc,
): boolean {
  const history = getAllChanges(doc);
  return (
    changes.length === history.length &&
    changes.every((binaryChange, index) =>
      equalBytes(binaryChange, history[index]),
    )
  );
}

function assertNoAutomergeConflicts(
  doc: AutomergeKeychainDoc,
  entries: readonly CanonicalKeychainEntry[],
): void {
  if (getConflicts(doc, 'keys') !== undefined) {
    throw new Error('Keychain history contains conflicting operations');
  }
  for (let index = 0; index < entries.length; index++) {
    if (
      getConflicts(doc.keys, index) !== undefined ||
      getConflicts(doc.keys[index], 0) !== undefined ||
      getConflicts(doc.keys[index], 1) !== undefined
    ) {
      throw new Error('Keychain history contains conflicting operations');
    }
  }
}

type DecodedAutomergeChange = ReturnType<typeof decodeChange>;
type DecodedAutomergeSequenceOperation =
  DecodedAutomergeChange['ops'][number] & {
    readonly elemId?: unknown;
    readonly insert?: unknown;
  };

function automergeOperationId(
  decoded: DecodedAutomergeChange,
  operationIndex: number,
): string {
  return `${decoded.startOp + operationIndex}@${decoded.actor}`;
}

function decodeCanonicalAutomergeAppend(
  binaryChange: BinaryChange,
  decoded: DecodedAutomergeChange,
  expectedPreviousElementId: string,
): { readonly entry: CanonicalKeychainEntry; readonly elementId: string } {
  const structuralOperationCount = 3;
  const keyIdHexLength = 64;
  const keyBase64Length = 44;
  const expectedOperationCount =
    structuralOperationCount + keyIdHexLength + keyBase64Length;
  if (
    decoded.message !== null ||
    decoded.ops.length !== expectedOperationCount ||
    !encodesOnlyDecodedAutomergeFields(binaryChange, decoded)
  ) {
    throw new Error(
      'Keychain history contains unrelated metadata or operations',
    );
  }
  const tuple = decoded.ops[0] as DecodedAutomergeSequenceOperation;
  const idText = decoded.ops[1] as DecodedAutomergeSequenceOperation;
  const keyText = decoded.ops[2] as DecodedAutomergeSequenceOperation;
  const tupleId = automergeOperationId(decoded, 0);
  const idTextId = automergeOperationId(decoded, 1);
  const keyTextId = automergeOperationId(decoded, 2);
  if (
    tuple.action !== 'makeList' ||
    tuple.obj !== `1@${KEYCHAIN_SEED_ACTOR}` ||
    tuple.elemId !== expectedPreviousElementId ||
    tuple.insert !== true ||
    tuple.pred.length !== 0 ||
    idText.action !== 'makeText' ||
    idText.obj !== tupleId ||
    idText.elemId !== '_head' ||
    idText.insert !== true ||
    idText.pred.length !== 0 ||
    keyText.action !== 'makeText' ||
    keyText.obj !== tupleId ||
    keyText.elemId !== idTextId ||
    keyText.insert !== true ||
    keyText.pred.length !== 0
  ) {
    throw new Error('Keychain history contains a non-append operation');
  }

  const readText = (startIndex: number, length: number, objectId: string) => {
    let result = '';
    let previousElementId = '_head';
    for (let offset = 0; offset < length; offset++) {
      const operationIndex = startIndex + offset;
      const operation = decoded.ops[
        operationIndex
      ] as DecodedAutomergeSequenceOperation;
      if (
        operation.action !== 'set' ||
        operation.obj !== objectId ||
        operation.elemId !== previousElementId ||
        operation.insert !== true ||
        operation.pred.length !== 0 ||
        typeof operation.value !== 'string' ||
        operation.value.length !== 1
      ) {
        throw new Error('Keychain history contains a non-append operation');
      }
      result += operation.value;
      previousElementId = automergeOperationId(decoded, operationIndex);
    }
    return result;
  };

  const entry: CanonicalKeychainEntry = [
    readText(structuralOperationCount, keyIdHexLength, idTextId),
    readText(
      structuralOperationCount + keyIdHexLength,
      keyBase64Length,
      keyTextId,
    ),
  ];
  assertCanonicalKeychainEntry(entry);
  return { entry, elementId: tupleId };
}

/**
 * Replay and validate the complete operation history. Visible-state checks
 * alone would permit tombstoned key material, concurrent/non-append branches,
 * or unrelated edits to escape in a later full-history projection.
 */
const validatedAutomergeKeychains = new WeakMap<
  AutomergeKeychainDoc,
  readonly CanonicalKeychainEntry[]
>();

function validateAutomergeKeychain(
  doc: AutomergeKeychainDoc,
): CanonicalKeychainEntry[] {
  const cached = validatedAutomergeKeychains.get(doc);
  if (cached !== undefined) return cached.map(([id, key]) => [id, key]);
  if (
    getMissingDeps(doc, []).length !== 0 ||
    Object.keys(doc).length !== 1 ||
    Object.keys(doc)[0] !== 'keys' ||
    !Array.isArray(doc.keys)
  ) {
    throw new Error('Invalid Automerge keychain document');
  }

  const visibleEntries = validateCanonicalKeychainEntries(doc.keys);
  assertNoAutomergeConflicts(doc, visibleEntries);
  const history = getAllChanges(doc);
  const expectedSeed = getAllChanges(newKeychainDoc())[0];
  if (history.length === 0 || !equalBytes(history[0], expectedSeed)) {
    throw new Error('Invalid Automerge keychain seed');
  }

  const retainedEntries: CanonicalKeychainEntry[] = [];
  let previousElementId = '_head';
  let previousChangeHash: string | undefined;
  for (let index = 0; index < history.length; index++) {
    const binaryChange = history[index];
    const decoded = decodeChange(binaryChange);
    if (index === 0) {
      if (decoded.ops.length !== 1 || decoded.ops[0].action !== 'makeList') {
        throw new Error('Invalid Automerge keychain seed');
      }
    } else {
      if (
        previousChangeHash === undefined ||
        decoded.deps.length !== 1 ||
        decoded.deps[0] !== previousChangeHash
      ) {
        throw new Error('Keychain history is not a linear append sequence');
      }
      const append = decodeCanonicalAutomergeAppend(
        binaryChange,
        decoded,
        previousElementId,
      );
      retainedEntries.push(append.entry);
      previousElementId = append.elementId;
    }
    previousChangeHash = decoded.hash;
  }

  validateCanonicalKeychainEntries(retainedEntries);
  if (
    visibleEntries.length !== retainedEntries.length ||
    visibleEntries.some(
      (entry, index) => !sameKeychainEntry(entry, retainedEntries[index]),
    )
  ) {
    throw new Error('Automerge keychain history does not match visible state');
  }
  validatedAutomergeKeychains.set(
    doc,
    Object.freeze(visibleEntries.map(([id, key]) => Object.freeze([id, key] as const))),
  );
  return visibleEntries;
}

/** Append-only keychain with canonical 32-byte identifiers. */
export class AutomergeKeychain implements Keychain<BinaryChange[], CryptoKey> {
  private readonly _keyCache = new LRUCache<string, CryptoKey>(
    MAX_KEYCHAIN_EPOCHS,
  );
  private _keychain: AutomergeKeychainDoc = newKeychainDoc();
  private _revision = 0;

  async add(): Promise<[Uint8Array, CryptoKey, BinaryChange[]]> {
    const prepared = await this.prepareKey();
    prepared.commit();
    return [new Uint8Array(prepared.keyId), prepared.key, prepared.changes];
  }

  async prepareKey(): Promise<
    PreparedKeychainAddition<BinaryChange[], CryptoKey>
  > {
    if (
      validateAutomergeKeychain(this._keychain).length ===
      MAX_KEYCHAIN_EPOCHS
    ) {
      throw new Error('Keychain exceeds the supported epoch limit');
    }
    // 32 random bytes match the width used by BeeKEM-derived epoch IDs
    // (`deriveEpochIdFromRootSecret`), so the wire-format key-ID prefix
    // is a single fixed width regardless of how the key was provisioned,
    // and BeeKEM epoch IDs are installed without truncation.
    const keyIDBytes = crypto.getRandomValues(
      new Uint8Array(KEY_ID_LENGTH_BYTES),
    );
    const key = await crypto.subtle.generateKey(
      {
        name: 'AES-GCM',
        length: 256,
      },
      true,
      ['encrypt', 'decrypt'],
    );

    const prepared = await this.prepareEpochKey(keyIDBytes, key);
    return {
      ...prepared,
      keyId: new Uint8Array(keyIDBytes),
      key,
    };
  }

  /**
   * Add an epoch-based encryption key to the keychain.
   *
   * Epoch keys are used for key rotation: each epoch has a unique 32-byte ID
   * and an associated AES-GCM symmetric key. The key is cached locally and
   * appended to the Automerge keychain document for synchronization with peers.
   *
   * @param epochId - The 32-byte epoch identifier.
   * @param key - The AES-GCM CryptoKey for this epoch.
   * @returns The Automerge changes representing the keychain update for broadcasting.
   */
  async addEpochKey(
    epochId: Uint8Array,
    key: CryptoKey,
  ): Promise<BinaryChange[]> {
    const prepared = await this.prepareEpochKey(epochId, key);
    prepared.commit();
    return prepared.changes;
  }

  async prepareEpochKey(
    epochId: Uint8Array,
    key: CryptoKey,
  ): Promise<PreparedKeychainEpoch<BinaryChange[]>> {
    const stableEpochId = copyUnsharedUint8Array(
      epochId,
      KEY_ID_LENGTH_BYTES,
      KEY_ID_LENGTH_BYTES,
      'Epoch ID',
    );
    const epochIdHex = toHex(stableEpochId);
    assertAesGcmDocumentKey(key);
    const serialized = await serializeKey(key);
    assertSerializedDocumentKey(serialized);
    const entry: CanonicalKeychainEntry = [epochIdHex, serialized];
    const projectionActor = await currentKeyProjectionActor(entry);
    const base = this._keychain;
    const baseRevision = this._revision;
    const baseEntries = validateAutomergeKeychain(base);
    if (baseEntries.length === MAX_KEYCHAIN_EPOCHS) {
      throw new Error('Keychain exceeds the supported epoch limit');
    }
    if (baseEntries.some(([keyID]) => keyID === epochIdHex)) {
      throw new Error('Duplicate keychain key ID');
    }
    const finalizeCache = this._keyCache.prepareSet(epochIdHex, key);
    const keychainNew = appendKeychainEntry(
      base,
      entry,
      baseEntries.length === 0 ? projectionActor : undefined,
    );
    const stagedEntries = validateAutomergeKeychain(keychainNew);
    assertAppendOnlyTransition(baseEntries, stagedEntries);
    const changes = getChanges(base, keychainNew);
    const history = getAllChanges(keychainNew).map(
      (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
    );
    const currentKeyChange =
      stagedEntries.length === 1
        ? history.map(
            (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
          )
        : currentKeyProjection(entry, projectionActor);
    let state: 'prepared' | 'claimed' | 'committed' = 'prepared';
    const claimCommit = () => {
      if (state !== 'prepared') {
        throw new Error(
          'Prepared epoch key was already committed or claimed',
        );
      }
      if (this._keychain !== base || this._revision !== baseRevision) {
        throw new Error('Keychain changed while epoch key was staged');
      }
      const claim = {
        finalize: () => {
          if (state === 'committed') return;
          finalizeCache();
          this._keychain = keychainNew;
          this._revision = baseRevision + 1;
          state = 'committed';
        },
      };
      state = 'claimed';
      return claim;
    };
    return {
      changes: changes.map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      ),
      history,
      currentKeyChange,
      claimCommit,
      commit: () => claimCommit().finalize(),
    };
  }

  history(): BinaryChange[] {
    validateAutomergeKeychain(this._keychain);
    return getAllChanges(this._keychain);
  }
  async stateCommitment(): Promise<Uint8Array> {
    return await automergeKeychainStateCommitment(
      validateAutomergeKeychain(this._keychain),
    );
  }
  merge(change: BinaryChange[]): void {
    this.prepareMerge(change).commit();
  }

  prepareMerge(
    changes: BinaryChange[],
  ): PreparedKeychainMerge<BinaryChange[], CryptoKey> {
    return this._prepareMerge(changes);
  }

  prepareAppend(
    changes: BinaryChange[],
    intent: KeychainAppendIntent,
  ): PreparedKeychainMerge<BinaryChange[], CryptoKey> {
    return this._prepareMerge(changes, snapshotAppendIntent(intent));
  }

  private _prepareMerge(
    changes: BinaryChange[],
    stableAppendIntent?: CanonicalAppendIntent,
  ): PreparedKeychainMerge<BinaryChange[], CryptoKey> {
    if (!Array.isArray(changes)) {
      throw new TypeError('Automerge keychain changes must be an array');
    }
    const changeCount = changes.length;
    if (!Number.isSafeInteger(changeCount) || changeCount < 0) {
      throw new TypeError('Invalid Automerge keychain change count');
    }
    if (changeCount > MAX_KEYCHAIN_EPOCHS + 1) {
      throw new Error('Too many Automerge keychain changes');
    }
    const base = this._keychain;
    const baseRevision = this._revision;
    const baseEntries = validateAutomergeKeychain(base);
    const stableChanges: BinaryChange[] = [];
    let totalChangeBytes = 0;
    for (let index = 0; index < changeCount; index++) {
      const binaryChange = changes[index];
      const stableChange = copyUnsharedUint8Array(
        binaryChange,
        1,
        MAX_KEYCHAIN_CHANGE_BYTES,
        'Automerge keychain change',
      );
      totalChangeBytes += stableChange.byteLength;
      if (totalChangeBytes > MAX_KEYCHAIN_CHANGE_BYTES) {
        throw new Error('Automerge keychain changes exceed the size limit');
      }
      stableChanges.push(stableChange as BinaryChange);
    }
    let merged: AutomergeKeychainDoc | undefined;
    let stagedEntries: CanonicalKeychainEntry[] | undefined;

    // Independently authored, byte-identical epoch tuples may have different
    // Automerge actor operations. Select one complete canonical lineage when
    // its logical history is an exact prefix/superset instead of retaining two
    // copies of the same key material.
    let incoming: AutomergeKeychainDoc | undefined;
    let incomingEntries: CanonicalKeychainEntry[] | undefined;
    try {
      [incoming] = applyChanges(newKeychainDoc(), stableChanges);
      incomingEntries = validateAutomergeKeychain(incoming);
    } catch {
      incoming = undefined;
      incomingEntries = undefined;
    }
    if (stableAppendIntent !== undefined) {
      if (
        !incoming ||
        !incomingEntries ||
        incomingEntries.length !== 1 ||
        !sameAutomergeHistory(stableChanges, incoming)
      ) {
        throw new Error(
          'Keychain append intent requires a canonical standalone single-key projection',
        );
      }
      const projected = incomingEntries[0];
      if (projected[0] !== stableAppendIntent.newKeyId) {
        throw new Error('Keychain projection does not match expected new key');
      }
      const current = baseEntries[baseEntries.length - 1];
      if (current?.[0] === stableAppendIntent.newKeyId) {
        const previous = baseEntries[baseEntries.length - 2];
        if (
          !sameKeychainEntry(current, projected) ||
          previous?.[0] !== stableAppendIntent.previousKeyId
        ) {
          throw new Error('Keychain append replay does not match live history');
        }
        merged = base;
        stagedEntries = baseEntries;
      } else {
        if (current?.[0] !== stableAppendIntent.previousKeyId) {
          throw new Error(
            'Keychain append predecessor does not match current key',
          );
        }
        if (baseEntries.some(([keyID]) => keyID === projected[0])) {
          throw new Error('Keychain append would replay an older key');
        }
        merged = change(clone(base), (doc) => {
          doc.keys.push([projected[0], projected[1]]);
        });
        stagedEntries = validateAutomergeKeychain(merged);
      }
    } else if (incoming && incomingEntries) {
      const current = baseEntries[baseEntries.length - 1];
      if (
        baseEntries.length > 1 &&
        incomingEntries.length === 1 &&
        current !== undefined &&
        sameKeychainEntry(current, incomingEntries[0])
      ) {
        merged = base;
        stagedEntries = baseEntries;
      } else if (
        baseEntries.length === incomingEntries.length &&
        isKeychainPrefix(baseEntries, incomingEntries)
      ) {
        if (compareAutomergeHistories(base, incoming) <= 0) {
          merged = base;
          stagedEntries = baseEntries;
        } else {
          merged = incoming;
          stagedEntries = incomingEntries;
        }
      } else if (isKeychainPrefix(baseEntries, incomingEntries)) {
        merged = incoming;
        stagedEntries = incomingEntries;
      } else if (isKeychainPrefix(incomingEntries, baseEntries)) {
        merged = base;
        stagedEntries = baseEntries;
      } else {
        throw new Error(
          'Standalone keychain history is not an append-only view',
        );
      }
    }

    if (!merged || !stagedEntries) {
      [merged] = applyChanges(clone(base), stableChanges);
      stagedEntries = validateAutomergeKeychain(merged);
    }
    assertAppendOnlyTransition(baseEntries, stagedEntries);
    const committedKeyIds = stagedEntries.map(([keyID]) =>
      cacheKeyToKeyId(keyID),
    );
    const returnedKeyIds = committedKeyIds.map((keyID) =>
      new Uint8Array(keyID),
    );
    const currentKeyId =
      committedKeyIds.length === 0
        ? undefined
        : new Uint8Array(committedKeyIds[committedKeyIds.length - 1]);
    const claim = createMergeClaim({
      stagedEntries,
      deserializeKey: deserializeKey({ name: 'AES-GCM', length: 256 }, [
        'encrypt',
        'decrypt',
      ]),
      isBaseCurrent: () =>
        this._keychain === base && this._revision === baseRevision,
      prepareCacheSet: (entries) => this._keyCache.prepareSetMany(entries),
      publish: () => {
        this._keychain = merged;
        this._revision = baseRevision + 1;
      },
    });
    return {
      changes: stableChanges.map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      ),
      keyIds: returnedKeyIds,
      currentKeyId,
      hydrateKeys: claim.hydrateKeys,
      getKey: claim.getKey,
      stateCommitment: async () =>
        await automergeKeychainStateCommitment(stagedEntries),
      claimCommit: claim.claimCommit,
      commit: claim.commit,
    };
  }
  async keys(): Promise<[Uint8Array, CryptoKey][]> {
    validateAutomergeKeychain(this._keychain);
    return await Promise.all(
      this._keychain.keys.map(async ([keyID, serialized]) => {
        const keyIDBytes = cacheKeyToKeyId(keyID);
        let key = this._keyCache.get(keyID);
        if (!key) {
          key = await deserializeKey({ name: 'AES-GCM', length: 256 }, [
            'encrypt',
            'decrypt',
          ])(serialized);
          this._keyCache.set(keyID, key);
        }
        return [keyIDBytes, key] as [Uint8Array, CryptoKey];
      }),
    );
  }
  async current(): Promise<[Uint8Array, CryptoKey]> {
    validateAutomergeKeychain(this._keychain);
    if (this._keychain.keys.length === 0) {
      throw new Error("Can't get an empty keychain's current value");
    }

    const [keyID, serialized] =
      this._keychain.keys[this._keychain.keys.length - 1];
    const keyIDBytes = cacheKeyToKeyId(keyID);

    let key = this._keyCache.get(keyID);
    if (!key) {
      key = await deserializeKey({ name: 'AES-GCM', length: 256 }, [
        'encrypt',
        'decrypt',
      ])(serialized);
      this._keyCache.set(keyID, key);
    }
    return [keyIDBytes, key];
  }
  async currentKeyChange(): Promise<BinaryChange[]> {
    const entries = validateAutomergeKeychain(this._keychain);
    if (entries.length === 0) {
      throw new Error("Can't get current key change from an empty keychain");
    }

    if (entries.length === 1) {
      return getAllChanges(this._keychain).map(
        (binaryChange) => new Uint8Array(binaryChange) as BinaryChange,
      );
    }
    const current = entries[entries.length - 1];
    return currentKeyProjection(
      current,
      await currentKeyProjectionActor(current),
    );
  }

  /**
   * Return stable existing keychain operations when the requested boundary is
   * the first retained key.
   *
   * Automerge append operations after a later boundary depend on operations
   * that contain the preceding keys. Reconstructing a minimal suffix under a
   * fresh actor would merge once, but independently regenerated responses would
   * have distinct operation IDs and duplicate entries. Reject boundaries that
   * cannot be served from existing operation history without either that replay
   * ambiguity or disclosure of pre-boundary keys.
   */
  async historySince(keyID: Uint8Array): Promise<BinaryChange[]> {
    validateAutomergeKeychain(this._keychain);
    if (this._keychain.keys.length === 0) {
      throw new Error("Can't get history-since from an empty keychain");
    }
    const cacheKey = keyIdToCacheKey(keyID);
    let startIdx = -1;
    for (let i = 0; i < this._keychain.keys.length; i++) {
      if (this._keychain.keys[i][0] !== cacheKey) continue;
      if (startIdx !== -1) {
        throw new Error('Ambiguous keychain history boundary');
      }
      startIdx = i;
    }
    if (startIdx === -1) {
      throw new Error('Unknown keychain history boundary');
    }
    if (startIdx !== 0) {
      throw new Error(
        'Automerge cannot export this keychain suffix replay-safely',
      );
    }
    return getAllChanges(this._keychain);
  }
  getKey(keyIDBytes: Uint8Array): CryptoKey | undefined {
    const cacheKey = keyIdToCacheKey(keyIDBytes);
    return this._keyCache.get(cacheKey);
  }
}

export class AutomergeKeychainProvider
  implements KeychainProvider<BinaryChange[], CryptoKey>
{
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;

  initialize(): AutomergeKeychain {
    return new AutomergeKeychain();
  }

  // 32 bytes: matches both `add()`'s random key-ID output and the
  // BeeKEM-derived epoch ID width from `deriveEpochIdFromRootSecret`.
  // Using one fixed width across the keychain's two key-provisioning
  // paths means the on-wire key-ID prefix never needs to be truncated;
  // truncation would break post-rotation decryption.
  readonly keyIDLength = KEY_ID_LENGTH_BYTES;
}

/**
 * Intermediate wire type for Automerge Merkle-DAG nodes where each
 * BinaryChange[] is represented as base64-encoded strings.
 */
type iCRDTChangeNode = CRDTChangeNodeWire<string[]>;

function serializeBinaryChanges(changes: BinaryChange[]): string[] {
  return changes.map((c: Uint8Array) => Base64.fromUint8Array(c));
}

function deserializeBinaryChanges(changes: unknown[]): BinaryChange[] {
  return changes.map((c) => {
    if (typeof c !== 'string') {
      throw new Error('Invalid serialized changes: expected string[]');
    }
    return Base64.toUint8Array(c);
  }) as BinaryChange[];
}

export class AutomergeJSONSerializer extends JSONSerializer<BinaryChange[]> {
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;
  serializeChanges(changes: BinaryChange[]): Uint8Array {
    return this.encode(this.serialize(serializeBinaryChanges(changes)));
  }

  deserializeChanges(changes: Uint8Array): BinaryChange[] {
    const raw = this.deserialize(this.decode(changes));
    if (!Array.isArray(raw)) {
      throw new Error('Invalid serialized changes: expected string[]');
    }
    return deserializeBinaryChanges(raw as string[]);
  }

  serializeSyncMessage(
    message: CRDTSyncMessage<BinaryChange[]>,
  ): Uint8Array {
    if (message.signerAuthority !== undefined) {
      validateInitialLoadSignerAuthority(message.signerAuthority);
    }
    let snapshotForWire: any;
    if (message.snapshot) {
      snapshotForWire = { ...message.snapshot };
      // Base64-encode each BinaryChange (Uint8Array) in state for JSON safety.
      if (Array.isArray(snapshotForWire.state)) {
        snapshotForWire.state = snapshotForWire.state.map((c: Uint8Array) =>
          Base64.fromUint8Array(c),
        );
      }
      if (snapshotForWire.signature instanceof Uint8Array) {
        snapshotForWire.signature = Base64.fromUint8Array(
          snapshotForWire.signature,
        );
      }
    }
    return this.encode(
      this.serializeNormalizedSyncWireValue({
        ...message,
        // Mirror the deserializer: only `undefined` skips the
        // serialization path. Any defined value flows through
        // `serializeChangeNodeForJSON` so the wire shape matches what
        // the deserializer will validate on the receiving end.
        changes:
          message.changes === undefined
            ? undefined
            : serializeChangeNodeForJSON(
                message.changes,
                serializeBinaryChanges,
              ),
        keychainChanges:
          message.keychainChanges &&
          serializeBinaryChanges(message.keychainChanges),
        welcomeEpochId:
          message.welcomeEpochId &&
          Base64.fromUint8Array(message.welcomeEpochId),
        // `welcomeRecipient` is already a string (the serialized recipient
        // public key); pass through verbatim.
        welcomeRecipient: message.welcomeRecipient,
        welcomeRecipientKemPublicKey:
          message.welcomeRecipientKemPublicKey &&
          Base64.fromUint8Array(message.welcomeRecipientKemPublicKey),
        eciesSealed:
          message.eciesSealed && Base64.fromUint8Array(message.eciesSealed),
        // BeeKEM PathUpdate V2 fields. `pathUpdate` is already the
        // JSON-safe `SerializedPathUpdateV2` shape; pass it through
        // verbatim.
        // `pathUpdateEpochId` is a `Uint8Array`; base64-encode it.
        pathUpdate: message.pathUpdate,
        pathUpdateEpochId:
          message.pathUpdateEpochId &&
          Base64.fromUint8Array(message.pathUpdateEpochId),
        // Initial-load quorum state digest (#189 §5.4.2). Base64-encoded
        // for JSON-safe transport, mirrored on the deserialize path below.
        // Only populated on security advertisements.
        tipsHash: message.tipsHash && Base64.fromUint8Array(message.tipsHash),
        // Explicit tip-set advertisement populated on load responses to
        // bind the served state to the responder's frontier (see
        // `CRDTSyncMessage.tips`). Plain string[] of CIDs; passes through
        // JSON verbatim.
        tips: message.tips,
        signerAuthority: message.signerAuthority,
        loadSecurityState:
          message.loadSecurityState === undefined
            ? undefined
            : serializeLoadSecurityCommitmentsForWire(
                message.loadSecurityState,
              ),
        loadChallenge:
          message.loadChallenge === undefined
            ? undefined
            : serializeInitialLoadChallengeForWire(message.loadChallenge),
        snapshot: snapshotForWire,
      }),
    );
  }

  deserializeSyncMessage(
    message: Uint8Array,
  ): CRDTSyncMessage<BinaryChange[]> {
    const decoded = this.deserialize(this.decode(message));
    // Wire input is untrusted: a malformed peer can send `null`, an array, or
    // a primitive in place of a sync-message object. Reading properties on
    // those values would throw a bare `TypeError` (`Cannot read properties of
    // null`) that is hard to attribute back to the peer; reject up front with
    // a descriptive error instead. This also denies a trivial DoS path where
    // a peer crashes the deserializer by sending e.g. JSON `null`. Mirrors
    // the equivalent guard in `YjsJSONSerializer.deserializeSyncMessage`.
    if (
      typeof decoded !== 'object' ||
      decoded === null ||
      Array.isArray(decoded)
    ) {
      throw new Error(
        `Invalid sync message: expected a plain object (got ${describeValue(
          decoded,
        )})`,
      );
    }
    const raw = decoded as {
      documentId?: unknown;
      signatureContext?: unknown;
      changeId?: unknown;
      changes?: unknown;
      keychainChanges?: unknown;
      welcomeEpochId?: unknown;
      welcomeRecipient?: unknown;
      welcomeRecipientKemPublicKey?: unknown;
      eciesSealed?: unknown;
      pathUpdate?: unknown;
      pathUpdateEpochId?: unknown;
      tipsHash?: unknown;
      tips?: unknown;
      loadSecurityState?: unknown;
      loadChallenge?: unknown;
      signerAuthority?: unknown;
      snapshot?: unknown;
      signature?: unknown;
    };
    // `documentId` is a required field on the wire contract. A malformed peer
    // could omit it or send a non-string value (number, object, null), which
    // would otherwise propagate as `documentId: undefined`/non-string into
    // downstream consumers that key documents by string ID. Validate up front
    // and attribute the failure back to the peer with a descriptive error.
    if (typeof raw.documentId !== 'string') {
      throw new Error(
        `Invalid sync message: 'documentId' must be a string (got ${describeValue(
          raw.documentId,
        )})`,
      );
    }
    if (
      !isSyncMessageSignatureContext(raw.signatureContext)
    ) {
      throw new Error(
        `Invalid sync message: 'signatureContext' is not a supported exact tag (got ${describeValue(
          raw.signatureContext,
        )})`,
      );
    }
    // Validate optional scalar fields that have a fixed expected type. Skipped
    // when omitted (`undefined`) so callers can send partial sync messages.
    if (raw.changeId !== undefined && typeof raw.changeId !== 'string') {
      throw new Error(
        `Invalid sync message: 'changeId' must be a string when present (got ${describeValue(
          raw.changeId,
        )})`,
      );
    }
    if (raw.signature !== undefined && typeof raw.signature !== 'string') {
      throw new Error(
        `Invalid sync message: 'signature' must be a string when present (got ${describeValue(
          raw.signature,
        )})`,
      );
    }
    let snapshot: any;
    // Any value other than `undefined` (including `null`, `0`, `""`, etc.)
    // must be routed through the validator -- using a truthy guard like
    // `raw.snapshot && ...` would let a malformed peer message bypass the
    // object/array shape check by sending e.g. `snapshot: null`, with the
    // falsy value flowing through and silently being dropped.
    if (raw.snapshot !== undefined) {
      // `raw.snapshot` is untrusted; reject anything that isn't a plain object
      // before spreading it (a peer-supplied array, null, or primitive would
      // otherwise be silently coerced via spread or dropped on the floor).
      if (
        raw.snapshot === null ||
        typeof raw.snapshot !== 'object' ||
        Array.isArray(raw.snapshot)
      ) {
        throw new Error(
          `Invalid sync message: 'snapshot' must be an object when present (got ${describeValue(
            raw.snapshot,
          )})`,
        );
      }
      snapshot = { ...(raw.snapshot as Record<string, unknown>) };
      if (snapshot.state !== undefined) {
        if (!Array.isArray(snapshot.state)) {
          throw new Error(
            `Invalid sync message: 'snapshot.state' must be an array when present (got ${describeValue(
              snapshot.state,
            )})`,
          );
        }
        snapshot.state = deserializeBinaryChanges(snapshot.state);
      }
      if (snapshot.signature !== undefined) {
        if (typeof snapshot.signature !== 'string') {
          throw new Error(
            `Invalid sync message: 'snapshot.signature' must be a string when present (got ${describeValue(
              snapshot.signature,
            )})`,
          );
        }
        snapshot.signature = Base64.toUint8Array(snapshot.signature);
      }
    }
    let keychainChanges: BinaryChange[] | undefined;
    if (raw.keychainChanges !== undefined) {
      if (!Array.isArray(raw.keychainChanges)) {
        throw new Error(
          `Invalid sync message: 'keychainChanges' must be an array when present (got ${describeValue(
            raw.keychainChanges,
          )})`,
        );
      }
      keychainChanges = deserializeBinaryChanges(
        raw.keychainChanges as string[],
      );
    }
    let welcomeEpochId: Uint8Array | undefined;
    if (raw.welcomeEpochId !== undefined) {
      if (typeof raw.welcomeEpochId !== 'string') {
        throw new Error(
          `Invalid sync message: 'welcomeEpochId' must be a string when present (got ${describeValue(
            raw.welcomeEpochId,
          )})`,
        );
      }
      welcomeEpochId = Base64.toUint8Array(raw.welcomeEpochId);
    }
    let welcomeRecipient: string | undefined;
    if (raw.welcomeRecipient !== undefined) {
      if (typeof raw.welcomeRecipient !== 'string') {
        throw new Error(
          `Invalid sync message: 'welcomeRecipient' must be a string when present (got ${describeValue(
            raw.welcomeRecipient,
          )})`,
        );
      }
      welcomeRecipient = raw.welcomeRecipient;
    }
    let welcomeRecipientKemPublicKey: Uint8Array | undefined;
    if (raw.welcomeRecipientKemPublicKey !== undefined) {
      if (typeof raw.welcomeRecipientKemPublicKey !== 'string') {
        throw new Error(
          `Invalid sync message: 'welcomeRecipientKemPublicKey' must be a string when present (got ${describeValue(
            raw.welcomeRecipientKemPublicKey,
          )})`,
        );
      }
      welcomeRecipientKemPublicKey = Base64.toUint8Array(
        raw.welcomeRecipientKemPublicKey,
      );
    }
    let eciesSealed: Uint8Array | undefined;
    if (raw.eciesSealed !== undefined) {
      if (typeof raw.eciesSealed !== 'string') {
        throw new Error(
          `Invalid sync message: 'eciesSealed' must be a string when present (got ${describeValue(
            raw.eciesSealed,
          )})`,
        );
      }
      eciesSealed = Base64.toUint8Array(raw.eciesSealed);
    }
    // Loose top-level shape check for `pathUpdate`; the
    // per-field decode happens later in
    // `deserializePathUpdateV2FromWire`. Rejecting `null`/array/primitive
    // here keeps malformed peer payloads from propagating downstream.
    let pathUpdate: unknown;
    if (raw.pathUpdate !== undefined) {
      if (
        raw.pathUpdate === null ||
        typeof raw.pathUpdate !== 'object' ||
        Array.isArray(raw.pathUpdate)
      ) {
        throw new Error(
          `Invalid sync message: 'pathUpdate' must be an object when present (got ${describeValue(
            raw.pathUpdate,
          )})`,
        );
      }
      pathUpdate = raw.pathUpdate;
    }
    let pathUpdateEpochId: Uint8Array | undefined;
    if (raw.pathUpdateEpochId !== undefined) {
      if (typeof raw.pathUpdateEpochId !== 'string') {
        throw new Error(
          `Invalid sync message: 'pathUpdateEpochId' must be a string when present (got ${describeValue(
            raw.pathUpdateEpochId,
          )})`,
        );
      }
      pathUpdateEpochId = Base64.toUint8Array(raw.pathUpdateEpochId);
    }
    // Initial-load quorum state digest (#189 §5.4.2). Decoded from base64
    // on the way back to Uint8Array; mirrors the serializer above.
    // Untrusted input -- reject anything that isn't a string AND enforce
    // the fixed-width SHA-256 digest length (32 bytes) at the wire
    // boundary so malformed values never reach the quorum decision
    // logic. `tipsHash` is used as a Map key in `decideLoadQuorum`; a
    // wrong-length value could either silently mis-bucket against
    // legitimate votes or produce a partial-hash collision under a
    // hostile peer. Reject on the way in.
    let tipsHash: Uint8Array | undefined;
    if (raw.tipsHash !== undefined) {
      if (typeof raw.tipsHash !== 'string') {
        throw new Error(
          `Invalid sync message: 'tipsHash' must be a string when present (got ${describeValue(
            raw.tipsHash,
          )})`,
        );
      }
      tipsHash = Base64.toUint8Array(raw.tipsHash);
      if (tipsHash.length !== TIPS_HASH_LENGTH) {
        throw new Error(
          `Invalid sync message: 'tipsHash' must decode to exactly ` +
            `${TIPS_HASH_LENGTH} bytes (SHA-256 digest); got ${tipsHash.length} bytes`,
        );
      }
    }
    // Initial-load quorum frontier binding (#186 / #189 §5.4.2). Untrusted
    // input -- reject non-arrays or arrays containing non-strings up front
    // so the loader's binding check never has to defensively coerce.
    let tips: string[] | undefined;
    if (raw.tips !== undefined) {
      if (!Array.isArray(raw.tips)) {
        throw new Error(
          `Invalid sync message: 'tips' must be an array when present (got ${describeValue(
            raw.tips,
          )})`,
        );
      }
      for (const entry of raw.tips) {
        if (typeof entry !== 'string') {
          throw new Error(
            `Invalid sync message: 'tips' entries must be strings (got ${describeValue(
              entry,
            )})`,
          );
        }
      }
      tips = raw.tips as string[];
    }
    const loadSecurityState =
      raw.loadSecurityState === undefined
        ? undefined
        : deserializeLoadSecurityCommitmentsFromWire(raw.loadSecurityState);
    if (raw.signerAuthority !== undefined) {
      validateInitialLoadSignerAuthority(raw.signerAuthority);
    }
    const loadChallenge =
      raw.loadChallenge === undefined
        ? undefined
        : deserializeInitialLoadChallengeFromWire(raw.loadChallenge);
    return this.orderDecodedSyncFields(raw, {
      documentId: raw.documentId,
      signatureContext: raw.signatureContext,
      changeId: raw.changeId as string | undefined,
      signature: raw.signature as string | undefined,
      changes: raw.changes === undefined ? undefined : deserializeChangeNodeFromJSON(
        raw.changes as iCRDTChangeNode,
        deserializeBinaryChanges,
      ),
      keychainChanges,
      welcomeEpochId,
      welcomeRecipient,
      welcomeRecipientKemPublicKey,
      eciesSealed,
      pathUpdate: pathUpdate as CRDTSyncMessage<BinaryChange[]>['pathUpdate'],
      pathUpdateEpochId,
      tipsHash,
      tips,
      loadSecurityState,
      loadChallenge,
      signerAuthority: raw.signerAuthority as string | undefined,
      snapshot,
    });
  }
}
