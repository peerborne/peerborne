import {
  applyChanges,
  change,
  clone,
  decodeChange,
  free,
  getActorId,
  getAllChanges,
  getBackend,
  getChanges,
  getChangesMetaSince,
  getHeads,
  getMissingDeps,
  init,
  load,
  merge,
  save,
  stats,
  type Change as BinaryChange,
  type Doc,
} from '@automerge/automerge';
import {
  CRDTActorBinding,
  CRDTActorBindingError,
  CRDTDocumentSession,
  CRDTProvider,
  DocumentCausalDependencyError,
  DocumentPreparationOptions,
  DocumentWritePaths,
  INITIAL_INVITATION_CAPACITY_PROFILE,
  PeerborneDocumentChangeHandler,
  PreparedDocumentChange,
  preparedDocumentChange,
} from '@peerborne/core';
import {
  automergeActorBinding,
  automergeStateActors,
  loadedDocumentActors,
} from './actor-binding.js';
import {
  type AutomergeChangeHeader,
  automergeChangeHash,
  automergeChangeHeader,
  automergeChunkLength,
  documentChunkHeads,
  holdsChanges,
  isDecodableChange,
  isWritable,
} from './chunk-header.js';
import { AutomergeOperationIndex } from './operation-targets.js';

export type AutomergeDocumentChangeHandler<T = any> =
  PeerborneDocumentChangeHandler<Doc<T>, CryptoKey>;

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
    return holdsChanges(document, changes.map(automergeChangeHash));
  }

  getHistory(document: Doc<T>): BinaryChange[] {
    return getAllChanges(document);
  }

  getSnapshot(document: Doc<T>): BinaryChange[] {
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
    const limit = snapshot[0]!.length / 8;
    const backend = getBackend(document);
    const changes: BinaryChange[] = [];
    let bytes = 0;
    for (const { hash } of getChangesMetaSince(document, heads)) {
      const changeBytes = backend.getChangeByHash(hash)!;
      bytes += changeBytes.length;
      if (bytes > limit) return undefined;
      changes.push(changeBytes);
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
    const raw = snapshot[0] as unknown as Uint8Array;
    const loaded = load<T>(raw, {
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
      const hasTrailingChunks = automergeChunkLength(raw) !== raw.byteLength;
      if (hasTrailingChunks || getMissingDeps(loaded, []).length !== 0)
        return merge(document, loaded);
      const queued = getMissingDeps(document, []).length !== 0;
      if (!queued && getHeads(document).length === 0) {
        keepLoaded = true;
        return loaded;
      }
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
