import {
  CRDTActorBinding,
  CRDTDocumentSession,
  CRDTProvider,
  DocumentCausalDependencyError,
  DocumentOperationTargets,
  DocumentPreparationOptions,
  PartialLocalChangeError,
  PeerborneDocumentChangeHandler,
  PreparedDocumentChange,
  preparedDocumentChange,
} from '@peerborne/core';
import {
  AbstractType,
  Array as YArray,
  ContentFormat,
  ContentType,
  Doc,
  GC,
  Item,
  Map as YMap,
  Skip,
  Text as YText,
  applyUpdateV2,
  createDeleteSetFromStructStore,
  decodeSnapshotV2,
  decodeUpdateV2,
  encodeSnapshotV2,
  encodeStateAsUpdateV2,
  encodeStateVector,
  encodeStateVectorFromUpdateV2,
  getState,
  mergeDeleteSets,
  mergeUpdatesV2,
  snapshot,
  tryGc,
  type Transaction,
} from 'yjs';
import { yjsActorBinding } from './actor-binding.js';
import { encodeIntegratedStateAsUpdateV2 } from './integrated-update.js';
import { recordYjsOperationTargets } from './operation-targets.js';

const MAX_YJS_DELETE_RANGE_CLOCKS = 64 * 1024 * 1024;
const EMPTY_YJS_UPDATE_V2 = encodeStateAsUpdateV2(new Doc());

function assertValidYjsUpdate(update: Uint8Array): void {
  const { structs, ds } = decodeUpdateV2(update);
  for (const struct of structs) {
    const { client, clock } = struct.id;
    const len = struct.length;
    if (
      !Number.isSafeInteger(client) ||
      client < 0 ||
      !Number.isSafeInteger(clock) ||
      clock < 0 ||
      !Number.isSafeInteger(len) ||
      len < 1 ||
      !Number.isSafeInteger(clock + len) ||
      len > MAX_YJS_DELETE_RANGE_CLOCKS
    ) {
      throw new RangeError('Yjs update struct range exceeds safe bounds');
    }
  }
  for (const [client, ranges] of ds.clients) {
    if (!Number.isSafeInteger(client) || client < 0) {
      throw new RangeError('Yjs update delete-set client exceeds safe bounds');
    }
    for (const { clock, len } of ranges) {
      if (
        !Number.isSafeInteger(clock) ||
        !Number.isSafeInteger(len) ||
        clock < 0 ||
        len < 0 ||
        !Number.isSafeInteger(clock + len) ||
        len > MAX_YJS_DELETE_RANGE_CLOCKS
      ) {
        throw new RangeError('Yjs update delete-set range exceeds safe bounds');
      }
    }
  }
}

export type YjsDocumentChangeHandler = PeerborneDocumentChangeHandler<
  Doc,
  CryptoKey
>;

function assertStagedYjsValues(structs: Iterable<unknown>): void {
  const mutable = (value: unknown) =>
    value !== null &&
    (typeof value === 'object' || typeof value === 'function');
  for (const struct of structs) {
    if (!(struct instanceof Item)) continue;
    const content = struct.content;
    if (content instanceof ContentType) {
      const prototype = Object.getPrototypeOf(content.type);
      if (
        prototype === YMap.prototype ||
        prototype === YArray.prototype ||
        prototype === YText.prototype
      )
        continue;
      throw new TypeError(
        'Coordinated Yjs documents support shared Y.Map, Y.Array and Y.Text values',
      );
    }
    if (
      (content instanceof ContentFormat && mutable(content.value)) ||
      content.getContent().some(mutable)
    )
      throw new TypeError(
        'Coordinated Yjs documents require shared Yjs types for structured or binary values',
      );
  }
}

interface YjsChangeSummary {
  readonly structs: ReadonlyArray<readonly [client: number, end: number]>;
  readonly deletions: ReadonlyArray<
    readonly [
      client: number,
      ranges: ReadonlyArray<{ readonly clock: number; readonly len: number }>,
    ]
  >;
}

const yjsChangeSummaries = new WeakMap<Uint8Array, YjsChangeSummary | null>();

function summarizeYjsChange(changes: Uint8Array): YjsChangeSummary | null {
  const cached = yjsChangeSummaries.get(changes);
  if (cached !== undefined) return cached;
  try {
    const { structs, ds } = decodeUpdateV2(changes);
    const ends = new Map<number, number>();
    for (const struct of structs) {
      if (struct instanceof Skip) continue;
      const end = struct.id.clock + struct.length;
      const previous = ends.get(struct.id.client);
      if (previous === undefined || end > previous)
        ends.set(struct.id.client, end);
    }
    const summary: YjsChangeSummary = {
      structs: [...ends],
      deletions: [...ds.clients],
    };
    yjsChangeSummaries.set(changes, summary);
    return summary;
  } catch {
    yjsChangeSummaries.set(changes, null);
    return null;
  }
}

function deletedRangeHeld(
  held: readonly { clock: number; len: number }[],
  clock: number,
  len: number,
): boolean {
  let low = 0;
  let high = held.length - 1;
  while (low <= high) {
    const middle = (low + high) >>> 1;
    const range = held[middle]!;
    if (clock < range.clock) high = middle - 1;
    else if (clock >= range.clock + range.len) low = middle + 1;
    else return clock + len <= range.clock + range.len;
  }
  return false;
}

export class YjsProvider
  implements CRDTProvider<Doc, Uint8Array, (doc: Doc) => void>
{
  /** Client IDs are 53-bit values derived from the signer and an instance nonce. */
  readonly actorBinding: CRDTActorBinding<Doc, Uint8Array> = yjsActorBinding;

  /** Staging accepts scalars and shared Map/Array/Text values, not opaque mutable payloads. */
  createDocumentSession(
    document: Doc,
  ): CRDTDocumentSession<Doc, Uint8Array, (doc: Doc) => void> {
    for (const structs of document.store.clients.values())
      assertStagedYjsValues(structs);
    let preparing = false;
    let active: PreparedDocumentChange<Uint8Array> | undefined;
    let shadow: Doc | undefined;
    let shadowVersion = 0;
    let acceptedShadowVersion = 0;
    let acceptedShadowRoots = new Map<string, object | null>();
    let revision = 0;
    let closed = false;
    let invalidated = false;
    const commitOrigin = {};
    let commitTransaction: Transaction | undefined;
    const onUpdate = (
      _update: Uint8Array,
      origin: unknown,
      _document: Doc,
      transaction: Transaction,
    ) => {
      if (revision === Number.MAX_SAFE_INTEGER) invalidated = true;
      else revision++;
      if (
        commitTransaction === undefined ||
        transaction !== commitTransaction ||
        origin !== commitOrigin
      )
        invalidated = true;
    };
    document.on('updateV2', onUpdate);
    const assertHealthy = () => {
      if (document.isDestroyed) invalidated = true;
      if (closed || invalidated)
        throw new Error(
          'Document session is closed or changed outside admission',
        );
    };
    const discardShadow = () => {
      const previous = shadow;
      shadow = undefined;
      if (previous && !previous.isDestroyed) previous.destroy();
    };
    const missingDependencies = (value: Doc) => {
      const structs = [...(value.store.pendingStructs?.missing ?? [])];
      const deletions: Array<[number, number]> = [];
      if (value.store.pendingDs)
        for (const [client, ranges] of decodeUpdateV2(value.store.pendingDs).ds
          .clients)
          for (const { clock, len } of ranges)
            deletions.push([client, clock + len]);
      return new DocumentCausalDependencyError(
        () =>
          !closed &&
          !document.isDestroyed &&
          structs.every(
            ([client, clock]) => getState(document.store, client) > clock,
          ) &&
          deletions.every(
            ([client, end]) => getState(document.store, client) >= end,
          ),
      );
    };
    const complete = (value: Doc) => {
      if (value.store.pendingStructs !== null || value.store.pendingDs !== null)
        throw missingDependencies(value);
    };
    const idle = (value: Doc) =>
      value._transaction === null && value._transactionCleanups.length === 0;
    const hasPending = (value: Doc) =>
      value.store.pendingStructs !== null || value.store.pendingDs !== null;
    const rootType = (value: AbstractType<any>) => {
      const prototype = Object.getPrototypeOf(value);
      if (prototype === AbstractType.prototype) return undefined;
      if (prototype === YMap.prototype) return YMap;
      if (prototype === YArray.prototype) return YArray;
      if (prototype === YText.prototype) return YText;
      throw new TypeError(
        'Coordinated Yjs documents support shared Y.Map, Y.Array and Y.Text values',
      );
    };
    const captureRoots = (value: Doc) =>
      new Map(
        [...value.share].map(([name, type]) => [
          name,
          Object.getPrototypeOf(type) as object | null,
        ]),
      );
    const sameRoots = (value: Doc, roots: ReadonlyMap<string, object | null>) =>
      value.share.size === roots.size &&
      [...value.share].every(
        ([name, type]) =>
          roots.has(name) && roots.get(name) === Object.getPrototypeOf(type),
      );
    const compatibleRoots = (source: Doc, target: Doc) => {
      for (const [name, value] of source.share) {
        const expected = rootType(value);
        const existing = target.share.get(name);
        const actual = existing && rootType(existing);
        if (expected && actual && expected !== actual) return false;
      }
      return true;
    };
    const copyRootTypes = (source: Doc, target: Doc) => {
      for (const [name, value] of source.share) {
        const constructor = rootType(value);
        if (constructor) target.get(name, constructor);
      }
    };
    const inspectAgainstDocument = (
      mirror: Doc,
      structs: readonly unknown[],
      update: Uint8Array,
    ) => {
      if (structs.some((struct) => struct instanceof GC))
        throw new Error('Yjs document operation inspection failed');
      const exact = new Doc({ gc: false });
      try {
        copyRootTypes(mirror, exact);
        applyUpdateV2(exact, this.getSnapshot(document));
        const targets = new DocumentOperationTargets();
        let failed = false;
        const inspect = (transaction: Transaction) => {
          try {
            recordYjsOperationTargets(transaction, targets);
          } catch {
            failed = true;
          }
        };
        exact.on('beforeObserverCalls', inspect);
        try {
          applyUpdateV2(exact, update);
        } finally {
          exact.off('beforeObserverCalls', inspect);
        }
        if (failed) throw new Error('Yjs document operation inspection failed');
        complete(exact);
        return targets;
      } finally {
        exact.destroy();
      }
    };
    const stage = (
      prepare: (value: Doc) => Uint8Array,
      options?: DocumentPreparationOptions,
      preserveEncoding = false,
    ) => {
      assertHealthy();
      if (active || preparing) throw new Error('Document session is busy');
      preparing = true;
      try {
        if (!idle(document))
          throw new Error('Document transaction is still active');
        complete(document);
        if (
          shadow &&
          (shadow.isDestroyed ||
            !sameRoots(shadow, acceptedShadowRoots) ||
            shadowVersion !== acceptedShadowVersion ||
            !idle(shadow) ||
            hasPending(shadow))
        )
          discardShadow();
        if (!shadow) {
          shadow = new Doc({ gc: document.gc });
          copyRootTypes(document, shadow);
          applyUpdateV2(shadow, this.getSnapshot(document));
          shadowVersion = 0;
          acceptedShadowVersion = 0;
          acceptedShadowRoots = captureRoots(shadow);
          shadow.on('updateV2', () => {
            if (shadowVersion === Number.MAX_SAFE_INTEGER) invalidated = true;
            else shadowVersion++;
          });
        }
        const baseRevision = revision;
        let stable: Uint8Array;
        const recording = options?.inspectOperations === 'record';
        let targets =
          options?.inspectOperations === true || recording
            ? new DocumentOperationTargets()
            : undefined;
        const preparingDocument = shadow;
        const preparedVersion = shadowVersion;
        const collectGarbage = preparingDocument.gc;
        const deletions: Transaction['deleteSet'][] = [];
        let inspectionFailed = false;
        let collected = false;
        const inspect = (transaction: Transaction) => {
          if (preserveEncoding && transaction.deleteSet.clients.size > 0)
            deletions.push(transaction.deleteSet);
          try {
            if (recordYjsOperationTargets(transaction, targets!))
              collected = true;
          } catch {
            inspectionFailed = true;
          }
        };
        try {
          copyRootTypes(document, shadow);
          if (targets) preparingDocument.on('beforeObserverCalls', inspect);
          try {
            if (preserveEncoding) preparingDocument.gc = false;
            stable = new Uint8Array(prepare(preparingDocument));
          } finally {
            if (preserveEncoding) preparingDocument.gc = collectGarbage;
            if (targets) preparingDocument.off('beforeObserverCalls', inspect);
          }
          if (inspectionFailed && !recording)
            throw new Error('Yjs document operation inspection failed');
          assertHealthy();
          if (shadow.isDestroyed)
            throw new Error('Document mirror was destroyed during preparation');
          const encodedVersion = shadowVersion;
          if (preserveEncoding && collectGarbage && deletions.length > 0)
            tryGc(
              mergeDeleteSets(deletions),
              preparingDocument.store,
              preparingDocument.gcFilter,
            );
          deletions.length = 0;
          assertHealthy();
          if (shadowVersion !== encodedVersion || preparingDocument.isDestroyed)
            throw new Error('Document changed while collecting staged garbage');
          if (!idle(document) || !idle(shadow))
            throw new Error('Document transaction is still active');
          if (
            !compatibleRoots(document, shadow) ||
            !compatibleRoots(shadow, document)
          )
            throw new Error('Document root type changed during preparation');
          const { structs } = decodeUpdateV2(stable);
          if (targets && collected && !inspectionFailed) {
            try {
              targets = inspectAgainstDocument(
                preparingDocument,
                structs,
                stable,
              );
            } catch (error) {
              if (!recording) throw error;
              inspectionFailed = true;
            }
          }
          assertStagedYjsValues(structs);
          complete(shadow);
        } catch (error) {
          if (
            error instanceof DocumentCausalDependencyError &&
            shadow === preparingDocument &&
            !preparingDocument.isDestroyed &&
            shadowVersion === preparedVersion &&
            idle(preparingDocument)
          ) {
            preparingDocument.store.pendingStructs = null;
            preparingDocument.store.pendingDs = null;
          } else discardShadow();
          throw error;
        }
        const operationTargets = targets;
        const wholeDocument = inspectionFailed;
        const stagedVersion = shadowVersion;
        const stagedRoots = captureRoots(shadow);
        const plan: PreparedDocumentChange<Uint8Array> = preparedDocumentChange(
          new Uint8Array(stable),
          () =>
            !closed &&
            !invalidated &&
            !document.isDestroyed &&
            !shadow!.isDestroyed &&
            sameRoots(shadow!, stagedRoots) &&
            active === plan &&
            revision === baseRevision &&
            shadowVersion === stagedVersion &&
            idle(document) &&
            idle(shadow!) &&
            !hasPending(document) &&
            !hasPending(shadow!) &&
            compatibleRoots(document, shadow!) &&
            compatibleRoots(shadow!, document),
          () => {
            try {
              document.transact((transaction) => {
                commitTransaction = transaction;
                if (
                  document.isDestroyed ||
                  shadow!.isDestroyed ||
                  !sameRoots(shadow!, stagedRoots) ||
                  hasPending(document) ||
                  hasPending(shadow!) ||
                  !compatibleRoots(document, shadow!) ||
                  !compatibleRoots(shadow!, document) ||
                  transaction.deleteSet.clients.size !== 0 ||
                  transaction.beforeState.size !==
                    document.store.clients.size ||
                  [...transaction.beforeState].some(
                    ([client, clock]) =>
                      getState(document.store, client) !== clock,
                  )
                ) {
                  invalidated = true;
                  throw new Error(
                    'Document changed before admitted transaction application',
                  );
                }
                copyRootTypes(shadow!, document);
                applyUpdateV2(document, stable, commitOrigin);
              }, commitOrigin);
              complete(document);
              if (
                closed ||
                invalidated ||
                document.isDestroyed ||
                shadow!.isDestroyed ||
                !sameRoots(shadow!, stagedRoots)
              )
                throw new Error(
                  'Document changed outside admission while committing',
                );
              acceptedShadowVersion = stagedVersion;
              acceptedShadowRoots = stagedRoots;
              active = undefined;
            } catch (error) {
              invalidated = true;
              throw error;
            } finally {
              commitTransaction = undefined;
            }
          },
          () => {
            discardShadow();
            active = undefined;
          },
          () => this.getSnapshot(shadow!),
          operationTargets
            ? () => (wholeDocument ? [[]] : operationTargets.snapshot())
            : undefined,
        );
        active = plan;
        return plan;
      } finally {
        preparing = false;
      }
    };
    const prepareSnapshot = (changes: Uint8Array) => {
      const owned = new Uint8Array(changes);
      return stage((value) => {
        assertValidYjsUpdate(owned);
        applyUpdateV2(value, owned);
        return owned;
      });
    };
    return {
      get document() {
        assertHealthy();
        return document;
      },
      prepareLocal: (_message, change, options) =>
        stage(
          (value) => {
            const before = encodeStateVector(value);
            change(value);
            return encodeStateAsUpdateV2(value, before);
          },
          options,
          options?.inspectOperations === true ||
            options?.inspectOperations === 'record',
        ),
      prepareRemote: (changes, options) => {
        const owned = new Uint8Array(changes);
        return stage((value) => {
          assertValidYjsUpdate(owned);
          applyUpdateV2(value, owned);
          return owned;
        }, options);
      },
      prepareSnapshot,
      prepareMergeSnapshot: prepareSnapshot,
      close: () => {
        closed = true;
        active?.discard();
        document.off('updateV2', onUpdate);
        discardShadow();
      },
    };
  }

  newDocument(): Doc {
    return new Doc();
  }

  localChange(
    document: Doc,
    _message: string,
    changeFn: (doc: Doc) => void,
  ): [Doc, Uint8Array] {
    const savedPendingStructs = document.store.pendingStructs;
    const savedPendingDs = document.store.pendingDs;
    document.store.pendingStructs = null;
    document.store.pendingDs = null;
    const updates: Uint8Array[] = [];
    const onUpdate = (update: Uint8Array) => {
      updates.push(update);
    };
    const changes = () =>
      updates.length === 1 ? updates[0]! : mergeUpdatesV2(updates);
    document.on('updateV2', onUpdate);
    try {
      changeFn(document);
    } catch (error) {
      if (updates.length === 0) throw error;
      throw new PartialLocalChangeError(error, document, changes());
    } finally {
      document.off('updateV2', onUpdate);
      if (savedPendingStructs !== null) {
        const currentPendingStructs = document.store
          .pendingStructs as unknown as typeof savedPendingStructs;
        if (currentPendingStructs === null) {
          document.store.pendingStructs = savedPendingStructs;
        } else {
          document.store.pendingStructs = savedPendingStructs;
          applyUpdateV2(document, currentPendingStructs.update);
        }
      }
      if (savedPendingDs !== null) {
        const currentPendingDs = document.store
          .pendingDs as unknown as typeof savedPendingDs;
        if (currentPendingDs === null) {
          document.store.pendingDs = savedPendingDs;
        } else {
          document.store.pendingDs = mergeUpdatesV2([
            savedPendingDs,
            currentPendingDs,
          ]);
        }
      }
      if (savedPendingStructs !== null || savedPendingDs !== null) {
        applyUpdateV2(document, EMPTY_YJS_UPDATE_V2);
      }
    }
    return [document, changes()];
  }

  remoteChange(document: Doc, changes: Uint8Array): Doc {
    assertValidYjsUpdate(changes);
    applyUpdateV2(document, changes);
    return document;
  }

  hasIntegrated(document: Doc, changes: Uint8Array): boolean {
    const summary = summarizeYjsChange(changes);
    if (summary === null) return false;
    for (const [client, end] of summary.structs)
      if (!(getState(document.store, client) >= end)) return false;
    if (summary.deletions.length > 0) {
      for (const [client, ranges] of summary.deletions) {
        const state = getState(document.store, client);
        for (const { clock, len } of ranges)
          if (!(state >= clock + len)) return false;
      }
      const deleted = createDeleteSetFromStructStore(document.store).clients;
      for (const [client, ranges] of summary.deletions) {
        const held = deleted.get(client) ?? [];
        for (const { clock, len } of ranges)
          if (!deletedRangeHeld(held, clock, len)) return false;
      }
    }
    return true;
  }

  getHistory(document: Doc): Uint8Array {
    return encodeIntegratedStateAsUpdateV2(document);
  }

  getSnapshot(document: Doc): Uint8Array {
    return encodeIntegratedStateAsUpdateV2(document);
  }

  getChangesSinceSnapshot(
    document: Doc,
    snapshotBytes: Uint8Array,
  ): Uint8Array | undefined {
    if (!this.hasIntegrated(document, snapshotBytes)) return undefined;
    const vector = encodeStateVectorFromUpdateV2(snapshotBytes);
    const changes = encodeIntegratedStateAsUpdateV2(document, vector);
    return changes.length <= snapshotBytes.length / 32 ? changes : undefined;
  }

  hasPendingChanges(document: Doc): boolean {
    return (
      document.store.pendingStructs !== null ||
      document.store.pendingDs !== null
    );
  }

  encodeVersion(document: Doc): Uint8Array {
    return encodeSnapshotV2(snapshot(document));
  }

  coversVersion(document: Doc, version: Uint8Array): boolean {
    try {
      const described = decodeSnapshotV2(version);
      for (const [client, clock] of described.sv)
        if (!(getState(document.store, client) >= clock)) return false;
      const deleted = createDeleteSetFromStructStore(document.store).clients;
      for (const [client, ranges] of described.ds.clients) {
        const held = deleted.get(client) ?? [];
        for (const { clock, len } of ranges)
          if (!deletedRangeHeld(held, clock, len)) return false;
      }
      return true;
    } catch {
      return false;
    }
  }
}
