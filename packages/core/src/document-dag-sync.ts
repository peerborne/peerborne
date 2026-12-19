import { AntiEntropy } from './anti-entropy.js';
import { DocumentBlockReadLimitError, type DocumentBlockReadOptions } from './document-block-reader.js';
import { readWithin, RemoteBlockFetches, type RemoteBlockFetchScope } from './remote-block-fetch.js';
import { MAX_SNAPSHOT_INCLUDES } from './snapshot-signature-payload.js';
import { syncSnapshotHint } from './sync-request.js';
import { isSnapshotBoundary } from './document-checkpoint.js';
import { awaitLoadWork, consumeDocumentChangeFetchBytes, retryLoadACLConflict, throwIfLoadAborted, type DocumentChangeFetchBudget } from './document-prepared-commit.js';
import { assertPositiveSafeByteLimit } from './internal/byte-limits.js';
import { MAX_CHANGE_FRAME_BYTES } from './gossip-frame.js';
import type { Peerborne } from './peerborne.js';
import { MAX_SHARED_PROTOCOL_REQUEST_BYTES } from './shared-protocol-request.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import { CRDTProvider } from './crdt-provider.js';
import { CRDTActorBindingError, CRDTActorBindings, sameCRDTActorRegistration, type CRDTActorBinding, type CRDTSignedActorRegistration } from './crdt-actor-binding.js';
import { CRDTChangeNode, crdtChangeNodeDeferred, CRDTChangeNodeKind, crdtDocumentChangeNode, crdtReaderChangeNode, crdtWriterChangeNode } from './crdt-change-node.js';
import { collectBoundedChangeTree, snapshotBoundedChangeTree, type BoundedChangeTreeEntry } from './change-tree-walk.js';
import { carryRemoteSubtree, citedWithoutChanges, collectCoveredBySnapshot, collectReferencedAncestors, describedCids, findInlineNodes, mergeRemoteSyncTree, RecentTip, selectAncestryClosedNodes, treeContainsCid, validateRemoteSyncTreeAliases } from './merkle-cross-links.js';
import { knownChangesNeedTrim, retainedKnownChanges, trimKnownChanges } from './known-changes.js';
import { CRDTSyncMessage, type OrdinarySyncMessage } from './crdt-sync-message.js';
import { ChangesSerializer } from './changes-serializer.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { snapshotSyncMessageForContext, syncMessageMatchesSnapshot, type SyncMessageContext } from './sync-message-context.js';
import { BeeKEM } from './beekem/beekem.js';
import { BeeKEMForkQuarantine } from './beekem-fork-quarantine.js';
import { CRDTSnapshotNode } from './snapshot-node.js';
import { ACLMergeDependencyError, ACLMergeRejectedError, type ACL, type ACLActorBinding } from './acl.js';
import { HeldACLChanges, type HeldACLKind } from './held-acl-changes.js';
import type { Keychain } from './keychain.js';
import { CID } from 'multiformats';
import { syncInvitationMessageCompletely } from './invitation-catch-up.js';
import { InvitationMembershipQueue } from './invitation-membership.js';
import { LOAD_PREFETCH_MAX_CONCURRENCY, _LoadWriterVersionConflictError } from './document-load-client.js';

export interface DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  _aclActorBinding(acl: ACL<ChangesType, PublicKey> | undefined): ACLActorBinding<ChangesType> | undefined;
  _aclOf(kind: HeldACLKind): ACL<ChangesType, PublicKey>;
  _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined;
  _actorBindings: CRDTActorBindings;
  _admitACLChange(kind: HeldACLKind, changes: ChangesType): Promise<{ readonly changes: ChangesType; readonly signer: string }>;
  _admitACLEntries(rootId: string | undefined, entries: readonly BoundedChangeTreeEntry<ChangesType>[], signal?: AbortSignal): Promise<void>;
  _admitAuthoredChange(changes: ChangesType): Promise<ChangesType>;
  _admitAuthoredChanges(rootId: string | undefined, entries: readonly [string, CRDTChangeNodeKind, ChangesType | undefined][], signal?: AbortSignal): Promise<
    | {
        readonly admitted: ReadonlyMap<string, ChangesType>;
        readonly rejected: ReadonlySet<string>;
      }
    | undefined
  >;
  _admitsQueuedGossipFrame(): boolean;
  _adoptWaitingNode(
    cid: string,
    history: { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number },
  ): void;
  _antiEntropy?: AntiEntropy;
  _appliedSnapshotSource?: object;
  _applyCollectedACL(entries: readonly BoundedChangeTreeEntry<ChangesType>[], assertStillActive?: () => void, signal?: AbortSignal, signer?: string, mergedCids?: string[]): Promise<void>;
  _applyGossipFrame(queued: QueuedGossipFrame<ChangesType>): Promise<boolean>;
  _applyGossipFrames(frames: readonly QueuedGossipFrame<ChangesType>[]): Promise<void>;
  _applyRemoteBatch(plan: readonly PlannedGossipFrame<ChangesType>[]): Promise<number>;
  _applyRemoteChanges(document: DocType, cid: string, changes: ChangesType): DocType;
  _assertDocumentStateNotPoisoned(): void;
  _assertNoIncompleteBootstrapLoad(allowSetup?: boolean): void;
  _awaitACLMerge<T>(merge: () => T | PromiseLike<T>, signal: AbortSignal | undefined, onApplied: () => void): Promise<T>;
  _beekem: BeeKEM | null;
  readonly _beekemForkGuard?: BeeKEMForkQuarantine;
  _beekemInitialized: boolean;
  _blockFetches(): RemoteBlockFetches;
  _blocksReferences(cid: string): boolean;
  _bootstrapCompactionDeferred: boolean;
  _bootstrapLoadApplicationState: | 'pristine'
    | 'pending'
    | 'complete'
    | 'poisoned';
  _buildSnapshotSignPayload(stateBytes: Uint8Array, lastChangeNodeCID: string, timestamp: number, compactedCount: number, includes?: readonly string[]): Uint8Array;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  _changesSinceSnapshot: number;
  _claimQueuedGossipFrames(first: QueuedGossipFrame<ChangesType>): QueuedGossipFrame<ChangesType>[];
  _collectACLFromTree(node: CRDTChangeNode<ChangesType>, rootId?: string, prefetchedACLChanges?: ReadonlyMap<string, ChangesType>): {
    readonly aclEntries: BoundedChangeTreeEntry<ChangesType>[];
    readonly hasACLNodes: boolean;
    readonly changes: CRDTChangeNode<ChangesType>;
  };
  _confirmDeliveryByMessage(message: CRDTSyncMessage<ChangesType>): void;
  _countChangesAppliedAboveSnapshot(message: CRDTSyncMessage<ChangesType>, hashesBefore: ReadonlySet<string>): number;
  readonly _crdtProvider: CRDTProvider<
      DocType,
      ChangesType,
      ChangeFnType
    >;
  _currentFrontier(): string[];
  _currentWriterAuthorities(): Promise<ReadonlySet<string>>;
  _decodeBlock(hash: CID, block: Uint8Array, signal?: AbortSignal, getKey?: (keyID: Uint8Array) => DocumentKey | undefined): Promise<ChangesType>;
  _deferredRemoteUpdates?: string[][];
  _document: DocType;
  _documentChangeCount: number;
  _endRemoteBatch(batch: RemoteChangeBatch<DocType, ChangesType>): void;
  _fireOrDeferRemoteUpdateHandlers(hashes: string[]): Promise<any>;
  _fireRemoteUpdateHandlers(hashes: string[]): Promise<void>;
  _getBlock(hash: CID, options?: DocumentBlockReadOptions, getKey?: (keyID: Uint8Array) => DocumentKey | undefined): Promise<ChangesType>;
  _hasDiscarded(document: DocType, changes: ChangesType): boolean;
  _hasIntegrated(changes: ChangesType): boolean;
  _hashes: Set<string>;
  _heldACL?: HeldACLChanges<ChangesType>;
  _holdACLChange(kind: HeldACLKind, cid: string, changes: ChangesType, signer: string | undefined, ready: (() => boolean) | undefined): void;
  _holdFrame(message: CRDTSyncMessage<ChangesType>, frame: Uint8Array, signer: PublicKey): Promise<void>;
  _holdsChange(cid: string): boolean;
  _holdsSnapshotFrom(message: CRDTSyncMessage<ChangesType>): boolean;
  _holdsWaitingChange(document: DocType, cid: string, changes: ChangesType): boolean;
  _includedSnapshots?: string[];
  _isDelivered(cid: string): boolean;
  _isSigningEnabled(): boolean;
  _isStateApplicationBlocked(): boolean;
  _isWaiting(cid: string): boolean;
  _keychain: Keychain<ChangesType, DocumentKey>;
  readonly _knownSyncSnapshots: Set<string>;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _markBootstrapStateApplicationPending(): void;
  _markDocumentStatePoisoned(): void;
  _maybeCompact(signal?: AbortSignal, frameBytes?: number, uncovered?: boolean): Promise<any>;
  _mergeACL(kind: HeldACLKind, changes: ChangesType, assertStillActive?: () => void, signal?: AbortSignal): Promise<boolean | void>;
  _mergeReaders(changes: ChangesType, assertStillActive?: () => void, signal?: AbortSignal): Promise<boolean | void>;
  _mergeReadyHeldACL(kind: HeldACLKind, assertStillActive?: () => void, signal?: AbortSignal): Promise<void>;
  _mergeRemoteACL(kind: HeldACLKind, cid: string | undefined, changes: ChangesType, signer: string | undefined, assertStillActive?: () => void, signal?: AbortSignal): Promise<boolean>;
  _mergeSyncTree(remoteRootId: string | undefined, remoteRoot: CRDTChangeNode<ChangesType>, localRootId: string | undefined, localHashes: Set<string>): Promise<[string, CRDTChangeNodeKind, ChangesType | undefined][]>;
  _mergeWriters(changes: ChangesType, assertStillActive?: () => void, signal?: AbortSignal): Promise<boolean | void>;
  _mergedHeldACL?: string[];
  _missingChanges?: Set<string>;
  _mutationQueue: InvitationMembershipQueue;
  _nodeFrameBytes(node: CRDTChangeNode<ChangesType>): number;
  _noteMissingChange(cid: string): void;
  _noteRefusedChange(cid: string): void;
  _noteWaiting(cid: string, kind: CRDTChangeNodeKind, changes?: ChangesType, unmerged?: true, parents?: readonly string[]): void;
  _orderACLAncestorsFirst<Entry>(entries: Entry[], select: (entry: Entry) => string | undefined, rootId: string | undefined, root: CRDTChangeNode<ChangesType>): Entry[];
  _ordersAfterLatestSnapshot(incoming: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>): boolean;
  _planRemoteBatch(frames: readonly QueuedGossipFrame<ChangesType>[]): Promise<PlannedGossipFrame<ChangesType>[]>;
  _queueGossipFrame(queued: QueuedGossipFrame<ChangesType>): Promise<boolean>;
  _queuedGossipFrames: Map<
    number,
    QueuedGossipFrame<ChangesType>
  >;
  _readBlock(hash: CID, options?: DocumentBlockReadOptions): Promise<Uint8Array>;
  _readerACLVersion: number;
  _readerMutationsInFlight: number;
  _readerPublicationsInFlight: number;
  _readers: ACL<ChangesType, PublicKey>;
  _rebuildRemoteBatch(batch: RemoteChangeBatch<DocType, ChangesType>, frames?: unknown): DocType;
  _recentTips: RecentTip[];
  _recordIntegratedWaitingChanges(): string[];
  _recordRemoteChange(cid: string, kind: CRDTChangeNodeKind): void;
  _referencedAncestors: Set<string>;
  _refreshLastSyncMessageFromSync(receivedChangeId: string | undefined, receivedChanges: CRDTChangeNode<ChangesType>): void;
  _refreshServedTree(rootId: string | undefined, root: CRDTChangeNode<ChangesType>): string | undefined;
  readonly _refusedChanges: Set<string>;
  _rememberTipNodes(rootId: string | undefined, root: CRDTChangeNode<ChangesType>): void;
  _rememberWaitingNodes(nodes: ReadonlyMap<string, CRDTChangeNode<ChangesType>>): void;
  _remoteBatch?: RemoteChangeBatch<DocType, ChangesType>;
  _remoteBatchFrame?: RemoteChangeBatch<DocType, ChangesType>;
  _revertRemoteBatchFrame(batch: RemoteChangeBatch<DocType, ChangesType>): void;
  _runStateMutation<T>(operation: () => Promise<T>, next?: boolean): Promise<T>;
  _schedulePendingWelcomeDrain(): void;
  _serializeFrameSigner(signer: PublicKey): Promise<string | undefined>;
  _serializeUnsignedForVerification(message: CRDTSyncMessage<ChangesType>, context: SyncMessageContext, maxBytes: number): { raw: Uint8Array; unchanged: () => boolean } | undefined;
  _settleDeliveredTree(rootId: string | undefined, root: CRDTChangeNode<ChangesType>, candidates: Map<string, CRDTChangeNodeKind>): string[];
  _settleGossipFrame(queued: QueuedGossipFrame<ChangesType>): Promise<void>;
  _settleRemoteBatch(batch: RemoteChangeBatch<DocType, ChangesType>, settle: () => DocType): void;
  _snapshotCovered?: Set<string>;
  _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string>;
  _snapshotMergePending: boolean;
  _snapshotUnsupported: boolean;
  _snapshotsHeld(): Promise<string[]>;
  _stopWaitingFor(cids: ReadonlySet<string>): void;
  _subscribed: boolean;
  _syncDocumentChanges(changeId: string | undefined, changes: CRDTChangeNode<ChangesType>, fetchOptions?: DocumentChangeFetchOptions<DocumentKey>): Promise<any>;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _syncUnlocked(message: CRDTSyncMessage<ChangesType>, verifySignature: boolean, context: Extract<SyncMessageContext, 'ordinary-sync-v1' | 'load-response-v4' | 'invitation-bootstrap-v1' | 'invitation-catch-up-v1'>, onStateApplicationStart?: () => void, continuePendingBootstrapApplication?: boolean, changeFetchOptions?: DocumentChangeFetchOptions<DocumentKey>, verified?: { signer?: PublicKey }): Promise<boolean>;
  _tipNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  _trackTip(cid: string, kind: CRDTChangeNodeKind): void;
  _trimKnownChanges(): void;
  _unknownDeferredCids(message: CRDTSyncMessage<ChangesType>, validate: boolean): string[];
  readonly _userPublicKey: PublicKey;
  _verifyAuthoredChange(changes: ChangesType): Promise<{
    readonly changes: ChangesType;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }>;
  _verifyOrdinarySyncSignature(message: CRDTSyncMessage<ChangesType>): Promise<boolean>;
  _verifySnapshotActors(state: ChangesType): Promise<{
    readonly state: ChangesType;
    readonly bindings: readonly (readonly [
      string,
      CRDTSignedActorRegistration,
    ])[];
  }>;
  _verifySnapshotSignature(payload: Uint8Array, signature: Uint8Array): Promise<any>;
  _verifyWriterSignature(raw: Uint8Array, signature: string, verified?: { signer?: PublicKey }): Promise<any>;
  _waiting?: {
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
  _waitingNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  _writerKeysVersion: number;
  _writerMutationsInFlight: number;
  _writers: ACL<ChangesType, PublicKey>;
  readonly documentPath: string;
  readonly swarm: Peerborne<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
}

export interface DocumentChangeFetchOptions<DocumentKey> {
  readonly signal?: AbortSignal;
  readonly maxBlockBytes?: number;
  readonly maxAggregateBlockBytes?: number;
  readonly aggregateBudget?: DocumentChangeFetchBudget;
  readonly prefetchedBlocks?: ReadonlyMap<string, Uint8Array>;
  readonly prefetchedACLChanges?: ReadonlyMap<string, unknown>;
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

export interface QueuedGossipFrame<ChangesType> {
  readonly message: CRDTSyncMessage<ChangesType>;
  readonly isActive: () => boolean;
  readonly frameBytes?: number;
  readonly frame?: Uint8Array;
  readonly prefetchedBlocks?: ReadonlyMap<string, Uint8Array>;
  readonly prefetchedACLChanges?: ReadonlyMap<string, unknown>;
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

export interface PlannedGossipFrame<ChangesType> {
  readonly queued: QueuedGossipFrame<ChangesType>;
  readonly changes: ReadonlyMap<string, ChangesType>;
}

export interface RemoteChangeBatch<DocType, ChangesType> {
  readonly base: DocType;
  readonly document: DocType;
  readonly frames: readonly ReadonlyMap<string, ChangesType>[];
  readonly applied: Map<string, ChangesType>[];
  /** Changes the current frame applied after the batch ended within it. */
  trailing: ChangesType[];
  current: number;
  active: boolean;
}

export const MAX_BATCHED_GOSSIP_FRAMES = 32;

export const MAX_BATCHED_GOSSIP_FRAME_BYTES = 4 * 1024 * 1024;

export const MAX_WAITING_REMOTE_CHANGES = 4096;

export function deleteEntriesAfter(set: Set<string>, size: number): void {
  if (set.size <= size) return;
  const added: string[] = [];
  let index = 0;
  for (const entry of set) if (index++ >= size) added.push(entry);
  for (const entry of added) set.delete(entry);
}

export async function documentDagSyncMergeSyncTree<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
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

export async function documentDagSyncHoldsBlock<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): Promise<boolean> {
    try {
      return await doc.swarm.heliaNode.blockstore.has(CID.parse(cid));
    } catch {
      return false;
    }
  }

export function documentDagSyncHasIntegrated<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changes: ChangesType,
): boolean {
    return (
      doc._crdtProvider.hasIntegrated?.(doc._document, changes) !== false
    );
  }

export function documentDagSyncIsWaiting<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): boolean {
    return doc._waiting?.entries.has(cid) === true;
  }

export function documentDagSyncHasDiscarded<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  document: DocType,
  changes: ChangesType,
): boolean {
    return doc._crdtProvider.hasDiscarded?.(document, changes) === true;
  }

export function documentDagSyncHoldsWaitingChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  document: DocType,
  cid: string,
  changes: ChangesType,
): boolean {
    if (!doc._isWaiting(cid)) return false;
    if (!doc._hasDiscarded(document, changes)) return true;
    doc._waiting!.entries.delete(cid);
    return false;
  }

export function documentDagSyncIsDelivered<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): boolean {
    return doc._hashes.has(cid) || doc._isWaiting(cid);
  }

export function documentDagSyncNoteWaiting<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
  kind: CRDTChangeNodeKind,
  changes?: ChangesType,
  unmerged?: true,
  parents?: readonly string[],
): void {
    doc._waiting ??= { entries: new Map(), order: [], start: 0 };
    const waiting = doc._waiting;
    const previous = waiting.entries.get(cid);
    if (previous === undefined) waiting.order.push(cid);
    waiting.entries.set(cid, {
      kind,
      changes,
      unmerged,
      parents: parents ?? previous?.parents,
    });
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

export function documentDagSyncNoteRefusedChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): void {
    doc._refusedChanges.delete(cid);
    doc._refusedChanges.add(cid);
    if (doc._refusedChanges.size > MAX_WAITING_REMOTE_CHANGES)
      doc._refusedChanges.delete(doc._refusedChanges.values().next().value!);
    doc._noteWaiting(cid, crdtDocumentChangeNode);
  }

export function documentDagSyncNoteMissingChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): void {
    const missing = (doc._missingChanges ??= new Set());
    missing.delete(cid);
    missing.add(cid);
    if (missing.size > MAX_WAITING_REMOTE_CHANGES)
      missing.delete(missing.values().next().value!);
  }

export function documentDagSyncStopWaitingFor<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cids: ReadonlySet<string>,
): void {
    const entries = doc._waiting?.entries;
    for (const cid of cids) {
      doc._missingChanges?.delete(cid);
      const entry = entries?.get(cid);
      if (
        entry !== undefined &&
        entry.changes === undefined &&
        entry.unmerged === undefined &&
        doc._refusedChanges?.has(cid) !== true
      )
        entries!.delete(cid);
    }
  }

export function documentDagSyncBlocksReferences<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): boolean {
    return doc._isWaiting(cid) || doc._missingChanges?.has(cid) === true;
  }

export function documentDagSyncRecordRemoteChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
  kind: CRDTChangeNodeKind,
): void {
    doc._hashes.add(cid);
    doc._refusedChanges?.delete(cid);
    doc._missingChanges?.delete(cid);
    doc._waiting?.entries.delete(cid);
    if (kind === crdtDocumentChangeNode) {
      doc._documentChangeCount++;
      doc._changesSinceSnapshot++;
    }
  }

export function documentDagSyncRecordIntegratedWaitingChanges<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): string[] {
    const entries = doc._waiting?.entries;
    if (!entries?.size) return [];
    const recorded: string[] = [];
    for (const [cid, { kind, changes, parents }] of entries) {
      if (changes === undefined) continue;
      if (doc._hasIntegrated(changes)) {
        doc._recordRemoteChange(cid, kind);
        recorded.push(cid);
        for (const parent of parents ?? []) doc._referencedAncestors.add(parent);
      } else if (doc._hasDiscarded(doc._document, changes)) {
        entries.delete(cid);
      }
    }
    if (recorded.length === 0) return recorded;
    const histories = recordedWaitingHistories(doc, recorded);
    let tips = recorded;
    if (histories.size > 0) {
      const cited = new Set<string>();
      for (const [cid, { node }] of histories)
        collectReferencedAncestors(cid, node, cited);
      const newest = new Set(
        [...histories.keys()].filter((cid) => !cited.has(cid)),
      );
      tips = [...newest, ...recorded.filter((cid) => !newest.has(cid))];
    }
    for (let i = tips.length - 1; i >= 0; i--) {
      doc._trackTip(tips[i]!, crdtDocumentChangeNode);
    }
    for (let i = tips.length - 1; i >= 0; i--) {
      const history = histories.get(tips[i]!);
      if (history !== undefined) doc._adoptWaitingNode(tips[i]!, history);
    }
    return recorded;
  }

/**
 * The delivered history of each of the `recorded` waiting changes: its own
 * kept history, or else its part of a history kept for a change that still
 * waits, which may never integrate. Their own are no longer kept.
 */
function recordedWaitingHistories<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  recorded: readonly string[],
): Map<string, { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }> {
    const histories = new Map<
      string,
      { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
    >();
    const kept = doc._waitingNodes;
    if (!kept?.size) return histories;
    const lacking = new Set<string>();
    for (const cid of recorded) {
      const own = kept.get(cid);
      if (own === undefined) lacking.add(cid);
      else histories.set(cid, own);
      kept.delete(cid);
    }
    let described: ReadonlySet<string> | undefined;
    for (const [cid, { node }] of [...kept].reverse()) {
      if (lacking.size === 0) break;
      for (const [found, subtree] of findInlineNodes(cid, node, lacking)) {
        lacking.delete(found);
        described ??= describedCids(
          doc._lastSyncMessage?.changeId,
          doc._lastSyncMessage?.changes,
        );
        const copy = carryRemoteSubtree(
          found,
          subtree,
          described,
          new Set(citedWithoutChanges(found, subtree)),
        );
        const bytes = doc._nodeFrameBytes(copy);
        if (bytes <= MAX_CHANGE_FRAME_BYTES)
          histories.set(found, { node: copy, bytes });
      }
    }
    return histories;
  }

/**
 * The CIDs a delivered node references, which its change hides as heads once
 * it is recorded.
 */
function deliveredParents<ChangesType>(
  node: CRDTChangeNode<ChangesType> | undefined,
): readonly string[] | undefined {
    const children = node?.children;
    return children === undefined || children === crdtChangeNodeDeferred
      ? undefined
      : Object.keys(children);
  }

export function documentDagSyncRememberWaitingNodes<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  nodes: ReadonlyMap<string, CRDTChangeNode<ChangesType>>,
): void {
    if (nodes.size === 0) return;
    const kept = (doc._waitingNodes ??= new Map());
    for (const cid of kept.keys()) if (!doc._isWaiting(cid)) kept.delete(cid);
    const described = describedCids(
      doc._lastSyncMessage?.changeId,
      doc._lastSyncMessage?.changes,
    );
    let bytes = 0;
    for (const entry of kept.values()) bytes += entry.bytes;
    for (const [cid, node] of [...nodes].reverse()) {
      const copy = carryRemoteSubtree(
        cid,
        node,
        described,
        new Set(citedWithoutChanges(cid, node)),
      );
      const copyBytes = doc._nodeFrameBytes(copy);
      if (copyBytes > MAX_CHANGE_FRAME_BYTES) continue;
      bytes -= kept.get(cid)?.bytes ?? 0;
      kept.delete(cid);
      kept.set(cid, { node: copy, bytes: copyBytes });
      bytes += copyBytes;
      if (bytes > 2 * MAX_CHANGE_FRAME_BYTES) bytes = fitWaitingNodes(kept);
    }
    if (bytes > MAX_CHANGE_FRAME_BYTES) fitWaitingNodes(kept);
  }

// The CIDs each kept waiting history describes, computed once per history.
const waitingHistoryDescriptions = new WeakMap<object, ReadonlySet<string>>();

/**
 * Drop waiting histories until they fit one change frame, keeping, newest
 * first and while each fits, those no other history describes, then those
 * no kept history describes, then the rest. A later delivery of part of a
 * kept history so never displaces it, and a history whose describing one
 * is dropped stays when it fits. A delivered tree inserts histories up to
 * twice the frame before they are fitted, so fitting runs at most once per
 * frame's worth of histories it inserts and once after its last. Returns
 * the bytes kept.
 */
function fitWaitingNodes<ChangesType>(
  nodes: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >,
): number {
    const entries = [...nodes].reverse();
    const describes = ([cid, entry]: (typeof entries)[number]) => {
      let cids = waitingHistoryDescriptions.get(entry);
      if (cids === undefined) {
        cids = describedCids(cid, entry.node);
        waitingHistoryDescriptions.set(entry, cids);
      }
      return cids;
    };
    const cited = new Set<string>();
    for (const entry of entries)
      for (const cid of describes(entry)) if (cid !== entry[0]) cited.add(cid);
    const kept = new Set<string>();
    const covered = new Set<string>();
    let bytes = 0;
    const keep = (entry: (typeof entries)[number]) => {
      if (kept.has(entry[0]) || bytes + entry[1].bytes > MAX_CHANGE_FRAME_BYTES)
        return;
      kept.add(entry[0]);
      bytes += entry[1].bytes;
      for (const cid of describes(entry)) covered.add(cid);
    };
    for (const entry of entries) if (!cited.has(entry[0])) keep(entry);
    for (const entry of entries) if (!covered.has(entry[0])) keep(entry);
    for (const entry of entries) keep(entry);
    for (const cid of [...nodes.keys()]) if (!kept.has(cid)) nodes.delete(cid);
    return bytes;
  }

export function documentDagSyncAdoptWaitingNode<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
  history: { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number },
): void {
    const tips = new Set(doc._recentTips.map((tip) => tip.cid));
    if (!tips.has(cid)) return;
    if (history.bytes > MAX_CHANGE_FRAME_BYTES) return;
    const tipNodes = (doc._tipNodes ??= new Map());
    let bytes = 0;
    for (const [tip, node] of tipNodes)
      if (tips.has(tip) && tip !== cid) bytes += node.bytes;
      else tipNodes.delete(tip);
    tipNodes.set(cid, history);
    bytes += history.bytes;
    for (const [oldest, node] of tipNodes) {
      if (bytes <= MAX_CHANGE_FRAME_BYTES) break;
      tipNodes.delete(oldest);
      bytes -= node.bytes;
    }
  }

export function documentDagSyncSettleDeliveredTree<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
  candidates: Map<string, CRDTChangeNodeKind>,
): string[] {
    const entries = doc._waiting?.entries;
    if (!entries?.size && !doc._missingChanges?.size) return [];
    const carried = collectReferencedAncestors(rootId, root, new Set<string>());
    if (rootId !== undefined) carried.add(rootId);
    for (const cid of carried) {
      const entry = entries?.get(cid);
      if (
        entry !== undefined &&
        entry.changes === undefined &&
        entry.unmerged === undefined &&
        doc._refusedChanges?.has(cid) !== true
      ) {
        candidates.set(cid, entry.kind);
      }
    }
    if (candidates.size === 0) return [];
    const held = selectAncestryClosedNodes(
      rootId,
      root,
      new Set(candidates.keys()),
      (cid) => !doc._blocksReferences(cid),
    );
    const recorded: string[] = [];
    const blocked = new Set<string>();
    for (const [cid, kind] of candidates) {
      if (held.has(cid)) {
        if (doc._hashes.has(cid)) continue;
        doc._recordRemoteChange(cid, kind);
        recorded.push(cid);
      } else if (doc._hashes.has(cid)) {
        doc._hashes.delete(cid);
        if (kind === crdtDocumentChangeNode) {
          doc._documentChangeCount--;
          doc._changesSinceSnapshot--;
        }
        doc._noteWaiting(cid, kind);
        blocked.add(cid);
      }
    }
    if (blocked.size > 0) {
      doc._recentTips = doc._recentTips.filter(
        ({ cid }) => !blocked.has(cid),
      );
    }
    for (let i = recorded.length - 1; i >= 0; i--) {
      doc._trackTip(recorded[i]!, candidates.get(recorded[i]!)!);
    }
    return recorded;
  }

export function documentDagSyncRefreshServedTree<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
): string | undefined {
    let nodeId = rootId;
    let node = root;
    while (nodeId !== undefined && !doc._hashes.has(nodeId)) {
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
    if (doc._waiting?.entries.size || doc._missingChanges?.size) {
      for (const cid of collectReferencedAncestors(
        nodeId,
        node,
        new Set<string>(),
      )) {
        if (doc._blocksReferences(cid)) return;
      }
    }
    doc._refreshLastSyncMessageFromSync(nodeId, node);
    return nodeId;
  }

export function documentDagSyncApplyRemoteChanges<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  document: DocType,
  cid: string,
  changes: ChangesType,
): DocType {
    const batch = doc._remoteBatchFrame;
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
      doc._endRemoteBatch(batch);
      if (document === batch.document) document = doc._document;
    }
    const next = doc._crdtProvider.remoteChange(document, changes);
    batch?.trailing.push(changes);
    return next;
  }

export function documentDagSyncEndRemoteBatch<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  batch: RemoteChangeBatch<DocType, ChangesType>,
): void {
    if (!batch.active) return;
    const complete = batch.frames.every((planned, index) =>
      [...planned.keys()].every((cid) => batch.applied[index]?.has(cid)),
    );
    doc._settleRemoteBatch(batch, () =>
      complete ? batch.document : doc._rebuildRemoteBatch(batch),
    );
  }

export function documentDagSyncSettleRemoteBatch<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  batch: RemoteChangeBatch<DocType, ChangesType>,
  settle: () => DocType,
): void {
    let settled: DocType;
    try {
      settled = settle();
    } catch (error) {
      doc._markDocumentStatePoisoned();
      throw error;
    } finally {
      batch.active = false;
      if (doc._remoteBatch === batch) doc._remoteBatch = undefined;
    }
    doc._document = settled;
  }

export function documentDagSyncRebuildRemoteBatch<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  batch: RemoteChangeBatch<DocType, ChangesType>,
  frames = batch.applied.length,
): DocType {
    const provider = doc._crdtProvider;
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
      throw new Error(`Could not copy ${doc.documentPath} to settle a batch`);
    let [document] = rebuilt;
    for (const changes of sets.slice(applied).flat())
      document = provider.remoteChange(document, changes);
    return document;
  }

export function documentDagSyncRevertRemoteBatchFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  batch: RemoteChangeBatch<DocType, ChangesType>,
): void {
    const applied = [
      ...batch.applied[batch.current]!.values(),
      ...batch.trailing,
    ];
    batch.applied[batch.current]!.clear();
    doc._settleRemoteBatch(batch, () => {
      const provider = doc._crdtProvider;
      const before = doc._rebuildRemoteBatch(batch, batch.current);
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

export function documentDagSyncTrimKnownChanges<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): void {
    if (
      doc._isStateApplicationBlocked() ||
      !knownChangesNeedTrim(doc._hashes, doc._referencedAncestors)
    ) {
      return;
    }
    trimKnownChanges(
      doc._hashes,
      doc._referencedAncestors,
      retainedKnownChanges(
        doc._lastSyncMessage?.changeId,
        doc._lastSyncMessage?.changes,
        doc._latestSnapshot?.lastChangeNodeCID,
        doc._recentTips.map(({ cid }) => cid),
        doc._currentFrontier(),
      ),
    );
  }

export async function documentDagSyncSyncDocumentChanges<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeId: string | undefined,
  changes: CRDTChangeNode<ChangesType>,
  fetchOptions: DocumentChangeFetchOptions<DocumentKey> = {},
) {
    const signal = fetchOptions.signal;
    const assertStillActive = (): void => {
      throwIfLoadAborted(signal);
      doc._assertDocumentStateNotPoisoned();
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
    ].filter((cid) => !doc._referencedAncestors.has(cid));
    for (const cid of newlyReferencedAncestors) {
      doc._referencedAncestors.add(cid);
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
          (cid) => doc._hashes.has(cid),
        );
        const recordedDirectACLNodes = [...appliedDirectACLNodes].filter(
          ([cid]) => recordable.has(cid),
        );
        for (const [cid, kind] of [...recordedDirectACLNodes].reverse()) {
          doc._hashes.add(cid);
          doc._trackTip(cid, kind);
        }
        appliedDirectACLNodes.clear();
        const appliedReferences = collectReferencedAncestors(
          changeId,
          changes,
          new Set<string>(),
          (parentId) => parentId !== undefined && doc._hashes.has(parentId),
        );
        for (const cid of newlyReferencedAncestors) {
          if (!appliedReferences.has(cid)) {
            doc._referencedAncestors.delete(cid);
          }
        }
        const committedHashes = [
          ...recordedDirectACLNodes.map(([cid]) => cid),
          ...appliedMissingHashes,
        ];
        if (committedHashes.length > 0) {
          await doc._fireOrDeferRemoteUpdateHandlers(committedHashes);
        }
      }
      throw error;
    };

    // Only process hashes that we haven't seen yet.
    const newChangeEntries = await awaitLoadWork(
      doc._mergeSyncTree(
        changeId,
        changes,
        doc._lastSyncMessage && doc._lastSyncMessage.changeId,
        doc._hashes,
      ),
      signal,
    );
    assertStillActive();
    let authoredChanges:
      | Awaited<ReturnType<typeof doc._admitAuthoredChanges>>
      | undefined;
    try {
      authoredChanges = await doc._admitAuthoredChanges(
        changeId,
        newChangeEntries,
        signal,
      );
    } catch (error) {
      for (const cid of newlyReferencedAncestors)
        doc._referencedAncestors.delete(cid);
      throw error;
    }
    assertStillActive();

    // First apply changes that were sent directly.
    const batch = doc._remoteBatchFrame;
    const documentBeforeSync = doc._document;
    let newDocument = doc._document;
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
                doc._refusedChanges?.has(sentHash) === true ||
                !doc._holdsWaitingChange(newDocument, sentHash, bareChanges)
              ) {
                newDocument = doc._applyRemoteChanges(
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
              const merged = await doc._mergeRemoteACL(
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
        doc._revertRemoteBatchFrame(batch);
      } else if (newDocument !== documentBeforeSync) {
        doc._document =
          (doc._crdtProvider.cloneDocument
            ? doc._crdtProvider.cloneDocument(documentBeforeSync)
            : documentBeforeSync) ?? newDocument;
      }
      throw error;
    }
    for (const hash of authoredChanges?.rejected ?? [])
      doc._noteRefusedChange(hash);
    if (newDocumentHashes.length) {
      doc._document = newDocument;
      for (const hash of sentDocumentChanges.keys())
        doc._refusedChanges?.delete(hash);
      // A CRDT may buffer a change until its causal dependencies arrive.
      // Recording it now would let checkpoints and later deliveries treat it
      // as applied, so it waits until it integrates. A node that references a
      // waiting change in this tree waits with it, so later trees are still
      // walked down to that change. Its parents are kept, so it hides them
      // as heads once it is recorded.
      const kinds = new Map(newDocumentTips);
      const waitingHashes = new Set<string>(heldACLHashes);
      const waitingChanges = new Set<string>();
      for (const [hash, sentChanges] of sentDocumentChanges) {
        if (doc._hasIntegrated(sentChanges)) continue;
        waitingHashes.add(hash);
        waitingChanges.add(hash);
      }
      const waitingNodes = findInlineNodes(changeId, changes, waitingChanges);
      for (const hash of waitingChanges)
        doc._noteWaiting(
          hash,
          crdtDocumentChangeNode,
          sentDocumentChanges.get(hash),
          undefined,
          deliveredParents(waitingNodes.get(hash)),
        );
      doc._rememberWaitingNodes(waitingNodes);
      let recordable = new Set(
        newDocumentHashes.filter((hash) => !waitingHashes.has(hash)),
      );
      if (doc._waiting?.entries.size || doc._missingChanges?.size) {
        const held = selectAncestryClosedNodes(
          changeId,
          changes,
          recordable,
          (cid) => !doc._blocksReferences(cid),
        );
        for (const hash of recordable) {
          if (!held.has(hash)) doc._noteWaiting(hash, kinds.get(hash)!);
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
        doc._recordRemoteChange(newHash, kind);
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
        doc._trackTip(cid, kind);
      }
      if (recordedHashes.length > 0) {
        assertStillActive();
        await doc._fireOrDeferRemoteUpdateHandlers(recordedHashes);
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
          doc._getBlock(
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
        if (doc._snapshotCovered?.has(missingHash) === true) return;
        doc._noteMissingChange(missingHash);
        doc._antiEntropy?.missingChange(missingHash);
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
                ? doc._decodeBlock(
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
            doc._missingChanges?.delete(missingHash);
            switch (missingHashKind) {
              case crdtDocumentChangeNode: {
                let bareChanges: ChangesType;
                try {
                  bareChanges = await awaitLoadWork(
                    doc._admitAuthoredChange(missingChanges),
                    fetchSignal,
                  );
                } catch (error) {
                  if (error instanceof CRDTActorBindingError)
                    doc._noteRefusedChange(missingHash);
                  throw error;
                }
                assertWorkerActive();
                if (
                  doc._refusedChanges?.has(missingHash) === true ||
                  !doc._holdsWaitingChange(
                    doc._document,
                    missingHash,
                    bareChanges,
                  )
                ) {
                  doc._document = doc._applyRemoteChanges(
                    doc._document,
                    missingHash,
                    bareChanges,
                  );
                }
                doc._refusedChanges?.delete(missingHash);
                if (!doc._hasIntegrated(bareChanges)) {
                  doc._noteWaiting(
                    missingHash,
                    missingHashKind,
                    bareChanges,
                  );
                  continue;
                }
                doc._recordRemoteChange(missingHash, missingHashKind);
                integratedDocumentChanges++;
                doc._trackTip(missingHash, missingHashKind);
                break;
              }
              case crdtReaderChangeNode:
              case crdtWriterChangeNode: {
                if (
                  !(await doc._mergeRemoteACL(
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
                doc._recordRemoteChange(missingHash, missingHashKind);
                doc._trackTip(missingHash, missingHashKind);
                break;
              }
            }
            appliedMissingDocumentHashes[index] = missingHash;
            assertWorkerActive();
          } catch (error) {
            if (doc._bootstrapLoadApplicationState === 'poisoned') {
              if (!fetchController.signal.aborted) {
                fetchController.abort();
              }
              signalPoisonedWorkerPool();
              doc._assertDocumentStateNotPoisoned();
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
            if (fetched) doc._antiEntropy?.missingChange(missingHash);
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
            `Document ${doc.documentPath} has indeterminate authorization state; ` +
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
        await doc._fireOrDeferRemoteUpdateHandlers(appliedHashes);
      }
    }
    assertStillActive();

    // A change this message integrated may have been the dependency a
    // waiting change needed, whichever message delivered that change. A node
    // of this tree is held only once nothing it references here waits.
    const integratedLater = [
      ...(doc._mergedHeldACL?.splice(0) ?? []),
      ...(integratedDocumentChanges > 0
        ? doc._recordIntegratedWaitingChanges()
        : []),
      ...doc._settleDeliveredTree(
        changeId,
        changes,
        new Map(
          newChangeEntries
            .filter(([cid]) => doc._hashes.has(cid))
            .map(([cid, kind]) => [cid, kind]),
        ),
      ),
    ];
    if (integratedLater.length > 0) {
      await doc._fireOrDeferRemoteUpdateHandlers(integratedLater);
      assertStillActive();
    }

    // Only recorded nodes hide the heads they reference. A node left
    // unrecorded, such as a change still waiting for a dependency, references
    // nothing until it is recorded.
    if (newChangeEntries.some(([cid]) => !doc._hashes.has(cid))) {
      const recordedReferences = collectReferencedAncestors(
        changeId,
        changes,
        new Set<string>(),
        (parentId) => parentId !== undefined && doc._hashes.has(parentId),
      );
      for (const cid of newlyReferencedAncestors) {
        if (!recordedReferences.has(cid)) {
          doc._referencedAncestors.delete(cid);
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
    const servedId = doc._refreshServedTree(changeId, changes);
    doc._rememberTipNodes(changeId, changes);
    const adoptedFrameBytes =
      servedId !== undefined && doc._lastSyncMessage?.changeId === servedId
        ? fetchOptions.frameBytes
        : undefined;

    assertStillActive();
    if (doc._isStateApplicationBlocked()) {
      doc._bootstrapCompactionDeferred = true;
    } else {
      await doc._maybeCompact(undefined, adoptedFrameBytes);
    }
    doc._trimKnownChanges();
  }

export function documentDagSyncRefreshLastSyncMessageFromSync<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  receivedChangeId: string | undefined,
  receivedChanges: CRDTChangeNode<ChangesType>,
): void {
    // Defensive: if the incoming carries no root CID we cannot meaningfully
    // refresh the served frontier with it. (`computeServedFrontier` will
    // produce `[]` for the resulting `_lastSyncMessage` and we would simply
    // re-introduce the empty-served-frontier bug.)
    if (!receivedChangeId) return;

    const priorChangeId = doc._lastSyncMessage?.changeId;

    // Case 1: no prior cached message -- adopt the incoming. A relay peer
    // with no local changes otherwise serves an empty payload because
    // `_lastSyncMessage` is `undefined`.
    if (!priorChangeId) {
      doc._lastSyncMessage = {
        ...(doc._lastSyncMessage || { documentId: doc.documentPath, signatureContext: 'ordinary-sync-v1' as const }),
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
      doc._lastSyncMessage = {
        ...doc._lastSyncMessage!,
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

export function documentDagSyncCollectACLFromTree<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  node: CRDTChangeNode<ChangesType>,
  rootId?: string,
  prefetchedACLChanges?: ReadonlyMap<string, ChangesType>,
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
    const resolvedEntries =
      prefetchedACLChanges === undefined || prefetchedACLChanges.size === 0
        ? entries
        : entries.map((entry) => {
            if (
              entry.change !== undefined ||
              entry.nodeId === undefined ||
              (entry.kind !== crdtWriterChangeNode &&
                entry.kind !== crdtReaderChangeNode)
            ) {
              return entry;
            }
            const prefetched = prefetchedACLChanges.get(entry.nodeId);
            return prefetched === undefined
              ? entry
              : { ...entry, change: prefetched };
          });
    return {
      aclEntries: doc._orderACLAncestorsFirst(
        resolvedEntries.filter(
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

export async function documentDagSyncApplyCollectedACL<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  entries: readonly BoundedChangeTreeEntry<ChangesType>[],
  assertStillActive?: () => void,
  signal?: AbortSignal,
  signer?: string,
  mergedCids?: string[],
): Promise<void> {
    for (const { nodeId, kind, change } of entries) {
      assertStillActive?.();
      // A recorded ACL node is already merged.
      if (
        change === undefined ||
        (nodeId !== undefined && doc._hashes?.has(nodeId) === true)
      )
        continue;
      if (kind === crdtWriterChangeNode || kind === crdtReaderChangeNode) {
        const merged = await doc._mergeRemoteACL(
          kind,
          nodeId,
          change,
          signer,
          assertStillActive,
          signal,
        );
        if (merged && nodeId !== undefined) {
          mergedCids?.push(nodeId);
        }
      }
      assertStillActive?.();
    }
  }

export async function documentDagSyncMergeRemoteACL<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  kind: HeldACLKind,
  cid: string | undefined,
  changes: ChangesType,
  signer: string | undefined,
  assertStillActive?: () => void,
  signal?: AbortSignal,
): Promise<boolean> {
    let bare = changes;
    let author = signer;
    if (doc._aclActorBinding(doc._aclOf(kind)) !== undefined) {
      try {
        ({ changes: bare, signer: author } = await doc._admitACLChange(
          kind,
          changes,
        ));
      } catch (error) {
        if (!(error instanceof CRDTActorBindingError)) throw error;
        if (cid !== undefined) doc._noteWaiting(cid, kind, undefined, true);
        return false;
      }
    }
    let changed: boolean | void;
    try {
      changed = await doc._mergeACL(kind, bare, assertStillActive, signal);
    } catch (error) {
      if (!(error instanceof ACLMergeDependencyError)) throw error;
      if (cid === undefined) return false;
      // Hold without yielding: a concurrent merge that supplies the
      // dependency then finds this change held. One that already ran before
      // the hold is caught by `ready()`.
      doc._holdACLChange(kind, cid, bare, author, error.ready);
      if (error.ready?.() !== false) {
        await doc._mergeReadyHeldACL(kind, assertStillActive, signal);
      }
      return false;
    }
    if (cid !== undefined) doc._heldACL?.release(cid);
    if (changed !== false) {
      await doc._mergeReadyHeldACL(kind, assertStillActive, signal);
    }
    return true;
  }

export function documentDagSyncMergeACL<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  kind: HeldACLKind,
  changes: ChangesType,
  assertStillActive?: () => void,
  signal?: AbortSignal,
): Promise<boolean | void> {
    return kind === crdtWriterChangeNode
      ? doc._mergeWriters(changes, assertStillActive, signal)
      : doc._mergeReaders(changes, assertStillActive, signal);
  }

export function documentDagSyncHoldACLChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  kind: HeldACLKind,
  cid: string,
  changes: ChangesType,
  signer: string | undefined,
  ready: (() => boolean) | undefined,
): void {
    doc._noteWaiting(cid, kind, undefined, true);
    doc._heldACL ??= new HeldACLChanges();
    const held = doc._heldACL.get(cid);
    if (held !== undefined) {
      held.ready = ready;
      return;
    }
    let byteLength = Number.POSITIVE_INFINITY;
    try {
      byteLength = doc._changesSerializer.serializeChanges(changes).byteLength;
    } catch {}
    doc._heldACL.hold({
      cid,
      kind,
      changes,
      signer: signer ?? '',
      byteLength,
      ready,
    });
  }

export async function documentDagSyncMergeReadyHeldACL<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  kind: HeldACLKind,
  assertStillActive?: () => void,
  signal?: AbortSignal,
): Promise<void> {
    const held = doc._heldACL;
    if (held === undefined) return;
    for (let progressed = true; progressed;) {
      progressed = false;
      for (const entry of held.ready(kind)) {
        // Taken out first, so a concurrent drain cannot merge it as well.
        if (held.release(entry.cid) === undefined) continue;
        try {
          await doc._mergeACL(kind, entry.changes, assertStillActive, signal);
        } catch (error) {
          if (error instanceof ACLMergeDependencyError) {
            held.hold({ ...entry, ready: error.ready });
            continue;
          }
          if (!(error instanceof ACLMergeRejectedError)) throw error;
          continue;
        }
        doc._recordRemoteChange(entry.cid, kind);
        doc._trackTip(entry.cid, kind);
        (doc._mergedHeldACL ??= []).push(entry.cid);
        progressed = true;
      }
    }
  }

export function documentDagSyncApplyACLFromTree<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  node: CRDTChangeNode<ChangesType>,
): Promise<void> {
    const { aclEntries } = doc._collectACLFromTree(node);
    return doc._applyCollectedACL(aclEntries);
  }

export async function documentDagSyncMergeReaders<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changes: ChangesType,
  assertStillActive?: () => void,
  signal?: AbortSignal,
): Promise<boolean | void> {
    let applied = false;
    let changed: boolean | void = true;
    doc._readerMutationsInFlight = (doc._readerMutationsInFlight ?? 0) + 1;
    try {
      changed = await retryLoadACLConflict(async () => {
        if (doc._readerPublicationsInFlight > 0) {
          throw new Error(
            `Cannot merge a remote reader ACL change for ${doc.documentPath} ` +
              'while a staged local reader publication is in flight. Retry the ' +
              'sync through the document membership queue.',
          );
        }
        assertStillActive?.();
        return await doc._awaitACLMerge(
          () => doc._readers.merge(changes),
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
      doc._readerMutationsInFlight--;
      if (changed !== false)
        doc._readerACLVersion = (doc._readerACLVersion ?? 0) + 1;
    }
    if (!doc._isStateApplicationBlocked()) {
      doc._schedulePendingWelcomeDrain();
    }
    return changed;
  }

export async function documentDagSyncSync<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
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
    return doc._runStateMutation(async () => {
      const applied = await doc._syncUnlocked(detached, true, 'ordinary-sync-v1');
      if (applied) doc._confirmDeliveryByMessage(detached);
      return applied;
    });
  }

export async function documentDagSyncSyncGossipMessage<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  isActive: () => boolean,
  frameBytes?: number,
  frame?: Uint8Array,
): Promise<boolean> {
    let remoteFetches: RemoteBlockFetchScope | undefined;
    let prefetchedBlocks: ReadonlyMap<string, Uint8Array> | undefined;
    try {
      if (doc._unknownDeferredCids(message, false).length > 0) {
        const cids = await doc._runStateMutation(async () =>
          isActive() && (await doc._verifyOrdinarySyncSignature(message))
            ? doc._unknownDeferredCids(message, true)
            : undefined,
        );
        if (cids === undefined) return false;
        if (cids.length > 0) {
          // The scope starts no fetch after the prefetch, so the frame then
          // applies without the blocks it could not prefetch.
          remoteFetches = doc._blockFetches().begin();
          prefetchedBlocks = await remoteFetches.prefetch(
            cids,
            (cid, signal, consumeBytes) =>
              doc._readBlock(CID.parse(cid), { signal, consumeBytes }),
            LOAD_PREFETCH_MAX_CONCURRENCY,
          );
        }
      }
      return await doc._queueGossipFrame({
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

export async function documentDagSyncQueueGossipFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  queued: QueuedGossipFrame<ChangesType>,
): Promise<boolean> {
    const before = doc._mutationQueue.enqueued;
    let failed = false;
    const slot = doc._runStateMutation(async () => {
      if (queued.settled !== undefined) return;
      if (queued.position !== undefined)
        doc._queuedGossipFrames.delete(queued.position);
      try {
        await doc._applyGossipFrames(doc._claimQueuedGossipFrames(queued));
      } catch (error) {
        failed = true;
        throw error;
      }
    });
    if (
      doc._crdtProvider.remoteChangeBatch !== undefined &&
      doc._mutationQueue.enqueued === before + 1
    ) {
      queued.position = doc._mutationQueue.enqueued;
      doc._queuedGossipFrames.set(queued.position, queued);
    }
    try {
      await slot;
    } catch (error) {
      if (failed || queued.settled === undefined) {
        if (queued.position !== undefined)
          doc._queuedGossipFrames.delete(queued.position);
        throw error;
      }
    }
    const settled = queued.settled!;
    if ('error' in settled) throw settled.error;
    return settled.applied;
  }

export function documentDagSyncClaimQueuedGossipFrames<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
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
      const queued = doc._queuedGossipFrames.get(position);
      if (queued === undefined) break;
      bytes += queued.frameBytes ?? queued.frame?.byteLength ?? 0;
      if (bytes > MAX_BATCHED_GOSSIP_FRAME_BYTES) break;
      doc._queuedGossipFrames.delete(position);
      frames.push(queued);
    }
    return frames;
  }

export async function documentDagSyncApplyGossipFrames<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  frames: readonly QueuedGossipFrame<ChangesType>[],
): Promise<void> {
    let applied = 0;
    try {
      if (frames.length > 1) {
        const plan = await doc._planRemoteBatch(frames).catch(() => []);
        if (plan.length > 1) applied = await doc._applyRemoteBatch(plan);
      }
      if (applied === 0) {
        await doc._settleGossipFrame(frames[0]!);
        applied = 1;
      }
    } finally {
      for (const queued of frames.slice(Math.max(applied, 1)))
        if (queued.settled === undefined)
          doc._queuedGossipFrames.set(queued.position!, queued);
    }
  }

export function documentDagSyncAdmitsQueuedGossipFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): boolean {
    if (doc._beekemForkGuard?.acceptsWork === false) return false;
    try {
      doc._assertNoIncompleteBootstrapLoad();
      return true;
    } catch {
      return false;
    }
  }

export async function documentDagSyncSettleGossipFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  queued: QueuedGossipFrame<ChangesType>,
): Promise<void> {
    try {
      queued.settled = { applied: await doc._applyGossipFrame(queued) };
    } catch (error) {
      queued.settled = { error };
    }
  }

export async function documentDagSyncApplyGossipFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  queued: QueuedGossipFrame<ChangesType>,
): Promise<boolean> {
    const { message, isActive, frame } = queued;
    if (!isActive()) return false;
    const antiEntropy = doc._antiEntropy;
    const { changeId } = message;
    const newlyHeld =
      antiEntropy !== undefined &&
      changeId !== undefined &&
      !doc._holdsChange(changeId);
    const verified: { signer?: PublicKey } = {};
    const applied = await doc._syncUnlocked(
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
    if (applied && newlyHeld && isActive() && doc._holdsChange(changeId))
      antiEntropy.acknowledge();
    if (
      applied &&
      frame !== undefined &&
      verified.signer !== undefined &&
      isActive()
    )
      await doc._holdFrame(message, frame, verified.signer);
    return applied;
  }

export async function documentDagSyncPlanRemoteBatch<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  frames: readonly QueuedGossipFrame<ChangesType>[],
): Promise<PlannedGossipFrame<ChangesType>[]> {
    const plan: PlannedGossipFrame<ChangesType>[] = [];
    const known = new Set(doc._hashes);
    const bindings = new Map<string, CRDTSignedActorRegistration>();
    const actorBinding = doc._actorBinding();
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
        const tree = doc._collectACLFromTree(message.changes, changeId);
        if (
          tree.aclEntries.some(
            ({ nodeId }) => nodeId === undefined || !doc._hashes.has(nodeId),
          )
        )
          break;
        entries = mergeRemoteSyncTree(
          changeId,
          tree.changes,
          doc._lastSyncMessage?.changeId,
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
            doc._isWaiting(cid) ||
            doc._refusedChanges?.has(cid) === true ||
            doc._missingChanges?.has(cid) === true,
        )
      )
        break;
      queued.verdict ??= { authored: new Map() };
      const { verdict } = queued;
      if (verdict.writers !== doc._writerKeysVersion) {
        verdict.signed = await doc._verifyOrdinarySyncSignature(message);
        verdict.writers = doc._writerKeysVersion;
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
            authored = await doc._verifyAuthoredChange(sent!);
            verdict.authored.set(cid, authored);
          } else if (authored.binding !== undefined) {
            doc._actorBindings.check([authored.binding]);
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

export async function documentDagSyncApplyRemoteBatch<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  plan: readonly PlannedGossipFrame<ChangesType>[],
): Promise<number> {
    const base = doc._document;
    let prepared: readonly [DocType, number] | undefined;
    try {
      prepared = doc._crdtProvider.remoteChangeBatch!(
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
    doc._document = document;
    doc._remoteBatch = batch;
    const deferred: string[][] = [];
    doc._deferredRemoteUpdates = deferred;
    let index = 0;
    try {
      for (; index < count; index++) {
        if (!batch.active || (index > 0 && !doc._admitsQueuedGossipFrame()))
          break;
        batch.current = index;
        batch.applied[index] = new Map();
        batch.trailing = [];
        doc._remoteBatchFrame = batch;
        try {
          await doc._settleGossipFrame(plan[index]!.queued);
        } finally {
          doc._remoteBatchFrame = undefined;
        }
        const planned = [...batch.frames[index]!.keys()];
        if (
          batch.active &&
          planned.some((cid) => !batch.applied[index]!.has(cid))
        )
          doc._endRemoteBatch(batch);
      }
    } finally {
      try {
        doc._endRemoteBatch(batch);
      } finally {
        doc._deferredRemoteUpdates = undefined;
        for (const hashes of deferred)
          await doc._fireRemoteUpdateHandlers(hashes);
      }
    }
    return index;
  }

export async function documentDagSyncVerifyOrdinarySyncSignature<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
): Promise<boolean> {
    if (!doc._isSigningEnabled()) return true;
    const signature = message.signature;
    if (!signature) return false;
    const unsigned = doc._serializeUnsignedForVerification(
      message,
      'ordinary-sync-v1',
      MAX_SHARED_PROTOCOL_REQUEST_BYTES,
    );
    return (
      unsigned !== undefined &&
      (await doc._verifyWriterSignature(unsigned.raw, signature)) === true &&
      unsigned.unchanged()
    );
  }

export function documentDagSyncUnknownDeferredCids<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  validate: boolean,
): string[] {
    const { changeId, changes } = message;
    if (changeId === undefined || changes === undefined) return [];
    const boundary = validate
      ? message.snapshot?.lastChangeNodeCID
      : undefined;
    const known = boundary ? new Set(doc._hashes).add(boundary) : doc._hashes;
    try {
      return mergeRemoteSyncTree(
        changeId,
        validate ? doc._collectACLFromTree(changes, changeId).changes : changes,
        doc._lastSyncMessage?.changeId,
        known,
      )
        .filter(([, , change]) => change === undefined)
        .map(([cid]) => cid);
    } catch {
      return [];
    }
  }

export function documentDagSyncOrdersAfterLatestSnapshot<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  incoming: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>,
): boolean {
    return (
      !doc._latestSnapshot ||
      incoming.compactedCount > doc._latestSnapshot.compactedCount ||
      (incoming.compactedCount === doc._latestSnapshot.compactedCount &&
        String(incoming.lastChangeNodeCID ?? '') >
          String(doc._latestSnapshot.lastChangeNodeCID ?? ''))
    );
  }

export async function documentDagSyncSyncValidatedProtocolMessage<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  context: Extract<
      SyncMessageContext,
      'load-response-v4' | 'invitation-bootstrap-v1' | 'invitation-catch-up-v1'
    >,
  expectedWriterKeysVersion?: number,
): Promise<boolean> {
    return doc._runStateMutation(async () => {
      if (
        expectedWriterKeysVersion !== undefined &&
        (doc._writerKeysVersion !== expectedWriterKeysVersion ||
          doc._writerMutationsInFlight !== 0)
      ) {
        throw new _LoadWriterVersionConflictError();
      }
      return await doc._syncUnlocked(message, false, context);
    });
  }

export async function documentDagSyncSyncInvitationBootstrapWithKeychain<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  invitationKeychain: Keychain<ChangesType, DocumentKey>,
  beekem: BeeKEM,
  changeFetchOptions: DocumentChangeFetchOptions<DocumentKey> = {},
): Promise<boolean> {
    if (
      !doc.swarm.isPendingInvitationDocument(doc.documentPath, doc) ||
      doc._hashes.size > 0 ||
      doc._subscribed
    ) {
      return false;
    }
    const previousKeychain = doc._keychain;
    doc._keychain = invitationKeychain;
    try {
      const snapshotBoundaryBeforeSync =
        doc._latestSnapshot?.lastChangeNodeCID;
      const synced = await syncInvitationMessageCompletely(
        message,
        { has: (cid) => doc._isDelivered(cid) },
        () =>
          awaitLoadWork(
            doc._syncUnlocked(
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
          isSnapshotApplied: () => doc._holdsSnapshotFrom(message),
        },
      );
      if (!synced) {
        doc._keychain = previousKeychain;
        return false;
      }
      doc._beekem = beekem;
      doc._beekemInitialized = true;
      return true;
    } catch (error) {
      doc._keychain = previousKeychain;
      throw error;
    }
  }

export function documentDagSyncHoldsSnapshotFrom<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
): boolean {
    return (
      message.snapshot !== undefined &&
      doc._appliedSnapshotSource === message.snapshot
    );
  }

export function documentDagSyncSerializeUnsignedForVerification<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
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
        doc._syncMessageSerializer.serializeSyncMessage(unsigned),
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

export function documentDagSyncCountChangesAppliedAboveSnapshot<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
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
        doc._hashes.has(nodeId) &&
        !hashesBefore.has(nodeId)
      ) {
        counted.add(nodeId);
      }
    }
    return counted.size;
  }

export async function documentDagSyncSyncUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentDagSyncHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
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
      if (doc._bootstrapLoadApplicationState !== 'pending') {
        throw new Error(
          `Bootstrap sync for ${doc.documentPath} requires pending state`,
        );
      }
    } else {
      doc._assertNoIncompleteBootstrapLoad();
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
    if (message.documentId !== doc.documentPath) {
      return false;
    }
    const signature = message.signature;
    const signingEnabled = doc._isSigningEnabled();
    if (signingEnabled && !signature) {
      return false;
    }

    // Only serialize for signature verification -- skip when signing is disabled
    // to avoid expensive serialization of large messages.
    if (signingEnabled && verifySignature) {
      const unsigned = doc._serializeUnsignedForVerification(
        message,
        context,
        MAX_SHARED_PROTOCOL_REQUEST_BYTES,
      );
      if (unsigned === undefined) {
        return false;
      }
      if (
        (await awaitLoadWork(
          doc._verifyWriterSignature(unsigned.raw, signature!, verified),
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
      | ReturnType<typeof doc._collectACLFromTree>
      | undefined;
    const incomingChanges = message.changes;
    const incomingChangeId = message.changeId;
    if (incomingChanges !== undefined) {
      if (incomingChangeId === undefined) {
        throw new TypeError('Change tree is missing its root CID');
      }
      changeTreePreflight =
        changeFetchOptions.prefetchedACLChanges === undefined
          ? doc._collectACLFromTree(incomingChanges, incomingChangeId)
          : doc._collectACLFromTree(
              incomingChanges,
              incomingChangeId,
              changeFetchOptions.prefetchedACLChanges as ReadonlyMap<
                string,
                ChangesType
              >,
            );
    }
    assertStillActive();
    // Serialize the frame signer once, before any ACL merge, so holding an
    // ACL change never waits for it.
    const signer =
      verified.signer === undefined || changeTreePreflight?.hasACLNodes !== true
        ? undefined
        : await awaitLoadWork(
            doc._serializeFrameSigner(verified.signer),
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
        : doc._keychain.prepareMerge(keychainChanges);
    if (preparedKeychainMerge !== undefined) {
      const [liveCommitment, preparedCommitment] = await awaitLoadWork(
        Promise.all([
          doc._keychain.stateCommitment(),
          preparedKeychainMerge.stateCommitment(),
        ]),
        changeFetchOptions.signal,
      );
      if (!equalBytes(liveCommitment, preparedCommitment)) {
        console.warn(
          `Rejected keychain changes that would add keys to ${doc.documentPath}`,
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
    const mergedPrePassACLCids: string[] = [];
    if (changeTreePreflight && changeTreePreflight.aclEntries.length > 0) {
      await doc._admitACLEntries(
        incomingChangeId,
        changeTreePreflight.aclEntries,
        changeFetchOptions.signal,
      );
      assertStillActive();
      beginStateApplication();
      await doc._applyCollectedACL(
        changeTreePreflight.aclEntries,
        assertStillActive,
        changeFetchOptions.signal,
        signer,
        mergedPrePassACLCids,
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
          doc._markBootstrapStateApplicationPending();
        }
        console.error(
          `Failed to merge keychain changes in ${doc.documentPath}`,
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
        incomingId = await doc._snapshotId(incoming);
      } catch {
        console.warn(
          `Rejected snapshot for ${doc.documentPath}: malformed snapshot fields`,
        );
        return;
      }
      if (context === 'ordinary-sync-v1' && signingEnabled) {
        try {
          const stateBytes = doc._changesSerializer.serializeChanges(incoming.state);
          const payload = doc._buildSnapshotSignPayload(stateBytes, incoming.lastChangeNodeCID, incoming.timestamp, incoming.compactedCount, incoming.includes);
          if (await doc._verifySnapshotSignature(payload, incoming.signature)) {
            receivedSnapshotHint = await syncSnapshotHint(incoming.signature);
          }
        } catch {}
      }
      const held = await doc._snapshotsHeld();
      if (held.includes(incomingId)) {
        doc._appliedSnapshotSource = sourceSnapshot;
        return;
      }
      // The latest snapshot may be the only cover of history this replica
      // pruned, so only a snapshot that includes it replaces it. Any other
      // state is applied as well, and a writer then snapshots the merged state.
      const supersedes =
        doc._latestSnapshot === undefined ||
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
          const stateBytes = doc._changesSerializer.serializeChanges(incoming.state);
          const signPayload = doc._buildSnapshotSignPayload(
            stateBytes, incoming.lastChangeNodeCID, incoming.timestamp, incoming.compactedCount, incoming.includes,
          );
          snapshotSignatureValid = await awaitLoadWork(
            doc._verifySnapshotSignature(signPayload, incoming.signature),
            changeFetchOptions.signal,
          );
        } catch {
          console.warn(
            `Rejected snapshot for ${doc.documentPath}: malformed snapshot fields`,
          );
        }
      }
      let snapshotActors:
        | Awaited<ReturnType<typeof doc._verifySnapshotActors>>
        | undefined;
      if (!snapshotSignatureValid) {
        console.warn(
          `Rejected snapshot for ${doc.documentPath}: no authorized writer produced a valid signature`,
        );
      } else if (doc._actorBinding() !== undefined) {
        try {
          snapshotActors = await awaitLoadWork(
            doc._verifySnapshotActors(incoming.state),
            changeFetchOptions.signal,
          );
        } catch (error) {
          throwIfLoadAborted(changeFetchOptions.signal);
          snapshotSignatureValid = false;
          console.warn(
            `Rejected snapshot for ${doc.documentPath}: its actor manifest does not bind its state`,
          );
        }
        assertStillActive();
      }
      const merge =
        snapshotSignatureValid &&
        !supersedes &&
        !doc._snapshotUnsupported &&
        doc._crdtProvider.getSnapshot !== undefined &&
        (await retryLoadACLConflict(
          () => doc._writers.check(doc._userPublicKey),
          changeFetchOptions.signal,
        )) === true;
      assertStillActive();
      if (snapshotSignatureValid) {
        // Apply the snapshot state. Use applySnapshot when available (e.g.
        // Automerge save format differs from incremental changes), otherwise
        // fall back to remoteChange (works for Yjs where snapshots are valid updates).
        beginStateApplication();
        const state = snapshotActors?.state ?? incoming.state;
        doc._document = doc._crdtProvider.applySnapshot
          ? doc._crdtProvider.applySnapshot(doc._document, state)
          : doc._crdtProvider.remoteChange(doc._document, state);
        if (snapshotActors !== undefined)
          doc._actorBindings.record(
            snapshotActors.bindings,
            await doc._currentWriterAuthorities(),
          );
        const replace =
          supersedes || (!merge && doc._ordersAfterLatestSnapshot(incoming));
        const included = replace
          ? [...(incoming.includes ?? []), ...held]
          : [incomingId, ...(incoming.includes ?? []), ...held.slice(1)];
        doc._includedSnapshots = [...new Set(included)].slice(
          0,
          MAX_SNAPSHOT_INCLUDES,
        );
        if (replace) doc._latestSnapshot = incoming;
        if (merge) doc._snapshotMergePending = true;
        doc._appliedSnapshotSource = sourceSnapshot;
        appliedSnapshot = true;
        // Ensure our local document change count is at least as high as
        // the snapshot's compactedCount. This prevents re-triggering
        // compaction below the threshold after applying a remote snapshot.
        doc._documentChangeCount = Math.max(
          doc._documentChangeCount,
          incoming.compactedCount,
        );
        doc._changesSinceSnapshot = 0;
        // Mark the snapshot boundary CID as seen so _mergeSyncTree skips
        // it and all ancestor nodes. This prevents re-applying pre-snapshot
        // changes (which the snapshot already covers) and avoids inflating
        // _documentChangeCount / _changesSinceSnapshot.
        const previouslyCovered =
          replace && !supersedes ? undefined : doc._snapshotCovered;
        doc._snapshotCovered = previouslyCovered;
        if (incoming.lastChangeNodeCID) {
          doc._hashes.add(incoming.lastChangeNodeCID);
          const boundaryWaiting = doc._waiting?.entries.get(
            incoming.lastChangeNodeCID,
          );
          if (
            boundaryWaiting?.kind === crdtDocumentChangeNode &&
            boundaryWaiting.unmerged === undefined &&
            doc._refusedChanges?.has(incoming.lastChangeNodeCID) !== true
          )
            doc._waiting!.entries.delete(incoming.lastChangeNodeCID);
          const covered = collectCoveredBySnapshot(
            message.changeId,
            changeTreePreflight?.changes,
            incoming.lastChangeNodeCID,
          );
          doc._snapshotCovered =
            previouslyCovered === undefined
              ? covered
              : new Set([
                  ...[...previouslyCovered].filter((cid) =>
                    doc._hashes.has(cid),
                  ),
                  ...covered,
                ]);
          doc._stopWaitingFor(covered);
        }
        console.log(
          `Applied remote snapshot for ${doc.documentPath}: ${incoming.compactedCount} nodes compacted`,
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
      ? new Set(doc._hashes)
      : undefined;
    const documentChangeCountBeforeChanges = doc._documentChangeCount;

    // Full change sync: process all nodes (document + ACL) from the DAG.
    // ACL nodes applied in the pre-pass above will be re-merged idempotently.
    if (changeTreePreflight) {
      beginStateApplication();
      // An ordinary sync bounds the block fetches it starts. Loads and
      // invitations need every block and bound them with their own deadlines.
      const remoteFetches =
        context === 'ordinary-sync-v1' &&
        changeFetchOptions.remoteFetches === undefined
          ? doc._blockFetches().begin()
          : undefined;
      try {
        await doc._syncDocumentChanges(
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
      for (const cid of mergedPrePassACLCids) {
        doc._hashes.add(cid);
      }
      assertStillActive();
    }
    doc._antiEntropy?.remoteStateApplied();

    if (message.snapshot && snapshotAfterChanges) {
      await applyIncomingSnapshot(message.snapshot);
      assertStillActive();
    }
    // Waiting changes, whichever message delivered them, can depend on the
    // snapshot's history.
    const integratedBySnapshot: string[] = [];
    if (appliedSnapshot) {
      integratedBySnapshot.push(...doc._recordIntegratedWaitingChanges());
      if (changeTreePreflight) {
        integratedBySnapshot.push(
          ...doc._settleDeliveredTree(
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
            doc._referencedAncestors,
            (parentId) => parentId !== undefined && recorded.has(parentId),
          );
          doc._refreshServedTree(
            message.changeId,
            changeTreePreflight.changes,
          );
        }
      }
    }
    if (message.snapshot && snapshotAfterChanges && appliedSnapshot) {
      // Count only changes the snapshot does not cover, as if it had been
      // applied before the change sync.
      const newerChanges = doc._countChangesAppliedAboveSnapshot(
        message,
        hashesBeforeChanges!,
      );
      doc._documentChangeCount =
        Math.max(
          documentChangeCountBeforeChanges,
          message.snapshot.compactedCount,
        ) + newerChanges;
      doc._changesSinceSnapshot = newerChanges;
    }

    assertStillActive();
    if (appliedSnapshot) {
      await doc._fireOrDeferRemoteUpdateHandlers([
        ...integratedBySnapshot,
        ...(message.snapshot!.lastChangeNodeCID
          ? [message.snapshot!.lastChangeNodeCID]
          : []),
      ]);
    }
    if (receivedSnapshotHint) {
      assertStillActive();
      doc._knownSyncSnapshots.add(receivedSnapshotHint);
      if (doc._knownSyncSnapshots.size > 32) doc._knownSyncSnapshots.delete(doc._knownSyncSnapshots.values().next().value!);
    }
    if (doc._snapshotMergePending) {
      assertStillActive();
      if (doc._isStateApplicationBlocked()) {
        doc._bootstrapCompactionDeferred = true;
      } else {
        await doc._maybeCompact(changeFetchOptions.signal);
      }
    }
    return true;
  }
