import { CoordinatedDocument } from './coordinated-document.js';
import { unrefTimer } from './coordinated-transport-session.js';
import { listUnixFSFileBlocks } from './document-block-reader.js';
import { shouldPruneDocumentChildren } from './policy/graph-reachability.js';
import { shouldCompact } from './policy/maintenance.js';
import { MAX_SNAPSHOT_INCLUDES, buildSnapshotSignaturePayload, snapshotIdentity } from './snapshot-signature-payload.js';
import { canRetainGcCandidate, gcLeaseIsCurrent } from './policy/retention.js';
import type { DocumentCheckpointState } from './document-checkpoint.js';
import { retryLoadACLConflict, throwIfLoadAborted, type LoadResponseState } from './document-prepared-commit.js';
import { ADVERTISED_LOAD_RESPONSE_TTL_MS, AdvertisedLoadResponses } from './advertised-load-responses.js';
import { InvitationBootstrapRetention } from './invitation-bootstrap-retention.js';
import { RETAINED_TREE_HIGH_BYTES, RETAINED_TREE_KEEP_BYTES } from './gossip-frame.js';
import type { Peerborne } from './peerborne.js';
import { CRDTProvider } from './crdt-provider.js';
import { AuthProvider } from './auth-provider.js';
import { CRDTChangeNode, crdtChangeNodeDeferred, CRDTChangeNodeKind, crdtDocumentChangeNode, crdtReaderChangeNode, crdtWriterChangeNode } from './crdt-change-node.js';
import { CHANGE_TREE_COMPACTION_DEPTH, CHANGE_TREE_COMPACTION_KEEP, MAX_CHANGE_TREE_NODES, changeTreeDepth, collectBoundedChangeTree, snapshotBoundedChangeTree } from './change-tree-walk.js';
import { RecentTip, validateRemoteSyncTreeAliases } from './merkle-cross-links.js';
import { CRDTSyncMessage } from './crdt-sync-message.js';
import { ChangesSerializer } from './changes-serializer.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { CRDTSnapshotNode } from './snapshot-node.js';
import type { CompactionConfig } from './compaction-config.js';
import { collectLiveBlocks, describeGcFailure, filterDeletableCIDs } from './blockstore-gc.js';
import type { ACL } from './acl.js';
import { CID } from 'multiformats';
import { InvitationMembershipQueue } from './invitation-membership.js';
import { documentLoadResponseTimeoutMs } from './document-load-responder.js';
import type { RemoteChangeBatch } from './document-dag-sync.js';

export interface DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  _advertisedLoadResponseCache?: AdvertisedLoadResponses;
  _assertNoIncompleteBootstrapLoad(allowSetup?: boolean): void;
  _attachSnapshotActors(state: ChangesType): ChangesType;
  readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
  _buildSnapshotSignPayload(stateBytes: Uint8Array, lastChangeNodeCID: string, timestamp: number, compactedCount: number, includes?: readonly string[]): Uint8Array;
  _captureLoadResponseState(): LoadResponseState<ChangesType>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  _changesSinceSnapshot: number;
  _compactionConfig: CompactionConfig;
  _compactionInProgress: boolean;
  readonly _coordinated?: CoordinatedDocument<
    DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey
  >;
  _coverLoadResponsesUnlocked(): Promise<void>;
  _coverUnservableChangesUnlocked(complete?: boolean): Promise<number>;
  readonly _crdtProvider: CRDTProvider<
      DocType,
      ChangesType,
      ChangeFnType
    >;
  _document: DocType;
  _documentChangeCount: number;
  _endRemoteBatch(batch: RemoteChangeBatch<DocType, ChangesType>): void;
  _ensureCurrentUserCanWrite(): Promise<any>;
  _gcCandidates: Set<string>;
  _gcClosed: boolean;
  _gcInProgress?: Promise<void>;
  _gcLifecycle: object;
  _gcPrunedBlocks(prunedCIDs: Set<string>, lifecycle?: object): Promise<void>;
  _gcRequested: boolean;
  _hashes: Set<string>;
  _holdsBlock(cid: string): Promise<boolean>;
  _includedSnapshots?: string[];
  _invitationBootstrapRetention?: InvitationBootstrapRetention;
  _isSigningEnabled(): boolean;
  _isSnapshotServable(snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>): Promise<boolean>;
  _isStateApplicationBlocked(): boolean;
  _lastSnapshotMs?: number;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _loadCoverage?: Promise<void>;
  _loadCoverageNotBefore: number;
  _loadCoverageRequestedAt?: number;
  _loadCoverageTimer?: ReturnType<typeof setTimeout>;
  _loadResponsesInFlight: number;
  _mutationQueue: InvitationMembershipQueue;
  _nodeFrameBytes(node: CRDTChangeNode<ChangesType>): number;
  _ownBlocks: Set<string>;
  _pruneChanges(keepCount: number, depthBound?: boolean): Set<string>;
  _readerRevocationCount: number;
  _recentTips: RecentTip[];
  _remoteBatch?: RemoteChangeBatch<DocType, ChangesType>;
  _runStateMutation<T>(operation: () => Promise<T>, next?: boolean): Promise<T>;
  _sizeBoundKeepCount(): number;
  _snapshotCovered?: Set<string>;
  _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string>;
  _snapshotMergePending: boolean;
  _snapshotUnlocked(signal?: AbortSignal, depthBound?: boolean, boundedKeepCount?: unknown): Promise<CRDTSnapshotNode<ChangesType> | undefined>;
  _snapshotUnsupported: boolean;
  _snapshotsHeld(): Promise<string[]>;
  _startLoadCoverage(): void;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _tipNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  _trimKnownChanges(): void;
  _unservableChanges(complete?: boolean, state?: unknown): Promise<number>;
  readonly _userKey: PrivateKey;
  readonly _userPublicKey: PublicKey;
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

export const FRAME_CID_PLACEHOLDER = `bafy${'a'.repeat(60)}`;

export const FRAME_SIGNATURE_PLACEHOLDER = 'A'.repeat(1024);

export const MAX_SNAPSHOT_COMPACTED_COUNT = 0xffffffff;

export const snapshotIds = new WeakMap<object, Promise<string>>();

export const settledSnapshotIds = new WeakMap<object, string>();

export const LOAD_COVERAGE_INLINE_MS = 1_000;

export const LOAD_COVERAGE_START_MARGIN_MS = 2_000;

export const LOAD_COVERAGE_MIN_SPACING_MS = 1_000;

export const LOAD_COVERAGE_SPACING_FACTOR = 4;

export async function documentCompactionUnservableChanges<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  complete = false,
  state = doc._captureLoadResponseState(),
): Promise<number> {
    const { message, snapshot, hashes, covered } = state;
    const boundary = snapshot?.lastChangeNodeCID;
    const inline = new Set<string>();
    const cited = new Set<string>();
    if (message?.changes !== undefined) {
      for (const { nodeId, change } of collectBoundedChangeTree(
        message.changeId,
        message.changes,
        { stopBelowNodeIds: boundary ? new Set([boundary]) : undefined },
      ))
        if (nodeId !== undefined)
          (change === undefined ? cited : inline).add(nodeId);
      if (boundary !== undefined) {
        for (const { nodeId, kind, change } of collectBoundedChangeTree(
          message.changeId,
          message.changes,
        ))
          if (
            nodeId !== undefined &&
            (kind === crdtWriterChangeNode || kind === crdtReaderChangeNode)
          )
            (change === undefined ? cited : inline).add(nodeId);
      }
    }
    for (const cid of inline) cited.delete(cid);
    const servable = async (cid: string): Promise<boolean> =>
      cid === boundary ||
      inline.has(cid) ||
      (cited.has(cid) && (await doc._holdsBlock(cid)));
    let unservable =
      snapshot !== undefined && !(await doc._isSnapshotServable(snapshot))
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

export function documentCompactionCaptureLoadResponseState<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): LoadResponseState<ChangesType> {
    return {
      message: doc._lastSyncMessage,
      snapshot: doc._latestSnapshot,
      hashes: [...(doc._hashes ?? [])],
      covered: doc._snapshotCovered,
    };
  }

export async function documentCompactionCoverUnservableChangesUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  complete = false,
): Promise<number> {
    if ((await doc._unservableChanges(complete)) === 0) return 0;
    try {
      if ((await doc._writers.check(doc._userPublicKey)) === true)
        await doc._snapshotUnlocked();
    } catch {
      // Reported by the count below.
    }
    return doc._unservableChanges(complete);
  }

export async function documentCompactionCoverLoadResponsesUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<void> {
    const started = Date.now();
    try {
      await doc._coverUnservableChangesUnlocked(true);
    } finally {
      const finished = Date.now();
      doc._loadCoverageNotBefore = Math.max(
        doc._loadCoverageNotBefore,
        finished +
          Math.max(
            LOAD_COVERAGE_MIN_SPACING_MS,
            LOAD_COVERAGE_SPACING_FACTOR * (finished - started),
          ),
      );
    }
  }

export function documentCompactionCoversLoadInline<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  startedAt: number,
): boolean {
    const now = Date.now();
    return (
      now >= doc._loadCoverageNotBefore &&
      now - startedAt + (doc._lastSnapshotMs ?? 0) <= LOAD_COVERAGE_INLINE_MS
    );
  }

export async function documentCompactionRequestLoadCoverageUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  unservable: number,
): Promise<void> {
    if (
      doc._snapshotUnsupported ||
      doc._loadCoverageRequestedAt !== undefined ||
      doc._loadCoverage !== undefined ||
      (await doc._writers.check(doc._userPublicKey).catch(() => false)) !==
        true
    )
      return;
    console.log(
      `[${doc.documentPath}] Load responses cannot serve ${unservable} held changes until a background snapshot covers them`,
    );
    doc._loadCoverageRequestedAt = Date.now();
  }

export function documentCompactionStartLoadCoverage<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): void {
    const requestedAt = doc._loadCoverageRequestedAt;
    if (
      requestedAt === undefined ||
      doc._loadCoverage !== undefined ||
      doc._gcClosed
    )
      return;
    if (doc._loadCoverageTimer !== undefined)
      clearTimeout(doc._loadCoverageTimer);
    doc._loadCoverageTimer = undefined;
    const now = Date.now();
    const ready = Math.max(
      doc._loadCoverageNotBefore,
      requestedAt +
        Math.min(
          documentLoadResponseTimeoutMs(doc.swarm.config?.loadQuorumTimeoutMs) +
            LOAD_COVERAGE_START_MARGIN_MS,
          ADVERTISED_LOAD_RESPONSE_TTL_MS,
        ),
    );
    const latest = Math.max(ready, requestedAt + ADVERTISED_LOAD_RESPONSE_TTL_MS);
    const at = doc._loadResponsesInFlight > 0 ? latest : ready;
    if (at > now) {
      doc._loadCoverageTimer = setTimeout(() => {
        doc._loadCoverageTimer = undefined;
        doc._startLoadCoverage();
      }, at - now);
      unrefTimer(doc._loadCoverageTimer);
      return;
    }
    doc._loadCoverageRequestedAt = undefined;
    const coverage: Promise<void> = doc._runStateMutation(async () => {
      if (doc._gcClosed) return;
      console.log(
        `Taking a snapshot of ${doc.documentPath} that covers changes its load responses cannot serve`,
      );
      await doc._coverLoadResponsesUnlocked();
    })
      .catch(() => undefined)
      .finally(() => {
        if (doc._loadCoverage === coverage) doc._loadCoverage = undefined;
      });
    doc._loadCoverage = coverage;
  }

export function documentCompactionUncarriedACLTips<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Pick<
    DocumentCheckpointState,
    'aclTips' | 'aclTipChanges'
  > {
    const aclTips: DocumentCheckpointState['aclTips'] = [];
    const aclTipChanges: Uint8Array[] = [];
    for (const { cid, kind } of doc._recentTips) {
      const change = doc._tipNodes?.get(cid)?.node.change;
      if (
        change === undefined ||
        (kind !== crdtReaderChangeNode && kind !== crdtWriterChangeNode)
      )
        continue;
      aclTips.push([cid, kind]);
      aclTipChanges.push(doc._changesSerializer.serializeChanges(change));
    }
    return { aclTips, aclTipChanges };
  }

export async function documentCompactionMaybeCompact<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  signal?: AbortSignal,
  frameBytes = 0,
  uncovered = false,
) {
    // Each local change nests the retained tree one level deeper, so a writer
    // must compact before the tree reaches the serialization depth limit even
    // when periodic compaction is disabled.
    const canBound =
      !doc._snapshotUnsupported &&
      !doc._compactionInProgress &&
      doc._lastSyncMessage?.changes !== undefined;
    const depthBound =
      canBound &&
      changeTreeDepth(
        doc._lastSyncMessage!.changes!,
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
    const coverage = canBound && (uncovered || doc._snapshotMergePending);
    if (
      !depthBound &&
      !sizeBound &&
      !coverage &&
      !shouldCompact(
        doc._compactionConfig.enabled,
        doc._snapshotUnsupported,
        doc._compactionInProgress,
        doc._documentChangeCount,
        doc._changesSinceSnapshot,
        doc._compactionConfig.minChangesBeforeSnapshot,
        doc._compactionConfig.snapshotInterval,
      )
    )
      return;

    // Only writers can create snapshots; read-only peers must not attempt compaction.
    if (
      (await retryLoadACLConflict(
        () => doc._writers.check(doc._userPublicKey),
        signal,
      )) !== true
    ) {
      return;
    }
    throwIfLoadAborted(signal);
    if (doc._remoteBatch !== undefined)
      doc._endRemoteBatch(doc._remoteBatch);
    doc._compactionInProgress = true;
    try {
      await doc._snapshotUnlocked(
        signal,
        depthBound || sizeBound,
        oversized
          ? Math.min(CHANGE_TREE_COMPACTION_KEEP, doc._sizeBoundKeepCount())
          : undefined,
      );
    } catch (error) {
      // The triggering change is already published. A failed bounded
      // snapshot is retried by the next change instead of rolling it back.
      if (!(depthBound || sizeBound || coverage) || signal?.aborted)
        throw error;
      console.warn(
        `${depthBound ? 'Depth' : sizeBound ? 'Size' : 'Coverage'}-bound compaction failed for ${doc.documentPath}`,
      );
    } finally {
      doc._compactionInProgress = false;
    }
  }

export function documentCompactionChangeFrameBytes<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changes: ChangesType,
  kind: CRDTChangeNodeKind,
): number {
    return doc._nodeFrameBytes({ kind, change: changes });
  }

export function documentCompactionNodeFrameBytes<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  node: CRDTChangeNode<ChangesType>,
): number {
    return doc._syncMessageSerializer.serializeSyncMessage({
      documentId: doc.documentPath,
      signatureContext: 'ordinary-sync-v1',
      changeId: FRAME_CID_PLACEHOLDER,
      changes: node,
      signature: FRAME_SIGNATURE_PLACEHOLDER,
    }).byteLength;
  }

export function documentCompactionSizeBoundKeepCount<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): number {
    const root = doc._lastSyncMessage?.changes;
    if (root === undefined) return 1;
    let bytes = 0;
    let kept = 0;
    const queue: CRDTChangeNode<ChangesType>[] = [root];
    for (let index = 0; index < queue.length; index++) {
      const node = queue[index]!;
      if (node.change !== undefined) {
        bytes += doc._changesSerializer.serializeChanges(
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

export async function documentCompactionCompactRetainedTree<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<boolean> {
    if (doc._snapshotUnsupported || doc._compactionInProgress) return false;
    doc._compactionInProgress = true;
    try {
      return (
        (await doc._snapshotUnlocked(
          undefined,
          true,
          doc._sizeBoundKeepCount(),
        )) !== undefined
      );
    } catch {
      return false;
    } finally {
      doc._compactionInProgress = false;
    }
  }

export function documentCompactionPruneChanges<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  keepCount: number,
  depthBound = false,
): Set<string> {
    const prunedCIDs = new Set<string>();

    if (keepCount <= 0) {
      // Pruning everything (including root) is destructive and nonsensical; skip.
      return prunedCIDs;
    }
    if (!doc._lastSyncMessage?.changes || !doc._lastSyncMessage.changeId) {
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
      doc._lastSyncMessage.changeId,
      doc._lastSyncMessage.changes,
      {
        canonicalizeNodeId: (nodeId) => CID.parse(nodeId).toString(),
      },
    );
    validateRemoteSyncTreeAliases(
      doc._lastSyncMessage.changeId,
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
      `Pruned change tree for ${doc.documentPath}: kept ${documentNodesVisited} document nodes, pruned ${prunedCIDs.size} blocks`,
    );
    doc._lastSyncMessage = {
      ...doc._lastSyncMessage,
      changes: prunedRoot,
    };

    return prunedCIDs;
  }

export async function documentCompactionGcPrunedBlocks<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  prunedCIDs: Set<string>,
  lifecycle: object = doc._gcLifecycle,
): Promise<void> {
    if (doc._gcClosed || lifecycle !== doc._gcLifecycle) return;
    if (prunedCIDs.size === 0 && doc._gcCandidates.size === 0) return;
    if (prunedCIDs.size > MAX_CHANGE_TREE_NODES)
      throw new RangeError('Garbage collection candidate limit exceeded');
    const nextCandidates = new Set(doc._gcCandidates);
    for (const cid of prunedCIDs) {
      if (typeof cid === 'string' && !doc._ownBlocks.has(cid)) continue;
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
    doc._gcCandidates = nextCandidates;
    if (doc._gcInProgress) {
      doc._gcRequested = true;
      return doc._gcInProgress;
    }
    const run = (async () => {
      for (let pass = 0; pass < 2; pass++) {
        if (doc._gcClosed || lifecycle !== doc._gcLifecycle) break;
        doc._gcRequested = false;
        let reported = false;
        await collectLiveBlocks({
          exclusive: (operation) => doc._mutationQueue.run(operation),
          capture: () => {
            const message = doc._lastSyncMessage;
            const snapshot = doc._latestSnapshot;
            const root = message?.changes;
            const boundary = snapshot?.lastChangeNodeCID;
            const tips = doc._recentTips.map((tip) => ({ ...tip }));
            const isCurrent = () =>
              gcLeaseIsCurrent(
                doc._lastSyncMessage === message && message?.changes === root,
                doc._latestSnapshot === snapshot &&
                  snapshot?.lastChangeNodeCID === boundary,
                doc._recentTips.length === tips.length &&
                  tips.every(
                    (tip, index) =>
                      doc._recentTips[index].cid === tip.cid &&
                      doc._recentTips[index].kind === tip.kind,
                  ),
                !doc._gcClosed &&
                  doc._gcLifecycle === lifecycle &&
                  !doc._isStateApplicationBlocked(),
              );
            const protectedCids = [
              ...(boundary ? [boundary] : []),
              ...tips.map((tip) => tip.cid),
              ...(doc._advertisedLoadResponseCache?.protectedCids() ?? []),
              ...(doc._invitationBootstrapRetention?.protectedCids(
                doc._readerRevocationCount,
              ) ?? []),
            ];
            const candidates = [...doc._gcCandidates].filter((cid) =>
              doc._ownBlocks.has(cid),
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
          isPinned: (cid) => doc.swarm.heliaNode.pins.isPinned(CID.parse(cid)),
          remove: async (cid) => {
            // A change over one UnixFS chunk is a dag-pb root over leaves
            // this document wrote with it.
            const helia = doc.swarm.heliaNode;
            const root = CID.parse(cid);
            for (const block of await listUnixFSFileBlocks(helia, root))
              await helia.blockstore.delete(block);
            await helia.blockstore.delete(root);
          },
          completed: (cid, outcome) => {
            if (outcome !== 'deleted') return;
            doc._gcCandidates.delete(cid);
            doc._ownBlocks.delete(cid);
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
        if (!doc._gcRequested || doc._gcCandidates.size === 0) break;
      }
    })();
    doc._gcInProgress = run;
    try {
      await run;
    } finally {
      if (doc._gcInProgress === run) doc._gcInProgress = undefined;
    }
  }

export function documentCompactionBuildSnapshotSignPayload<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  stateBytes: Uint8Array,
  lastChangeNodeCID: string,
  timestamp: number,
  compactedCount: number,
  includes?: readonly string[],
): Uint8Array {
    return buildSnapshotSignaturePayload(
      doc.documentPath,
      stateBytes,
      lastChangeNodeCID,
      timestamp,
      compactedCount,
      includes,
    );
  }

export function documentCompactionSnapshotId<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  snapshot: CRDTSnapshotNode<ChangesType>,
): Promise<string> {
    let id = snapshotIds.get(snapshot);
    if (id === undefined) {
      try {
        id = snapshotIdentity(
          doc._buildSnapshotSignPayload(
            doc._changesSerializer.serializeChanges(snapshot.state),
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

export function documentCompactionHoldsSnapshotState<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  id: string,
): boolean {
    return (
      (doc._latestSnapshot !== undefined &&
        settledSnapshotIds.get(doc._latestSnapshot) === id) ||
      doc._includedSnapshots?.includes(id) === true
    );
  }

export async function documentCompactionSnapshotsHeld<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<string[]> {
    return [
      ...new Set([
        ...(doc._latestSnapshot === undefined
          ? []
          : [await doc._snapshotId(doc._latestSnapshot)]),
        ...(doc._includedSnapshots ?? []),
      ]),
    ].slice(0, MAX_SNAPSHOT_INCLUDES);
  }

export async function documentCompactionSnapshot<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<CRDTSnapshotNode<ChangesType> | undefined> {
    return doc._runStateMutation(() => doc._snapshotUnlocked());
  }

export async function documentCompactionCollectGarbage<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<Readonly<{ pending: number }>> {
    if (doc._gcClosed)
      throw new Error('Document garbage collection is closed');
    if (doc._coordinated || !doc._compactionConfig.gcAfterPrune)
      throw new Error('Document block garbage collection is not enabled');
    doc._assertNoIncompleteBootstrapLoad();
    await doc._gcPrunedBlocks(new Set());
    return Object.freeze({ pending: doc._gcCandidates.size });
  }

export async function documentCompactionSnapshotUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentCompactionHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  signal?: AbortSignal,
  depthBound = false,
  boundedKeepCount = CHANGE_TREE_COMPACTION_KEEP,
): Promise<CRDTSnapshotNode<ChangesType> | undefined> {
    const started = Date.now();
    const gcLifecycle = doc._gcLifecycle;
    await doc._ensureCurrentUserCanWrite();
    throwIfLoadAborted(signal);

    if (!doc._crdtProvider.getSnapshot) {
      console.warn('CRDTProvider does not implement getSnapshot(); compaction disabled.');
      doc._snapshotUnsupported = true;
      return undefined;
    }

    const state = doc._attachSnapshotActors(
      doc._crdtProvider.getSnapshot(doc._document),
    );
    const lastChangeNodeCID = doc._lastSyncMessage?.changeId ?? '';
    const timestamp = Date.now();

    // Create a deterministic, unambiguous binary payload to sign.
    // Use _documentChangeCount (document-kind changes only) rather than
    // _hashes.size (which includes ACL nodes) to keep the semantic consistent.
    // Binary layout with length prefixes avoids ambiguity and is efficient
    // for large state blobs (no JSON/Array.from overhead). The count is
    // advisory metadata, and an adopted remote snapshot can raise it to the
    // uint32 limit, so clamp it rather than let a later snapshot fail.
    const compactedCount = Math.min(
      doc._documentChangeCount,
      MAX_SNAPSHOT_COMPACTED_COUNT,
    );
    const stateBytes = doc._changesSerializer.serializeChanges(state);
    const includes = await doc._snapshotsHeld();
    const signPayload = doc._buildSnapshotSignPayload(
      stateBytes, lastChangeNodeCID, timestamp, compactedCount, includes,
    );
    const id = snapshotIdentity(signPayload);
    let signature: Uint8Array;
    if (doc._isSigningEnabled()) {
      signature = await doc._authProvider.sign(signPayload, doc._userKey);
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

    doc._latestSnapshot = snapshotNode;
    doc._includedSnapshots = includes;
    doc._snapshotMergePending = false;
    doc._snapshotCovered = new Set(doc._hashes);
    doc._changesSinceSnapshot = 0;

    // Prune old change nodes from the in-memory sync tree if configured.
    // The snapshot is NOT stored on _lastSyncMessage -- it is only included
    // in load/snapshot-load responses via _latestSnapshot, to avoid bloating
    // every incremental pubsub sync message with the full snapshot state.
    if (
      doc._lastSyncMessage &&
      (doc._compactionConfig.pruneAfterSnapshot || depthBound)
    ) {
      // A depth-bound prune keeps a fixed window of inline changes: enough
      // for lagging peers to heal from live traffic, and room to grow again.
      const prunedCIDs = doc._pruneChanges(
        depthBound ? boundedKeepCount : doc._compactionConfig.keepRecentNodes,
        depthBound,
      );
      // Every later frame carries the retained tree beside a change that may
      // use half a frame, so a tree still larger than that keeps only the
      // newest change.
      if (
        depthBound &&
        doc._lastSyncMessage.changes !== undefined &&
        doc._nodeFrameBytes(doc._lastSyncMessage.changes) >
          RETAINED_TREE_HIGH_BYTES
      )
        for (const cid of doc._pruneChanges(1, true)) prunedCIDs.add(cid);
      // The snapshot covers a pruned remote tip, so no later change carries
      // its history back into the tree.
      for (const cid of prunedCIDs) doc._tipNodes?.delete(cid);

      // Delete pruned blocks from the Helia blockstore asynchronously, but only
      // when explicitly opted-in via `gcAfterPrune`. Filter out any CIDs that
      // remain reachable from the post-prune sync tree (e.g. ACL nodes that
      // were re-attached as leaves) and the snapshot boundary CID itself.
      // Fire-and-forget: GC errors are logged but don't block snapshot creation.
      if (
        doc._compactionConfig.gcAfterPrune &&
        doc._compactionConfig.pruneAfterSnapshot &&
        doc._lastSyncMessage?.changes &&
        doc._lastSyncMessage.changeId
      ) {
        doc._gcPrunedBlocks(prunedCIDs, gcLifecycle).catch((error) => {
          console.error(
            `Document block garbage collection failed: ${describeGcFailure(error)}`,
          );
        });
      }
    }

    console.log(
      `Created snapshot for ${doc.documentPath}: ${snapshotNode.compactedCount} nodes compacted`,
    );
    doc._lastSnapshotMs = Date.now() - started;

    doc._trimKnownChanges();
    return snapshotNode;
  }
