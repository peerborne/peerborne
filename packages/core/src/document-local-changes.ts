import { CoordinatedDocument } from './coordinated-document.js';
import { AntiEntropy } from './anti-entropy.js';
import type { DocumentBlockReadOptions } from './document-block-reader.js';
import type { PostPublishCommit } from './document-prepared-commit.js';
import { GossipFrameLimitError, MAX_CHANGE_FRAME_BYTES, MAX_GOSSIP_SYNC_MESSAGE_BYTES } from './gossip-frame.js';
import { MemberPeers, NoDeliveryPeersError, publicationRecipients, syncMessageReferences } from './delivery-evidence.js';
import type { Peerborne } from './peerborne.js';
import { concatBytes } from './internal/bytes.js';
import { CRDTProvider, PartialLocalChangeError } from './crdt-provider.js';
import type { CRDTActorBinding, CRDTSignedActorRegistration } from './crdt-actor-binding.js';
import { AuthProvider } from './auth-provider.js';
import type { DocumentPayloadKind } from './document-payload-aad.js';
import { CRDTChangeNode, CRDTChangeNodeKind, crdtDocumentChangeNode } from './crdt-change-node.js';
import { carryRemoteSubtree, citedWithoutChanges, describedCids, MAX_CROSS_LINKS, RecentTip, selectCrossLinks } from './merkle-cross-links.js';
import { CRDTSyncMessage } from './crdt-sync-message.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import type { SyncMessageContext } from './sync-message-context.js';
import { BeeKEMForkQuarantine } from './beekem-fork-quarantine.js';
import { loadChangeBlock as lazyLoadChangeBlock } from './blockstore-gc.js';
import { ACLOperationInProgressError, type ACL } from './acl.js';
import type { Keychain } from './keychain.js';
import { CID } from 'multiformats';
import { InvitationMembershipQueue } from './invitation-membership.js';
import { deleteEntriesAfter } from './document-dag-sync.js';
import type { PeerborneDocumentChangeHandler, ChangeDeliveryFailure, PeerborneDocumentDeliveryFailureHandler, PeerborneDocumentDeliveryStateHandler } from './peerborne-document.js';

export interface DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined;
  _antiEntropy?: AntiEntropy;
  _appendRemoteUpdateNotificationTask(task: () => void | Promise<void>): void;
  _applyLocalChange(changeFn: ChangeFnType, message?: string): { changes: ChangesType; failure?: { error: unknown } };
  _assertNoIncompleteBootstrapLoad(allowSetup?: boolean): void;
  readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
  _authorLocalChange(changes: ChangesType): Promise<ChangesType>;
  readonly _beekemForkGuard?: BeeKEMForkQuarantine;
  _bootstrapLoadApplicationRevision: number;
  _bootstrapLoadApplicationState: | 'pristine'
    | 'pending'
    | 'complete'
    | 'poisoned';
  _changeCoordinated(change: ChangeFnType, message?: string): Promise<void>;
  _changeFrameBytes(changes: ChangesType, kind: CRDTChangeNodeKind): number;
  _changeUnlocked(changeFn: ChangeFnType, message?: string): Promise<any>;
  _changesSinceSnapshot: number;
  _closeDocument(): Promise<void>;
  _commitLocalChange(changeFn: ChangeFnType, message?: string): Promise<any>;
  _committing: boolean;
  _compactRetainedTree(): Promise<boolean>;
  _confirmDelivery(covered: ChangeDeliveryFailure | undefined): void;
  readonly _coordinated?: CoordinatedDocument<
    DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey
  >;
  readonly _crdtProvider: CRDTProvider<
      DocType,
      ChangesType,
      ChangeFnType
    >;
  _createSyncMessage(context: SyncMessageContext): CRDTSyncMessage<ChangesType>;
  _deferredRemoteUpdates?: string[][];
  _deliveryFailure?: ChangeDeliveryFailure;
  _deliveryFailureHandlers: {
    [id: string]: PeerborneDocumentDeliveryFailureHandler;
  };
  _deliveryStateHandlers: {
    [id: string]: PeerborneDocumentDeliveryStateHandler;
  };
  _dispatchUpdateHandlers(notification: DocumentUpdateNotification<DocType, PublicKey>, onFailure?: unknown): void;
  _document: DocType;
  _documentChangeCount: number;
  _endChangeUnlocked(message?: string): Promise<any>;
  _enqueueRemoteUpdateNotification(hashes: string[], handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[], initialConflict?: ACLOperationInProgressError): void;
  _ensureCurrentUserCanWrite(): Promise<any>;
  _fireLocalUpdateHandlers(hashes: string[], postPublishOperation?: string): Promise<any>;
  _fireRemoteUpdateHandlers(hashes: string[]): Promise<void>;
  _foundingPublication: boolean;
  _getBlock(hash: CID, options?: DocumentBlockReadOptions, getKey?: (keyID: Uint8Array) => DocumentKey | undefined): Promise<ChangesType>;
  _hashes: Set<string>;
  _holdsBlock(cid: string): Promise<boolean>;
  _inTransaction: boolean;
  _keychain: Keychain<ChangesType, DocumentKey>;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _localActor?: {
    readonly actor: string;
    readonly registration: CRDTSignedActorRegistration;
  };
  _localHandlers: {
    [id: string]: PeerborneDocumentChangeHandler<DocType, PublicKey>;
  };
  _makeChange(changes: ChangesType, kind?: CRDTChangeNodeKind, postPublishCommit?: PostPublishCommit): Promise<any>;
  _makeChangeOnce(changes: ChangesType, kind: CRDTChangeNodeKind, postPublishCommit?: PostPublishCommit): Promise<any>;
  _markDocumentStatePoisoned(): void;
  _maybeCompact(signal?: AbortSignal, frameBytes?: number, uncovered?: boolean): Promise<any>;
  readonly _memberPeers: MemberPeers;
  _mutationQueue: InvitationMembershipQueue;
  _nodeFrameBytes(node: CRDTChangeNode<ChangesType>): number;
  _oversizedEditClose?: Promise<void>;
  _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind): any;
  _pendingBootstrapRemoteUpdateHashes: Set<string>;
  _pendingChangeFns: ChangeFnType[];
  _prepareLocalActor(): Promise<void>;
  _prepareRemoteUpdateNotification(hashes: string[], handlers?: unknown): Promise<DocumentUpdateNotification<DocType, PublicKey>>;
  _putBlock(block: ChangesType, kind?: CRDTChangeNodeKind): Promise<string>;
  _readers: ACL<ChangesType, PublicKey>;
  _recentTips: RecentTip[];
  _referencedAncestors: Set<string>;
  _remoteHandlers: {
    [id: string]: PeerborneDocumentChangeHandler<DocType, PublicKey>;
  };
  _remoteUpdateNotificationTail?: Promise<void>;
  _reportDeliveryFailure(changeId: string, error: unknown): void;
  _reportLocalUpdateHandlerFailure(postPublishOperation?: string, asynchronous?: boolean): void;
  _restoreDocumentBeforeChange(original: DocType, thrown: unknown): unknown;
  _retireAfterOversizedLocalChange(error: GossipFrameLimitError): GossipFrameLimitError;
  _retireAfterUnrecoverableRollback(cause: unknown): Error;
  _retirementReason?: string;
  _runStateMutation<T>(operation: () => Promise<T>, next?: boolean): Promise<T>;
  _setDeliveryFailure(next: ChangeDeliveryFailure | undefined): void;
  _signAsWriter(message: CRDTSyncMessage<ChangesType>): Promise<string>;
  _snapshotCovered?: Set<string>;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _tipNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  _topic: string;
  _trackTip(cid: string, kind: CRDTChangeNodeKind): void;
  _writers: ACL<ChangesType, PublicKey>;
  readonly documentPath: string;
  getReaders(): Promise<PublicKey[]>;
  getWriters(): Promise<PublicKey[]>;
  readonly swarm: Peerborne<
      DocType,
      ChangesType,
      ChangeFnType,
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
}

export interface DocumentUpdateNotification<DocType, PublicKey> {
  readonly handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[];
  readonly document: DocType;
  readonly readers: PublicKey[];
  readonly writers: PublicKey[];
  readonly hashes: string[];
  readonly canDispatch?: () => boolean;
}

export function partialChangeCommitFailure(
  changeError: unknown,
  commitError: unknown,
): AggregateError {
  return new AggregateError(
    [changeError, commitError],
    'Change function failed, and committing its partial edit also failed',
  );
}

export function documentLocalChangesDispatchUpdateHandlers<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  notification: DocumentUpdateNotification<DocType, PublicKey>,
  onFailure = () =>
      console.error(`Remote update handler failed for ${doc.documentPath}`),
): void {
    for (const handler of notification.handlers) {
      if (
        doc._oversizedEditClose ||
        (doc._beekemForkGuard && !doc._beekemForkGuard.acceptsWork) ||
        notification.canDispatch?.() === false
      ) {
        return;
      }
      try {
        void Promise.resolve(
          handler(
            notification.document,
            [...notification.readers],
            [...notification.writers],
            [...notification.hashes],
          ) as void | Promise<void>,
        ).catch(onFailure);
      } catch {
        onFailure();
      }
    }
  }

export async function documentLocalChangesPrepareRemoteUpdateNotification<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  hashes: string[],
  handlers = Object.values(doc._remoteHandlers),
): Promise<DocumentUpdateNotification<DocType, PublicKey>> {
    if (handlers.length === 0) {
      return {
        handlers,
        document: doc._document,
        readers: [],
        writers: [],
        hashes,
      };
    }
    const [readers, writers] = await Promise.all([
      doc._readers.users(),
      doc._writers.users(),
    ]);
    // ACL implementations may reject overlapping operations, so keep at most
    // one read against the reader ACL in flight.
    const filteredWriters: PublicKey[] = [];
    for (const writer of writers) {
      if ((await doc._readers.check(writer)) !== true) {
        filteredWriters.push(writer);
      }
    }
    return {
      handlers,
      document: doc._document,
      readers: [...readers, ...filteredWriters],
      writers: [...writers],
      hashes: [...hashes],
    };
  }

export function documentLocalChangesAppendRemoteUpdateNotificationTask<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  task: () => void | Promise<void>,
): void {
    const previous = doc._remoteUpdateNotificationTail ?? Promise.resolve();
    let queued!: Promise<void>;
    queued = previous
      .then(task)
      .catch(() => {
        console.error(
          `Failed to prepare remote update notification for ${doc.documentPath}`,
        );
      })
      .finally(() => {
        if (doc._remoteUpdateNotificationTail === queued) {
          doc._remoteUpdateNotificationTail = undefined;
        }
      });
    doc._remoteUpdateNotificationTail = queued;
  }

export function documentLocalChangesEnqueueRemoteUpdateNotification<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  hashes: string[],
  handlers: PeerborneDocumentChangeHandler<DocType, PublicKey>[],
  initialConflict?: ACLOperationInProgressError,
): void {
    const capturedHashes = [...hashes];
    const capturedHandlers = [...handlers];
    doc._appendRemoteUpdateNotificationTask(async () => {
      let conflict = initialConflict;
      for (;;) {
        if (conflict) {
          await conflict.waitForSettlement();
          conflict = undefined;
        }
        try {
          await doc._mutationQueue.run(async () => {
            doc._assertNoIncompleteBootstrapLoad();
            const notification = await doc._prepareRemoteUpdateNotification(
              capturedHashes,
              capturedHandlers,
            );
            doc._dispatchUpdateHandlers(notification);
          });
          return;
        } catch (error) {
          if (!(error instanceof ACLOperationInProgressError)) throw error;
          conflict = error;
        }
      }
    });
  }

export async function documentLocalChangesFireRemoteUpdateHandlers<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  hashes: string[],
): Promise<void> {
    const handlers = Object.values(doc._remoteHandlers);
    if (handlers.length === 0) return;
    if (doc._remoteUpdateNotificationTail) {
      doc._enqueueRemoteUpdateNotification(hashes, handlers);
      return;
    }
    try {
      const notification = await doc._prepareRemoteUpdateNotification(
        hashes,
        handlers,
      );
      doc._dispatchUpdateHandlers(notification);
    } catch (error) {
      if (error instanceof ACLOperationInProgressError) {
        doc._enqueueRemoteUpdateNotification(hashes, handlers, error);
        return;
      }
      console.error(
        `Failed to prepare remote update notification for ${doc.documentPath}`,
      );
    }
  }

export async function documentLocalChangesFireOrDeferRemoteUpdateHandlers<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  hashes: string[],
) {
    if (doc._bootstrapLoadApplicationState === 'poisoned') {
      doc._pendingBootstrapRemoteUpdateHashes.clear();
      return;
    }
    if (doc._bootstrapLoadApplicationState === 'pending') {
      for (const hash of hashes) {
        doc._pendingBootstrapRemoteUpdateHashes.add(hash);
      }
      return;
    }
    if (doc._deferredRemoteUpdates !== undefined) {
      doc._deferredRemoteUpdates.push([...hashes]);
      return;
    }
    await doc._fireRemoteUpdateHandlers(hashes);
  }

export async function documentLocalChangesPrepareDeferredBootstrapRemoteUpdateNotification<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<
    DocumentUpdateNotification<DocType, PublicKey> | undefined
  > {
    if (doc._pendingBootstrapRemoteUpdateHashes.size === 0) return undefined;
    return doc._prepareRemoteUpdateNotification([
      ...doc._pendingBootstrapRemoteUpdateHashes,
    ]);
  }

export async function documentLocalChangesFireLocalUpdateHandlers<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  hashes: string[],
  postPublishOperation?: string,
) {
    const errors: unknown[] = [];
    for (const handler of Object.values(doc._localHandlers)) {
      try {
        const result = (handler as (
          current: DocType,
          readers: PublicKey[],
          writers: PublicKey[],
          hashes: string[],
        ) => unknown)(
          doc._document,
          await doc.getReaders(),
          await doc.getWriters(),
          hashes,
        );
        if (result !== undefined) {
          void Promise.resolve(result).catch(() => {
            doc._reportLocalUpdateHandlerFailure(
              postPublishOperation,
              true,
            );
          });
        }
      } catch (error) {
        errors.push(error);
      }
    }
    if (errors.length === 1) throw errors[0];
    if (errors.length > 1)
      throw new AggregateError(errors, 'Local update handlers failed');
  }

export function documentLocalChangesReportLocalUpdateHandlerFailure<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  postPublishOperation?: string,
  asynchronous = false,
): void {
    if (postPublishOperation) {
      console.error(
        `[${doc.documentPath}] ${postPublishOperation}: a local update ` +
          `handler failed after the ACL change was published and committed. ` +
          `The handler failure is not a retryable ACL publication failure.`,
      );
      return;
    }
    if (asynchronous) {
      console.error(
        `[${doc.documentPath}] an asynchronous local update handler failed ` +
          'after the change was published.',
      );
    }
  }

export async function documentLocalChangesMakeChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changes: ChangesType,
  kind: CRDTChangeNodeKind = crdtDocumentChangeNode,
  postPublishCommit?: PostPublishCommit,
) {
    // Every later frame carries this change inline, so one change may use at
    // most half a frame. Refuse it before a block is stored or signed.
    if (kind === crdtDocumentChangeNode) {
      const ownFrameBytes = doc._changeFrameBytes(changes, kind);
      if (ownFrameBytes > MAX_CHANGE_FRAME_BYTES)
        throw new GossipFrameLimitError(ownFrameBytes, MAX_CHANGE_FRAME_BYTES);
    }
    try {
      await doc._makeChangeOnce(changes, kind, postPublishCommit);
      return;
    } catch (error) {
      // No change within that limit is refused for retained size: the tree is
      // compacted and the change published again from scratch.
      if (
        !(error instanceof GossipFrameLimitError) ||
        !(await doc._compactRetainedTree())
      )
        throw error;
    }
    const compacted = doc._lastSyncMessage;
    try {
      await doc._makeChangeOnce(changes, kind, postPublishCommit);
    } catch (error) {
      // The snapshot holds the unpublished edit, so it cannot be discarded.
      if (
        kind !== crdtDocumentChangeNode ||
        error instanceof GossipFrameLimitError ||
        doc._lastSyncMessage !== compacted
      )
        throw error;
      throw doc._retireAfterUnrecoverableRollback(error);
    }
  }

export async function documentLocalChangesMakeChangeOnce<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changes: ChangesType,
  kind: CRDTChangeNodeKind,
  postPublishCommit?: PostPublishCommit,
) {
    // A staged ACL change does not mutate live authorization until publication
    // resolves. Every caller supplying `postPublishCommit` owns the shared
    // membership queue, so supported remote sync cannot interleave with these
    // snapshots. A rejected publication restores exactly this call's DAG
    // bookkeeping and cannot be attached as an ancestor or cross-link by a
    // later message. A commit exception also rolls back the DAG, but a generic
    // ACL may already have changed its backing state; that path poisons the
    // document instance rather than assuming the staged mutation was atomic.
    // The encrypted block itself may remain orphaned in the content-addressed
    // blockstore, but no in-memory DAG root points to it.
    // GossipSub does not expose an acknowledgement that distinguishes
    // "rejected before send" from "accepted by the transport, then rejected
    // locally." In that narrow delivery-ambiguous case a remote peer may have
    // applied a delta that this sender rolls back; a later sync/load must
    // reconcile it. This boundary prevents deterministic local reattachment,
    // not a distributed publish transaction.
    const lastSyncMessageBefore = doc._lastSyncMessage;
    const recentTipsBefore = [...doc._recentTips];
    const newlyReferencedAncestors: string[] = [];
    let hash = '';
    let hashWasKnown = false;
    let commitResolved = false;
    let publishedBytes = 0;
    let uncoveredTip = false;
    let reachedNoMember = false;
    try {
      // Store changes in blockstore.
      hash = await doc._putBlock(changes, kind);
      hashWasKnown = doc._hashes.has(hash);
      doc._hashes.add(hash);

      // Send new message.
      const updateMessage = doc._createSyncMessage('ordinary-sync-v1');
      const changeNode: CRDTChangeNode<ChangesType> = { kind, change: changes };
      const primaryParentId = updateMessage.changeId;
      if (primaryParentId && updateMessage.changes) {
        // Primary back-pointer: include the previous head's subtree inline so
        // peers can apply our change without an extra round-trip for the parent.
        changeNode.children = {};
        changeNode.children[primaryParentId] = updateMessage.changes;

        // Cross-links (Merkle CRDT paper §VI.B.e): additionally reference other
        // recent tips so a peer who missed an intermediate message can still
        // discover the missing CID via a later message. A tip whose block
        // this replica stores is emitted as a *deferred* leaf (no `change`,
        // no `children`), which receivers that lack it fetch in
        // `_syncDocumentChanges`. A replica stores only the blocks of its own
        // changes and of those it fetched, so a remote tip delivered inline
        // is carried inline instead, with the delivered history this tree
        // does not carry yet, within the frame a change may use. When that
        // history is gone, as after a restore, or does not fit, the tip is
        // not cited at all: no peer could be relied on to serve it once its
        // author leaves. A snapshot then covers it.
        const crossLinkTips = selectCrossLinks(
          doc._recentTips,
          primaryParentId,
          hash,
          MAX_CROSS_LINKS,
        );
        const stored = await Promise.all(
          crossLinkTips.map(({ cid }) => doc._holdsBlock(cid)),
        );
        let carried: Set<string> | undefined;
        let inlineBytes: number | undefined;
        for (const [index, tip] of crossLinkTips.entries()) {
          // Skip if the tip is already a direct child of the new change node.
          if (changeNode.children[tip.cid]) continue;
          if (stored[index]) {
            changeNode.children[tip.cid] = { kind: tip.kind };
            continue;
          }
          carried ??= describedCids(primaryParentId, updateMessage.changes);
          if (carried.has(tip.cid)) continue;
          const tipNode = doc._tipNodes?.get(tip.cid)?.node;
          if (tipNode !== undefined) {
            const held = new Set<string>();
            for (const cid of citedWithoutChanges(tip.cid, tipNode))
              if (!carried.has(cid) && (await doc._holdsBlock(cid)))
                held.add(cid);
            const copy = carryRemoteSubtree(tip.cid, tipNode, carried, held);
            const tipBytes = doc._nodeFrameBytes(copy);
            inlineBytes ??= doc._changeFrameBytes(changes, kind);
            if (inlineBytes + tipBytes <= MAX_CHANGE_FRAME_BYTES) {
              inlineBytes += tipBytes;
              changeNode.children[tip.cid] = copy;
              for (const cid of describedCids(tip.cid, copy)) carried.add(cid);
              continue;
            }
          }
          if (doc._snapshotCovered?.has(tip.cid) !== true) uncoveredTip = true;
        }
      }
      updateMessage.changeId = hash;
      updateMessage.changes = changeNode;

      // Record every CID this new change references as a parent / cross-link
      // target. The primary parent and all cross-link tips become *referenced
      // ancestors* and drop out of `_currentFrontier()`. Walks just the new
      // `changeNode` (not the full inherited subtree below it) because the
      // inherited subtree's ancestor relationships were already recorded
      // when each of those nodes was created or applied.
      if (changeNode.children) {
        for (const childCid of Object.keys(changeNode.children)) {
          if (!doc._referencedAncestors.has(childCid)) {
            newlyReferencedAncestors.push(childCid);
          }
          doc._referencedAncestors.add(childCid);
        }
      }

      // Track this new tip for future cross-linking. The primary parent is
      // also retained -- it's the immediate predecessor of *this* tip and may
      // still be useful as a cross-link target for the *next* change if a
      // later remote sync arrives in between.
      doc._trackTip(hash, kind);

      // Sign new message.
      updateMessage.signature = await doc._signAsWriter(updateMessage);

      const serializedUpdate =
        doc._syncMessageSerializer.serializeSyncMessage(updateMessage);
      // GossipSub would silently drop a longer frame; this happens only when
      // compaction could not bound the retained tree. It is rolled back below
      // before the change becomes part of the retained tree.
      if (serializedUpdate.byteLength > MAX_GOSSIP_SYNC_MESSAGE_BYTES) {
        throw new GossipFrameLimitError(
          serializedUpdate.byteLength,
          MAX_GOSSIP_SYNC_MESSAGE_BYTES,
        );
      }
      publishedBytes = serializedUpdate.byteLength;
      if (!postPublishCommit) {
        doc._lastSyncMessage = updateMessage;
      }

      // Encrypt sync message.
      const [documentKeyID, documentKey] = await doc._keychain.current();
      if (!documentKey) {
        throw new Error(`Document ${doc.documentPath} has an empty keychain!`);
      }
      const { nonce, data } = await doc._authProvider.encrypt(
        serializedUpdate,
        documentKey,
        doc._payloadAAD(documentKeyID, 'frame'),
      );
      if (!nonce) {
        throw new Error(`Failed to encrypt sync message! Nonce cannot be empty`);
      }
      const publication: unknown =
        await doc.swarm.heliaNode.libp2p.services.pubsub.publish(
          doc._topic,
          concatBytes([documentKeyID, nonce, data]),
        );
      const recipients = publicationRecipients(
        publication,
        doc.swarm.heliaNode.libp2p.peerId?.toString(),
      );
      reachedNoMember =
        recipients !== undefined && !doc._memberPeers.includesAny(recipients);
      if (!reachedNoMember) doc._setDeliveryFailure(undefined);
      // Recorded once the founder frame is out, so a failure after this point
      // cannot let a retry found a second document under a new key.
      if (doc._foundingPublication)
        doc.swarm.recordFoundedDocument(doc.documentPath);
      // This is the sole live-authorization commit point for staged writer
      // changes: publication has resolved, but no local observer has run yet.
      if (postPublishCommit) {
        try {
          postPublishCommit.commit();
        } catch (error) {
          // Custom ACL providers may mutate partially before throwing. The DAG
          // rollback below cannot prove their backing authorization reverted,
          // so every commit exception makes this instance unusable.
          doc._markDocumentStatePoisoned();
          throw error;
        }
      }
      if (postPublishCommit) {
        doc._lastSyncMessage = updateMessage;
      }
      commitResolved = true;
    } catch (error) {
      if (
        (postPublishCommit || error instanceof GossipFrameLimitError) &&
        !commitResolved
      ) {
        if (hash && !hashWasKnown) {
          doc._hashes.delete(hash);
        }
        for (const childCid of newlyReferencedAncestors) {
          doc._referencedAncestors.delete(childCid);
        }
        doc._recentTips = recentTipsBefore;
        doc._lastSyncMessage = lastSyncMessageBefore;
      }
      // A document change already in the retained tree is committed locally
      // when encryption or publication fails: the next frame carries it
      // inline, and sync and load responses serve it.
      if (postPublishCommit || doc._lastSyncMessage === lastSyncMessageBefore)
        throw error;
      doc._reportDeliveryFailure(hash, error);
    }
    if (reachedNoMember)
      doc._reportDeliveryFailure(hash, new NoDeliveryPeersError());

    // Fire change handlers. Once the staged commit above succeeds, handler
    // failures are observer failures rather than retryable ACL publication
    // failures. Report them, but preserve the successful membership result.
    // A document change is still counted and compacted before its handler
    // failure is thrown, so a failing handler cannot grow the retained tree.
    let handlerFailure: { error: unknown } | undefined;
    try {
      await doc._fireLocalUpdateHandlers(
        [hash],
        postPublishCommit?.operation,
      );
    } catch (error) {
      if (postPublishCommit)
        doc._reportLocalUpdateHandlerFailure(postPublishCommit.operation);
      else handlerFailure = { error };
    }

    // Track document changes for compaction. Membership nodes deepen the
    // retained tree too, so every kind reaches the depth bound.
    if (kind === crdtDocumentChangeNode) {
      doc._documentChangeCount++;
      doc._changesSinceSnapshot++;
    }
    try {
      await doc._maybeCompact(undefined, publishedBytes, uncoveredTip);
    } catch (error) {
      throw handlerFailure
        ? new AggregateError(
            [handlerFailure.error, error],
            'A local update handler and compaction failed after the change was committed',
          )
        : error;
    }
    if (handlerFailure) throw handlerFailure.error;
  }

export function documentLocalChangesReportDeliveryFailure<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeId: string,
  error: unknown,
): void {
    const failure: ChangeDeliveryFailure = Object.freeze({
      documentPath: doc.documentPath,
      changeId,
      error,
    });
    doc._setDeliveryFailure(failure);
    const report = () =>
      console.error(`[${doc.documentPath}] a delivery failure handler failed.`);
    for (const handler of Object.values(doc._deliveryFailureHandlers)) {
      try {
        const result: unknown = handler(failure);
        if (result !== undefined) void Promise.resolve(result).catch(report);
      } catch {
        report();
      }
    }
  }

export function documentLocalChangesSetDeliveryFailure<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  next: ChangeDeliveryFailure | undefined,
): void {
    if (doc._deliveryFailure === next) return;
    doc._deliveryFailure = next;
    for (const handler of Object.values(doc._deliveryStateHandlers)) {
      try {
        const result: unknown = handler(next);
        if (result !== undefined)
          void Promise.resolve(result).catch(() =>
            console.error(`[${doc.documentPath}] a delivery state handler failed.`),
          );
      } catch {
        console.error(`[${doc.documentPath}] a delivery state handler failed.`);
      }
    }
  }

export function documentLocalChangesConfirmDelivery<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  covered: ChangeDeliveryFailure | undefined,
): void {
    if (covered !== undefined && doc._deliveryFailure === covered)
      doc._setDeliveryFailure(undefined);
  }

export function documentLocalChangesNoteMemberPeer<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  peer: string,
): void {
    doc._antiEntropy?.memberPeer(peer);
    doc._memberPeers.note(peer);
  }

export function documentLocalChangesConfirmDeliveryByMessage<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
): void {
    const pending = doc._deliveryFailure;
    if (pending !== undefined && syncMessageReferences(message, pending.changeId))
      doc._confirmDelivery(pending);
  }

export function documentLocalChangesStartChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
) {
    doc._assertNoIncompleteBootstrapLoad();
    if (doc._inTransaction) {
      throw new Error('Transaction already in progress');
    }
    doc._inTransaction = true;
    doc._pendingChangeFns = [];
  }

export function documentLocalChangesAddChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeFn: ChangeFnType,
) {
    doc._assertNoIncompleteBootstrapLoad();
    if (!doc._inTransaction) {
      throw new Error('No transaction in progress. Call startChange() first.');
    }
    if (doc._committing) {
      throw new Error('Cannot add changes while endChange() is committing.');
    }
    doc._pendingChangeFns.push(changeFn);
  }

export async function documentLocalChangesEndChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message?: string,
) {
    if (doc._coordinated) {
      if (!doc._inTransaction || doc._committing)
        throw new Error('No available document transaction');
      const pending = [...doc._pendingChangeFns];
      doc._inTransaction = false;
      doc._pendingChangeFns = [];
      doc._committing = true;
      try {
        if (pending.length)
          await doc._changeCoordinated(
            ((doc: unknown) => {
              for (const change of pending)
                (change as (doc: unknown) => void)(doc);
            }) as ChangeFnType,
            message,
          );
      } finally {
        doc._committing = false;
      }
      return;
    }
    return doc._runStateMutation(() => doc._endChangeUnlocked(message));
  }

export async function documentLocalChangesEndChangeUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message?: string,
) {
    if (!doc._inTransaction) {
      throw new Error('No transaction in progress. Call startChange() first.');
    }
    if (doc._committing) {
      throw new Error('endChange() is already in progress. Await the previous call.');
    }

    // Snapshot pending fns so late addChange() calls during await don't
    // unpredictably modify the batch being committed.
    const pendingFns = [...doc._pendingChangeFns];
    if (pendingFns.length === 0) {
      doc._inTransaction = false;
      doc._pendingChangeFns = [];
      return;
    }

    doc._committing = true;
    try {
      await doc._ensureCurrentUserCanWrite();

      // Compose all queued change functions into a single localChange call
      // to produce one atomic delta. This ensures providers like Automerge
      // (which return incremental deltas) don't drop earlier changes.
      const composedFn = ((doc: any) => {
        for (const fn of pendingFns) {
          (fn as any)(doc);
        }
      }) as ChangeFnType;
      await doc._commitLocalChange(composedFn, message);
    } finally {
      doc._inTransaction = false;
      doc._pendingChangeFns = [];
      doc._committing = false;
    }
  }

export async function documentLocalChangesChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeFn: ChangeFnType,
  message?: string,
) {
    if (doc._coordinated) {
      if (doc._inTransaction)
        throw new Error('Cannot change during an active transaction');
      return doc._changeCoordinated(changeFn, message);
    }
    return doc._runStateMutation(() =>
      doc._changeUnlocked(changeFn, message),
    );
  }

export async function documentLocalChangesChangeUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeFn: ChangeFnType,
  message?: string,
) {
    if (doc._inTransaction) {
      throw new Error('Cannot call change() during an active transaction. Use addChange() instead.');
    }
    await doc._ensureCurrentUserCanWrite();
    await doc._commitLocalChange(changeFn, message);
  }

export async function documentLocalChangesCommitLocalChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeFn: ChangeFnType,
  message?: string,
) {
    await doc._prepareLocalActor();
    const originalDocument = doc._document;
    const hashSizeBefore = doc._hashes.size;
    const referencedAncestorsSizeBefore = doc._referencedAncestors.size;
    const lastSyncSnapshot = doc._lastSyncMessage;
    const changeCountSnapshot = doc._documentChangeCount;
    const compactionCountSnapshot = doc._changesSinceSnapshot;
    const recentTipsSnapshot = [...doc._recentTips];

    const { changes, failure } = doc._applyLocalChange(changeFn, message);
    try {
      await doc._makeChange(await doc._authorLocalChange(changes));
    } catch (error) {
      const commitError =
        error instanceof GossipFrameLimitError
          ? doc._retireAfterOversizedLocalChange(error)
          : error;
      const thrown = failure
        ? partialChangeCommitFailure(failure.error, commitError)
        : commitError;
      if (doc._lastSyncMessage !== lastSyncSnapshot) throw thrown;
      deleteEntriesAfter(doc._hashes, hashSizeBefore);
      deleteEntriesAfter(
        doc._referencedAncestors,
        referencedAncestorsSizeBefore,
      );
      doc._lastSyncMessage = lastSyncSnapshot;
      doc._documentChangeCount = changeCountSnapshot;
      doc._changesSinceSnapshot = compactionCountSnapshot;
      doc._recentTips = recentTipsSnapshot;
      throw doc._restoreDocumentBeforeChange(originalDocument, thrown);
    }
    if (failure) throw failure.error;
  }

export function documentLocalChangesRestoreDocumentBeforeChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  original: DocType,
  thrown: unknown,
): unknown {
    // A retired instance is closed and keeps its document.
    if (doc._oversizedEditClose) return thrown;
    const copies = doc._crdtProvider.cloneDocument !== undefined;
    // A provider that copies returns its input only for an empty change. One
    // that does not copy returned the document it edited in place.
    if (doc._document === original)
      return copies ? thrown : doc._retireAfterUnrecoverableRollback(thrown);
    const restored = doc._crdtProvider.cloneDocument
      ? doc._crdtProvider.cloneDocument(original)
      : original;
    if (restored === undefined)
      return doc._retireAfterUnrecoverableRollback(thrown);
    doc._document = restored;
    return thrown;
  }

export function documentLocalChangesRetireAfterUnrecoverableRollback<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cause: unknown,
): Error {
    doc._retirementReason =
      `Document ${doc.documentPath} was retired because a failed change ` +
      'could not be rolled back; open a fresh instance from accepted state ' +
      'before continuing';
    doc._bootstrapLoadApplicationRevision++;
    doc._oversizedEditClose ??= Promise.resolve().then(() =>
      doc._closeDocument(),
    );
    void doc._oversizedEditClose.catch(() => {});
    return new Error(doc._retirementReason, { cause });
  }

export function documentLocalChangesRetireAfterOversizedLocalChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  error: GossipFrameLimitError,
): GossipFrameLimitError {
    doc._bootstrapLoadApplicationRevision++;
    doc._oversizedEditClose ??= Promise.resolve().then(() =>
      doc._closeDocument(),
    );
    void doc._oversizedEditClose.catch(() => {});
    return new GossipFrameLimitError(error.byteLength, error.limit, true);
  }

export function documentLocalChangesApplyLocalChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  changeFn: ChangeFnType,
  message?: string,
): { changes: ChangesType; failure?: { error: unknown } } {
    const binding = doc._actorBinding();
    if (
      binding !== undefined &&
      doc._localActor !== undefined &&
      binding.localActor(doc._document) !== doc._localActor.actor
    )
      doc._document = binding.setLocalActor(
        doc._document,
        doc._localActor.actor,
      );
    try {
      const [document, changes] = doc._crdtProvider.localChange(
        doc._document,
        message || '',
        changeFn,
      );
      doc._document = document;
      return { changes };
    } catch (error) {
      if (!(error instanceof PartialLocalChangeError)) throw error;
      const partial = error as PartialLocalChangeError<DocType, ChangesType>;
      doc._document = partial.document;
      return { changes: partial.changes, failure: { error: partial.cause } };
    }
  }

export function documentLocalChangesHistorySize<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): number {
    doc._assertNoIncompleteBootstrapLoad();
    return doc._hashes.size;
  }

export async function documentLocalChangesLoadChangeBlock<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): Promise<ChangesType | undefined> {
    doc._assertNoIncompleteBootstrapLoad();
    const changes = await lazyLoadChangeBlock<CID, ChangesType>(
      cid,
      doc._hashes,
      (c) => CID.parse(c),
      (parsedCID) => doc._getBlock(parsedCID),
      // Intentionally no-op onMissing: missing-after-GC is an expected outcome
      // for the lazy-load path (audit UIs, diff viewers) and should not spam
      // logs. Callers that want visibility can detect `undefined` themselves.
    );
    doc._assertNoIncompleteBootstrapLoad();
    return changes;
  }

export function documentLocalChangesHasChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentLocalChangesHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): boolean {
    doc._assertNoIncompleteBootstrapLoad();
    return doc._hashes.has(cid);
  }
