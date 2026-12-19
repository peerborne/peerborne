import { CoordinatedDocument } from './coordinated-document.js';
import { AntiEntropy, antiEntropyBudgetFor, resolveAntiEntropyConfig, type AntiEntropyEvent, type AntiEntropyHandler, type AntiEntropyRequestOutcome, type SoleWriterAdvertisement } from './anti-entropy.js';
import { encodeSyncRequest, isSyncRequestFresh, syncRequestSigningPayload, syncSnapshotHint, type SyncRequest } from './sync-request.js';
import { encodeLoadNotice, loadNoticeSigningPayload, MAX_LOAD_NOTICE_VERSION_BYTES, type LoadNotice } from './load-notice.js';
import { advanceSyncRequestClock, pruneSyncRequestReplays, classifySyncRequestReplay, rememberSyncRequest, syncResponseAllowed } from './policy/sync-request.js';
import { MAX_GOSSIP_SYNC_MESSAGE_BYTES } from './gossip-frame.js';
import { publicationRecipients, syncMessageReferences } from './delivery-evidence.js';
import type { Peerborne } from './peerborne.js';
import { randomHex } from './internal/random.js';
import { bytesToHex } from './internal/hex.js';
import { sha256 } from './internal/digest.js';
import { assertSharedProtocolRequestSize } from './shared-protocol-request.js';
import { concatBytes, equalBytes } from './internal/bytes.js';
import { CRDTProvider } from './crdt-provider.js';
import { AuthProvider, requireSerializePublicKey } from './auth-provider.js';
import type { DocumentPayloadKind } from './document-payload-aad.js';
import { CRDTChangeNode } from './crdt-change-node.js';
import { carryRemoteSubtree, citedWithoutChanges, describedCids, RecentTip } from './merkle-cross-links.js';
import { CRDTSyncMessage } from './crdt-sync-message.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import { CRDTSnapshotNode } from './snapshot-node.js';
import type { ACL } from './acl.js';
import type { Keychain } from './keychain.js';
import { Base64 } from 'js-base64';
import type { GossipSub, SubscriptionChangeData } from '@libp2p/gossipsub';
import { PeerId } from '@libp2p/interface';
import { FRAME_SIGNATURE_PLACEHOLDER } from './document-compaction.js';
import type { ChangeDeliveryFailure } from './peerborne-document.js';

export interface DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey> {
  _antiEntropy?: AntiEntropy;
  readonly _antiEntropyHandlers: Map<string, AntiEntropyHandler>;
  readonly _authProvider: AuthProvider<
      PrivateKey,
      PublicKey,
      DocumentKey
    >;
  _canLoadFromSoleWriter(writer: SoleWriterAdvertisement): boolean;
  _carriedTip(cid: string, served: CRDTSyncMessage<ChangesType>): Promise<CRDTChangeNode<ChangesType>>;
  _confirmDelivery(covered: ChangeDeliveryFailure | undefined): void;
  readonly _coordinated?: CoordinatedDocument<
    DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey
  >;
  _coverLoadResponsesUnlocked(): Promise<void>;
  readonly _coveredLoadNotices: Set<string>;
  readonly _crdtProvider: CRDTProvider<
      DocType,
      ChangesType,
      ChangeFnType
    >;
  _deliveryFailure?: ChangeDeliveryFailure;
  _deserializeSignature(signature: string): Uint8Array;
  _document: DocType;
  _emitAntiEntropy(antiEntropy: AntiEntropy, event: AntiEntropyEvent): void;
  _hashes: Set<string>;
  _heldFrameFor(request: SyncRequest, keyId?: Uint8Array): Uint8Array | undefined;
  _heldFrames?: Map<
    string,
    { readonly frame: Uint8Array; readonly signer: string }
  >;
  _holdsBlock(cid: string): Promise<boolean>;
  _holdsChange(cid: string): boolean;
  _holdsSnapshotState(id: string): boolean;
  _isHead(cid: string): boolean;
  _isWaiting(cid: string): boolean;
  _isSigningEnabled(): boolean;
  _isSnapshotServable(snapshot: NonNullable<CRDTSyncMessage<ChangesType>['snapshot']>): Promise<boolean>;
  _isSoleWriter(writers: readonly PublicKey[], index: number): Promise<boolean>;
  _keychain: Keychain<ChangesType, DocumentKey>;
  readonly _knownSyncSnapshots: Set<string>;
  _lastSyncMessage?: CRDTSyncMessage<ChangesType>;
  _lastSyncRequestAt: number;
  _lastSyncResponseAt: number;
  _latestSnapshot?: CRDTSnapshotNode<ChangesType>;
  _loadAuthenticated(preferredPeer?: PeerId | string, signal?: AbortSignal, soleWriter?: SoleWriterAdvertisement, catchUp?: boolean): Promise<boolean>;
  _loadCoverageNotBefore: number;
  _loadNoticeAllowed(requesterPeer: string, now: number): boolean;
  _loadNoticeAnswersOwnRequest(notice: LoadNotice, now: number): Promise<boolean>;
  _loadNoticeRole(notice: LoadNotice): Promise<'own-key' | 'sole-writer' | 'writer' | undefined>;
  _loadNoticesSeen: Map<string, number>;
  readonly _loadNoticesSent: Map<string, number>;
  _localPeerId(): string | undefined;
  _localSignerAuthority(): Promise<string>;
  _missingChanges?: Set<string>;
  _noteMemberPeer(peer: string): void;
  _observeSyncRequest(request: SyncRequest, now: number | undefined, role: () => Promise<'sole-writer' | 'writer' | 'reader' | undefined>, isCurrent: () => boolean): Promise<void>;
  _observeSyncRequestClock(): number | undefined;
  _payloadAAD(keyID: Uint8Array, kind: DocumentPayloadKind): any;
  _publishLoadNotice(request: SyncRequest, snapshot: CRDTSnapshotNode<ChangesType>, isCurrent: () => boolean): Promise<void>;
  _publishSyncBytes(bytes: Uint8Array, isCurrent?: () => boolean): Promise<unknown>;
  _publishSyncRequest(strict: boolean): Promise<AntiEntropyRequestOutcome>;
  _readers: ACL<ChangesType, PublicKey>;
  _recentTips: RecentTip[];
  _referencedAncestors: Set<string>;
  _runStateMutation<T>(operation: () => Promise<T>, next?: boolean): Promise<T>;
  readonly _sentSyncRequests: Map<string, number>;
  _serializeFrameSigner(signer: PublicKey): Promise<string | undefined>;
  _serializeSignature(signature: Uint8Array): string;
  _servableLatestSnapshotUnlocked(): Promise<
    CRDTSnapshotNode<ChangesType> | undefined
  >;
  _serveHeldFrame(request: SyncRequest, role: 'sole-writer' | 'writer' | 'reader' | undefined, isCurrent: () => boolean): Promise<void>;
  _signAsWriter(message: CRDTSyncMessage<ChangesType>): Promise<string>;
  _snapshotCovered?: Set<string>;
  _snapshotId(snapshot: CRDTSnapshotNode<ChangesType>): Promise<string>;
  _snapshotsHeld(): Promise<string[]>;
  _subscribed: boolean;
  readonly _syncMessageSerializer: SyncMessageSerializer<ChangesType>;
  _syncRequestCanBeAdmitted(request: SyncRequest, now: number): boolean;
  _syncRequestClock: number;
  _syncRequestRole(request: SyncRequest): Promise<'sole-writer' | 'writer' | 'reader' | undefined>;
  _syncRequestsSeen: Map<string, number>;
  _tipNodes?: Map<
    string,
    { readonly node: CRDTChangeNode<ChangesType>; readonly bytes: number }
  >;
  _topic: string;
  _unheldTip(request: SyncRequest, served: string): string | undefined;
  readonly _userKey: PrivateKey;
  readonly _userPublicKey: PublicKey;
  _verifySyncRequest(request: SyncRequest, role?: unknown): Promise<boolean>;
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

export const MAX_SENT_SYNC_REQUESTS = 8;

export const MAX_LOAD_NOTICES_SEEN = 128;

export const MAX_COVERED_LOAD_NOTICES = 64;

export const LOAD_NOTICE_INTERVAL_MS = 2_000;

export const MAX_LOAD_NOTICES_PER_INTERVAL = 4;

export const MAX_LOAD_NOTICE_REQUESTERS = 64;

export const MAX_HELD_FRAMES = 8;

export const MAX_HELD_FRAME_BYTES = 4 * 1024 * 1024;

export function documentSyncRequestsSubscribeToAntiEntropy<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  handlerId: string,
  handler: AntiEntropyHandler,
): void {
    doc._antiEntropyHandlers.set(handlerId, handler);
  }

export function documentSyncRequestsUnsubscribeFromAntiEntropy<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  handlerId: string,
): void {
    doc._antiEntropyHandlers.delete(handlerId);
  }

export function documentSyncRequestsLocalPeerId<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): string | undefined {
    return doc.swarm.heliaNode.libp2p.peerId?.toString();
  }

export function documentSyncRequestsHoldsChange<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): boolean {
    if (doc._missingChanges?.has(cid) === true) return false;
    return (
      doc._hashes.has(cid) ||
      doc._referencedAncestors.has(cid) ||
      doc._latestSnapshot?.lastChangeNodeCID === cid ||
      doc._snapshotCovered?.has(cid) === true
    );
  }

export function documentSyncRequestsStartAntiEntropy<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  pubsub: GossipSub,
): void {
    const config = resolveAntiEntropyConfig(doc.swarm.config?.antiEntropy);
    const libp2p = doc.swarm.heliaNode.libp2p;
    if (
      !config.enabled ||
      doc._coordinated ||
      !doc._subscribed ||
      !doc._isSigningEnabled() ||
      doc._localPeerId() === undefined ||
      typeof pubsub.addEventListener !== 'function' ||
      typeof pubsub.removeEventListener !== 'function'
    )
      return;
    const topic = doc._topic;
    const antiEntropy = new AntiEntropy(
      config,
      {
        request: () =>
          doc._runStateMutation(() => doc._publishSyncRequest(false)),
        hasPendingChanges: () =>
          doc._crdtProvider.hasPendingChanges?.(doc._document) === true,
        isKnown: (cid) => doc._holdsChange(cid),
        canLoad: () => doc.swarm.resolveLoadSecurityCommitments !== undefined,
        isConnected: (peer) =>
          libp2p
            .getConnections()
            .some(
              (connection) =>
                connection.status === 'open' &&
                connection.remotePeer?.toString() === peer,
            ),
        canLoadFromSoleWriter: (writer) => doc._canLoadFromSoleWriter(writer),
        load: (peer, signal, soleWriter) =>
          doc._loadAuthenticated(peer, signal, soleWriter, true),
      },
      antiEntropyBudgetFor(doc.swarm),
      (event) => doc._emitAntiEntropy(antiEntropy, event),
    );
    const onSubscriptionChange = (
      event: CustomEvent<SubscriptionChangeData>,
    ): void => {
      const { peerId, subscriptions } = event.detail;
      if (
        subscriptions.some(
          (subscription) =>
            subscription.topic === topic && subscription.subscribe,
        )
      )
        antiEntropy.peerSubscribed(
          peerId.toString(),
          libp2p
            .getConnections(peerId)
            .some((connection) => connection.direction === 'outbound'),
        );
    };
    pubsub.addEventListener('subscription-change', onSubscriptionChange);
    antiEntropy.onClose(() =>
      pubsub.removeEventListener('subscription-change', onSubscriptionChange),
    );
    doc._antiEntropy = antiEntropy;
    antiEntropy.start();
  }

export function documentSyncRequestsEmitAntiEntropy<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  antiEntropy: AntiEntropy,
  event: AntiEntropyEvent,
): void {
    if (doc._antiEntropyHandlers.size === 0) return;
    const status = antiEntropy.status();
    queueMicrotask(() => {
      for (const handler of doc._antiEntropyHandlers.values()) {
        try {
          handler(event, status);
        } catch {
          console.warn('Anti-entropy handler failed');
        }
      }
    });
  }

export async function documentSyncRequestsRequestSync<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<void> {
    if (doc._coordinated)
      throw new Error(
        'Legacy document operations are unavailable in coordinated mode',
      );
    await doc._runStateMutation(async () => {
      if ((await doc._publishSyncRequest(true)) === 'sent')
        doc._antiEntropy?.manualRequest();
    });
  }

export async function documentSyncRequestsPublishSyncRequest<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  strict: boolean,
): Promise<AntiEntropyRequestOutcome> {
    const requesterPeer = doc._localPeerId();
    if (
      !doc._subscribed ||
      !doc._lastSyncMessage?.changeId ||
      !doc._isSigningEnabled() ||
      requesterPeer === undefined
    ) {
      if (!strict) return 'not-ready';
      throw new Error('Sync requests require an open authenticated document');
    }
    if (
      (await doc._writers.check(doc._userPublicKey)) !== true &&
      (await doc._readers.check(doc._userPublicKey)) !== true
    ) {
      if (!strict) return 'not-ready';
      throw new Error('Sync requests require current document membership');
    }
    const now = Date.now();
    if (now - doc._lastSyncRequestAt < 2000) return 'rate-limited';
    const request = {
      documentId: doc.documentPath,
      requester: await requireSerializePublicKey(
        doc._authProvider,
        'Sync request',
      )(doc._userPublicKey),
      requesterPeer,
      requestId: randomHex(16),
      issuedAtMs: now,
      knownSnapshots: [...new Set([
        ...(doc._latestSnapshot ? [await syncSnapshotHint(doc._latestSnapshot.signature)] : []),
        ...[...doc._knownSyncSnapshots].reverse(),
      ])].slice(0, 32),
      knownTips: [
        ...new Set([
          doc._lastSyncMessage.changeId,
          ...(doc._latestSnapshot?.lastChangeNodeCID ? [doc._latestSnapshot.lastChangeNodeCID] : []),
          ...doc._recentTips
            .slice()
            .reverse()
            .map((tip) => tip.cid),
        ]),
      ].slice(0, 32),
    };
    const signature = doc._serializeSignature(
      await doc._authProvider.sign(
        syncRequestSigningPayload(request),
        doc._userKey,
      ),
    );
    await doc._publishSyncBytes(
      encodeSyncRequest({ ...request, signature }),
    );
    doc._lastSyncRequestAt = now;
    doc._sentSyncRequests.set(request.requestId, now);
    if (doc._sentSyncRequests.size > MAX_SENT_SYNC_REQUESTS)
      doc._sentSyncRequests.delete(
        doc._sentSyncRequests.keys().next().value!,
      );
    return 'sent';
  }

export function documentSyncRequestsObserveSyncRequestClock<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): number | undefined {
    const now = Date.now();
    if (!Number.isSafeInteger(now) || now < 0) return;
    doc._syncRequestClock = advanceSyncRequestClock(
      doc._syncRequestClock,
      now,
    );
    return doc._syncRequestClock;
  }

export function documentSyncRequestsSyncRequestCanBeAdmitted<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  now: number,
): boolean {
    if (!Number.isSafeInteger(request.issuedAtMs) || request.issuedAtMs < 0)
      return false;
    doc._syncRequestsSeen = pruneSyncRequestReplays(
      [...doc._syncRequestsSeen.keys()],
      doc._syncRequestsSeen,
      now,
    );
    const id = JSON.stringify([request.requester, request.requestId]);
    return (
      classifySyncRequestReplay(
        request.issuedAtMs,
        now,
        doc._syncRequestsSeen.has(id),
        doc._syncRequestsSeen.size,
        128,
      ) === 'fresh'
    );
  }

export async function documentSyncRequestsVerifySyncRequest<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  role = doc._syncRequestRole(request),
): Promise<boolean> {
    return (await role) !== undefined;
  }

export function documentSyncRequestsCanLoadFromSoleWriter<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  writer: SoleWriterAdvertisement,
): boolean {
    const now = doc._observeSyncRequestClock();
    return (
      doc._writerMutationsInFlight === 0 &&
      writer.writerVersion === doc._writerKeysVersion &&
      now !== undefined &&
      isSyncRequestFresh(writer, now)
    );
  }

export async function documentSyncRequestsIsSoleWriter<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  writers: readonly PublicKey[],
  index: number,
): Promise<boolean> {
    if (writers.length === 1) return true;
    if (writers.length !== 2) return false;
    const serialize = requireSerializePublicKey(
      doc._authProvider,
      'Sync request',
    );
    return (
      (await serialize(writers[1 - index]!)) ===
      (await serialize(doc._userPublicKey))
    );
  }

export async function documentSyncRequestsSyncRequestRole<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
): Promise<'sole-writer' | 'writer' | 'reader' | undefined> {
    if (
      request.documentId !== doc.documentPath ||
      !doc._isSigningEnabled()
    )
      return;
    const writers = await doc._writers.users();
    const keys = [...writers, ...(await doc._readers.users())];
    for (const [index, key] of keys.entries()) {
      if (
        (await requireSerializePublicKey(
          doc._authProvider,
          'Sync request',
        )(key)) !== request.requester
      )
        continue;
      return (await doc._authProvider.verify(
        syncRequestSigningPayload(request),
        key,
        doc._deserializeSignature(request.signature),
      )) === true
        ? index < writers.length
          ? (await doc._isSoleWriter(writers, index)) ? 'sole-writer' : 'writer'
          : 'reader'
        : undefined;
    }
    return;
  }

export async function documentSyncRequestsObserveSyncRequest<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  now: number | undefined,
  role: () => Promise<'sole-writer' | 'writer' | 'reader' | undefined>,
  isCurrent: () => boolean,
): Promise<void> {
    const antiEntropy = doc._antiEntropy;
    if (
      antiEntropy === undefined ||
      now === undefined ||
      !isSyncRequestFresh(request, now) ||
      request.documentId !== doc.documentPath ||
      request.requesterPeer === doc._localPeerId()
    )
      return;
    const head = request.knownTips[0]!;
    const held =
      head === doc._lastSyncMessage?.changeId || doc._holdsChange(head);
    if (head === doc._lastSyncMessage?.changeId)
      antiEntropy.equivalentRequest();
    if (
      held
        ? !antiEntropy.admitRetraction(request.requester)
        : !antiEntropy.admitAdvertisement(request.requester, head)
    )
      return;
    const writerVersion = doc._writerKeysVersion;
    const verified = await role();
    const own = request.requester === (await doc._localSignerAuthority());
    if (verified === undefined || !isCurrent()) return;
    doc._noteMemberPeer(request.requesterPeer);
    if (held) antiEntropy.retractAdvertisement(request.requester);
    else
      antiEntropy.advertisement(
        request.requester,
        request.requesterPeer,
        head,
        verified !== 'reader',
        verified === 'sole-writer' && writerVersion === doc._writerKeysVersion
          ? { writerVersion, issuedAtMs: request.issuedAtMs }
          : undefined,
        own,
      );
  }

export async function documentSyncRequestsHandleSyncRequest<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  isCurrent: () => boolean = () => doc._subscribed,
  sender?: string,
): Promise<void> {
    if (sender === undefined || sender !== request.requesterPeer) return;
    await doc._runStateMutation(async () => {
      if (!isCurrent()) return;
      let now = doc._observeSyncRequestClock();
      let verification: ReturnType<typeof doc._syncRequestRole> | undefined;
      const role = () => (verification ??= doc._syncRequestRole(request));
      await doc._observeSyncRequest(request, now, role, isCurrent);
      if (!isCurrent()) return;
      const pending = doc._deliveryFailure;
      if (
        pending !== undefined &&
        request.knownTips.includes(pending.changeId) &&
        (await role()) !== undefined
      ) {
        doc._noteMemberPeer(request.requesterPeer);
        doc._confirmDelivery(pending);
      }
      if (!isCurrent()) return;
      const covered = doc._deliveryFailure;
      let previous = doc._lastSyncMessage,
        snapshot = doc._latestSnapshot;
      const hasChange = !!previous?.changeId && !!previous.changes;
      const changeKnown =
        previous?.changeId !== undefined &&
        request.knownTips.includes(previous.changeId);
      const headUnknown =
        changeKnown &&
        (doc._unheldTip(request, previous!.changeId!) !== undefined ||
          doc._heldFrameFor(request) !== undefined);
      if (
        now === undefined ||
        !syncResponseAllowed(
          now,
          doc._lastSyncResponseAt,
          hasChange,
          changeKnown && !headUnknown,
          snapshot !== undefined,
          false,
        ) ||
        !doc._syncRequestCanBeAdmitted(request, now)
      )
        return;
      if (!(await doc._verifySyncRequest(request, verification))) return;
      doc._noteMemberPeer(request.requesterPeer);
      if ((await doc._writers.check(doc._userPublicKey)) !== true) {
        await doc._serveHeldFrame(request, await role(), isCurrent);
        return;
      }
      let snapshotKnown =
        !snapshot ||
        request.knownSnapshots.includes(
          await syncSnapshotHint(snapshot.signature),
        );
      if (!snapshotKnown && !(await doc._isSnapshotServable(snapshot!))) {
        snapshot = await doc._servableLatestSnapshotUnlocked();
        previous = doc._lastSyncMessage;
        snapshotKnown = snapshot === undefined;
      }
      const tip =
        changeKnown && snapshotKnown
          ? doc._unheldTip(request, previous!.changeId!)
          : undefined;
      if (changeKnown && snapshotKnown && tip === undefined) {
        await doc._serveHeldFrame(request, await role(), isCurrent);
        return;
      }
      const changes =
        tip === undefined
          ? previous!.changes
          : await doc._carriedTip(tip, previous!);
      now = doc._observeSyncRequestClock();
      if (
        !isCurrent() ||
        now === undefined ||
        !doc._syncRequestCanBeAdmitted(request, now) ||
        !syncResponseAllowed(
          now,
          doc._lastSyncResponseAt,
          hasChange,
          changeKnown && tip === undefined,
          snapshot !== undefined,
          snapshotKnown,
        )
      )
        return;
      const message: CRDTSyncMessage<ChangesType> = {
        documentId: doc.documentPath,
        signatureContext: 'ordinary-sync-v1',
        changeId: tip ?? previous!.changeId,
        changes,
        ...(snapshot === undefined || snapshotKnown ? {} : { snapshot }),
      };
      // A reply GossipSub would drop is not sent, and does not use up the
      // response rate limit. Its snapshot is not left out to make it fit:
      // the tree's changes then depend on history the requester lacks, and
      // applying such replies on every request delays the load it needs past
      // the responder's deadline. A signed load notice answers the request
      // instead, so a requester that lacks any of this writer's state loads.
      const unsignedBytes =
        doc._syncMessageSerializer.serializeSyncMessage(message).byteLength +
        FRAME_SIGNATURE_PLACEHOLDER.length;
      if (unsignedBytes > MAX_GOSSIP_SYNC_MESSAGE_BYTES) {
        console.warn(
          `Sync response for ${doc.documentPath} exceeds the GossipSub frame limit; the requester must load the document`,
        );
        if (message.snapshot !== undefined)
          await doc._publishLoadNotice(request, message.snapshot, isCurrent);
        return;
      }
      const id = JSON.stringify([request.requester, request.requestId]);
      doc._syncRequestsSeen = rememberSyncRequest(
        doc._syncRequestsSeen,
        id,
        request.issuedAtMs,
        128,
      );
      doc._lastSyncResponseAt = now;
      try {
        message.signature = await doc._signAsWriter(message);
        const publication = await doc._publishSyncBytes(
          doc._syncMessageSerializer.serializeSyncMessage(message),
          () => {
            const dispatch = doc._observeSyncRequestClock();
            return (
              isCurrent() &&
              dispatch !== undefined &&
              isSyncRequestFresh(request, dispatch)
            );
          },
        );
        if (
          publicationRecipients(publication, doc._localPeerId())?.includes(
            request.requesterPeer,
          ) &&
          (tip === undefined ||
            (covered !== undefined &&
              syncMessageReferences(message, covered.changeId)))
        )
          doc._confirmDelivery(covered);
      } finally {
        const settled = doc._observeSyncRequestClock();
        if (settled !== undefined) doc._lastSyncResponseAt = settled;
      }
    });
  }

export async function documentSyncRequestsServableLatestSnapshotUnlocked<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
): Promise<
    CRDTSnapshotNode<ChangesType> | undefined
  > {
    if (Date.now() >= doc._loadCoverageNotBefore)
      await doc._coverLoadResponsesUnlocked();
    const snapshot = doc._latestSnapshot;
    return snapshot !== undefined && (await doc._isSnapshotServable(snapshot))
      ? snapshot
      : undefined;
  }

export async function documentSyncRequestsPublishLoadNotice<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  snapshot: CRDTSnapshotNode<ChangesType>,
  isCurrent: () => boolean,
): Promise<void> {
    const responderPeer = doc._localPeerId();
    let now = doc._observeSyncRequestClock();
    if (
      responderPeer === undefined ||
      responderPeer === request.requesterPeer ||
      now === undefined ||
      !doc._loadNoticeAllowed(request.requesterPeer, now) ||
      !doc._syncRequestCanBeAdmitted(request, now)
    )
      return;
    let version = '';
    try {
      const encoded = doc._crdtProvider.encodeVersion?.(doc._document);
      if (
        encoded !== undefined &&
        encoded.byteLength > 0 &&
        encoded.byteLength <= MAX_LOAD_NOTICE_VERSION_BYTES
      )
        version = Base64.fromUint8Array(encoded);
    } catch {
      version = '';
    }
    const unsigned: Omit<LoadNotice, 'signature' | 'version'> = {
      documentId: doc.documentPath,
      responder: await requireSerializePublicKey(
        doc._authProvider,
        'Load notice',
      )(doc._userPublicKey),
      responderPeer,
      requester: request.requester,
      requesterPeer: request.requesterPeer,
      requestId: request.requestId,
      issuedAtMs: now,
      snapshotHint: await syncSnapshotHint(snapshot.signature),
      snapshotId: await doc._snapshotId(snapshot),
    };
    // Keys and signatures share the notice's bytes with the version, so a
    // notice that does not fit with it is sent without it.
    const encode = async (described: string): Promise<Uint8Array> => {
      const notice = { ...unsigned, version: described };
      const signature = doc._serializeSignature(
        await doc._authProvider.sign(
          loadNoticeSigningPayload(notice),
          doc._userKey,
        ),
      );
      return encodeLoadNotice({ ...notice, signature });
    };
    let bytes: Uint8Array | undefined;
    for (const described of new Set([version, ''])) {
      try {
        bytes = await encode(described);
        break;
      } catch {
        bytes = undefined;
      }
    }
    now = doc._observeSyncRequestClock();
    if (
      bytes === undefined ||
      !isCurrent() ||
      now === undefined ||
      !doc._loadNoticeAllowed(request.requesterPeer, now) ||
      !doc._syncRequestCanBeAdmitted(request, now)
    )
      return;
    doc._syncRequestsSeen = rememberSyncRequest(
      doc._syncRequestsSeen,
      JSON.stringify([request.requester, request.requestId]),
      request.issuedAtMs,
      128,
    );
    doc._loadNoticesSent.delete(request.requesterPeer);
    doc._loadNoticesSent.set(request.requesterPeer, now);
    if (doc._loadNoticesSent.size > MAX_LOAD_NOTICE_REQUESTERS)
      doc._loadNoticesSent.delete(doc._loadNoticesSent.keys().next().value!);
    await doc._publishSyncBytes(bytes, () => {
      const dispatch = doc._observeSyncRequestClock();
      return (
        isCurrent() &&
        dispatch !== undefined &&
        isSyncRequestFresh(request, dispatch)
      );
    });
  }

export function documentSyncRequestsLoadNoticeAllowed<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  requesterPeer: string,
  now: number,
): boolean {
    const last = doc._loadNoticesSent.get(requesterPeer);
    if (last !== undefined && now - last < LOAD_NOTICE_INTERVAL_MS)
      return false;
    let recent = 0;
    for (const at of doc._loadNoticesSent.values())
      if (now - at < LOAD_NOTICE_INTERVAL_MS) recent++;
    return recent < MAX_LOAD_NOTICES_PER_INTERVAL;
  }

export async function documentSyncRequestsLoadNoticeRole<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  notice: LoadNotice,
): Promise<'own-key' | 'sole-writer' | 'writer' | undefined> {
    const writers = await doc._writers.users();
    const serialize = requireSerializePublicKey(
      doc._authProvider,
      'Load notice',
    );
    for (const [index, key] of writers.entries()) {
      if ((await serialize(key)) !== notice.responder) continue;
      if (
        (await doc._authProvider.verify(
          loadNoticeSigningPayload(notice),
          key,
          doc._deserializeSignature(notice.signature),
        )) !== true
      )
        return;
      if (notice.responder === (await serialize(doc._userPublicKey)))
        return 'own-key';
      return (await doc._isSoleWriter(writers, index))
        ? 'sole-writer'
        : 'writer';
    }
    return;
  }

export async function documentSyncRequestsLoadNoticeAnswersOwnRequest<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  notice: LoadNotice,
  now: number,
): Promise<boolean> {
    const sentAt = doc._sentSyncRequests.get(notice.requestId);
    if (
      notice.documentId !== doc.documentPath ||
      notice.requesterPeer !== doc._localPeerId() ||
      sentAt === undefined ||
      !isSyncRequestFresh({ issuedAtMs: sentAt }, now) ||
      !isSyncRequestFresh(notice, now)
    )
      return false;
    if (
      notice.requester !==
      (await requireSerializePublicKey(
        doc._authProvider,
        'Load notice',
      )(doc._userPublicKey))
    )
      return false;
    doc._loadNoticesSeen = pruneSyncRequestReplays(
      [...doc._loadNoticesSeen.keys()],
      doc._loadNoticesSeen,
      now,
    );
    return (
      classifySyncRequestReplay(
        notice.issuedAtMs,
        now,
        doc._loadNoticesSeen.has(
          JSON.stringify([notice.responder, notice.requestId]),
        ),
        doc._loadNoticesSeen.size,
        MAX_LOAD_NOTICES_SEEN,
      ) === 'fresh'
    );
  }

export async function documentSyncRequestsHandleLoadNotice<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  notice: LoadNotice,
  isCurrent: () => boolean = () => doc._subscribed,
  sender?: string,
): Promise<void> {
    if (sender === undefined || sender !== notice.responderPeer) return;
    await doc._runStateMutation(async () => {
      const antiEntropy = doc._antiEntropy;
      const now = doc._observeSyncRequestClock();
      if (
        antiEntropy === undefined ||
        !isCurrent() ||
        now === undefined ||
        !(await doc._loadNoticeAnswersOwnRequest(notice, now))
      )
        return;
      const covered = JSON.stringify([
        notice.responder,
        notice.snapshotHint,
        notice.version === ''
          ? notice.snapshotId
          : bytesToHex(await sha256(Base64.toUint8Array(notice.version))),
      ]);
      if (
        doc._coveredLoadNotices.has(covered) ||
        !antiEntropy.admitLoadNotice(
          notice.responder,
          notice.responder ===
            (await requireSerializePublicKey(
              doc._authProvider,
              'Load notice',
            )(doc._userPublicKey)),
        )
      )
        return;
      const writerVersion = doc._writerKeysVersion;
      const role = await doc._loadNoticeRole(notice);
      const verified = doc._observeSyncRequestClock();
      if (
        role === undefined ||
        !isCurrent() ||
        verified === undefined ||
        !(await doc._loadNoticeAnswersOwnRequest(notice, verified))
      )
        return;
      doc._loadNoticesSeen = rememberSyncRequest(
        doc._loadNoticesSeen,
        JSON.stringify([notice.responder, notice.requestId]),
        notice.issuedAtMs,
        MAX_LOAD_NOTICES_SEEN,
      );
      doc._noteMemberPeer(notice.responderPeer);
      await doc._snapshotsHeld();
      const version =
        notice.version === '' || doc._crdtProvider.coversVersion === undefined
          ? undefined
          : Base64.toUint8Array(notice.version);
      const held =
        version === undefined
          ? () => doc._holdsSnapshotState(notice.snapshotId)
          : () => {
              try {
                return (
                  doc._crdtProvider.coversVersion?.(
                    doc._document,
                    version,
                  ) === true
                );
              } catch {
                return false;
              }
            };
      if (held()) {
        doc._coveredLoadNotices.delete(covered);
        doc._coveredLoadNotices.add(covered);
        if (doc._coveredLoadNotices.size > MAX_COVERED_LOAD_NOTICES)
          doc._coveredLoadNotices.delete(
            doc._coveredLoadNotices.values().next().value!,
          );
        return;
      }
      antiEntropy.loadNotice(
        notice.responder,
        notice.responderPeer,
        held,
        (role === 'sole-writer' || role === 'own-key') &&
          writerVersion === doc._writerKeysVersion
          ? {
              writerVersion,
              issuedAtMs: notice.issuedAtMs,
              ...(role === 'own-key' ? { ownKey: true } : {}),
            }
          : undefined,
        role === 'own-key',
      );
    });
  }

export function documentSyncRequestsIsHead<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
): boolean {
    return doc._hashes.has(cid) && !doc._referencedAncestors.has(cid);
  }

export function documentSyncRequestsUnheldTip<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  served: string,
): string | undefined {
    if (!doc._holdsChange(request.knownTips[0]!)) return;
    for (let index = doc._recentTips.length - 1; index >= 0; index--) {
      const { cid } = doc._recentTips[index]!;
      if (
        cid !== served &&
        doc._isHead(cid) &&
        !request.knownTips.includes(cid) &&
        doc._tipNodes?.has(cid) === true
      )
        return cid;
    }
    return;
  }

export async function documentSyncRequestsCarriedTip<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  cid: string,
  served: CRDTSyncMessage<ChangesType>,
): Promise<CRDTChangeNode<ChangesType>> {
    const node = doc._tipNodes!.get(cid)!.node;
    const carried = describedCids(served.changeId, served.changes);
    const held = new Set<string>();
    for (const cited of citedWithoutChanges(cid, node))
      if (!carried.has(cited) && (await doc._holdsBlock(cited)))
        held.add(cited);
    return carryRemoteSubtree(cid, node, carried, held);
  }

export async function documentSyncRequestsHoldFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  message: CRDTSyncMessage<ChangesType>,
  frame: Uint8Array,
  signer: PublicKey,
): Promise<void> {
    const holds = (cid: string) => doc._isHead(cid) || doc._isWaiting(cid);
    for (const cid of [...(doc._heldFrames?.keys() ?? [])])
      if (!holds(cid)) doc._heldFrames!.delete(cid);
    const root = message.changeId;
    if (
      root === undefined ||
      message.snapshot !== undefined ||
      !holds(root) ||
      frame.byteLength > MAX_HELD_FRAME_BYTES
    )
      return;
    const serialized = await doc._serializeFrameSigner(signer);
    if (serialized === undefined) return;
    const frames = (doc._heldFrames ??= new Map());
    frames.delete(root);
    frames.set(root, { frame: frame.slice(), signer: serialized });
    let bytes = 0;
    for (const entry of frames.values()) bytes += entry.frame.byteLength;
    for (const [cid, entry] of frames) {
      if (frames.size <= MAX_HELD_FRAMES && bytes <= MAX_HELD_FRAME_BYTES)
        break;
      frames.delete(cid);
      bytes -= entry.frame.byteLength;
    }
  }

export function documentSyncRequestsHeldFrameFor<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  keyId?: Uint8Array,
): Uint8Array | undefined {
    const frames = doc._heldFrames;
    if (!frames?.size || !doc._holdsChange(request.knownTips[0]!)) return;
    let found: Uint8Array | undefined;
    for (const [cid, { frame, signer }] of frames)
      if (
        signer === request.requester &&
        doc._isHead(cid) &&
        !request.knownTips.includes(cid) &&
        (keyId === undefined ||
          equalBytes(frame.subarray(0, keyId.byteLength), keyId))
      )
        found = frame;
    return found;
  }

export async function documentSyncRequestsServeHeldFrame<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  request: SyncRequest,
  role: 'sole-writer' | 'writer' | 'reader' | undefined,
  isCurrent: () => boolean,
): Promise<void> {
    if (role !== 'writer' && role !== 'sole-writer') return;
    const [keyId] = await doc._keychain.current();
    if (keyId === undefined || !isCurrent()) return;
    const frame = doc._heldFrameFor(request, keyId);
    const now = doc._observeSyncRequestClock();
    if (
      frame === undefined ||
      now === undefined ||
      !doc._syncRequestCanBeAdmitted(request, now) ||
      !syncResponseAllowed(
        now,
        doc._lastSyncResponseAt,
        true,
        false,
        false,
        false,
      )
    )
      return;
    doc._syncRequestsSeen = rememberSyncRequest(
      doc._syncRequestsSeen,
      JSON.stringify([request.requester, request.requestId]),
      request.issuedAtMs,
      128,
    );
    doc._lastSyncResponseAt = now;
    try {
      const dispatch = doc._observeSyncRequestClock();
      if (
        isCurrent() &&
        dispatch !== undefined &&
        isSyncRequestFresh(request, dispatch)
      )
        await doc.swarm.heliaNode.libp2p.services.pubsub.publish(
          doc._topic,
          frame,
        );
    } finally {
      const settled = doc._observeSyncRequestClock();
      if (settled !== undefined) doc._lastSyncResponseAt = settled;
    }
  }

export async function documentSyncRequestsPublishSyncBytes<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>(
  doc: DocumentSyncRequestsHost<DocType, ChangesType, ChangeFnType, PrivateKey, PublicKey, DocumentKey>,
  bytes: Uint8Array,
  isCurrent?: () => boolean,
): Promise<unknown> {
    assertSharedProtocolRequestSize(
      bytes.byteLength,
      'Document sync message',
    );
    if (isCurrent && !isCurrent()) return undefined;
    const [keyId, key] = await doc._keychain.current();
    if (!key) throw new Error('Document has no encryption key');
    const { nonce, data } = await doc._authProvider.encrypt(
      bytes,
      key,
      doc._payloadAAD(keyId, 'frame'),
    );
    if (!nonce) throw new Error('Encrypted sync requires a nonce');
    const frame = concatBytes([keyId, nonce, data]);
    if (isCurrent && !isCurrent()) return undefined;
    return doc.swarm.heliaNode.libp2p.services.pubsub.publish(
      doc._topic,
      frame,
    );
  }
