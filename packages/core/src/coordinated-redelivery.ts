import type {
  GroupSecurityCoordinator,
  GroupSecurityDocumentContext,
} from './group-security-coordinator.js';
import { contentRolePermits } from './policy/document-content.js';
import { bytesToHex } from './internal/hex.js';
import {
  copyUnsharedUint8Array,
  equalBytes,
  unsharedUint8ArrayByteLength,
} from './internal/bytes.js';
import type { DocumentCatchUpBinding } from './document-catch-up-wire.js';
import {
  decodeDocumentRedeliveryRequest,
  decodeEncryptedDocumentRedelivery,
  documentRedeliveryAAD,
  encodeDocumentRedeliveryRequest,
  encodeEncryptedDocumentRedelivery,
  MAX_DOCUMENT_REDELIVERY_HELD,
  MAX_DOCUMENT_REDELIVERY_REQUEST_BYTES,
  type DocumentRedeliveryRequest,
} from './document-redelivery-wire.js';
import {
  decodeSignedDocumentContent,
  documentContentAAD,
  documentContextsMatch,
} from './document-security-wire.js';
import {
  AuthorityLease,
  ChosenRedelivery,
  CoordinatedRedeliveryAnswer,
  OwnFrame,
  Receipt,
  REDELIVERY_FRAMES_PER_SECOND,
  REDELIVERY_FRESHNESS_MS,
  REDELIVERY_REQUESTER_INTERVAL_MS,
  REDELIVERY_RESPONSE_BYTES,
  REDELIVERY_RESPONSE_FRAMES,
  SealedStage,
  ZERO_HASH,
  receiptEntries,
} from './coordinated-document-types.js';
import type { CoordinatedFrameBuffers } from './coordinated-frame-buffers.js';
import type { CoordinatedSealedCrypto } from './coordinated-sealed-crypto.js';
import type { CoordinatedPublicationLedger } from './coordinated-publication-ledger.js';

export interface CoordinatedRedeliveryOptions {
  readonly documentId: string;
  readonly genesisId: Uint8Array;
  readonly coordinator: GroupSecurityCoordinator;
  readonly buffers: CoordinatedFrameBuffers;
  readonly crypto: Pick<
    CoordinatedSealedCrypto<unknown, unknown, unknown>,
    'materialFor' | 'verifySigned' | 'sealSigned' | 'resealOwn'
  >;
  readonly ledger: CoordinatedPublicationLedger;
  readonly assertUsable: () => void;
  readonly assertActivated: () => void;
  readonly assertDispatchAllowed: () => void;
  readonly getAuthority: (
    context: GroupSecurityDocumentContext,
  ) => AuthorityLease;
  readonly sortedReceipts: (
    context: GroupSecurityDocumentContext,
  ) => Map<string, Receipt>;
  readonly assertCatchUpBinding: (
    expected: DocumentCatchUpBinding,
    value: DocumentCatchUpBinding,
  ) => void;
}

export class CoordinatedRedeliveryManager {
  private readonly redelivery = {
    answered: new Map<string, number>(),
    issued: new Map<string, number>(),
    tokens: REDELIVERY_RESPONSE_FRAMES,
    refilledAt: 0,
  };
  private staleRedeliveries = 0;

  constructor(private readonly options: CoordinatedRedeliveryOptions) {}

  get staleRedeliveryRequests(): number {
    return this.staleRedeliveries;
  }

  async buildRedeliveryRequest(
    stage: SealedStage,
    requesterPeer: string,
  ): Promise<Uint8Array> {
    const requesterId = this.options.coordinator.localMemberId;
    const member = stage.lease.members.get(bytesToHex(requesterId));
    if (!member) throw new Error('Local member has no document authority');
    const held = this.options.buffers.held;
    return this.options.crypto.sealSigned(
      stage,
      documentRedeliveryAAD(stage.binding),
      encodeDocumentRedeliveryRequest({
        ...stage.binding,
        requesterId,
        requesterPeer,
        nonce: crypto.getRandomValues(new Uint8Array(16)),
        issuedAt: Date.now(),
        receipts: receiptEntries(
          this.options.sortedReceipts(stage.binding.context),
        ),
        held: (held &&
        documentContextsMatch(held.context, stage.binding.context)
          ? [...held.frames]
          : []
        )
          .sort((a, b) =>
            a.author < b.author
              ? -1
              : a.author > b.author
                ? 1
                : a.sequence - b.sequence,
          )
          .slice(0, MAX_DOCUMENT_REDELIVERY_HELD)
          .map(({ author, sequence }) => ({
            memberId: Uint8Array.from(author.match(/../g)!, (byte) =>
              parseInt(byte, 16),
            ),
            sequence,
          })),
      }),
      member,
      encodeEncryptedDocumentRedelivery,
    );
  }

  async answerRedelivery(
    frame: Uint8Array,
    from: string | undefined,
  ): Promise<CoordinatedRedeliveryAnswer> {
    const length = unsharedUint8ArrayByteLength(
      frame,
      1,
      MAX_DOCUMENT_REDELIVERY_REQUEST_BYTES + 64,
      'document redelivery request',
    );
    if (from !== undefined && (typeof from !== 'string' || from.length > 1024))
      throw new TypeError('Invalid document frame sender');
    this.options.assertUsable();
    this.options.assertActivated();
    this.options.assertDispatchAllowed();
    const releases = this.options.buffers.reserveReceived(length, from);
    try {
      const envelope = decodeEncryptedDocumentRedelivery(
        copyUnsharedUint8Array(
          frame,
          length,
          length,
          'document redelivery request',
        ),
      );
      const context = this.options.coordinator.documentContext;
      const lease = this.options.getAuthority(context);
      const binding: DocumentCatchUpBinding = {
        documentId: this.options.documentId,
        genesisId: this.options.genesisId,
        authorityHead: lease.headId,
        context,
      };
      const material = await this.options.crypto.materialFor(context);
      if (!equalBytes(envelope.epochTag, material.epochTag))
        throw new Error('Document redelivery epoch is unavailable');
      let plaintext: Uint8Array;
      try {
        plaintext = new Uint8Array(
          await crypto.subtle.decrypt(
            {
              name: 'AES-GCM',
              iv: envelope.nonce as Uint8Array<ArrayBuffer>,
              additionalData: documentRedeliveryAAD(
                binding,
              ) as Uint8Array<ArrayBuffer>,
            },
            material.key,
            envelope.ciphertext as Uint8Array<ArrayBuffer>,
          ),
        );
      } catch {
        throw new Error('Document redelivery request does not decrypt');
      }
      const signed = decodeSignedDocumentContent(plaintext);
      const body = decodeDocumentRedeliveryRequest(signed.unsigned);
      this.options.assertCatchUpBinding(binding, body);
      if (from === undefined || body.requesterPeer !== from)
        throw new Error('Document redelivery request is not from its signer');
      const requesterId = bytesToHex(body.requesterId);
      const requester = lease.members.get(requesterId);
      if (
        !requester ||
        equalBytes(body.requesterId, this.options.coordinator.localMemberId)
      )
        throw new Error('Document redelivery requester is unauthorized');
      if (Math.abs(Date.now() - body.issuedAt) > REDELIVERY_FRESHNESS_MS) {
        this.staleRedeliveries++;
        return this.noRedelivery(lease, requesterId);
      }
      if (body.issuedAt <= (this.redelivery.issued.get(requesterId) ?? -1))
        return this.noRedelivery(lease, requesterId);
      await this.options.crypto.verifySigned(signed, requester);
      this.options.assertDispatchAllowed();
      const current = () =>
        lease.isCurrent() &&
        documentContextsMatch(
          context,
          this.options.coordinator.documentContext,
        );
      if (!current())
        throw new Error('Document redelivery request is no longer current');
      const delivered = this.options.ledger.noteDeliveryEvidence(
        from,
        requesterId,
        { context, authorityHead: lease.headId },
        body.receipts,
        contentRolePermits(requester.role, true),
      );
      const chosen = this.chooseRedelivery(
        { binding, lease },
        requesterId,
        body,
      );
      const aad = documentContentAAD(
        this.options.documentId,
        context,
        lease.headId,
      );
      const own: Uint8Array[] = [];
      for (const entry of chosen.own) {
        const sealed =
          entry instanceof Uint8Array
            ? entry
            : await this.options.crypto.resealOwn(
                entry,
                lease.headId,
                material,
                aad,
              );
        if (sealed) own.push(sealed);
      }
      if (!current())
        throw new Error('Document redelivery request is no longer current');
      return { ...chosen, own, delivered };
    } finally {
      for (const release of releases.reverse()) release();
    }
  }

  private noRedelivery(
    lease: AuthorityLease,
    requester: string,
  ): CoordinatedRedeliveryAnswer {
    const local = bytesToHex(this.options.coordinator.localMemberId);
    const peers = [...lease.members.keys()]
      .filter((id) => id !== requester)
      .sort();
    return {
      own: [],
      others: [],
      since: Date.now(),
      rank: Math.max(0, peers.indexOf(local)),
    };
  }

  private chooseRedelivery(
    stage: Pick<SealedStage, 'binding' | 'lease'>,
    requester: string,
    body: DocumentRedeliveryRequest,
  ): ChosenRedelivery {
    const context = stage.binding.context;
    const now = Date.now();
    const local = bytesToHex(this.options.coordinator.localMemberId);
    const peers = [...stage.lease.members.keys()]
      .filter((id) => id !== requester)
      .sort();
    const rank = Math.max(0, peers.indexOf(local));
    const none = { own: [], others: [], since: now, rank };
    const state = this.redelivery;
    if (
      body.issuedAt <= (state.issued.get(requester) ?? -1) ||
      Math.abs(now - body.issuedAt) > REDELIVERY_FRESHNESS_MS
    ) {
      if (Math.abs(now - body.issuedAt) > REDELIVERY_FRESHNESS_MS)
        this.staleRedeliveries++;
      return none;
    }
    state.issued.set(requester, body.issuedAt);
    const bound = (map: Map<string, number>) => {
      if (map.size > 256) map.delete(map.keys().next().value!);
    };
    bound(state.issued);
    if (
      now - (state.answered.get(requester) ?? -Infinity) <
      REDELIVERY_REQUESTER_INTERVAL_MS
    )
      return none;
    state.answered.set(requester, now);
    bound(state.answered);
    state.tokens = Math.min(
      REDELIVERY_RESPONSE_FRAMES,
      state.tokens +
        (Math.max(0, now - state.refilledAt) * REDELIVERY_FRAMES_PER_SECOND) /
          1000,
    );
    state.refilledAt = now;
    const receipts = body.receipts;
    const skip = new Set(
      body.held.map(
        ({ memberId, sequence }) => `${bytesToHex(memberId)}:${sequence}`,
      ),
    );
    const heads = new Map(
      receipts.map((receipt) => [bytesToHex(receipt.memberId), receipt]),
    );
    const accepted = this.options.sortedReceipts(context);
    const own: Array<Uint8Array | OwnFrame> = [];
    const others: { author: string; sequence: number }[] = [];
    let bytes = 0;
    const fits = (size: number) =>
      state.tokens >= 1 &&
      own.length + others.length < REDELIVERY_RESPONSE_FRAMES &&
      bytes + size <= REDELIVERY_RESPONSE_BYTES;
    for (const [author, { sequence: head }] of accepted) {
      if (author === requester) continue;
      const known = heads.get(author);
      if (author === local) {
        let full = false;
        for (const frame of this.options.ledger.ownSuffix(
          context,
          known?.sequence ?? 0,
          known?.hash ?? ZERO_HASH,
        )) {
          if (skip.has(`${author}:${frame.sequence}`)) continue;
          const size = this.options.buffers.ownFrameSize(context, local, frame);
          if (!fits(size)) {
            full = true;
            break;
          }
          state.tokens--;
          bytes += size;
          own.push(frame);
        }
        if (full) break;
        continue;
      }
      const suffix = this.options.buffers.retainedSuffix(
        context,
        this.options.coordinator.documentContext,
        author,
        known?.sequence ?? 0,
        known?.hash ?? ZERO_HASH,
        head,
      );
      for (const entry of suffix ?? []) {
        if (skip.has(`${author}:${entry.sequence}`)) continue;
        if (!fits(entry.frame.length))
          return {
            own: this.options.buffers.retainedOwn(context, local, own, now),
            others,
            since: now,
            rank,
          };
        state.tokens--;
        bytes += entry.frame.length;
        others.push({ author, sequence: entry.sequence });
      }
    }
    return {
      own: this.options.buffers.retainedOwn(context, local, own, now),
      others,
      since: now,
      rank,
    };
  }

  unansweredRedeliveries(answer: CoordinatedRedeliveryAnswer): Uint8Array[] {
    const retained = this.options.buffers.retained;
    if (!retained) return [];
    return answer.others.flatMap(({ author, sequence }) => {
      const entry = retained.authors
        .get(author)
        ?.find((frame) => frame.sequence === sequence);
      if (!entry || entry.observedAt > answer.since) return [];
      entry.observedAt = Date.now();
      return [entry.frame.slice()];
    });
  }
}
