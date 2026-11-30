import { Base64 } from 'js-base64';
import { MAX_SYNC_REQUEST_PEER_ID_LENGTH } from './sync-request.js';

const domain = '\u0000peerborne/load-notice/1\u0000';
const prefix = Uint8Array.from(domain, (character) => character.charCodeAt(0));
export const MAX_LOAD_NOTICE_BYTES = 32 * 1024;
export const MAX_LOAD_NOTICE_VERSION_BYTES = 16 * 1024;
const PEER_ID = /^[1-9A-HJ-NP-Za-km-z]+$/u;
const HEX_64 = /^[0-9a-f]{64}$/u;

/**
 * A writer's signed answer to one sync request whose reply would not fit a
 * GossipSub frame because of a snapshot the requester lacks. It names that
 * snapshot and, when the CRDT provider can encode one, the writer's state
 * version, so the requester can tell whether it lacks any of the writer's
 * state and must load.
 */
export interface LoadNotice {
  readonly documentId: string;
  /** The serialized public key of the writer that signed the notice. */
  readonly responder: string;
  /** The writer's libp2p PeerId, which must publish the notice. */
  readonly responderPeer: string;
  /** The `requester` of the sync request this notice answers. */
  readonly requester: string;
  readonly requesterPeer: string;
  readonly requestId: string;
  readonly issuedAtMs: number;
  /** The sync hint, as in `knownSnapshots`, of the snapshot the reply needs. */
  readonly snapshotHint: string;
  /** The identity, as in snapshot `includes`, of that snapshot. */
  readonly snapshotId: string;
  /** The writer's base64 state version, or empty when none fits. */
  readonly version: string;
  readonly signature: string;
}

export function isLoadNotice(bytes: Uint8Array): boolean {
  return (
    bytes.length >= prefix.length &&
    prefix.every((byte, index) => bytes[index] === byte)
  );
}

function fields(notice: Omit<LoadNotice, 'signature'>): unknown[] {
  return [
    notice.documentId,
    notice.responder,
    notice.responderPeer,
    notice.requester,
    notice.requesterPeer,
    notice.requestId,
    notice.issuedAtMs,
    notice.snapshotHint,
    notice.snapshotId,
    notice.version,
  ];
}

export function loadNoticeSigningPayload(
  notice: Omit<LoadNotice, 'signature'>,
): Uint8Array {
  const bytes = new TextEncoder().encode(
    domain + JSON.stringify(fields(notice)),
  );
  if (bytes.length > MAX_LOAD_NOTICE_BYTES)
    throw new RangeError('Load notice exceeds its limit');
  return bytes;
}

export function encodeLoadNotice(notice: LoadNotice): Uint8Array {
  const bytes = new TextEncoder().encode(
    domain + JSON.stringify([...fields(notice), notice.signature]),
  );
  if (!decodeLoadNotice(bytes)) throw new TypeError('Invalid load notice');
  return bytes;
}

function isPeerId(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= MAX_SYNC_REQUEST_PEER_ID_LENGTH &&
    PEER_ID.test(value)
  );
}

function isKey(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= 4096;
}

function isCanonicalBase64(value: string, maxBytes: number): boolean {
  const bytes = Base64.toUint8Array(value);
  return (
    bytes.length > 0 &&
    bytes.length <= maxBytes &&
    Base64.fromUint8Array(bytes) === value
  );
}

export function decodeLoadNotice(bytes: Uint8Array): LoadNotice | undefined {
  if (!isLoadNotice(bytes) || bytes.length > MAX_LOAD_NOTICE_BYTES) return;
  try {
    const decoded = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(
        bytes.subarray(prefix.length),
      ),
    );
    if (!Array.isArray(decoded) || decoded.length !== 11) return;
    const [
      documentId,
      responder,
      responderPeer,
      requester,
      requesterPeer,
      requestId,
      issuedAtMs,
      snapshotHint,
      snapshotId,
      version,
      signature,
    ] = decoded;
    if (
      !isKey(documentId) ||
      !isKey(responder) ||
      !isPeerId(responderPeer) ||
      !isKey(requester) ||
      !isPeerId(requesterPeer) ||
      responderPeer === requesterPeer ||
      typeof requestId !== 'string' ||
      !/^[0-9a-f]{32}$/u.test(requestId) ||
      !Number.isSafeInteger(issuedAtMs) ||
      issuedAtMs < 0 ||
      typeof snapshotHint !== 'string' ||
      !HEX_64.test(snapshotHint) ||
      typeof snapshotId !== 'string' ||
      !HEX_64.test(snapshotId) ||
      typeof version !== 'string' ||
      (version !== '' &&
        !isCanonicalBase64(version, MAX_LOAD_NOTICE_VERSION_BYTES)) ||
      typeof signature !== 'string' ||
      signature.length < 1 ||
      signature.length > 8192 ||
      !isCanonicalBase64(signature, 8192)
    )
      return;
    return Object.freeze({
      documentId,
      responder,
      responderPeer,
      requester,
      requesterPeer,
      requestId,
      issuedAtMs,
      snapshotHint,
      snapshotId,
      version,
      signature,
    });
  } catch {
    return;
  }
}
