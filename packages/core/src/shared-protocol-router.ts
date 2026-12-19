import { pipe } from 'it-pipe';
import type { Stream } from '@libp2p/interface';
import type { Libp2p } from 'libp2p';
import type { Uint8ArrayList } from 'uint8arraylist';
import {
  INVITATION_BEFORE_ACCEPTANCE_TIMEOUT_MS,
} from './invitation-policy.js';
import { withInvitationProtocolStream } from './invitation-catch-up.js';
import {
  encodeInvitationProtocolFrame,
  readInvitationProtocolMessage,
} from './invitation-framing.js';
import { LoadMessageSerializer } from './load-request-serializer.js';
import { LOAD_QUORUM_TIMEOUT_MS_MAX } from './load-quorum.js';
import {
  beekemPathUpdateV2,
  beekemWelcomeV2,
  documentLoadV4,
  invitationJoinV1,
  invitationCatchUpV1,
  snapshotLoadV4,
  securityAdvertiseV1,
} from './wire-protocols.js';
import { readFirstDeserializable } from './internal/stream-read.js';
import {
  MAX_DOCUMENT_PATH_LENGTH,
  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
  readPathPrefixedProtocolHeader,
} from './shared-protocol-request.js';
import { writeStream, type ProtocolWriteStream } from './stream-write.js';
import { TransferDeadline } from './internal/transfer-deadline.js';
import {
  MAX_INVITATION_JOIN_REQUEST_BYTES,
  MAX_INVITATION_MESSAGE_BYTES,
  type InvitationAcceptanceV1,
  type InvitationJoinRequestV1,
  decodeInvitationJoinRequest,
  encodeInvitationAcceptance,
} from './invitation-wire.js';
import type {
  SharedProtocolHandlerAdmission,
  SharedProtocolMutationResult,
} from './shared-protocol-admission.js';
import { bytesToHex } from './internal/hex.js';
import type { CRDTLoadRequest } from './crdt-load-request.js';

/** Match the default per-peer load-quorum probe budget. */
const DEFAULT_SHARED_PROTOCOL_REQUEST_TIMEOUT_MS = 5000;

/** Minimal stream shape used by shared protocol handlers. */
export type ProtocolStream = Pick<
  Stream,
  'send' | 'onDrain' | 'close' | 'closeRead' | 'abort' | typeof Symbol.asyncIterator
>;

export class SharedProtocolRequestTimeoutError extends Error {}
export class SharedProtocolHandlerTimeoutError extends Error {}

/**
 * Stop admitting commits at the deadline. Cooperative callers must await all
 * mutation work from the callback they pass to `runMutation`; the shared
 * handler gives admitted work one bounded grace period before stream reset.
 */
export class SharedProtocolHandlerAdmissionController
  implements SharedProtocolHandlerAdmission
{
  private _active = true;
  private _mutationCount = 0;
  private _quiescentWaiters: Array<() => void> = [];

  public isActive(): boolean {
    return this._active;
  }

  public expire(): void {
    this._active = false;
  }

  public async runMutation<T>(
    operation: () => T | Promise<T>,
  ): Promise<SharedProtocolMutationResult<T>> {
    if (!this._active) return { admitted: false };
    this._mutationCount++;
    try {
      return { admitted: true, value: await operation() };
    } finally {
      this._mutationCount--;
      if (this._mutationCount === 0) {
        const waiters = this._quiescentWaiters;
        this._quiescentWaiters = [];
        for (const resolve of waiters) resolve();
      }
    }
  }

  public whenMutationsQuiesceOrTimeout(timeoutMs: number): Promise<void> {
    if (this._mutationCount === 0) return Promise.resolve();
    return new Promise<void>((resolve) => {
      let settled = false;
      let timeout: ReturnType<typeof setTimeout> | undefined;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        if (timeout !== undefined) clearTimeout(timeout);
        const waiterIndex = this._quiescentWaiters.indexOf(finish);
        if (waiterIndex !== -1) this._quiescentWaiters.splice(waiterIndex, 1);
        resolve();
      };
      this._quiescentWaiters.push(finish);
      timeout = setTimeout(finish, timeoutMs);
    });
  }
}

const SHARED_PROTOCOL_REQUEST_REJECTED =
  'Shared protocol request rejected';
const SHARED_PROTOCOL_HANDLER_TIMED_OUT =
  'Shared protocol handler timed out';
const SHARED_PROTOCOL_REQUEST_COMPLETED =
  'Shared protocol request completed';
const SHARED_PROTOCOL_HANDLER_FAILED = 'Shared protocol handler failed';

type SharedProtocolAbortClassification =
  | typeof SHARED_PROTOCOL_REQUEST_REJECTED
  | typeof SHARED_PROTOCOL_HANDLER_TIMED_OUT
  | typeof SHARED_PROTOCOL_REQUEST_COMPLETED
  | typeof SHARED_PROTOCOL_HANDLER_FAILED;

type SharedProtocolName =
  | 'doc-load'
  | 'snapshot-load'
  | 'beekem-welcome'
  | 'beekem-pathupdate'
  | 'security-advertise';

export function sharedProtocolRequestTimeoutMs(configured: unknown): number {
  return typeof configured === 'number' &&
    Number.isSafeInteger(configured) &&
    configured >= 1 &&
    configured <= LOAD_QUORUM_TIMEOUT_MS_MAX
    ? configured
    : DEFAULT_SHARED_PROTOCOL_REQUEST_TIMEOUT_MS;
}

export async function withSharedProtocolRequestDeadline<T>(
  operation: () => Promise<T>,
  timeoutMs: number,
): Promise<T> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timeout = setTimeout(
      () => reject(new SharedProtocolRequestTimeoutError()),
      timeoutMs,
    );
  });
  try {
    return await Promise.race([operation(), deadline]);
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
  }
}

export async function withSharedProtocolHandlerDeadline<T>(
  operation: (deadline: TransferDeadline) => Promise<T>,
  timeoutMs: number,
  admission: SharedProtocolHandlerAdmissionController,
): Promise<T> {
  let timedOut = false;
  let handlerDeadline!: TransferDeadline;
  const deadline = new Promise<never>((_resolve, reject) => {
    handlerDeadline = new TransferDeadline(timeoutMs, () => {
      timedOut = true;
      admission.expire();
      reject(new SharedProtocolHandlerTimeoutError());
    });
  });
  try {
    try {
      const result = await Promise.race([operation(handlerDeadline), deadline]);
      if (timedOut) throw new SharedProtocolHandlerTimeoutError();
      return result;
    } catch (error) {
      if (timedOut && !(error instanceof SharedProtocolHandlerTimeoutError)) {
        throw new SharedProtocolHandlerTimeoutError();
      }
      throw error;
    }
  } finally {
    handlerDeadline.clear();
  }
}

/** Give each response byte written its share of the handler deadline. */
export function sharedProtocolResponseStream(
  stream: ProtocolStream,
  deadline: TransferDeadline,
): ProtocolWriteStream {
  return {
    send: (data) => {
      deadline.written(data.byteLength);
      return stream.send(data);
    },
    onDrain: (options) => stream.onDrain(options),
    close: (options) => stream.close(options),
  };
}

export async function boundedSharedProtocolCleanup(
  operation: () => Promise<void>,
  timeoutMs: number,
): Promise<boolean> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const completed = Promise.resolve()
    .then(operation)
    .then(
      () => true,
      () => false,
    );
  const deadline = new Promise<false>((resolve) => {
    timeout = setTimeout(() => resolve(false), timeoutMs);
  });
  try {
    return await Promise.race([completed, deadline]);
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
  }
}

export async function closeSharedProtocolStream(
  stream: ProtocolStream,
  timeoutMs: number,
): Promise<void> {
  await boundedSharedProtocolCleanup(
    () => stream.close(),
    timeoutMs,
  );
  await boundedSharedProtocolCleanup(
    () => stream.closeRead(),
    timeoutMs,
  );
}

export async function abortSharedProtocolStream(
  stream: ProtocolStream,
  timeoutMs: number,
  classification: SharedProtocolAbortClassification,
): Promise<void> {
  try {
    stream.abort(new Error(classification));
  } catch {
    await closeSharedProtocolStream(stream, timeoutMs);
  }
}

export async function abortRejectedSharedProtocolStream(
  stream: ProtocolStream,
  timeoutMs: number,
): Promise<void> {
  await abortSharedProtocolStream(
    stream,
    timeoutMs,
    SHARED_PROTOCOL_REQUEST_REJECTED,
  );
}

/**
 * Apply a deadline to all work after request framing, including provider
 * calls, backpressure, and the write-side close that flushes a response.
 */
export async function runSharedProtocolHandlerPhase(
  stream: ProtocolStream,
  timeoutMs: number,
  protocolName: SharedProtocolName,
  operation: (
    admission: SharedProtocolHandlerAdmission,
    response: ProtocolWriteStream,
  ) => Promise<void>,
): Promise<void> {
  const admission = new SharedProtocolHandlerAdmissionController();
  let classification: SharedProtocolAbortClassification =
    SHARED_PROTOCOL_HANDLER_FAILED;
  try {
    await withSharedProtocolHandlerDeadline(
      (deadline) =>
        operation(admission, sharedProtocolResponseStream(stream, deadline)),
      timeoutMs,
      admission,
    );
    classification = SHARED_PROTOCOL_REQUEST_COMPLETED;
  } catch (err) {
    if (err instanceof SharedProtocolHandlerTimeoutError) {
      classification = SHARED_PROTOCOL_HANDLER_TIMED_OUT;
      console.warn(
        `Shared ${protocolName} handler: post-read processing timed out, dropping`,
      );
      return;
    }
    throw err;
  } finally {
    admission.expire();
    await admission.whenMutationsQuiesceOrTimeout(timeoutMs);
    await abortSharedProtocolStream(stream, timeoutMs, classification);
  }
}

export interface SharedProtocolRoutableDocument {
  handleInvitationCatchUpRequestData(
    request: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
    beforeSend?: () => Promise<void>,
  ): Promise<void>;
  handleLoadRequestData(
    request: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void>;
  handleSnapshotLoadRequestData(
    request: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void>;
  handleBeeKEMWelcomeRequestData(
    payload: Uint8Array,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void>;
  handleBeeKEMPathUpdateRequestData(
    payload: Uint8Array,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void>;
  handleSecurityAdvertiseRequestData(
    request: CRDTLoadRequest,
    stream: ProtocolWriteStream,
    admission?: SharedProtocolHandlerAdmission,
  ): Promise<void>;
}

export interface SharedProtocolRouterHost<
  Doc extends SharedProtocolRoutableDocument,
> {
  readonly libp2p: Libp2p;
  readonly loadMessageSerializer: LoadMessageSerializer;
  readonly documentRegistry: ReadonlyMap<string, Doc>;
  readonly loadQuorumTimeoutMs?: unknown;
  checkpointInvitationCatchUp(doc: Doc): Promise<void>;
  processInvitationJoin(
    request: InvitationJoinRequestV1,
    signal?: AbortSignal,
  ): Promise<InvitationAcceptanceV1>;
  assertInvitationOfferAvailable(offerKey: string): void;
}

/**
 * Registers the shared document-protocol and invitation-join handlers on
 * libp2p. Each document handler reads the incoming stream, extracts the
 * document path, and routes to the matching document instance in the registry.
 */
export function registerSharedProtocolHandlers<
  Doc extends SharedProtocolRoutableDocument,
>(host: SharedProtocolRouterHost<Doc>): Promise<void> {
  const requestTimeoutMs = sharedProtocolRequestTimeoutMs(
    host.loadQuorumTimeoutMs,
  );

  const docLoadHandler =
    (invitationCatchUp = false) =>
    (rawStream: Stream) => {
      const stream: ProtocolStream = rawStream;
      return pipe(
        stream,
        async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
          let request;
          try {
            request = await withSharedProtocolRequestDeadline(
              () =>
                readFirstDeserializable(
                  source,
                  (data) =>
                    host.loadMessageSerializer.deserializeLoadRequest(data),
                  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                  host.loadMessageSerializer.createLoadRequestCompletionDetector(),
                ),
              requestTimeoutMs,
            );
          } catch (err) {
            const reason =
              err instanceof SharedProtocolRequestTimeoutError
                ? 'request timed out'
                : err instanceof RangeError
                  ? 'request too large'
                  : 'failed to read request';
            await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
            console.warn(`Shared doc-load handler: ${reason}, dropping`);
            return [];
          }
          await runSharedProtocolHandlerPhase(
            stream,
            invitationCatchUp
              ? requestTimeoutMs + INVITATION_BEFORE_ACCEPTANCE_TIMEOUT_MS
              : requestTimeoutMs,
            'doc-load',
            async (admission, response) => {
              const doc = host.documentRegistry.get(request.documentId);
              if (!doc) {
                console.warn(
                  'Shared doc-load handler: no document registered, dropping',
                );
                await writeStream(response, [] as Iterable<Uint8Array>);
                return;
              }
              if (invitationCatchUp) {
                await doc.handleInvitationCatchUpRequestData(
                  request,
                  response,
                  admission,
                  () => host.checkpointInvitationCatchUp(doc),
                );
              } else {
                await doc.handleLoadRequestData(request, response, admission);
              }
            },
          );
          return [];
        },
      )
        .then(() => undefined)
        .catch(() => {
          console.error('Shared doc-load handler failed');
        });
    };

  const snapshotLoadHandler = (rawStream: Stream) => {
    const stream: ProtocolStream = rawStream;
    return pipe(
      stream,
      async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
        let request;
        try {
          request = await withSharedProtocolRequestDeadline(
            () =>
              readFirstDeserializable(
                source,
                (data) =>
                  host.loadMessageSerializer.deserializeLoadRequest(data),
                MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                host.loadMessageSerializer.createLoadRequestCompletionDetector(),
              ),
            requestTimeoutMs,
          );
        } catch (err) {
          const reason =
            err instanceof SharedProtocolRequestTimeoutError
              ? 'request timed out'
              : err instanceof RangeError
                ? 'request too large'
                : 'failed to read request';
          await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
          console.warn(`Shared snapshot-load handler: ${reason}, dropping`);
          return [];
        }
        await runSharedProtocolHandlerPhase(
          stream,
          requestTimeoutMs,
          'snapshot-load',
          async (admission, response) => {
            const doc = host.documentRegistry.get(request.documentId);
            if (!doc) {
              console.warn(
                'Shared snapshot-load handler: no document registered, dropping',
              );
              await writeStream(response, [] as Iterable<Uint8Array>);
              return;
            }
            await doc.handleSnapshotLoadRequestData(
              request,
              response,
              admission,
            );
          },
        );
        return [];
      },
    )
      .then(() => undefined)
      .catch(() => {
        console.error('Shared snapshot-load handler failed');
      });
  };

  const beekemWelcomeHandler = (rawStream: Stream) => {
    const stream: ProtocolStream = rawStream;
    return pipe(
      stream,
      async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
        let header;
        try {
          header = await withSharedProtocolRequestDeadline(
            () =>
              readPathPrefixedProtocolHeader(
                source,
                host.documentRegistry,
                'beekem-welcome',
                MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                MAX_DOCUMENT_PATH_LENGTH,
              ),
            requestTimeoutMs,
          );
        } catch (err) {
          const reason =
            err instanceof SharedProtocolRequestTimeoutError
              ? 'request timed out'
              : 'failed to read request';
          await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
          console.warn(`Shared beekem-welcome handler: ${reason}, dropping`);
          return [];
        }
        if (header.kind !== 'ok') {
          await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
          return [];
        }
        await runSharedProtocolHandlerPhase(
          stream,
          requestTimeoutMs,
          'beekem-welcome',
          (admission) =>
            header.doc.handleBeeKEMWelcomeRequestData(
              header.payload,
              admission,
            ),
        );
        return [];
      },
    )
      .then(() => undefined)
      .catch(() => {
        console.error('Shared beekem-welcome handler failed');
      });
  };

  const beekemPathUpdateHandler = (rawStream: Stream) => {
    const stream: ProtocolStream = rawStream;
    return pipe(
      stream,
      async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
        let header;
        try {
          header = await withSharedProtocolRequestDeadline(
            () =>
              readPathPrefixedProtocolHeader(
                source,
                host.documentRegistry,
                'beekem-pathupdate',
                MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                MAX_DOCUMENT_PATH_LENGTH,
              ),
            requestTimeoutMs,
          );
        } catch (err) {
          const reason =
            err instanceof SharedProtocolRequestTimeoutError
              ? 'request timed out'
              : 'failed to read request';
          await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
          console.warn(
            `Shared beekem-pathupdate handler: ${reason}, dropping`,
          );
          return [];
        }
        if (header.kind !== 'ok') {
          await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
          return [];
        }
        await runSharedProtocolHandlerPhase(
          stream,
          requestTimeoutMs,
          'beekem-pathupdate',
          (admission) =>
            header.doc.handleBeeKEMPathUpdateRequestData(
              header.payload,
              admission,
            ),
        );
        return [];
      },
    )
      .then(() => undefined)
      .catch(() => {
        console.error('Shared beekem-pathupdate handler failed');
      });
  };

  const securityAdvertiseHandler = (rawStream: Stream) => {
    const stream: ProtocolStream = rawStream;
    return pipe(
      stream,
      async (source: AsyncIterable<Uint8ArrayList | Uint8Array>) => {
        let request;
        try {
          request = await withSharedProtocolRequestDeadline(
            () =>
              readFirstDeserializable(
                source,
                (data) =>
                  host.loadMessageSerializer.deserializeLoadRequest(data),
                MAX_SHARED_PROTOCOL_REQUEST_BYTES,
                host.loadMessageSerializer.createLoadRequestCompletionDetector(),
              ),
            requestTimeoutMs,
          );
        } catch (err) {
          const reason =
            err instanceof SharedProtocolRequestTimeoutError
              ? 'request timed out'
              : err instanceof RangeError
                ? 'request too large'
                : 'failed to read request';
          await abortRejectedSharedProtocolStream(stream, requestTimeoutMs);
          console.warn(`Shared security-advertise handler: ${reason}, dropping`);
          return [];
        }
        await runSharedProtocolHandlerPhase(
          stream,
          requestTimeoutMs,
          'security-advertise',
          async (admission, response) => {
            const doc = host.documentRegistry.get(request.documentId);
            if (!doc) {
              await writeStream(response, [] as Iterable<Uint8Array>);
              return;
            }
            await doc.handleSecurityAdvertiseRequestData(
              request,
              response,
              admission,
            );
          },
        );
        return [];
      },
    )
      .then(() => undefined)
      .catch(() => {
        console.error('Shared security-advertise handler failed');
      });
  };

  const MAX_CONCURRENT_INVITATION_JOINS = 32;
  let activeInvitationJoins = 0;

  const invitationJoinHandler = async (rawStream: Stream) => {
    if (activeInvitationJoins >= MAX_CONCURRENT_INVITATION_JOINS) {
      await abortRejectedSharedProtocolStream(rawStream, requestTimeoutMs);
      return;
    }
    activeInvitationJoins++;
    try {
      await withInvitationProtocolStream(
        async () => rawStream,
        async (openedStream, signal) => {
          const stream: ProtocolStream = openedStream;
          const request = await readInvitationProtocolMessage(
            stream,
            decodeInvitationJoinRequest,
            MAX_INVITATION_JOIN_REQUEST_BYTES,
          );
          const acceptance = await host.processInvitationJoin(request, signal);
          host.assertInvitationOfferAvailable(bytesToHex(request.offerDigest));
          await writeStream(stream, [
            encodeInvitationProtocolFrame(
              encodeInvitationAcceptance(acceptance),
              MAX_INVITATION_MESSAGE_BYTES,
            ),
          ] as Iterable<Uint8Array>);
        },
      );
    } catch {
      // Unknown, expired, malformed, unauthorized, replayed, failed, and
      // timed-out requests all receive the same connection-level decline.
    } finally {
      activeInvitationJoins--;
    }
  };

  const relayProtocolOptions = { runOnLimitedConnection: true };
  return Promise.all([
    host.libp2p.handle(documentLoadV4, docLoadHandler(), relayProtocolOptions),
    host.libp2p.handle(
      invitationCatchUpV1,
      docLoadHandler(true),
      relayProtocolOptions,
    ),
    host.libp2p.handle(
      snapshotLoadV4,
      snapshotLoadHandler,
      relayProtocolOptions,
    ),
    host.libp2p.handle(
      beekemWelcomeV2,
      beekemWelcomeHandler,
      relayProtocolOptions,
    ),
    host.libp2p.handle(
      beekemPathUpdateV2,
      beekemPathUpdateHandler,
      relayProtocolOptions,
    ),
    host.libp2p.handle(
      securityAdvertiseV1,
      securityAdvertiseHandler,
      relayProtocolOptions,
    ),
    host.libp2p.handle(
      invitationJoinV1,
      invitationJoinHandler,
      relayProtocolOptions,
    ),
  ]).then(() => undefined);
}
