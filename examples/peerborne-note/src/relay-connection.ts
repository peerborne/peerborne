import type { ConnectionProgress } from '@peerborne/core';
import { rendezvousForCircuitReservation } from './invitation-link.js';

export const RESERVATION_TIMEOUT_MS = 65_000;

export interface RelayPeerborneHost {
  readonly peerId: { toString(): string };
  readonly libp2p: {
    getConnections(): ReadonlyArray<{
      readonly remotePeer: { toString(): string };
      readonly status: string;
    }>;
    getMultiaddrs(): ReadonlyArray<{ toString(): string }>;
  };
  connect(
    addresses: string[],
    options?: {
      signal?: AbortSignal;
      maxAttempts?: number;
      retryDelayMs?: number;
      onProgress?: (event: ConnectionProgress) => void | Promise<void>;
    },
  ): Promise<void>;
}

export async function waitForCircuitAddress(
  peerborne: RelayPeerborneHost,
  relayMultiaddr: string,
  signal: AbortSignal,
): Promise<string> {
  const peerId = peerborne.peerId.toString();
  while (true) {
    signal.throwIfAborted();
    const rendezvous = rendezvousForCircuitReservation(
      peerborne.libp2p.getMultiaddrs().map((address) => address.toString()),
      relayMultiaddr,
      peerId,
    );
    if (rendezvous) return rendezvous;
    await new Promise<void>((resolve, reject) => {
      const abort = () => {
        clearTimeout(timer);
        reject(signal.reason);
      };
      const timer = setTimeout(() => {
        signal.removeEventListener('abort', abort);
        resolve();
      }, 250);
      signal.addEventListener('abort', abort, { once: true });
      if (signal.aborted) abort();
    });
  }
}

export class NoteRelayConnector {
  readonly relayPeerId?: string;
  private _sharingActive = false;
  private _sharingTimer?: ReturnType<typeof setTimeout>;
  private sharingTask?: Promise<void>;
  private sharingController?: AbortController;
  private sharingFailed = false;
  private relayConnectTask?: Promise<void>;
  private relayConnectController?: AbortController;
  private readonly relayConnectWaiters = new Set<object>();
  private readonly relayProgressListeners = new Set<
    (event: ConnectionProgress) => void | Promise<void>
  >();

  constructor(
    private readonly peerborne: RelayPeerborneHost,
    private readonly relayMultiaddr: string | undefined,
    private readonly callbacks: {
      onNetworkChanged: () => void;
      onRefreshMembership: () => Promise<void>;
    },
  ) {
    const trimmed = relayMultiaddr?.trim();
    const p2pMarkerIndex = trimmed ? trimmed.lastIndexOf('/p2p/') : -1;
    const candidatePeerId =
      trimmed && p2pMarkerIndex >= 0
        ? trimmed.slice(p2pMarkerIndex + 5).split('/')[0]
        : undefined;
    this.relayPeerId = candidatePeerId || undefined;
  }

  get sharingActive(): boolean {
    return this._sharingActive;
  }

  get sharingTimer(): ReturnType<typeof setTimeout> | undefined {
    return this._sharingTimer;
  }

  isRelayConnected(): boolean {
    if (!this.relayPeerId) return false;
    return this.peerborne.libp2p
      .getConnections()
      .some(
        (connection) =>
          connection.remotePeer.toString() === this.relayPeerId &&
          connection.status === 'open',
      );
  }

  startSharing(): void {
    if (this._sharingActive || !this.relayMultiaddr) return;
    this._sharingActive = true;
    this.callbacks.onNetworkChanged();
    const maintain = (): void => {
      if (!this._sharingActive) return;
      this.sharingTask = this.reconnectSharing().finally(() => {
        if (!this._sharingActive) return;
        void this.callbacks.onRefreshMembership().catch(() => undefined);
        this._sharingTimer = setTimeout(
          maintain,
          this.sharingFailed ? 30_000 : 5000,
        );
      });
    };
    maintain();
  }

  stopSharing(): void {
    this._sharingActive = false;
    clearTimeout(this._sharingTimer);
    this._sharingTimer = undefined;
    this.callbacks.onNetworkChanged();
  }

  async ensureRelayConnected(
    signal: AbortSignal,
    onProgress?: (event: ConnectionProgress) => void | Promise<void>,
  ): Promise<void> {
    if (this.isRelayConnected()) return;
    if (!this.relayMultiaddr) {
      throw new Error('No relay is configured');
    }
    if (signal.aborted) {
      throw signal.reason ?? new DOMException('Aborted', 'AbortError');
    }
    const waiter = {};
    this.relayConnectWaiters.add(waiter);
    if (onProgress) this.relayProgressListeners.add(onProgress);
    try {
      if (!this.relayConnectTask || this.relayConnectController?.signal.aborted) {
        const controller = new AbortController();
        this.relayConnectController = controller;
        const task = this.peerborne
          .connect([this.relayMultiaddr], {
            signal: controller.signal,
            maxAttempts: 3,
            retryDelayMs: 10_000,
            onProgress: async (event) => {
              for (const listener of [...this.relayProgressListeners]) {
                await listener(event);
              }
            },
          })
          .finally(() => {
            if (this.relayConnectTask === task) {
              this.relayConnectTask = undefined;
            }
            if (this.relayConnectController === controller) {
              this.relayConnectController = undefined;
            }
          });
        task.catch(() => undefined);
        this.relayConnectTask = task;
      }
      const currentTask = this.relayConnectTask;
      await new Promise<void>((resolve, reject) => {
        const onAbort = () => {
          reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
        };
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });
        currentTask.then(
          () => {
            signal.removeEventListener('abort', onAbort);
            resolve();
          },
          (error) => {
            signal.removeEventListener('abort', onAbort);
            reject(error);
          },
        );
      });
    } finally {
      this.relayConnectWaiters.delete(waiter);
      if (onProgress) this.relayProgressListeners.delete(onProgress);
      if (this.relayConnectWaiters.size === 0) {
        this.relayConnectController?.abort();
      }
    }
  }

  private async reconnectSharing(): Promise<void> {
    const controller = new AbortController();
    this.sharingController = controller;
    const timeout = setTimeout(
      () => controller.abort(),
      RESERVATION_TIMEOUT_MS,
    );
    let errorType: ConnectionProgress['errorType'];
    try {
      await this.ensureRelayConnected(controller.signal, (event) => {
        errorType = event.errorType;
      });
      if (!this._sharingActive) return;
      this.sharingFailed = false;
    } catch {
      if (this._sharingActive && !this.sharingFailed) {
        console.warn('Peerborne Note sharing reconnect failed', {
          errorType: errorType ?? 'OtherError',
        });
        this.sharingFailed = true;
      }
    } finally {
      clearTimeout(timeout);
      if (this.sharingController === controller)
        this.sharingController = undefined;
    }
  }

  async close(): Promise<void> {
    this._sharingActive = false;
    clearTimeout(this._sharingTimer);
    this._sharingTimer = undefined;
    this.sharingController?.abort();
    this.relayConnectController?.abort();
    await this.sharingTask?.catch(() => undefined);
    await this.relayConnectTask?.catch(() => undefined);
  }
}
