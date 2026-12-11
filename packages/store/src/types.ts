export type DocumentStatus =
  'idle' | 'opening' | 'ready' | 'retired' | 'error' | 'closed';

/** A local change that was committed but is not known to have reached a member. */
export interface DocumentDeliveryFailure {
  readonly documentPath: string;
  readonly changeId: string;
  readonly error: unknown;
}

/** The document surface needed by UI integrations. No networking code is imported. */
export interface DocumentHandle<Doc, Change, PublicKey = unknown> {
  readonly document: Doc;
  /** True once the handle refuses further work and must be replaced. */
  readonly retired?: boolean;
  /** The latest local change not known to have reached a member. */
  readonly deliveryFailure?: DocumentDeliveryFailure;
  open(): Promise<unknown>;
  close(): Promise<unknown>;
  getReaders(): Promise<PublicKey[]>;
  getWriters(): Promise<PublicKey[]>;
  change(change: Change, message?: string): Promise<unknown>;
  subscribe(
    id: string,
    handler: (
      document: Doc,
      readers: PublicKey[],
      writers: PublicKey[],
      hashes: string[],
    ) => void,
    originFilter?: 'all' | 'local' | 'remote',
  ): void;
  unsubscribe(id: string): void;
  /**
   * Call `handler` with `deliveryFailure` each time it is set or cleared. A
   * handle that never fails to deliver can accept the handler and never call
   * it.
   */
  subscribeDeliveryState(
    id: string,
    handler: (failure: DocumentDeliveryFailure | undefined) => void,
  ): void;
  unsubscribeDeliveryState(id: string): void;
}

/** A new snapshot is published even when the underlying CRDT mutates in place. */
export interface DocumentSnapshot<Doc, PublicKey = unknown> {
  /**
   * `retired` means the handle refused a change because it was retired, so
   * `data` is dropped and `error` is that rejection. A managed store opens a
   * fresh handle after `stop()` and `start()`.
   */
  readonly status: DocumentStatus;
  readonly data: Doc | undefined;
  readonly readers: readonly PublicKey[];
  readonly writers: readonly PublicKey[];
  readonly revision: number;
  readonly error: unknown;
  /**
   * The handle's `deliveryFailure`: the latest change made on this device
   * that is committed locally but not known to have reached a member, because
   * its frame could not be published or reached no peer that serves one. It
   * clears on evidence that a member holds or was sent the change.
   */
  readonly deliveryFailure: DocumentDeliveryFailure | undefined;
}

export interface DocumentStore<Doc, Change, PublicKey = unknown> {
  getSnapshot(): DocumentSnapshot<Doc, PublicKey>;
  getServerSnapshot(): DocumentSnapshot<Doc, PublicKey>;
  /** Register a listener without opening a document or starting a node. */
  subscribe(listener: () => void): () => void;
  /** Open the document and keep it open until `stop()`, whatever consumers release. */
  start(): Promise<void>;
  /** Close the document now, even when consumers or a delivery failure remain. */
  stop(): Promise<void>;
  /** Retain the shared document until the returned, idempotent release runs. */
  connect(): () => void;
  /**
   * Apply a change to the open document. Rejects with `Document store is
   * closed` when it is not open: a change never opens the document.
   */
  change(change: Change, message?: string): Promise<void>;
}

export interface DocumentStoreOptions {
  /** Set false when the caller opens and closes an already shared handle. */
  manageLifecycle?: boolean;
  /**
   * Milliseconds to keep the document open after the final release, so a
   * remount within that time reuses it. By default the close is queued after
   * the current turn, so only a same-turn reconnect, such as a StrictMode
   * remount, keeps it open.
   */
  closeDelay?: number;
  /**
   * Milliseconds to keep the document open after the final release while
   * `deliveryFailure` is set, because the undelivered change exists only in
   * the open handle. Defaults to 30 minutes; the store then closes the handle
   * and the change is lost unless a checkpoint holds it. `Infinity` keeps the
   * document open until `stop()`.
   */
  undeliveredCloseDelay?: number;
}

/** Creates a handle, or resolves to one after restoring its state. */
export type DocumentHandleFactory<Doc, Change, PublicKey> = () =>
  | DocumentHandle<Doc, Change, PublicKey>
  | PromiseLike<DocumentHandle<Doc, Change, PublicKey>>;
