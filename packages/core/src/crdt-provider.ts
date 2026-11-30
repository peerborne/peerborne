import type { CRDTActorBinding } from './crdt-actor-binding.js';
import type { CRDTDocumentSession } from './document-crdt-session.js';

/**
 * A change function threw after editing a document that cannot be rolled back.
 * `changes` encodes that partial edit. Publish it before surfacing `cause`, or
 * later changes from this replica depend on an edit no peer received.
 */
export class PartialLocalChangeError<DocType, ChangesType> extends Error {
  constructor(
    cause: unknown,
    readonly document: DocType,
    readonly changes: ChangesType,
  ) {
    super('Change function failed after editing the document', { cause });
    this.name = 'PartialLocalChangeError';
  }
}

/**
 * The crdt provider provides an implementation of a set of methods for interacting with crdts generally
 */

/**
 * CRDTProvider is an interface with a set of methods for manipulating CRDT documents.
 *
 * @typeParam DocType The CRDT document type
 * @typeParam ChangesType A block of CRDT change(s)
 * @typeParam ChangeFnType A function for applying changes to a document
 * @typeParam MessageType The sync message that gets sent when changes are made to a document
 */
export interface CRDTProvider<DocType, ChangesType, ChangeFnType> {
  /**
   * Binds this provider's actor identifiers to change signers. When present,
   * ordinary documents sign every change, write under derived actors and
   * reject a change that adds operations under an actor its signer does not
   * own. Coordinator-backed documents do not use it.
   */
  readonly actorBinding?: CRDTActorBinding<DocType, ChangesType>;

  /** Required by coordinator-backed documents; never falls back to live preparation. */
  createDocumentSession?(
    document: DocType,
  ): CRDTDocumentSession<DocType, ChangesType, ChangeFnType>;

  /**
   * Create a new empty (contains the equivalent of `{}`) CRDT document.
   */
  newDocument(): DocType;

  /**
   * Return a writable copy of `document` as it was when it was produced, even
   * after a later `localChange()` or `remoteChange()` consumed it, or
   * `undefined` when no faithful copy exists.
   *
   * Implement this when those methods leave their input unusable, as
   * Automerge marks it outdated. A local change that fails before it is stored
   * and recorded in the change tree rolls back to this copy. The copy must
   * make its next local change under a new replica identity, so the discarded
   * change's position is never reused.
   * Return `undefined` when the copy would lose state, such as remote changes
   * still waiting for their dependencies: the document instance is then
   * retired instead. When not implemented, a failed change rolls back to
   * `document` itself if `localChange()` returned a new document. A provider
   * whose `localChange()` returns the document it was given edits in place
   * and cannot roll back, so the instance is retired.
   *
   * @param document A document this provider returned before the failed change.
   */
  cloneDocument?(document: DocType): DocType | undefined;

  /**
   * Apply locally made changes to provided CRDT document as defined by `changeFn`.
   *
   * If `changeFn` throws, leave `document` without its edits and rethrow the
   * error. A provider that edits in place and cannot roll back throws
   * {@link PartialLocalChangeError} instead when the callback edited anything.
   *
   * @param document CRDT document to change.
   * @param message A description of the change made.
   * @param changeFn A function that modifies a CRDT document (provided as a parameter).
   *     This function will be run as a part of `.localChange(...)`
   */
  localChange(
    document: DocType,
    message: string,
    changeFn: ChangeFnType,
  ): [DocType, ChangesType];

  /**
   * Apply CRDT document changes made by a remote peer.
   *
   * @param document CRDT document to update.
   * @param changes An object describing changes made by a peer. CRDT-specific.
   */
  remoteChange(document: DocType, changes: ChangesType): DocType;

  /**
   * Apply the remote changes of consecutive frames in one step. `batch` holds
   * each frame's change sets in delivery order. Apply the longest leading run
   * of frames whose changes all integrate once the frames before them have,
   * without letting any change buffered in `document` integrate, and return
   * a new document with the number of frames applied. A frame without
   * changes always applies, so `[[]]` copies `document`. The result must
   * equal the document `remoteChange()` would produce from those sets one
   * after another and keep the replica identity of `document`, which stays
   * usable and unchanged. Return `undefined` when no frame applies or
   * applying them fails.
   *
   * Implement this when `remoteChange()` costs more than the changes it
   * applies, as Automerge's walks every object it edits, so a burst of frames
   * costs about one walk. Peerborne verifies each frame before batching it
   * and applies frames one by one when this is not implemented.
   *
   * @param document CRDT document to update.
   * @param batch The change sets of each frame, in delivery order.
   */
  remoteChangeBatch?(
    document: DocType,
    batch: readonly (readonly ChangesType[])[],
  ): readonly [document: DocType, frames: number] | undefined;

  /**
   * Report whether `document` has integrated every change in `changes`.
   *
   * Implement this when `remoteChange()` can buffer changes until their
   * causal dependencies arrive and buffered changes are missing from
   * `getHistory()`. Peerborne records a remote change as applied only after
   * this returns true, so a buffered change stays eligible for redelivery.
   * It runs for every delivered change and, after a change integrates, for
   * each change still waiting, of which Peerborne keeps at most 4,096 per
   * document. Those checks pass the same
   * `changes` object, so cache per-change decoding by it. When not
   * implemented, every applied change counts as integrated.
   *
   * @param document CRDT document returned by `remoteChange()`.
   * @param changes Changes previously passed to `remoteChange()`.
   */
  hasIntegrated?(document: DocType, changes: ChangesType): boolean;

  /**
   * Report whether `document` no longer holds `changes`, which
   * `remoteChange()` buffered while a dependency was missing, and will never
   * integrate them. A provider that validates buffered changes once their
   * dependencies arrive, or evicts them, implements this. Peerborne then stops
   * waiting for the change, as when it evicts a waiting change itself, so a
   * later delivery passes it to `remoteChange()` again. It runs for a waiting
   * change when it is delivered again and, after a change integrates, for each
   * change still waiting. When not implemented, a buffered change waits until
   * it integrates or Peerborne evicts it.
   *
   * @param document CRDT document returned by `remoteChange()`.
   * @param changes Changes previously passed to `remoteChange()`.
   */
  hasDiscarded?(document: DocType, changes: ChangesType): boolean;

  /**
   * Gets all changes for the document.
   *
   * @param document CRDT document to inspect.
   */
  getHistory(document: DocType): ChangesType;

  /**
   * Get a compacted state snapshot of the document.
   * Used for onboarding new members without replaying individual changes.
   *
   * For Yjs: `Y.encodeStateAsUpdateV2(doc)` (directly applicable via `remoteChange()`)
   * For Automerge: `Automerge.save(doc)` (requires `applySnapshot()` since save format
   *   differs from the incremental change format used by `remoteChange()`)
   *
   * @param document CRDT document to snapshot.
   * @returns A snapshot representation. If the snapshot format differs from the
   *   incremental change format, implement `applySnapshot()` as well.
   */
  getSnapshot?(document: DocType): ChangesType;

  /**
   * Apply a full-state snapshot produced by `getSnapshot()`.
   *
   * Implement this when the snapshot format differs from incremental changes
   * (e.g. Automerge's `save()` output cannot be applied via `applyChanges()`).
   * When not implemented, the caller falls back to `remoteChange()`.
   *
   * @param document Current CRDT document.
   * @param snapshot Snapshot state from `getSnapshot()`.
   * @returns The updated document with the snapshot state merged in.
   */
  applySnapshot?(document: DocType, snapshot: ChangesType): DocType;

  /**
   * Whether `getSnapshot()` encodes a document more compactly than
   * `getHistory()`, as Automerge's `save()` does. A local checkpoint then
   * stores the document's full state with `getSnapshot()` and restores it
   * with `applySnapshot()`.
   */
  readonly compactSnapshots?: boolean;

  /**
   * Encode the changes `document` holds beyond `snapshot`, a state from
   * `getSnapshot()` without an actor manifest, so that `remoteChange()`
   * applies them to a new document that `snapshot` was applied to. Return
   * `undefined` when `document` does not hold every change in `snapshot`, or
   * when applying the changes would take longer than restoring the full
   * state. A local checkpoint stores a document that its latest snapshot
   * covers in part as that snapshot and these changes, so it holds the state
   * once.
   *
   * @param document CRDT document to encode.
   * @param snapshot State that `getSnapshot()` returned for an earlier state.
   */
  getChangesSinceSnapshot?(
    document: DocType,
    snapshot: ChangesType,
  ): ChangesType | undefined;

  /**
   * Report whether `document` holds remote changes that wait for missing
   * causal dependencies, such as Automerge's queued changes or Yjs pending
   * structs and deletions. Automatic catch-up asks peers for missed updates
   * while this is true. When not implemented, only failed block fetches and
   * advertised heads reveal a gap.
   *
   * @param document CRDT document to inspect.
   */
  hasPendingChanges?(document: DocType): boolean;

  /**
   * Encode a compact version of `document`'s state, such as Automerge heads,
   * a Loro version vector or a Yjs state vector with its delete set. A writer
   * whose catch-up reply does not fit a frame sends it, and the requester
   * loads only when `coversVersion()` reports that it lacks some of that
   * state. When not implemented, the requester always loads.
   *
   * @param document CRDT document to describe.
   */
  encodeVersion?(document: DocType): Uint8Array;

  /**
   * Report whether `document` holds all of the state that `version`, from
   * `encodeVersion()` on another replica, describes. Every insertion and
   * deletion counts, so a replica that lacks a deletion is not covered.
   * Return false, without throwing, for a malformed version.
   *
   * @param document CRDT document to inspect.
   * @param version Bytes from another replica's `encodeVersion()`.
   */
  coversVersion?(document: DocType, version: Uint8Array): boolean;
}
