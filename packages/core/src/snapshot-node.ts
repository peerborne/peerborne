/**
 * A snapshot node represents a compacted point in the Merkle-DAG change history.
 *
 * Instead of replaying individual change nodes from the beginning, a peer can
 * load the snapshot state and then apply only post-snapshot changes.
 *
 * @typeParam ChangesType The serialized CRDT type used for both incremental changes
 *   and full-state snapshots. The `state` field contains a snapshot produced by
 *   `CRDTProvider.getSnapshot()`. When the snapshot format differs from incremental
 *   changes, it is applied via `CRDTProvider.applySnapshot()`; otherwise it falls
 *   back to `remoteChange()`.
 *   For Yjs this is `Uint8Array` (from `encodeStateAsUpdateV2`); for Automerge
 *   this is `BinaryChange[]` (wrapping `Automerge.save()` output).
 */
export interface CRDTSnapshotNode<ChangesType> {
  /**
   * Full serialized CRDT state at this point.
   * Produced by `CRDTProvider.getSnapshot(doc)`. With a provider that has an
   * `actorBinding`, the state carries the manifest of its actors'
   * registrations, which `actorBinding.detach()` separates.
   */
  state: ChangesType;

  /**
   * CID of the most recent change node included in this snapshot.
   * All change nodes up to (and including) this CID are represented by the snapshot state.
   */
  lastChangeNodeCID: string;

  /**
   * Number of change nodes compacted into this snapshot. A replica that
   * cannot merge snapshots prefers the higher count among snapshots that do
   * not include one another.
   */
  compactedCount: number;

  /**
   * Identities of earlier snapshots whose state this snapshot includes,
   * newest first: the snapshot its creator held, the snapshots it merged, and
   * those they included, at most 32. An identity is the hex SHA-256 of a
   * snapshot's signature payload. A replica replaces its snapshot only with
   * one that lists it; otherwise it applies the other state too and, as a
   * writer, snapshots the merged state. Absent means none.
   */
  includes?: readonly string[];

  /**
   * Signature of the snapshot creator over the payload that
   * `buildSnapshotSignaturePayload()` builds from the document path and the
   * other fields. Verified by trying every authorized writer key.
   */
  signature: Uint8Array;

  /**
   * Timestamp of snapshot creation (milliseconds since epoch).
   */
  timestamp: number;
}
