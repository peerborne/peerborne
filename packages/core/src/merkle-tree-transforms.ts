import {
  CRDTChangeNode,
  crdtChangeNodeDeferred,
} from './crdt-change-node.js';
import { collectBoundedChangeTree } from './change-tree-walk.js';

export const MAX_RECENT_TIPS = 4;

/**
 * Pure helper: walk a sync tree and record every CID that appears as a
 * `children` key -- i.e. every CID that some node in the tree points to
 * as a parent (or as a cross-link target, which is also a parent in the
 * Merkle-CRDT DAG; cross-links reference *predecessor* CIDs).
 *
 * Used by `PeerborneDocument._currentFrontier()` to compute the set of
 * heads as `(all known CIDs) \ (referenced ancestors)`. A CID is a "head"
 * iff no node we've ever seen references it as a parent. This gives the
 * leaves of the merged DAG (the CIDs the responder would attest to as the
 * current frontier), which is the correct semantic for the initial-load
 * quorum binding -- two honest peers with the same logical state but
 * different sync histories converge on the same head set even though
 * their full `_hashes` cardinality differs.
 *
 * The root CID (`rootId`, if provided) is intentionally NOT added to the
 * referenced set -- the root of a tree is the head, not a child of anything
 * in this traversal. Descendants reached via `node.children` keys ARE
 * referenced.
 *
 * Walks defensively:
 *   - Skips a deferred `children` sentinel (`crdtChangeNodeDeferred`); IPLD
 *     dereferencing happens elsewhere and isn't required to enumerate the
 *     in-memory parent relationships we already have.
 *   - Tracks CIDs whose enumerable children have been walked so cycles
 *     (shouldn't happen with content addressing, but defensively) don't
 *     traverse forever. A sparse occurrence does not mark a CID walked: a
 *     later canonical full occurrence may reveal its children.
 *
 * `includeParent` limits which nodes' references are recorded. Nodes it
 * rejects are still walked, so references made by their descendants remain
 * visible.
 *
 * Mutates `out` in place and returns it for convenience.
 */
export function collectReferencedAncestors<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
  out: Set<string>,
  includeParent: (parentId: string | undefined) => boolean = () => true,
): Set<string> {
  const walked = new Set<string>();
  const pending: Array<{
    nodeId: string | undefined;
    node: CRDTChangeNode<ChangesType>;
    referencedByParent: boolean;
  }> = [{ nodeId: rootId, node: root, referencedByParent: false }];

  while (pending.length > 0) {
    const { nodeId, node, referencedByParent } = pending.pop()!;
    if (referencedByParent && nodeId !== undefined) out.add(nodeId);
    if (
      node.children === undefined ||
      node.children === crdtChangeNodeDeferred
    ) {
      continue;
    }
    if (nodeId !== undefined) {
      if (walked.has(nodeId)) continue;
      walked.add(nodeId);
    }
    const referencesChildren = includeParent(nodeId);
    const entries = Object.entries(node.children);
    for (let index = entries.length - 1; index >= 0; index--) {
      const [childId, childNode] = entries[index]!;
      pending.push({
        nodeId: childId,
        node: childNode,
        referencedByParent: referencesChildren,
      });
    }
  }
  return out;
}

/**
 * Pure helper: derive the served frontier of a load-response payload
 * STRUCTURALLY, without applying any of it to local state.
 *
 * The initial-load quorum binding (#186 / #189 §5.4.2) needs to verify that
 * the full-load response a peer serves actually corresponds to the
 * state digest that peer voted for in the probe round. Hashing the
 * responder-supplied `message.tips` array would trust the responder's own
 * attestation: a malicious peer could vote for digest X, put X's tip CIDs
 * in `message.tips`, and then serve a `changes` payload describing a
 * completely different state.
 *
 * This helper closes that gap: given the served `changes` tree (rooted
 * at `changeId`) plus an optional `snapshotBoundaryCid` from
 * `message.snapshot.lastChangeNodeCID`, it computes the frontier as a
 * function of the payload's structure -- the set of CIDs that appear in
 * the served tree but are NOT referenced as a parent (child-key) of any
 * node in the same tree. Binding this set into `loadAdvertisementHash` and
 * comparing the digest to `winningHashHex` produces a decision that does not
 * depend on the responder's own attestation.
 *
 * Algorithm:
 *   - Initialise `cids = {}` and `referenced = {}`.
 *   - If `changes` is present, walk the tree:
 *       - Record `changeId` (if defined) into `cids` (it is a node in
 *         the served tree, even if it has no children).
 *       - For every `(childId, childNode)` pair encountered in any
 *         `children` map, record `childId` into BOTH `cids` (the child
 *         is a node in the served tree) AND `referenced` (the child is
 *         a parent of the current node, so it is NOT a head).
 *       - Traverse the child's own children (if not deferred).
 *   - If `snapshotBoundaryCid` is provided and non-empty, record it
 *     into `cids`. The snapshot boundary is a node the responder
 *     attests to (post-sync the loader adds it to `_hashes`); whether
 *     it ends up in the frontier depends on whether any post-snapshot
 *     change in `changes` references it as a parent.
 *   - Return `cids \ referenced` -- the heads (CIDs nobody points to).
 *
 * Edge cases:
 *   - Both `changes` undefined AND `snapshotBoundaryCid` empty: the
 *     responder is brand new / has no state. Returns `[]`, so a responder
 *     that voted for a non-empty state but serves nothing fails the digest
 *     comparison.
 *   - `changeId === undefined` with `changes` defined: the served tree
 *     is anonymous (no root CID). Pure helpers in this module already
 *     tolerate `nodeId === undefined`; we record nothing for the
 *     anonymous root, so an anonymous served tree contributes only its
 *     children-keys to the analysis.
 *   - Deferred children sentinel: treated identically to
 *     `collectReferencedAncestors` -- the children of a deferred node
 *     are unknown; we do not traverse them. Any CIDs that appear as keys
 *     leading INTO a deferred child are still recorded as referenced
 *     (we saw them as a child-key before the deferred indicator).
 *   - Cycles: defensively guarded by a set of node CIDs whose enumerable
 *     children have been walked. Sparse occurrences remain eligible for a
 *     later full occurrence to reveal children.
 *
 * This is structurally identical to applying the served payload and
 * then computing `_hashes \ _referencedAncestors` on an EMPTY pre-sync
 * loader, except it works in pure form (no I/O, no Helia blockstore
 * fetch, no document state mutation). The returned array is unsorted;
 * `loadAdvertisementHash` performs its own canonical sort.
 */
export function computeServedFrontier<ChangesType>(
  changeId: string | undefined,
  changes: CRDTChangeNode<ChangesType> | undefined,
  snapshotBoundaryCid: string | undefined,
): string[] {
  const cids = new Set<string>();
  const referenced = new Set<string>();
  const walked = new Set<string>();

  if (changes !== undefined) {
    const pending: Array<{
      nodeId: string | undefined;
      node: CRDTChangeNode<ChangesType>;
      referencedByParent: boolean;
    }> = [{ nodeId: changeId, node: changes, referencedByParent: false }];
    while (pending.length > 0) {
      const { nodeId, node, referencedByParent } = pending.pop()!;
      if (nodeId !== undefined) {
        cids.add(nodeId);
        if (referencedByParent) referenced.add(nodeId);
      }
      if (
        node.children === undefined ||
        node.children === crdtChangeNodeDeferred
      ) {
        continue;
      }
      if (nodeId !== undefined) {
        if (walked.has(nodeId)) continue;
        walked.add(nodeId);
      }
      const entries = Object.entries(node.children);
      for (let index = entries.length - 1; index >= 0; index--) {
        const [childId, childNode] = entries[index]!;
        pending.push({
          nodeId: childId,
          node: childNode,
          referencedByParent: true,
        });
      }
    }
  }
  if (snapshotBoundaryCid) {
    cids.add(snapshotBoundaryCid);
  }

  const frontier: string[] = [];
  for (const cid of cids) {
    if (!referenced.has(cid)) {
      frontier.push(cid);
    }
  }
  return frontier;
}

/**
 * Pure helper: walk a sync tree and report whether `targetCid` appears
 * anywhere in it -- as the root CID, as a `children` map key, or as a
 * descendant. Used by `PeerborneDocument._refreshLastSyncMessageFromSync`
 * to decide whether an incoming sync tree subsumes the locally-cached
 * `_lastSyncMessage` (i.e. embeds its root), in which case the cache can
 * be safely replaced without losing served-frontier coverage.
 *
 * Walks defensively:
 *   - Skips a deferred `children` sentinel; we cannot enumerate descendants
 *     of a deferred node, so we conservatively return `false` if the target
 *     would only have been found beneath that sentinel.
 *   - Tracks node CIDs only after their enumerable children are walked so
 *     cycles do not traverse forever while a sparse occurrence can still be
 *     upgraded by a later full occurrence.
 *
 * Returns `true` if `targetCid` is found, `false` otherwise. Treats
 * empty / undefined `targetCid` as "not found" so callers can pass an
 * optional value without a separate guard.
 */
export function treeContainsCid<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType> | undefined,
  targetCid: string | undefined,
): boolean {
  if (!targetCid) return false;
  if (root === undefined) return false;
  const walked = new Set<string>();
  const pending: Array<
    readonly [string | undefined, CRDTChangeNode<ChangesType>]
  > = [[rootId, root]];
  while (pending.length > 0) {
    const [nodeId, node] = pending.pop()!;
    if (nodeId === targetCid) return true;
    if (
      node.children === undefined ||
      node.children === crdtChangeNodeDeferred
    ) {
      continue;
    }
    if (nodeId !== undefined) {
      if (walked.has(nodeId)) continue;
      walked.add(nodeId);
    }
    const entries = Object.entries(node.children);
    for (let index = entries.length - 1; index >= 0; index--) {
      pending.push(entries[index]!);
    }
  }
  return false;
}

/**
 * Pure helper: append `entry` to `recentTips` with LRU semantics
 * (most-recently-used to the back), evicting the oldest entries when the
 * list exceeds `maxRecentTips`. If `entry.cid` is already present, it is
 * moved to the back without growing the list. Mutates `recentTips` in
 * place and returns it for convenience.
 *
 * Entries with empty `cid` are ignored (defensive guard for the initial
 * sync-message state before any change has been published).
 */
export function trackTipInList<Tip extends { cid: string }>(
  recentTips: Tip[],
  entry: Tip,
  maxRecentTips: number = MAX_RECENT_TIPS,
): Tip[] {
  if (!entry.cid) return recentTips;
  // Clamp `maxRecentTips` to non-negative so a misconfigured zero or
  // negative cap clears the list instead of looping forever (the eviction
  // loop below uses `> cap`, which would never become false against an
  // empty array if `cap` were negative).
  const cap = Math.max(0, maxRecentTips);
  if (cap === 0) {
    recentTips.length = 0;
    return recentTips;
  }
  const existingIdx = recentTips.findIndex((t) => t.cid === entry.cid);
  if (existingIdx !== -1) {
    recentTips.splice(existingIdx, 1);
  }
  recentTips.push(entry);
  while (recentTips.length > cap) {
    recentTips.shift();
  }
  return recentTips;
}

/**
 * Iteratively strip inline `change` content from a `CRDTChangeNode` tree
 * by setting `change: undefined` on every node, leaving the CID-keyed
 * `children` structure intact. Mutates the passed tree in-place; returns
 * the same root for chaining convenience.
 *
 * Used by `PeerborneDocument._sendLoadRequestAndSync` on quorum-bound
 * loads as a defense-in-depth against inline-content forgery. The
 * structural quorum bind proves Q peers agree
 * on the FRONTIER CIDs, but a Byzantine peer that voted for the agreed
 * frontier can still serve a tree whose `children` map uses those CIDs
 * as keys but whose inline `change` values are forged. Stripping inline
 * content forces each change to flow through Helia's CID-addressed
 * blockstore (`_getBlock(cid) -> heliaNode.blockstore.get(cid)`), which
 * content-validates the fetched bytes against the CID intrinsically.
 * Bitswap retrieves from any peer in the swarm that holds the legitimate
 * block, including honest peers in the agreeing cohort.
 *
 * Skips a deferred `children` sentinel (already empty by definition).
 * Walks every other node so a partially-deferred tree is fully stripped.
 *
 * Pure (no I/O, no clock); an explicit stack avoids call-stack growth.
 * Returned as a free function so the unit tests can exercise the helper
 * without standing up a full `PeerborneDocument` instance.
 */
export function stripInlineChanges<ChangesType>(
  node: CRDTChangeNode<ChangesType> | undefined,
): CRDTChangeNode<ChangesType> | undefined {
  if (!node) return node;
  const pending = [node];
  const visited = new Set<CRDTChangeNode<ChangesType>>();
  while (pending.length > 0) {
    const current = pending.pop()!;
    if (visited.has(current)) continue;
    visited.add(current);
    current.change = undefined;
    if (
      current.children !== undefined &&
      current.children !== crdtChangeNodeDeferred
    ) {
      const children = Object.values(current.children);
      for (let index = children.length - 1; index >= 0; index--) {
        pending.push(children[index]!);
      }
    }
  }
  return node;
}

/**
 * Iteratively collect every CID that appears in a `CRDTChangeNode` tree
 * (the optional root CID, every node-id appearing in any `children` map
 * key). Returns the CIDs in insertion order, deduplicated via the
 * underlying `Set`. Used by `PeerborneDocument._sendLoadRequestAndSync`
 * on quorum-bound loads as the basis for the post-`sync()` "did every
 * stripped block actually arrive?" check:
 *
 *   1. Collect all CIDs from the served tree BEFORE `stripInlineChanges`
 *      reduces it to a CID-keyed shell.
 *   2. Strip inline content; call `sync()`.
 *   3. Verify every collected CID is now in `_hashes`. If any is missing,
 *      the load is reported as a per-peer bind failure so the loader can
 *      retry the next peer in the agreeing cohort. Without this check, a
 *      transient bitswap/blockstore miss would let `sync()` return `true`
 *      with only a partially-applied document and `load()` report success.
 *
 * Skips a deferred `children` sentinel (we cannot enumerate descendants
 * beneath a deferred node; defensively bounded by a set of node CIDs whose
 * enumerable children have been walked). Sparse occurrences remain eligible
 * for a later full occurrence to reveal children.
 *
 * Pure (no I/O); an explicit stack avoids call-stack growth.
 */
export function collectAllCidsInTree<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType> | undefined,
): string[] {
  if (root === undefined) return rootId ? [rootId] : [];
  const cids = new Set<string>();
  for (const { nodeId } of collectBoundedChangeTree(rootId, root)) {
    if (nodeId !== undefined) {
      cids.add(nodeId);
    }
  }
  return [...cids];
}

/**
 * Carry each of `changes` inline at every node of `root` that cites its CID
 * without a change. Mutates `root` in place; an explicit stack avoids
 * call-stack growth.
 */
export function inlineCitedChanges<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
  changes: ReadonlyMap<string, ChangesType>,
): void {
  const pending: Array<
    readonly [string | undefined, CRDTChangeNode<ChangesType>]
  > = [[rootId, root]];
  const visited = new Set<CRDTChangeNode<ChangesType>>();
  while (pending.length > 0) {
    const [nodeId, node] = pending.pop()!;
    if (visited.has(node)) continue;
    visited.add(node);
    if (
      nodeId !== undefined &&
      node.change === undefined &&
      changes.has(nodeId)
    )
      node.change = changes.get(nodeId);
    if (node.children !== undefined && node.children !== crdtChangeNodeDeferred)
      pending.push(...Object.entries(node.children));
  }
}

/**
 * Pure helper: the CIDs `root` cites only without their changes, which a
 * recipient fetches as blocks. CIDs the tree also carries inline are left
 * out, and so is everything beneath `stopBelow`, which a snapshot taken
 * there covers.
 */
export function citedWithoutChanges<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
  stopBelow?: ReadonlySet<string>,
): string[] {
  const inline = new Set<string>();
  const cited = new Set<string>();
  for (const { nodeId, change } of collectBoundedChangeTree(rootId, root, {
    stopBelowNodeIds: stopBelow,
  })) {
    if (nodeId === undefined) continue;
    if (change === undefined) cited.add(nodeId);
    else inline.add(nodeId);
  }
  return [...cited].filter((cid) => !inline.has(cid));
}

/**
 * Pure helper: the CIDs `root` describes at least once with a change or
 * children, which another occurrence in the same tree must match.
 */
export function describedCids<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType> | undefined,
): Set<string> {
  const described = new Set<string>();
  if (root === undefined) return described;
  const walked = new Set<string>();
  const pending: Array<
    readonly [string | undefined, CRDTChangeNode<ChangesType>]
  > = [[rootId, root]];
  while (pending.length > 0) {
    const [nodeId, node] = pending.pop()!;
    if (node.change === undefined && node.children === undefined) continue;
    if (nodeId !== undefined) {
      described.add(nodeId);
      if (walked.has(nodeId)) continue;
      walked.add(nodeId);
    }
    if (node.children !== crdtChangeNodeDeferred && node.children !== undefined)
      pending.push(...Object.entries(node.children));
  }
  return described;
}

/**
 * Pure helper: the first occurrence that carries its change of each `wanted`
 * CID in `root`.
 */
export function findInlineNodes<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType>,
  wanted: ReadonlySet<string>,
): Map<string, CRDTChangeNode<ChangesType>> {
  const found = new Map<string, CRDTChangeNode<ChangesType>>();
  const walked = new Set<string>();
  const pending: Array<
    readonly [string | undefined, CRDTChangeNode<ChangesType>]
  > = [[rootId, root]];
  while (pending.length > 0 && found.size < wanted.size) {
    const [nodeId, node] = pending.pop()!;
    if (nodeId !== undefined) {
      if (node.change !== undefined && wanted.has(nodeId) && !found.has(nodeId))
        found.set(nodeId, node);
      if (walked.has(nodeId)) continue;
      walked.add(nodeId);
    }
    if (node.children !== undefined && node.children !== crdtChangeNodeDeferred)
      pending.push(...Object.entries(node.children));
  }
  return found;
}

/**
 * Pure helper: a copy of the delivered subtree `root` to carry inline beside
 * a tree that already describes the CIDs in `carried`. Those are cited
 * without their changes instead, so no CID is described twice, and their
 * history is not copied. Other CIDs `root` cites without their changes stay
 * cited only when they are in `keepCited` or the copy carries them inline.
 * Change payloads are shared with `root`.
 */
export function carryRemoteSubtree<ChangesType>(
  rootId: string,
  root: CRDTChangeNode<ChangesType>,
  carried: ReadonlySet<string>,
  keepCited: ReadonlySet<string>,
): CRDTChangeNode<ChangesType> {
  const top: CRDTChangeNode<ChangesType> = {
    kind: root.kind,
    change: root.change,
  };
  const copies = new Map([[rootId, top]]);
  const cited: Record<string, CRDTChangeNode<ChangesType>>[] = [];
  const pending: Array<
    readonly [CRDTChangeNode<ChangesType>, CRDTChangeNode<ChangesType>]
  > = [[root, top]];
  while (pending.length > 0) {
    const [source, target] = pending.pop()!;
    if (source.children === crdtChangeNodeDeferred) {
      target.children = crdtChangeNodeDeferred;
      continue;
    }
    if (source.children === undefined) continue;
    const children: Record<string, CRDTChangeNode<ChangesType>> = {};
    target.children = children;
    let citesOthers = false;
    for (const [cid, child] of Object.entries(source.children)) {
      if (carried.has(cid) || child.change === undefined) {
        children[cid] = { kind: child.kind };
        citesOthers ||= !carried.has(cid) && !keepCited.has(cid);
        continue;
      }
      let copy = copies.get(cid);
      if (copy === undefined) {
        copy = { kind: child.kind, change: child.change };
        copies.set(cid, copy);
        pending.push([child, copy]);
      }
      children[cid] = copy;
    }
    if (citesOthers) cited.push(children);
  }
  for (const children of cited)
    for (const cid of Object.keys(children))
      if (
        children[cid]!.change === undefined &&
        !carried.has(cid) &&
        !keepCited.has(cid) &&
        !copies.has(cid)
      )
        delete children[cid];
  for (const node of copies.values())
    if (
      node.children !== undefined &&
      node.children !== crdtChangeNodeDeferred &&
      Object.keys(node.children).length === 0
    )
      delete node.children;
  return top;
}

/**
 * Pure helper: `boundary` and every CID referenced beneath an occurrence of
 * it in `root`, which a snapshot taken at `boundary` covers.
 */
export function collectCoveredBySnapshot<ChangesType>(
  rootId: string | undefined,
  root: CRDTChangeNode<ChangesType> | undefined,
  boundary: string,
): Set<string> {
  const covered = new Set([boundary]);
  if (root === undefined) return covered;
  const walked = new Set<string>();
  const pending: Array<
    readonly [string | undefined, CRDTChangeNode<ChangesType>]
  > = [[rootId, root]];
  while (pending.length > 0) {
    const [nodeId, node] = pending.pop()!;
    if (node.children === undefined || node.children === crdtChangeNodeDeferred)
      continue;
    if (nodeId !== undefined) {
      if (walked.has(nodeId)) continue;
      walked.add(nodeId);
    }
    if (nodeId === boundary) {
      collectReferencedAncestors(nodeId, node, covered);
      continue;
    }
    pending.push(...Object.entries(node.children));
  }
  return covered;
}
