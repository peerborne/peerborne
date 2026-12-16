import {
  TreeNode,
  LeafNode,
  InternalNode,
  PathUpdateV2,
  WelcomePathKey,
  PathNodeUpdateV2,
  BeeKEMWelcomeV2,
  BeeKEMLocalState,
  MAX_BEEKEM_TREE_LEAVES,
  WelcomeNodePublicKey,
} from './types.js';
import * as TreeMath from './tree-math.js';
import { ECIES_P256_PUBLIC_KEY_LENGTH } from '../ecies.js';
import { copyUnsharedUint8Array, equalBytes } from '../internal/bytes.js';
import {
  classifyBeeKEMGeneration,
  isAppendOnlyLeafCount,
  isCompetingBeeKEMEpoch,
} from '../policy/beekem-transition.js';
import {
  decryptNodeKey,
  decryptPathKeyBundle,
  ECDH_ALGO,
  encryptNodeKey,
  encryptPathKeyBundle,
  pathKeyPairMatches,
  privateKeyMatchesPublicKey,
  publicKeyEqualsBytes,
  publicKeysEqual,
  SINGLE_MEMBER_ROOT_V2_DOMAIN,
  snapshotBeeKEMRuntimeInput,
  toBuffer,
  type PrivatePathKey,
} from './beekem-crypto.js';
import {
  buildTreePublicKeySnapshot,
  computePathUpdateDigest,
  computeTreeHashV2,
  importTreeSnapshot,
  resolvePublicKeys,
  validatePathUpdateInternalTransition,
  validatePathUpdateLeafTransition,
  validatePathUpdateV2,
  validateWelcomeV2,
} from './beekem-validation.js';

const isArrayBufferView = ArrayBuffer.isView;

/** A competing public successor for the last accepted predecessor. */
export class BeeKEMCompetingEpochError extends Error {
  constructor(readonly generation: number) {
    super(`Conflicting BeeKEM update at generation ${generation}`);
    this.name = 'BeeKEMCompetingEpochError';
  }
}

/**
 * BeeKEM: Binary ratchet tree for decentralized group key agreement.
 *
 * Based on Ink & Switch's Keyhive specification.
 * Tree paths are logarithmic. V2 updates additionally carry a linear public
 * snapshot and an exact parent commitment; every transition must be applied in
 * order, or the member must recover from persisted current ratchet state or a
 * fresh authenticated Welcome/remove-rejoin. An ordinary encrypted document
 * load cannot reconstruct private tree state.
 *
 * Tree layout uses left-balanced binary tree indexing:
 * - Leaf nodes (even indices) hold member ECDH key pairs
 * - Internal nodes (odd indices) hold derived key pairs
 * - The root node's key material is the shared group secret
 */
function clonePublicTreeNodes(
  nodes: ReadonlyMap<number, TreeNode>,
): Map<number, TreeNode> {
  const publicNodes = new Map<number, TreeNode>();
  for (const [index, node] of nodes) {
    publicNodes.set(
      index,
      node.type === 'internal'
        ? {
            type: 'internal',
            index: node.index,
            publicKey: node.publicKey,
          }
        : {
            type: 'leaf',
            index: node.index,
            publicKey: node.publicKey,
          },
    );
  }
  return publicNodes;
}

export class BeeKEM {
  private _nodes: Map<number, TreeNode> = new Map();
  private _numLeaves: number = 0;
  private _myLeafIndex: number = -1;
  private _generation: number | null = null;
  private _lastAppliedV2UpdateDigest: Uint8Array | null = null;
  private _lastAppliedParentTreeHash: Uint8Array | null = null;
  private _lastAppliedParentNumLeaves: number | null = null;
  private _lastAppliedParentPublicNodes: Map<number, TreeNode> | null = null;
  private _transitionTail: Promise<void> = Promise.resolve();
  private _pendingTransitionCount = 0;

  /** Seal the current direct path to the local member's persistent KEM identity. */
  async exportLocalState(
    recoveryPublicKey: CryptoKey,
  ): Promise<BeeKEMLocalState> {
    return this.clone()._exportLocalState(recoveryPublicKey);
  }

  private async _exportLocalState(
    recoveryPublicKey: CryptoKey,
  ): Promise<BeeKEMLocalState> {
    if (this._pendingTransitionCount !== 0 || this._generation === null) {
      throw new Error(
        'Cannot checkpoint an uninitialized or changing BeeKEM tree',
      );
    }
    const leaf = this._nodes.get(this._myLeafIndex);
    if (!leaf?.publicKey || !leaf.privateKey)
      throw new Error('Missing local BeeKEM leaf');
    const leafPublicKey = new Uint8Array(
      await crypto.subtle.exportKey('raw', leaf.publicKey),
    );
    const recoveryRaw = new Uint8Array(
      await crypto.subtle.exportKey('raw', recoveryPublicKey),
    );
    const sameLeaf =
      leafPublicKey.length === recoveryRaw.length &&
      leafPublicKey.every((byte, index) => byte === recoveryRaw[index]);
    return {
      generation: this._generation,
      leafPublicKey,
      sealedLeafPrivateKey: sameLeaf
        ? null
        : await encryptNodeKey(leaf.privateKey, recoveryPublicKey),
      welcome:
        this._numLeaves === 1
          ? null
          : await this._buildWelcome(this._myLeafIndex, leaf.publicKey),
      lastAppliedUpdateDigest:
        this._lastAppliedV2UpdateDigest === null
          ? null
          : new Uint8Array(this._lastAppliedV2UpdateDigest),
      lastAppliedParentTreeHash:
        this._lastAppliedParentTreeHash === null
          ? null
          : new Uint8Array(this._lastAppliedParentTreeHash),
    };
  }

  /** Restore only on a fresh tree after the enclosing checkpoint was authenticated. */
  async restoreLocalState(
    state: BeeKEMLocalState,
    keyPair: CryptoKeyPair,
  ): Promise<void> {
    let stable: BeeKEMLocalState;
    const recoveryPrivateKey = keyPair.privateKey;
    return this._runTransition(
      async (staged) => {
        if (!staged._isFresh())
          throw new Error('Local recovery requires a fresh BeeKEM tree');
        const { generation, welcome } = stable;
        if (
          !Number.isSafeInteger(generation) ||
          generation < 0 ||
          generation > 0xffffffff
        ) {
          throw new Error('Invalid BeeKEM checkpoint generation');
        }
        if (welcome !== null && welcome.generation !== generation) {
          throw new Error(
            'BeeKEM checkpoint generation does not match its Welcome',
          );
        }
        const digest =
          stable.lastAppliedUpdateDigest === null
            ? null
            : copyUnsharedUint8Array(
                stable.lastAppliedUpdateDigest,
                32,
                32,
                'BeeKEM replay digest',
              );
        const parentTreeHash =
          stable.lastAppliedParentTreeHash === null
            ? null
            : copyUnsharedUint8Array(
                stable.lastAppliedParentTreeHash,
                32,
                32,
                'BeeKEM accepted parent tree hash',
              );
        if (welcome === null) {
          if (digest !== null) {
            throw new Error('Single-member BeeKEM state has a replay digest');
          }
          if ((generation === 0) !== (parentTreeHash === null)) {
            throw new Error(
              'Single-member BeeKEM checkpoint generation does not match its parent tree hash',
            );
          }
        } else if (digest !== null && parentTreeHash === null) {
          throw new Error(
            'BeeKEM replay digest requires an accepted parent tree hash',
          );
        }
        const publicKey = await crypto.subtle.importKey(
          'raw',
          toBuffer(stable.leafPublicKey),
          ECDH_ALGO,
          true,
          [],
        );
        const privateKey =
          stable.sealedLeafPrivateKey === null
            ? recoveryPrivateKey
            : await decryptNodeKey(
                stable.sealedLeafPrivateKey,
                recoveryPrivateKey,
              );
        if (!(await privateKeyMatchesPublicKey(privateKey, publicKey)))
          throw new Error('Recovery leaf key pair does not match');
        if (welcome === null) {
          await staged.initialize(privateKey, publicKey);
          staged._generation = generation;
        } else {
          await staged._processWelcome(
            welcome,
            privateKey,
            publicKey,
            true,
          );
        }
        staged._lastAppliedV2UpdateDigest = digest;
        staged._lastAppliedParentTreeHash = parentTreeHash;
        staged._lastAppliedParentNumLeaves = null;
        staged._lastAppliedParentPublicNodes = null;
      },
      () => {
        stable = snapshotBeeKEMRuntimeInput(state, 'BeeKEM local recovery');
      },
    );
  }

  /** Copy stable tree state for a document membership transaction. */
  clone(): BeeKEM {
    if (this._pendingTransitionCount !== 0) {
      throw new Error('Cannot clone BeeKEM during a pending transition');
    }
    return this._copyState();
  }

  private _copyState(): BeeKEM {
    const state = this._snapshotState();
    const copy = new BeeKEM();
    copy._nodes = state.nodes;
    copy._numLeaves = state.numLeaves;
    copy._myLeafIndex = state.myLeafIndex;
    copy._generation = state.generation;
    copy._lastAppliedV2UpdateDigest = state.lastAppliedV2UpdateDigest;
    copy._lastAppliedParentTreeHash = state.lastAppliedParentTreeHash;
    copy._lastAppliedParentNumLeaves = state.lastAppliedParentNumLeaves;
    copy._lastAppliedParentPublicNodes = state.lastAppliedParentPublicNodes;
    return copy;
  }

  /**
   * Initialize as the first member of a new group.
   * Creates a single-leaf tree with the creator's key pair.
   */
  async initialize(privateKey: CryptoKey, publicKey: CryptoKey): Promise<void> {
    return this._runTransition(async (staged) => {
      if (!(await privateKeyMatchesPublicKey(privateKey, publicKey))) {
        throw new Error('BeeKEM founder private key does not match public key');
      }
      staged._nodes.clear();
      staged._numLeaves = 1;
      staged._myLeafIndex = 0;
      staged._generation = 0;
      staged._lastAppliedV2UpdateDigest = null;
      staged._lastAppliedParentTreeHash = null;
      staged._lastAppliedParentNumLeaves = null;
      staged._lastAppliedParentPublicNodes = null;

      const leaf: LeafNode = {
        type: 'leaf',
        index: 0,
        publicKey,
        privateKey,
      };
      staged._nodes.set(0, leaf);
    });
  }

  /**
   * Add a new member to the group.
   * Creates a new leaf and derives keys along the path to root.
   * Returns a path update message to broadcast and a welcome for the new member.
   *
   * @throws {Error} If a live leaf already owns `memberPublicKey`.
   */
  async addMember(memberPublicKey: CryptoKey): Promise<{
    pathUpdate: PathUpdateV2;
    welcome: BeeKEMWelcomeV2;
    rootSecret: Uint8Array;
  }> {
    return this.addMemberTransactionally(
      memberPublicKey,
      async (result) => result,
    );
  }

  /**
   * Add a member and run a caller-supplied commit inside the same tree
   * transaction. If the commit rejects, every BeeKEM mutation is restored.
   */
  async addMemberTransactionally<T>(
    memberPublicKey: CryptoKey,
    commit: (result: {
      pathUpdate: PathUpdateV2;
      welcome: BeeKEMWelcomeV2;
      rootSecret: Uint8Array;
    }) => Promise<T>,
  ): Promise<T> {
    return this._runTransition(async (staged) => {
      staged._assertInitializedForMutation('add a member');
      if (staged._numLeaves >= MAX_BEEKEM_TREE_LEAVES) {
        throw new Error(
          `BeeKEM tree lifetime leaf limit of ${MAX_BEEKEM_TREE_LEAVES} reached`,
        );
      }
      if (await staged.hasLiveLeafWithPublicKey(memberPublicKey)) {
        throw new Error(
          'Cannot add member: KEM public key already belongs to a live BeeKEM leaf',
        );
      }
      const parentTreeHash = await staged._computeTreeHashV2(
        staged._nodes,
        staged._numLeaves,
      );
      const parentNumLeaves = staged._numLeaves;
      const parentPublicNodes = clonePublicTreeNodes(staged._nodes);
      // Add new leaf at next position
      const newLeafPos = staged._numLeaves;
      const newLeafIndex = TreeMath.leafToNodeIndex(newLeafPos);
      staged._numLeaves++;

      const newLeaf: LeafNode = {
        type: 'leaf',
        index: newLeafIndex,
        publicKey: memberPublicKey,
      };
      staged._nodes.set(newLeafIndex, newLeaf);

      // Appending a leaf can place it below an internal node that already has
      // a public key, while the committer (outside that subtree) does not hold
      // the matching private key. Leaving that node non-blank would make the
      // Welcome unable to transfer its private key to the new member. Future
      // updates would then encrypt once to that subtree node even though the
      // newcomer cannot decrypt it. Blank only those inaccessible join-path
      // nodes; the next snapshot's resolution expands them to descendant keys,
      // preserving access for every survivor and the new leaf.
      const committerPath = new Set(
        TreeMath.directPath(staged._myLeafIndex, staged._numLeaves),
      );
      for (const nodeIndex of TreeMath.directPath(
        newLeafIndex,
        staged._numLeaves,
      )) {
        if (committerPath.has(nodeIndex)) continue;
        const node = staged._nodes.get(nodeIndex);
        if (node?.publicKey && !node.privateKey) {
          staged._nodes.set(nodeIndex, {
            type: 'internal',
            index: nodeIndex,
            publicKey: null,
          });
        }
      }

      // Generate fresh key material along our path to root
      const { pathUpdate, rootSecret } = await staged._updatePath(
        parentTreeHash,
        parentNumLeaves,
        parentPublicNodes,
      );

      // Build welcome message for the new member
      const welcome = await staged._buildWelcome(newLeafIndex, memberPublicKey);
      validateWelcomeV2(welcome);

      return commit({ pathUpdate, welcome, rootSecret });
    });
  }

  /**
   * Remove a member from the group.
   * Blanks the member's leaf and all nodes on their direct path.
   * Returns a path update with fresh key material.
   */
  async removeMember(memberLeafIndex: number): Promise<{
    pathUpdate: PathUpdateV2;
    rootSecret: Uint8Array;
  }> {
    return this.removeMemberTransactionally(
      memberLeafIndex,
      async (result) => result,
    );
  }

  /**
   * Remove a member and run a caller-supplied commit inside the same tree
   * transaction. If the commit rejects, every BeeKEM mutation is restored.
   */
  async removeMemberTransactionally<T>(
    memberLeafIndex: number,
    commit: (result: {
      pathUpdate: PathUpdateV2;
      rootSecret: Uint8Array;
    }) => Promise<T>,
  ): Promise<T> {
    return this._runTransition(async (staged) => {
      staged._assertInitializedForMutation('remove a member');
      const treeWidth = 2 * staged._numLeaves - 1;
      if (
        !Number.isSafeInteger(memberLeafIndex) ||
        memberLeafIndex < 0 ||
        Object.is(memberLeafIndex, -0) ||
        memberLeafIndex >= treeWidth ||
        !TreeMath.isLeaf(memberLeafIndex)
      ) {
        throw new Error('Cannot remove member: invalid leaf index');
      }
      if (memberLeafIndex === staged._myLeafIndex) {
        throw new Error('Cannot remove the local BeeKEM member');
      }
      const memberLeaf = staged._nodes.get(memberLeafIndex);
      if (!memberLeaf || memberLeaf.type !== 'leaf' || !memberLeaf.publicKey) {
        throw new Error(
          'Cannot remove member: leaf is missing or already blank',
        );
      }
      const parentTreeHash = await staged._computeTreeHashV2(
        staged._nodes,
        staged._numLeaves,
      );
      const parentNumLeaves = staged._numLeaves;
      const parentPublicNodes = clonePublicTreeNodes(staged._nodes);
      // Blank the removed member's leaf
      const blankedLeaf: LeafNode = {
        type: 'leaf',
        index: memberLeafIndex,
        publicKey: null,
      };
      staged._nodes.set(memberLeafIndex, blankedLeaf);

      // Blank all internal nodes on the removed member's direct path
      const removedPath = TreeMath.directPath(
        memberLeafIndex,
        staged._numLeaves,
      );
      for (const nodeIndex of removedPath) {
        const blankedNode: InternalNode = {
          type: 'internal',
          index: nodeIndex,
          publicKey: null,
        };
        staged._nodes.set(nodeIndex, blankedNode);
      }

      // Generate fresh key pair for our leaf
      const newKeyPair = await crypto.subtle.generateKey(ECDH_ALGO, true, [
        'deriveBits',
      ]);
      const myLeaf: LeafNode = {
        type: 'leaf',
        index: staged._myLeafIndex,
        publicKey: newKeyPair.publicKey,
        privateKey: newKeyPair.privateKey,
      };
      staged._nodes.set(staged._myLeafIndex, myLeaf);

      // Re-derive path keys from our leaf to root
      return commit(
        await staged._updatePath(
          parentTreeHash,
          parentNumLeaves,
          parentPublicNodes,
        ),
      );
    });
  }

  /**
   * Rotate the internal keys on our direct path but keep our leaf key, which
   * peers that bind leaves to identities use to find our leaf. This is the
   * only remote update a fixed-leaf receiver applies.
   */
  async updatePath(): Promise<{
    pathUpdate: PathUpdateV2;
    rootSecret: Uint8Array;
  }> {
    return this._runTransition(async (staged) => {
      staged._assertInitializedForMutation('update the path');
      const parentNumLeaves = staged._numLeaves;
      const parentPublicNodes = clonePublicTreeNodes(staged._nodes);
      return staged._updatePath(
        await staged._computeTreeHashV2(staged._nodes, staged._numLeaves),
        parentNumLeaves,
        parentPublicNodes,
      );
    });
  }

  /**
   * Perform a self-update that rotates key material along our path.
   * This operation alone does not establish post-compromise security, secret
   * erasure, or recovery after a compromise.
   */
  async update(): Promise<{
    pathUpdate: PathUpdateV2;
    rootSecret: Uint8Array;
  }> {
    return this._runTransition(async (staged) => {
      staged._assertInitializedForMutation('update');
      const parentTreeHash = await staged._computeTreeHashV2(
        staged._nodes,
        staged._numLeaves,
      );
      const parentNumLeaves = staged._numLeaves;
      const parentPublicNodes = clonePublicTreeNodes(staged._nodes);
      // Generate new ECDH key pair for our leaf
      const newKeyPair = await crypto.subtle.generateKey(ECDH_ALGO, true, [
        'deriveBits',
      ]);
      const myLeaf: LeafNode = {
        type: 'leaf',
        index: staged._myLeafIndex,
        publicKey: newKeyPair.publicKey,
        privateKey: newKeyPair.privateKey,
      };
      staged._nodes.set(staged._myLeafIndex, myLeaf);

      // Re-derive all internal node keys on our path to root
      return staged._updatePath(
        parentTreeHash,
        parentNumLeaves,
        parentPublicNodes,
      );
    });
  }

  /**
   * Process a path update from another member.
   * Decrypts the relevant encrypted key and derives the new root.
   */
  async processPathUpdate(update: PathUpdateV2): Promise<Uint8Array> {
    return this.processPathUpdateTransactionally(
      update,
      async (rootSecret) => rootSecret,
    );
  }

  /**
   * Apply an update and a caller-supplied commit as one BeeKEM transaction.
   * If validation, epoch binding, or durable key installation fails in the
   * callback, the ratchet state is restored to its exact prior snapshot.
   * The callback receives `duplicate` for an exact v2 replay so callers can
   * validate its epoch binding without appending the same durable key again.
   * With `fixedLeaves`, the update may only re-key internal nodes on the
   * sender's path: the leaf count and every leaf public key must stay the
   * same.
   *
   * @internal Used by the document wire handler to couple tree advancement
   * with installation of the document key derived from the new root.
   */
  async processPathUpdateTransactionally<T>(
    update: PathUpdateV2,
    commit: (
      rootSecret: Uint8Array,
      disposition: 'applied' | 'duplicate',
    ) => Promise<T>,
    options: { readonly fixedLeaves?: boolean } = {},
  ): Promise<T> {
    const fixedLeaves = options.fixedLeaves === true;
    let stableUpdate: PathUpdateV2;
    return this._runTransition(
      async (staged) => {
        const result = await staged._processPathUpdateV2(
          stableUpdate,
          fixedLeaves,
        );
        return commit(result.rootSecret, result.disposition);
      },
      () => {
        stableUpdate = snapshotBeeKEMRuntimeInput(update, 'BeeKEM PathUpdate');
      },
    );
  }

  private async _processPathUpdateV2(
    update: PathUpdateV2,
    fixedLeaves = false,
  ): Promise<{
    rootSecret: Uint8Array;
    disposition: 'applied' | 'duplicate';
  }> {
    validatePathUpdateV2(update);
    const updateDigest = await this._computePathUpdateDigest(update);

    if (this._generation === null) {
      throw new Error(
        'Cannot apply a v2 BeeKEM PathUpdate without generation-bearing parent state',
      );
    }
    const disposition = classifyBeeKEMGeneration(
      this._generation,
      update.generation,
      update.generation === this._generation &&
        !!this._lastAppliedV2UpdateDigest &&
        equalBytes(this._lastAppliedV2UpdateDigest, updateDigest),
    );
    // Another device may have advanced the same leaf. Observe a public
    // sibling claim but still disallow applying any update from our own leaf.
    if (
      disposition === 'fork' &&
      await this._hasCompetingEpoch(this._generation, update, fixedLeaves)
    ) {
      throw new BeeKEMCompetingEpochError(update.generation);
    }
    if (update.senderLeafIndex === this._myLeafIndex) {
      throw new Error('Cannot process our own BeeKEM path update');
    }

    if (disposition === 'stale') {
      throw new Error(
        `Cannot process stale BeeKEM generation ${update.generation}; current generation is ${this._generation}`,
      );
    }
    if (disposition === 'duplicate') {
      return {
        rootSecret: await this.getRootSecret(),
        disposition: 'duplicate',
      };
    }
    if (disposition === 'fork') {
      throw new Error(
        `Conflicting BeeKEM update at generation ${update.generation}`,
      );
    }
    if (disposition === 'gap') {
      throw new Error(
        `Cannot skip BeeKEM generations: expected ${this._generation + 1}, got ${update.generation}`,
      );
    }
    if (
      !isAppendOnlyLeafCount(
        this._numLeaves,
        update.numLeaves,
        MAX_BEEKEM_TREE_LEAVES,
      )
    ) {
      throw new Error(
        `BeeKEM v2 update leaf count must remain ${this._numLeaves} or append exactly one leaf`,
      );
    }
    if (fixedLeaves && update.numLeaves !== this._numLeaves) {
      throw new Error('BeeKEM v2 member update cannot add a leaf');
    }
    const currentTreeHash = await this._computeTreeHashV2(
      this._nodes,
      this._numLeaves,
    );
    if (!equalBytes(currentTreeHash, update.parentTreeHash)) {
      throw new Error('BeeKEM v2 update parent tree hash mismatch');
    }
    await validatePathUpdateLeafTransition(
      this._nodes,
      this._numLeaves,
      update,
      fixedLeaves,
    );
    await validatePathUpdateInternalTransition(
      this._nodes,
      this._numLeaves,
      update,
    );

    const { nextNodes } =
      await this._importValidatedPathUpdateSnapshot(update);

    // Keep unchanged private state below the sender/local-path intersection.
    // The update only delivers fresh private keys from that intersection to
    // the root; discarding an unchanged lower direct-path key would make the
    // next update from the opposite subtree impossible to decrypt. Exact
    // public-key equality is the authorization boundary: changed and blanked
    // nodes deliberately retain no prior private material.
    for (const [nodeIndex, currentNode] of this._nodes) {
      if (!currentNode.publicKey || !currentNode.privateKey) continue;
      const snapshotNode = nextNodes.get(nodeIndex);
      if (
        !snapshotNode?.publicKey ||
        !(await publicKeysEqual(
          currentNode.publicKey,
          snapshotNode.publicKey,
        ))
      ) {
        continue;
      }
      nextNodes.set(nodeIndex, {
        ...snapshotNode,
        privateKey: currentNode.privateKey,
      });
    }

    const currentLeaf = this._nodes.get(this._myLeafIndex);
    const snapshotLeaf = nextNodes.get(this._myLeafIndex);
    if (!snapshotLeaf?.publicKey) {
      throw new Error('Cannot process BeeKEM update: local member was removed');
    }
    if (
      !currentLeaf?.publicKey ||
      !currentLeaf.privateKey ||
      !(await publicKeysEqual(
        currentLeaf.publicKey,
        snapshotLeaf.publicKey,
      ))
    ) {
      throw new Error(
        'Cannot process BeeKEM v2 update: local leaf key does not match snapshot',
      );
    }
    nextNodes.set(this._myLeafIndex, {
      type: 'leaf',
      index: this._myLeafIndex,
      publicKey: snapshotLeaf.publicKey,
      privateKey: currentLeaf.privateKey,
    });

    let authorizedBundleCount = 0;
    let recoveredPath: PrivatePathKey[] | null = null;
    for (let nodeOffset = 0; nodeOffset < update.nodes.length; nodeOffset++) {
      const pathNode = update.nodes[nodeOffset];
      for (const bundle of pathNode.encryptedPathKeyBundles) {
        const recipientNode = this._nodes.get(bundle.recipientNodeIndex);
        const snapshotRecipient = nextNodes.get(bundle.recipientNodeIndex);
        if (
          !recipientNode?.privateKey ||
          !recipientNode.publicKey ||
          !snapshotRecipient?.publicKey ||
          !(await publicKeysEqual(
            recipientNode.publicKey,
            snapshotRecipient.publicKey,
          ))
        ) {
          continue;
        }

        const privatePath = await decryptPathKeyBundle(
          bundle.ciphertext,
          recipientNode.privateKey,
          update.numLeaves,
          update.generation,
        );
        const expectedNodes = update.nodes.slice(nodeOffset);
        if (
          privatePath.length !== expectedNodes.length ||
          privatePath.some(
            (entry, i) => entry.nodeIndex !== expectedNodes[i].nodeIndex,
          )
        ) {
          throw new Error('BeeKEM v2 bundle path does not match update path');
        }
        authorizedBundleCount++;
        recoveredPath = privatePath;
      }
    }

    if (authorizedBundleCount !== 1 || recoveredPath === null) {
      throw new Error(
        `Cannot process BeeKEM v2 update: expected exactly one authorized bundle, got ${authorizedBundleCount}`,
      );
    }

    for (const entry of recoveredPath) {
      const node = nextNodes.get(entry.nodeIndex);
      if (
        !node?.publicKey ||
        !(await pathKeyPairMatches(entry.privateKey, node.publicKey))
      ) {
        throw new Error(
          `BeeKEM v2 private key does not match path node ${entry.nodeIndex}`,
        );
      }
      nextNodes.set(entry.nodeIndex, {
        ...node,
        privateKey: entry.privateKey,
      });
    }

    const rootSecret = await this._getRootSecret(update.numLeaves, nextNodes);
    const parentNumLeaves = this._numLeaves;
    const parentPublicNodes = clonePublicTreeNodes(this._nodes);
    this._nodes = nextNodes;
    this._numLeaves = update.numLeaves;
    this._generation = update.generation;
    this._lastAppliedV2UpdateDigest = updateDigest;
    this._lastAppliedParentTreeHash = new Uint8Array(update.parentTreeHash);
    this._lastAppliedParentNumLeaves = parentNumLeaves;
    this._lastAppliedParentPublicNodes = parentPublicNodes;
    return { rootSecret, disposition: 'applied' };
  }

  private async _hasCompetingEpoch(
    currentGeneration: number,
    update: PathUpdateV2,
    fixedLeaves: boolean,
  ): Promise<boolean> {
    const sameAcceptedParent =
      this._lastAppliedParentTreeHash !== null &&
      equalBytes(this._lastAppliedParentTreeHash, update.parentTreeHash);
    if (!sameAcceptedParent) return false;
    const currentTreeHash = await this._computeTreeHashV2(
      this._nodes,
      this._numLeaves,
    );
    if (equalBytes(currentTreeHash, update.treeHash)) return false;

    // This checks only the public successor. Authenticating the document
    // writer is the caller's job, and no predecessor private keys are kept.
    try {
      if (
        this._lastAppliedParentNumLeaves !== null &&
        this._lastAppliedParentPublicNodes !== null
      ) {
        if (
          !isAppendOnlyLeafCount(
            this._lastAppliedParentNumLeaves,
            update.numLeaves,
            MAX_BEEKEM_TREE_LEAVES,
          )
        ) {
          return false;
        }
        await validatePathUpdateLeafTransition(
          this._lastAppliedParentPublicNodes,
          this._lastAppliedParentNumLeaves,
          update,
          false,
        );
        await validatePathUpdateInternalTransition(
          this._lastAppliedParentPublicNodes,
          this._lastAppliedParentNumLeaves,
          update,
        );
      }
      const { snapshotHash } =
        await this._importValidatedPathUpdateSnapshot(update);
      return isCompetingBeeKEMEpoch(
        currentGeneration,
        update.generation,
        sameAcceptedParent,
        !equalBytes(currentTreeHash, snapshotHash),
      );
    } catch {
      // This update still receives the generic same-generation rejection.
      return false;
    }
  }

  private async _importValidatedPathUpdateSnapshot(
    update: PathUpdateV2,
  ): Promise<{ nextNodes: Map<number, TreeNode>; snapshotHash: Uint8Array }> {
    const senderPath = TreeMath.directPath(
      update.senderLeafIndex,
      update.numLeaves,
    );
    if (
      senderPath.length !== update.nodes.length ||
      senderPath.some((nodeIndex, i) => nodeIndex !== update.nodes[i].nodeIndex)
    ) {
      throw new Error('Invalid BeeKEM v2 update path for sender and tree size');
    }

    const nextNodes = await this._importTreeSnapshot(
      update.treeNodePublicKeys,
      update.numLeaves,
    );
    const snapshotHash = await this._computeTreeHashV2(
      nextNodes,
      update.numLeaves,
    );
    if (!equalBytes(snapshotHash, update.treeHash)) {
      throw new Error('BeeKEM v2 tree snapshot hash mismatch');
    }

    const snapshotSender = nextNodes.get(update.senderLeafIndex);
    if (
      !snapshotSender?.publicKey ||
      !(await publicKeyEqualsBytes(
        snapshotSender.publicKey,
        update.senderLeafPublicKey,
      ))
    ) {
      throw new Error('BeeKEM v2 sender leaf does not match tree snapshot');
    }

    const senderCopath = TreeMath.copath(
      update.senderLeafIndex,
      update.numLeaves,
    );
    for (let i = 0; i < update.nodes.length; i++) {
      const updateNode = update.nodes[i];
      const snapshotNode = nextNodes.get(updateNode.nodeIndex);
      if (
        !snapshotNode?.publicKey ||
        !(await publicKeyEqualsBytes(
          snapshotNode.publicKey,
          updateNode.publicKey,
        ))
      ) {
        throw new Error(
          `BeeKEM v2 path node ${updateNode.nodeIndex} does not match tree snapshot`,
        );
      }

      const expectedRecipients = resolvePublicKeys(
        senderCopath[i],
        update.numLeaves,
        nextNodes,
      ).map((entry) => entry.nodeIndex);
      const actualRecipients = updateNode.encryptedPathKeyBundles.map(
        (bundle) => bundle.recipientNodeIndex,
      );
      if (
        expectedRecipients.length !== actualRecipients.length ||
        expectedRecipients.some(
          (nodeIndex) => !actualRecipients.includes(nodeIndex),
        )
      ) {
        throw new Error(
          `BeeKEM v2 path node ${updateNode.nodeIndex} has an invalid copath bundle set`,
        );
      }
    }

    return { nextNodes, snapshotHash };
  }

  /**
   * Process a welcome message to join an existing group. Requires a fresh
   * instance: callers replace a live tree by swapping in a newly joined one.
   */
  async processWelcome(
    welcome: BeeKEMWelcomeV2,
    privateKey: CryptoKey,
    publicKey: CryptoKey,
  ): Promise<Uint8Array> {
    return this._processWelcome(welcome, privateKey, publicKey, false);
  }

  private async _processWelcome(welcome: BeeKEMWelcomeV2, privateKey: CryptoKey, publicKey: CryptoKey, localRecovery: boolean): Promise<Uint8Array> {
    let stableWelcome: BeeKEMWelcomeV2;
    return this._runTransition(
      async (staged) => {
        if (!staged._isFresh()) {
          throw new Error('Cannot process Welcome on a non-fresh BeeKEM tree');
        }
        validateWelcomeV2(stableWelcome, localRecovery);
        if (
          !(await privateKeyMatchesPublicKey(privateKey, publicKey))
        ) {
          throw new Error(
            'Welcome recipient private key does not match public key',
          );
        }
        staged._myLeafIndex = stableWelcome.leafIndex;

        staged._numLeaves = stableWelcome.numLeaves;
        staged._nodes = new Map();

        // Set up our leaf node
        const myLeaf: LeafNode = {
          type: 'leaf',
          index: stableWelcome.leafIndex,
          publicKey,
          privateKey,
        };
        staged._nodes.set(stableWelcome.leafIndex, myLeaf);

        // Decrypt path keys using our private key for the first one,
        // then derive the rest up the tree
        let currentPrivateKey = privateKey;

        for (const pathKey of stableWelcome.pathKeys) {
          const nodePublicKey = await crypto.subtle.importKey(
            'raw',
            toBuffer(pathKey.publicKey),
            ECDH_ALGO,
            true,
            [],
          );

          // Decrypt the private key for this node
          const nodePrivateKey = await decryptNodeKey(
            pathKey.encryptedPrivateKey,
            currentPrivateKey,
          );
          if (
            !(await pathKeyPairMatches(nodePrivateKey, nodePublicKey))
          ) {
            throw new Error(
              `Welcome decrypted private key does not match path node ${pathKey.nodeIndex}`,
            );
          }

          const node: InternalNode = {
            type: 'internal',
            index: pathKey.nodeIndex,
            publicKey: nodePublicKey,
            privateKey: nodePrivateKey,
          };
          staged._nodes.set(pathKey.nodeIndex, node);

          // Use this node's private key to decrypt the next level
          currentPrivateKey = nodePrivateKey;
        }

        // Install all tree node public keys so we have the full tree state
        for (const nodeEntry of stableWelcome.treeNodePublicKeys) {
          if (nodeEntry.publicKey) {
            const pubKey = await crypto.subtle.importKey(
              'raw',
              toBuffer(nodeEntry.publicKey),
              ECDH_ALGO,
              true,
              [],
            );
            const isLeaf = TreeMath.isLeaf(nodeEntry.nodeIndex);
            const node: TreeNode = isLeaf
              ? { type: 'leaf', index: nodeEntry.nodeIndex, publicKey: pubKey }
              : {
                  type: 'internal',
                  index: nodeEntry.nodeIndex,
                  publicKey: pubKey,
                };
            staged._nodes.set(nodeEntry.nodeIndex, node);
          } else {
            const isLeaf = TreeMath.isLeaf(nodeEntry.nodeIndex);
            const node: TreeNode = isLeaf
              ? { type: 'leaf', index: nodeEntry.nodeIndex, publicKey: null }
              : {
                  type: 'internal',
                  index: nodeEntry.nodeIndex,
                  publicKey: null,
                };
            staged._nodes.set(nodeEntry.nodeIndex, node);
          }
        }

        const computedHash = await staged._computeTreeHashV2(
          staged._nodes,
          staged._numLeaves,
        );
        if (
          computedHash.byteLength !== stableWelcome.treeHash.byteLength ||
          !computedHash.every((b, i) => b === stableWelcome.treeHash[i])
        ) {
          throw new Error(
            'Welcome tree hash mismatch: reconstructed tree does not match sender state',
          );
        }

        staged._generation = stableWelcome.generation;
        staged._lastAppliedV2UpdateDigest = null;
        staged._lastAppliedParentTreeHash = null;
        return staged.getRootSecret();
      },
      () => {
        stableWelcome = snapshotBeeKEMRuntimeInput(welcome, 'BeeKEM Welcome');
      },
    );
  }

  /**
   * Get the current root secret (shared by all members).
   * Hashes extractable root key material; a single-member tree with the
   * canonical non-extractable KEM key uses a domain-separated ECDH transcript.
   */
  async getRootSecret(): Promise<Uint8Array> {
    return this._getRootSecret(this._numLeaves, this._nodes);
  }

  private async _getRootSecret(
    numLeaves: number,
    nodes: Map<number, TreeNode>,
  ): Promise<Uint8Array> {
    if (numLeaves <= 0) {
      throw new Error('Tree is empty');
    }

    if (numLeaves === 1) {
      // Single member: root secret is derived from the leaf's key
      const leaf = nodes.get(0);
      if (!leaf?.privateKey || !leaf.publicKey) {
        throw new Error('No private key available for root secret derivation');
      }
      // Canonical KEM private keys are deliberately non-extractable. Prove
      // possession through ECDH with the matching leaf public key and hash a
      // domain-separated transcript; no private-key bytes leave WebCrypto.
      const publicKey = await crypto.subtle.exportKey('raw', leaf.publicKey);
      const sharedBits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: leaf.publicKey },
        leaf.privateKey,
        256,
      );
      const publicKeyBytes = new Uint8Array(publicKey);
      const transcript = new Uint8Array(
        SINGLE_MEMBER_ROOT_V2_DOMAIN.byteLength +
          4 +
          publicKeyBytes.byteLength +
          sharedBits.byteLength,
      );
      let offset = 0;
      transcript.set(SINGLE_MEMBER_ROOT_V2_DOMAIN, offset);
      offset += SINGLE_MEMBER_ROOT_V2_DOMAIN.byteLength;
      new DataView(transcript.buffer).setUint32(
        offset,
        publicKeyBytes.byteLength,
        false,
      );
      offset += 4;
      transcript.set(publicKeyBytes, offset);
      offset += publicKeyBytes.byteLength;
      transcript.set(new Uint8Array(sharedBits), offset);
      try {
        return new Uint8Array(
          await crypto.subtle.digest('SHA-256', transcript),
        );
      } finally {
        new Uint8Array(sharedBits).fill(0);
        transcript.fill(0);
      }
    }

    const rootIndex = TreeMath.root(numLeaves);
    const rootNode = nodes.get(rootIndex);

    if (!rootNode?.privateKey) {
      throw new Error('Root secret not available: no private key at root node');
    }

    const exported = await crypto.subtle.exportKey(
      'pkcs8',
      rootNode.privateKey,
    );
    try {
      // Hash to get a uniform 32-byte secret
      return new Uint8Array(await crypto.subtle.digest('SHA-256', exported));
    } finally {
      new Uint8Array(exported).fill(0);
    }
  }

  /** Number of leaves in the tree (including blanked positions). */
  get memberCount(): number {
    return this._numLeaves;
  }

  /** Our leaf index in the tree. */
  get myLeafIndex(): number {
    return this._myLeafIndex;
  }

  /** Monotonic generation, or null before initialization. */
  get generation(): number | null {
    return this._generation;
  }

  /**
   * Return true only when the tree contains exactly one live leaf and that
   * leaf is the local member. Blanked and missing leaf slots do not count.
   *
   * This is intentionally stricter than checking `memberCount === 1` because
   * removed members leave blanked positions behind. Callers use this as proof
   * that no remote member remains when identity-to-leaf caches are absent.
   */
  hasOnlyLocalLiveLeaf(): boolean {
    if (this._myLeafIndex < 0) return false;

    let foundLocalLeaf = false;
    for (let leafPos = 0; leafPos < this._numLeaves; leafPos++) {
      const nodeIndex = TreeMath.leafToNodeIndex(leafPos);
      const node = this._nodes.get(nodeIndex);
      if (!node || node.type !== 'leaf' || !node.publicKey) continue;
      if (nodeIndex !== this._myLeafIndex) return false;
      foundLocalLeaf = true;
    }
    return foundLocalLeaf;
  }

  /**
   * Return whether any live leaf owns `publicKey`, including duplicates.
   *
   * `publicKey` follows the same input rules as `findLeafByPublicKey`.
   *
   * @throws {TypeError} If a Uint8Array input is not a genuine, unshared
   *   65-byte view, or a CryptoKey input exports to raw bytes of another
   *   length.
   */
  async hasLiveLeafWithPublicKey(
    publicKey: CryptoKey | Uint8Array,
  ): Promise<boolean> {
    return (await this._matchingLiveLeafIndices(publicKey, 1)).length > 0;
  }

  /**
   * Find the node index of the unique live leaf whose public key matches
   * `publicKey`, or `undefined` if no such leaf exists or the key appears in
   * more than one non-blanked leaf.
   *
   * Used by `PeerborneDocument` as the canonical source of truth for live
   * leaf-index lookup during reader revocation and writer promotion. The
   * writer's in-memory leaf-index cache can be missing, so role transitions
   * must be able to recover an unambiguous assignment from tree state alone.
   *
   * Comparison is done over the raw exported ECDH public key bytes:
   * - `CryptoKey` inputs are exported via `crypto.subtle.exportKey('raw', ...)`
   *   so the caller doesn't need to pre-export.
   * - `Uint8Array` inputs must be genuine, unshared, exactly
   *   `ECIES_P256_PUBLIC_KEY_LENGTH` (65) byte SEC1-uncompressed P-256 keys,
   *   the same shape stored on the wire and accepted by `addMember` /
   *   `PeerborneDocument._prepareBeeKEMReaderRegistration`. They are copied
   *   before any await, so later caller mutation cannot redirect the lookup.
   *
   * Blanked leaves (publicKey === null) are skipped: their slot index
   * is meaningless to a "find this member" query, and a match against
   * a blanked leaf would let stale public-key references re-resolve to
   * an already-removed slot.
   *
   * Returns the **node index** (even-indexed tree slot), which is the
   * form `removeMember` consumes. Callers that need the dense
   * leaf-position form should convert via `TreeMath.nodeToLeafIndex`.
   *
   * @throws {TypeError} If a Uint8Array input is not a genuine, unshared
   *   65-byte view, or a CryptoKey input exports to raw bytes of another
   *   length.
   */
  async findLeafByPublicKey(
    publicKey: CryptoKey | Uint8Array,
  ): Promise<number | undefined> {
    const matches = await this._matchingLiveLeafIndices(publicKey, 2);
    return matches.length === 1 ? matches[0] : undefined;
  }

  private async _matchingLiveLeafIndices(
    publicKey: CryptoKey | Uint8Array,
    maximumMatches: number,
  ): Promise<number[]> {
    // Capture caller-owned byte views before any await. CryptoKey inputs are
    // immutable, so exporting their public bytes first cannot redirect the lookup.
    const target = copyUnsharedUint8Array(
      isArrayBufferView(publicKey)
        ? publicKey
        : new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)),
      ECIES_P256_PUBLIC_KEY_LENGTH,
      ECIES_P256_PUBLIC_KEY_LENGTH,
      'BeeKEM public key lookup',
    );
    const matchingLeafIndices: number[] = [];
    for (let leafPos = 0; leafPos < this._numLeaves; leafPos++) {
      const nodeIndex = TreeMath.leafToNodeIndex(leafPos);
      const node = this._nodes.get(nodeIndex);
      if (!node || node.type !== 'leaf' || !node.publicKey) {
        continue;
      }
      const leafRaw = new Uint8Array(
        await crypto.subtle.exportKey('raw', node.publicKey),
      );
      if (leafRaw.byteLength !== target.byteLength) continue;
      let match = true;
      for (let i = 0; i < leafRaw.byteLength; i++) {
        if (leafRaw[i] !== target[i]) {
          match = false;
          break;
        }
      }
      if (match) {
        matchingLeafIndices.push(nodeIndex);
        if (matchingLeafIndices.length >= maximumMatches) break;
      }
    }
    return matchingLeafIndices;
  }

  /**
   * Remove blanked leaf nodes and their parent path nodes from the tree
   * when an entire subtree is blanked. This reclaims memory for nodes
   * that can never contribute to key derivation.
   */
  compact(): void {
    if (this._pendingTransitionCount !== 0) {
      throw new Error(
        'Cannot compact BeeKEM synchronously while a transition is active or queued; use compactAsync()',
      );
    }
    this._compactNow();
  }

  /** Queue compaction behind any active BeeKEM transition. */
  async compactAsync(): Promise<void> {
    return this._runTransition(async (staged) => staged._compactNow());
  }

  private _compactNow(): void {
    // Find blanked leaf indices
    const blankedLeaves: number[] = [];
    for (let i = 0; i < this._numLeaves; i++) {
      const nodeIndex = TreeMath.leafToNodeIndex(i);
      const node = this._nodes.get(nodeIndex);
      if (!node || node.publicKey === null) {
        blankedLeaves.push(nodeIndex);
      }
    }

    // For each blanked leaf, check if all nodes on its direct path
    // are also blanked. If so, remove the leaf and those path nodes.
    for (const leafIndex of blankedLeaves) {
      if (this._numLeaves <= 1) break;
      const path = TreeMath.directPath(leafIndex, this._numLeaves);
      const allBlanked = path.every((idx) => {
        const n = this._nodes.get(idx);
        return !n || n.publicKey === null;
      });
      if (allBlanked) {
        this._nodes.delete(leafIndex);
        for (const idx of path) {
          this._nodes.delete(idx);
        }
      }
    }
  }

  // ---- Private helpers ----

  private _isFresh(): boolean {
    return (
      this._generation === null &&
      this._nodes.size === 0 &&
      this._numLeaves === 0 &&
      this._myLeafIndex === -1
    );
  }

  private _assertInitializedForMutation(operation: string): void {
    if (
      !Number.isSafeInteger(this._numLeaves) ||
      this._numLeaves < 1 ||
      this._numLeaves > MAX_BEEKEM_TREE_LEAVES ||
      !Number.isSafeInteger(this._myLeafIndex) ||
      this._myLeafIndex < 0 ||
      this._myLeafIndex >= 2 * this._numLeaves - 1 ||
      !TreeMath.isLeaf(this._myLeafIndex) ||
      !this._nodes.has(this._myLeafIndex)
    ) {
      throw new Error(`Cannot ${operation}: BeeKEM tree is not initialized`);
    }
  }

  /** Reserve call order before inspecting input, then publish only a complete tree. */
  private async _runTransition<T>(
    operation: (staged: BeeKEM) => Promise<T>,
    captureInput?: () => void,
  ): Promise<T> {
    this._pendingTransitionCount++;
    const previous = this._transitionTail;
    let release: () => void = () => {};
    this._transitionTail = new Promise<void>((resolve) => {
      release = resolve;
    });
    let captureFailed = false;
    let captureError: unknown;
    try {
      captureInput?.();
    } catch (error) {
      captureFailed = true;
      captureError = error;
    }
    await previous;
    try {
      if (captureFailed) throw captureError;
      const staged = this._copyState();
      const result = await operation(staged);
      this._nodes = staged._nodes;
      this._numLeaves = staged._numLeaves;
      this._myLeafIndex = staged._myLeafIndex;
      this._generation = staged._generation;
      this._lastAppliedV2UpdateDigest = staged._lastAppliedV2UpdateDigest;
      this._lastAppliedParentTreeHash = staged._lastAppliedParentTreeHash;
      this._lastAppliedParentNumLeaves = staged._lastAppliedParentNumLeaves;
      this._lastAppliedParentPublicNodes = staged._lastAppliedParentPublicNodes;
      return result;
    } finally {
      this._pendingTransitionCount--;
      release();
    }
  }

  private _snapshotState(): {
    nodes: Map<number, TreeNode>;
    numLeaves: number;
    myLeafIndex: number;
    generation: number | null;
    lastAppliedV2UpdateDigest: Uint8Array | null;
    lastAppliedParentTreeHash: Uint8Array | null;
    lastAppliedParentNumLeaves: number | null;
    lastAppliedParentPublicNodes: Map<number, TreeNode> | null;
  } {
    const nodes = new Map<number, TreeNode>();
    for (const [index, node] of this._nodes) {
      nodes.set(
        index,
        node.type === 'internal'
          ? {
              ...node,
              ...(node.conflictKeys
                ? { conflictKeys: [...node.conflictKeys] }
                : {}),
            }
          : { ...node },
      );
    }
    return {
      nodes,
      numLeaves: this._numLeaves,
      myLeafIndex: this._myLeafIndex,
      generation: this._generation,
      lastAppliedV2UpdateDigest:
        this._lastAppliedV2UpdateDigest === null
          ? null
          : new Uint8Array(this._lastAppliedV2UpdateDigest),
      lastAppliedParentTreeHash:
        this._lastAppliedParentTreeHash === null
          ? null
          : new Uint8Array(this._lastAppliedParentTreeHash),
      lastAppliedParentNumLeaves: this._lastAppliedParentNumLeaves ?? null,
      lastAppliedParentPublicNodes:
        this._lastAppliedParentPublicNodes == null
          ? null
          : clonePublicTreeNodes(this._lastAppliedParentPublicNodes),
    };
  }

  /**
   * Generate fresh key pairs along our direct path and encrypt each
   * to the corresponding sibling subtree's resolution key.
   */
  private async _updatePath(
    parentTreeHash: Uint8Array,
    parentNumLeaves: number,
    parentPublicNodes: Map<number, TreeNode>,
  ): Promise<{
    pathUpdate: PathUpdateV2;
    rootSecret: Uint8Array;
  }> {
    if (this._generation === null) {
      throw new Error('Cannot create a BeeKEM update before initialization');
    }
    if (this._generation >= 0xffffffff) {
      throw new Error('BeeKEM generation limit reached');
    }
    if (parentTreeHash.byteLength !== 32) {
      throw new Error('BeeKEM parent tree hash must be 32 bytes');
    }
    const nextGeneration = this._generation + 1;

    // Export our leaf public key for inclusion in the PathUpdate
    const myLeaf = this._nodes.get(this._myLeafIndex);
    if (!myLeaf?.publicKey) {
      throw new Error('Cannot update path: no public key at our leaf');
    }
    const senderLeafPublicKey = new Uint8Array(
      await crypto.subtle.exportKey('raw', myLeaf.publicKey),
    );

    const dp = TreeMath.directPath(this._myLeafIndex, this._numLeaves);
    const cp = TreeMath.copath(this._myLeafIndex, this._numLeaves);
    const nextNodes = new Map(this._nodes);
    const generatedPath: Array<{
      nodeIndex: number;
      keyPair: CryptoKeyPair;
      publicKey: Uint8Array;
    }> = [];

    for (const nodeIndex of dp) {
      const nodeKeyPair = await crypto.subtle.generateKey(ECDH_ALGO, true, [
        'deriveBits',
      ]);
      const exportedPublicKey = new Uint8Array(
        await crypto.subtle.exportKey('raw', nodeKeyPair.publicKey),
      );
      const internalNode: InternalNode = {
        type: 'internal',
        index: nodeIndex,
        publicKey: nodeKeyPair.publicKey,
        privateKey: nodeKeyPair.privateKey,
      };
      nextNodes.set(nodeIndex, internalNode);
      generatedPath.push({
        nodeIndex,
        keyPair: nodeKeyPair,
        publicKey: exportedPublicKey,
      });
    }

    const pathNodes: PathNodeUpdateV2[] = [];
    for (let i = 0; i < generatedPath.length; i++) {
      const generated = generatedPath[i];
      const resolution = resolvePublicKeys(
        cp[i],
        this._numLeaves,
        nextNodes,
      );
      const privatePath: PrivatePathKey[] = generatedPath
        .slice(i)
        .map((entry) => ({
          nodeIndex: entry.nodeIndex,
          privateKey: entry.keyPair.privateKey,
        }));
      const encryptedPathKeyBundles = await Promise.all(
        resolution.map(async (recipient) => ({
          recipientNodeIndex: recipient.nodeIndex,
          ciphertext: await encryptPathKeyBundle(
            privatePath,
            recipient.publicKey,
            this._numLeaves,
            nextGeneration,
          ),
        })),
      );

      pathNodes.push({
        nodeIndex: generated.nodeIndex,
        publicKey: generated.publicKey,
        encryptedPathKeyBundles,
      });
    }

    const rootSecret = await this._getRootSecret(this._numLeaves, nextNodes);
    const treeNodePublicKeys = await buildTreePublicKeySnapshot(
      nextNodes,
      this._numLeaves,
    );
    const treeHash = await this._computeTreeHashV2(nextNodes, this._numLeaves);
    const pathUpdate: PathUpdateV2 = {
      version: 2,
      generation: nextGeneration,
      parentTreeHash: new Uint8Array(parentTreeHash),
      numLeaves: this._numLeaves,
      senderLeafIndex: this._myLeafIndex,
      senderLeafPublicKey,
      nodes: pathNodes,
      treeNodePublicKeys,
      treeHash,
    };

    this._nodes = nextNodes;
    this._generation = nextGeneration;
    this._lastAppliedV2UpdateDigest = null;
    this._lastAppliedParentTreeHash = new Uint8Array(parentTreeHash);
    this._lastAppliedParentNumLeaves = parentNumLeaves;
    this._lastAppliedParentPublicNodes = parentPublicNodes;
    return { pathUpdate, rootSecret };
  }

  /**
   * Build a welcome message for a new member at the given leaf index.
   * Encrypts path keys so the new member can derive the root secret.
   */
  private async _buildWelcome(
    newLeafIndex: number,
    newMemberPublicKey: CryptoKey,
  ): Promise<BeeKEMWelcomeV2> {
    const dp = TreeMath.directPath(newLeafIndex, this._numLeaves);
    const pathKeys: WelcomePathKey[] = [];

    // Encrypt available direct-path keys as a chain. A left-balanced append
    // can introduce a blank intermediate parent outside the committer's path;
    // the next available ancestor is sealed directly to the last usable key.
    let encryptionKey: CryptoKey = newMemberPublicKey;

    for (const nodeIndex of dp) {
      const node = this._nodes.get(nodeIndex);
      if (!node?.publicKey || !node.privateKey) {
        continue;
      }

      const exportedPublicKey = new Uint8Array(
        await crypto.subtle.exportKey('raw', node.publicKey),
      );

      // Encrypt this node's private key to the encryption key
      const encryptedPrivateKey = await encryptNodeKey(
        node.privateKey,
        encryptionKey,
      );

      pathKeys.push({
        nodeIndex,
        publicKey: exportedPublicKey,
        encryptedPrivateKey,
      });

      // Next level uses this node's public key for encryption
      encryptionKey = node.publicKey;
    }

    const rootIndex = TreeMath.root(this._numLeaves);
    if (pathKeys.at(-1)?.nodeIndex !== rootIndex) {
      throw new Error(`Cannot build welcome: missing key at root ${rootIndex}`);
    }

    // Collect public keys for all tree nodes NOT already covered by pathKeys
    // or the new member's own leaf. This allows the joiner to reconstruct the
    // full tree state for hash verification and future path updates.
    const pathKeyIndices = new Set(
      pathKeys.map((pathKey) => pathKey.nodeIndex),
    );
    const treeNodePublicKeys: WelcomeNodePublicKey[] = [];
    const treeWidth = 2 * this._numLeaves - 1;
    for (let nodeIndex = 0; nodeIndex < treeWidth; nodeIndex++) {
      if (nodeIndex === newLeafIndex) continue; // skip new member's own leaf
      if (pathKeyIndices.has(nodeIndex)) continue; // already in pathKeys
      const node = this._nodes.get(nodeIndex);
      if (node?.publicKey) {
        const exported = new Uint8Array(
          await crypto.subtle.exportKey('raw', node.publicKey),
        );
        treeNodePublicKeys.push({ nodeIndex, publicKey: exported });
      } else {
        treeNodePublicKeys.push({ nodeIndex, publicKey: null });
      }
    }

    // Tree hash for verification
    const treeHash = await this._computeTreeHashV2(
      this._nodes,
      this._numLeaves,
    );

    if (this._generation === null) {
      throw new Error('Cannot build a BeeKEM Welcome before initialization');
    }
    return {
      version: 2,
      numLeaves: this._numLeaves,
      leafIndex: newLeafIndex,
      pathKeys,
      treeNodePublicKeys,
      treeHash,
      generation: this._generation,
    };
  }

  private _encryptNodeKey(
    keyToEncrypt: CryptoKey,
    recipientPublicKey: CryptoKey,
  ): Promise<Uint8Array> {
    return encryptNodeKey(keyToEncrypt, recipientPublicKey);
  }

  private _importTreeSnapshot(
    snapshot: WelcomeNodePublicKey[],
    numLeaves: number,
  ): Promise<Map<number, TreeNode>> {
    return importTreeSnapshot(snapshot, numLeaves);
  }

  private _computePathUpdateDigest(update: PathUpdateV2): Promise<Uint8Array> {
    return computePathUpdateDigest(update);
  }

  private _computeTreeHashV2(
    nodes: Map<number, TreeNode>,
    numLeaves: number,
  ): Promise<Uint8Array> {
    return computeTreeHashV2(nodes, numLeaves);
  }
}
