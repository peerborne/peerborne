import { asciiBytes } from '../internal/big-endian.js';
import { bytesToHex } from '../internal/hex.js';
import { beeKEMLeafTransitionAllowed } from '../policy/beekem-transition.js';
import {
  ECDH_ALGO,
  MAX_PATH_KEYS,
  MAX_PRIVATE_KEY_BYTES,
  publicKeyEqualsBytes,
  toBuffer,
} from './beekem-crypto.js';
import * as TreeMath from './tree-math.js';
import {
  MAX_BEEKEM_TREE_LEAVES,
  type BeeKEMWelcomeV2,
  type PathUpdateV2,
  type TreeNode,
  type WelcomeNodePublicKey,
} from './types.js';

const TREE_HASH_V2_DOMAIN = asciiBytes('peerborne:beekem:tree-hash:v2');

export function resolvePublicKeys(
  nodeIndex: number,
  numLeaves: number,
  nodes: Map<number, TreeNode>,
): Array<{ nodeIndex: number; publicKey: CryptoKey }> {
  const node = nodes.get(nodeIndex);
  if (node?.publicKey) {
    return [{ nodeIndex, publicKey: node.publicKey }];
  }
  if (!TreeMath.isInternal(nodeIndex)) return [];
  return [
    ...resolvePublicKeys(TreeMath.left(nodeIndex), numLeaves, nodes),
    ...resolvePublicKeys(
      TreeMath.right(nodeIndex, numLeaves),
      numLeaves,
      nodes,
    ),
  ];
}

export function validateWelcomeV2(
  welcome: BeeKEMWelcomeV2,
  localRecovery = false,
): void {
  if (
    welcome.version !== 2 ||
    !Number.isSafeInteger(welcome.generation) ||
    welcome.generation < 1 ||
    welcome.generation > 0xffffffff
  ) {
    throw new Error('Invalid BeeKEM Welcome v2 version or generation');
  }
  if (
    !Number.isSafeInteger(welcome.numLeaves) ||
    welcome.numLeaves < 2 ||
    welcome.numLeaves > MAX_BEEKEM_TREE_LEAVES
  ) {
    throw new Error('Invalid BeeKEM Welcome v2 numLeaves');
  }
  const treeWidth = 2 * welcome.numLeaves - 1;
  if (
    !Number.isSafeInteger(welcome.leafIndex) ||
    welcome.leafIndex < 0 ||
    welcome.leafIndex >= treeWidth ||
    !TreeMath.isLeaf(welcome.leafIndex) ||
    (!localRecovery &&
      welcome.leafIndex !== TreeMath.leafToNodeIndex(welcome.numLeaves - 1))
  ) {
    throw new Error('Invalid BeeKEM Welcome v2 leaf index');
  }
  if (
    welcome.pathKeys.length === 0 ||
    welcome.pathKeys.length > MAX_PATH_KEYS ||
    welcome.treeHash.byteLength !== 32
  ) {
    throw new Error('Invalid BeeKEM Welcome v2 path or tree hash size');
  }

  const directPath = TreeMath.directPath(welcome.leafIndex, welcome.numLeaves);
  const directPathIndices = new Set(directPath);
  const covered = new Set<number>([welcome.leafIndex]);
  let previousPathOffset = -1;
  for (const pathKey of welcome.pathKeys) {
    const pathOffset = directPath.indexOf(pathKey.nodeIndex);
    if (
      pathOffset <= previousPathOffset ||
      pathKey.nodeIndex < 0 ||
      pathKey.nodeIndex >= treeWidth ||
      covered.has(pathKey.nodeIndex) ||
      pathKey.publicKey.byteLength !== 65 ||
      pathKey.encryptedPrivateKey.byteLength === 0 ||
      pathKey.encryptedPrivateKey.byteLength >
        MAX_PATH_KEYS * (MAX_PRIVATE_KEY_BYTES + 8) + MAX_PRIVATE_KEY_BYTES
    ) {
      throw new Error('Invalid BeeKEM Welcome v2 path key');
    }
    previousPathOffset = pathOffset;
    covered.add(pathKey.nodeIndex);
  }
  if (welcome.pathKeys.at(-1)?.nodeIndex !== TreeMath.root(welcome.numLeaves)) {
    throw new Error('Invalid BeeKEM Welcome v2 root path key');
  }

  for (const node of welcome.treeNodePublicKeys) {
    if (
      !Number.isSafeInteger(node.nodeIndex) ||
      node.nodeIndex < 0 ||
      node.nodeIndex >= treeWidth ||
      covered.has(node.nodeIndex) ||
      (node.publicKey !== null && node.publicKey.byteLength !== 65)
    ) {
      throw new Error('Invalid BeeKEM Welcome v2 tree snapshot entry');
    }
    if (directPathIndices.has(node.nodeIndex) && node.publicKey !== null) {
      throw new Error(
        'Invalid BeeKEM Welcome v2: omitted direct-path nodes must be blank',
      );
    }
    covered.add(node.nodeIndex);
  }
  if (
    covered.size !== treeWidth ||
    Array.from({ length: treeWidth }, (_, index) => index).some(
      (index) => !covered.has(index),
    )
  ) {
    throw new Error('Incomplete BeeKEM Welcome v2 tree snapshot');
  }
}

export function validatePathUpdateV2(update: PathUpdateV2): void {
  if (update.version !== 2) {
    throw new Error('Invalid BeeKEM v2 update version');
  }
  if (
    !Number.isSafeInteger(update.generation) ||
    update.generation < 1 ||
    update.generation > 0xffffffff
  ) {
    throw new Error(
      'BeeKEM v2 generation must be an integer from 1 to 2^32-1',
    );
  }
  if (
    !Number.isSafeInteger(update.numLeaves) ||
    update.numLeaves < 1 ||
    update.numLeaves > MAX_BEEKEM_TREE_LEAVES
  ) {
    throw new Error(
      `BeeKEM v2 numLeaves must be an integer from 1 to ${MAX_BEEKEM_TREE_LEAVES}`,
    );
  }
  const treeWidth = 2 * update.numLeaves - 1;
  if (
    !Number.isSafeInteger(update.senderLeafIndex) ||
    update.senderLeafIndex < 0 ||
    update.senderLeafIndex >= treeWidth ||
    !TreeMath.isLeaf(update.senderLeafIndex)
  ) {
    throw new Error('BeeKEM v2 senderLeafIndex is invalid');
  }
  if (update.senderLeafPublicKey.byteLength !== 65) {
    throw new Error('BeeKEM v2 sender leaf public key must be 65 bytes');
  }
  if (update.nodes.length > MAX_PATH_KEYS) {
    throw new Error('BeeKEM v2 update has too many path nodes');
  }
  const nodeIndices = new Set<number>();
  for (const node of update.nodes) {
    if (
      !Number.isSafeInteger(node.nodeIndex) ||
      node.nodeIndex < 0 ||
      node.nodeIndex >= treeWidth ||
      !TreeMath.isInternal(node.nodeIndex) ||
      nodeIndices.has(node.nodeIndex)
    ) {
      throw new Error('BeeKEM v2 update has an invalid path node');
    }
    nodeIndices.add(node.nodeIndex);
    if (node.publicKey.byteLength !== 65) {
      throw new Error('BeeKEM v2 path public key must be 65 bytes');
    }
    if (node.encryptedPathKeyBundles.length > update.numLeaves) {
      throw new Error('BeeKEM v2 path node exceeds size bounds');
    }
    const recipients = new Set<number>();
    for (const bundle of node.encryptedPathKeyBundles) {
      if (
        !Number.isSafeInteger(bundle.recipientNodeIndex) ||
        bundle.recipientNodeIndex < 0 ||
        bundle.recipientNodeIndex >= treeWidth ||
        recipients.has(bundle.recipientNodeIndex) ||
        bundle.ciphertext.byteLength === 0 ||
        bundle.ciphertext.byteLength >
          MAX_PATH_KEYS * (MAX_PRIVATE_KEY_BYTES + 8) + MAX_PRIVATE_KEY_BYTES
      ) {
        throw new Error(
          'BeeKEM v2 update has an invalid or duplicate bundle',
        );
      }
      recipients.add(bundle.recipientNodeIndex);
    }
  }
  if (
    update.treeNodePublicKeys.length !== treeWidth ||
    update.treeHash.byteLength !== 32 ||
    update.parentTreeHash.byteLength !== 32
  ) {
    throw new Error('BeeKEM v2 update has an invalid tree snapshot size');
  }
  const snapshotIndices = new Set<number>();
  for (const entry of update.treeNodePublicKeys) {
    if (
      !Number.isSafeInteger(entry.nodeIndex) ||
      entry.nodeIndex < 0 ||
      entry.nodeIndex >= treeWidth ||
      snapshotIndices.has(entry.nodeIndex) ||
      (entry.publicKey !== null && entry.publicKey.byteLength !== 65)
    ) {
      throw new Error('BeeKEM v2 update has an invalid tree snapshot entry');
    }
    snapshotIndices.add(entry.nodeIndex);
  }
}

/** Enforce the append-only leaf transition emitted by local producers. */
export async function validatePathUpdateLeafTransition(
  nodes: Map<number, TreeNode>,
  numLeaves: number,
  update: PathUpdateV2,
  fixedLeaves: boolean,
): Promise<void> {
  if (update.senderLeafIndex >= 2 * numLeaves) {
    throw new Error('BeeKEM v2 update sender must be a current live leaf');
  }
  const nextPublicKeys = new Map(
    update.treeNodePublicKeys.map((entry) => [
      entry.nodeIndex,
      entry.publicKey,
    ]),
  );
  const nextLiveLeafKeys = new Set<string>();
  for (
    let leafPosition = 0;
    leafPosition < update.numLeaves;
    leafPosition++
  ) {
    const publicKey = nextPublicKeys.get(
      TreeMath.leafToNodeIndex(leafPosition),
    );
    if (publicKey === null || publicKey === undefined) continue;
    const fingerprint = bytesToHex(publicKey);
    if (nextLiveLeafKeys.has(fingerprint)) {
      throw new Error(
        'BeeKEM v2 tree contains duplicate live leaf public keys',
      );
    }
    nextLiveLeafKeys.add(fingerprint);
  }
  let removedLeaves = 0;
  let senderLeafReplaced = false;
  for (let leafPosition = 0; leafPosition < numLeaves; leafPosition++) {
    const nodeIndex = TreeMath.leafToNodeIndex(leafPosition);
    const currentPublicKey = nodes.get(nodeIndex)?.publicKey ?? null;
    const nextPublicKey = nextPublicKeys.get(nodeIndex) ?? null;
    if (
      !beeKEMLeafTransitionAllowed(
        currentPublicKey !== null,
        nextPublicKey !== null,
      )
    ) {
      throw new Error(
        'BeeKEM v2 update cannot reactivate an append-only blank leaf',
      );
    }
    if (currentPublicKey === null) continue;
    if (nodeIndex === update.senderLeafIndex) {
      if (nextPublicKey === null) {
        throw new Error('BeeKEM v2 update sender must remain live');
      }
      senderLeafReplaced =
        fixedLeaves &&
        !(await publicKeyEqualsBytes(currentPublicKey, nextPublicKey));
      continue;
    }
    if (nextPublicKey === null) {
      removedLeaves++;
      continue;
    }
    if (!(await publicKeyEqualsBytes(currentPublicKey, nextPublicKey))) {
      throw new Error(
        'BeeKEM v2 update cannot rewrite another live leaf public key',
      );
    }
  }

  if (fixedLeaves && removedLeaves !== 0) {
    throw new Error('BeeKEM v2 member update cannot remove a leaf');
  }
  if (fixedLeaves && senderLeafReplaced) {
    throw new Error('BeeKEM v2 member update cannot replace its leaf key');
  }
  if (update.numLeaves === numLeaves + 1) {
    const appendedLeafIndex = TreeMath.leafToNodeIndex(numLeaves);
    if (nextPublicKeys.get(appendedLeafIndex) === null) {
      throw new Error('BeeKEM v2 append must add one live rightmost leaf');
    }
    if (removedLeaves !== 0) {
      throw new Error('BeeKEM v2 append cannot remove an existing live leaf');
    }
  } else if (removedLeaves > 1) {
    throw new Error(
      'BeeKEM v2 same-size update cannot remove more than one live leaf',
    );
  }
}

/**
 * Internal nodes off the sender's direct path carry no fresh key material,
 * so the snapshot may only keep them unchanged, blank the direct path of a
 * removed leaf, or blank the join path of an appended leaf. Accepting any
 * other public key would let a member plant a key it controls in another
 * subtree and read root secrets after its own removal.
 */
export async function validatePathUpdateInternalTransition(
  nodes: Map<number, TreeNode>,
  numLeaves: number,
  update: PathUpdateV2,
): Promise<void> {
  const nextPublicKeys = new Map(
    update.treeNodePublicKeys.map((entry) => [
      entry.nodeIndex,
      entry.publicKey,
    ]),
  );
  const senderPath = new Set(
    TreeMath.directPath(update.senderLeafIndex, update.numLeaves),
  );
  const mustBlank = new Set<number>();
  for (let leafPosition = 0; leafPosition < numLeaves; leafPosition++) {
    const nodeIndex = TreeMath.leafToNodeIndex(leafPosition);
    if (
      nodes.get(nodeIndex)?.publicKey &&
      (nextPublicKeys.get(nodeIndex) ?? null) === null
    ) {
      for (const pathIndex of TreeMath.directPath(nodeIndex, numLeaves)) {
        mustBlank.add(pathIndex);
      }
    }
  }
  const mayBlank = new Set<number>(
    update.numLeaves === numLeaves + 1
      ? TreeMath.directPath(
          TreeMath.leafToNodeIndex(numLeaves),
          update.numLeaves,
        )
      : [],
  );
  const currentWidth = 2 * numLeaves - 1;
  const nextWidth = 2 * update.numLeaves - 1;
  for (let nodeIndex = 1; nodeIndex < nextWidth; nodeIndex += 2) {
    if (senderPath.has(nodeIndex)) continue;
    const nextPublicKey = nextPublicKeys.get(nodeIndex) ?? null;
    if (mustBlank.has(nodeIndex)) {
      if (nextPublicKey !== null) {
        throw new Error(
          `BeeKEM v2 update must blank removed-path node ${nodeIndex}`,
        );
      }
      continue;
    }
    if (nextPublicKey === null && mayBlank.has(nodeIndex)) continue;
    const currentPublicKey =
      nodeIndex < currentWidth
        ? (nodes.get(nodeIndex)?.publicKey ?? null)
        : null;
    if (currentPublicKey === null && nextPublicKey === null) continue;
    if (
      currentPublicKey === null ||
      nextPublicKey === null ||
      !(await publicKeyEqualsBytes(currentPublicKey, nextPublicKey))
    ) {
      throw new Error(
        `BeeKEM v2 update cannot change internal node ${nodeIndex} outside the sender path`,
      );
    }
  }
}

export async function buildTreePublicKeySnapshot(
  nodes: Map<number, TreeNode>,
  numLeaves: number,
): Promise<WelcomeNodePublicKey[]> {
  const snapshot: WelcomeNodePublicKey[] = [];
  const treeWidth = 2 * numLeaves - 1;
  for (let nodeIndex = 0; nodeIndex < treeWidth; nodeIndex++) {
    const node = nodes.get(nodeIndex);
    snapshot.push({
      nodeIndex,
      publicKey: node?.publicKey
        ? new Uint8Array(await crypto.subtle.exportKey('raw', node.publicKey))
        : null,
    });
  }
  return snapshot;
}

export async function importTreeSnapshot(
  snapshot: WelcomeNodePublicKey[],
  numLeaves: number,
): Promise<Map<number, TreeNode>> {
  const treeWidth = 2 * numLeaves - 1;
  if (snapshot.length !== treeWidth) {
    throw new Error('BeeKEM v2 tree snapshot has the wrong width');
  }
  const nodes = new Map<number, TreeNode>();
  for (const entry of snapshot) {
    const publicKey =
      entry.publicKey === null
        ? null
        : await crypto.subtle.importKey(
            'raw',
            toBuffer(entry.publicKey),
            ECDH_ALGO,
            true,
            [],
          );
    nodes.set(
      entry.nodeIndex,
      TreeMath.isLeaf(entry.nodeIndex)
        ? { type: 'leaf', index: entry.nodeIndex, publicKey }
        : { type: 'internal', index: entry.nodeIndex, publicKey },
    );
  }
  return nodes;
}

export async function computePathUpdateDigest(
  update: PathUpdateV2,
): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  const addUint32 = (value: number) => {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, value, false);
    parts.push(bytes);
  };
  const addBytes = (bytes: Uint8Array) => {
    addUint32(bytes.byteLength);
    parts.push(bytes);
  };

  addUint32(update.version);
  addUint32(update.generation);
  addBytes(update.parentTreeHash);
  addUint32(update.numLeaves);
  addUint32(update.senderLeafIndex);
  addBytes(update.senderLeafPublicKey);
  addUint32(update.nodes.length);
  for (const node of update.nodes) {
    addUint32(node.nodeIndex);
    addBytes(node.publicKey);
    addUint32(node.encryptedPathKeyBundles.length);
    for (const bundle of node.encryptedPathKeyBundles) {
      addUint32(bundle.recipientNodeIndex);
      addBytes(bundle.ciphertext);
    }
  }
  addUint32(update.treeNodePublicKeys.length);
  for (const entry of update.treeNodePublicKeys) {
    addUint32(entry.nodeIndex);
    if (entry.publicKey === null) {
      addUint32(0xffffffff);
    } else {
      addBytes(entry.publicKey);
    }
  }
  addBytes(update.treeHash);

  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const input = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    input.set(part, offset);
    offset += part.byteLength;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}

/**
 * Commit to the exact v2 tree shape and every indexed public-key slot.
 *
 * Format:
 *   domain || numLeaves:u32 || treeWidth:u32 ||
 *   repeated(index:u32 || type:u8 || present:u8 || keyLength:u32 || key)
 */
export async function computeTreeHashV2(
  nodes: Map<number, TreeNode>,
  numLeaves: number,
): Promise<Uint8Array> {
  const treeWidth = 2 * numLeaves - 1;
  const parts: Uint8Array[] = [TREE_HASH_V2_DOMAIN];
  const liveLeafPublicKeys = new Set<string>();
  const addUint32 = (value: number) => {
    const encoded = new Uint8Array(4);
    new DataView(encoded.buffer).setUint32(0, value, false);
    parts.push(encoded);
  };

  addUint32(numLeaves);
  addUint32(treeWidth);
  for (let nodeIndex = 0; nodeIndex < treeWidth; nodeIndex++) {
    const node = nodes.get(nodeIndex);
    addUint32(nodeIndex);
    parts.push(new Uint8Array([TreeMath.isLeaf(nodeIndex) ? 0 : 1]));

    if (!node?.publicKey) {
      parts.push(new Uint8Array([0]));
      addUint32(0);
      continue;
    }

    const publicKey = new Uint8Array(
      await crypto.subtle.exportKey('raw', node.publicKey),
    );
    if (TreeMath.isLeaf(nodeIndex)) {
      const fingerprint = bytesToHex(publicKey);
      if (liveLeafPublicKeys.has(fingerprint)) {
        throw new Error(
          'BeeKEM v2 tree contains duplicate live leaf public keys',
        );
      }
      liveLeafPublicKeys.add(fingerprint);
    }
    parts.push(new Uint8Array([1]));
    addUint32(publicKey.byteLength);
    parts.push(publicKey);
  }

  const totalLength = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const input = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    input.set(part, offset);
    offset += part.byteLength;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}
