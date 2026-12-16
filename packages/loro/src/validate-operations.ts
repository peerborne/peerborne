import {
  LoroDoc,
  VersionVector,
  decodeImportBlobMeta,
  isValidContainerId,
  type ContainerID,
  type JsonOp,
  type OpId,
  type PeerID,
} from 'loro-crdt';
import { covers, rangeOf, sameBytes, type Version } from './held-updates.js';

export const CONTAINER_TYPES = new Set([
  'Map',
  'List',
  'Text',
  'Tree',
  'MovableList',
  'Counter',
]);

/** How Loro's JSON form marks a value that is a container. */
const CONTAINER_VALUE = '🦜:';

function containerType(id: string): string {
  return id.slice(id.lastIndexOf(':') + 1);
}

function opId(id: string): OpId {
  const at = id.indexOf('@');
  return { peer: id.slice(at + 1) as PeerID, counter: Number(id.slice(0, at)) };
}

function containerValue(value: unknown): string | undefined {
  if (typeof value !== 'string' || !value.startsWith(CONTAINER_VALUE)) {
    return undefined;
  }
  const id = value.slice(CONTAINER_VALUE.length);
  return isValidContainerId(id) ? id : undefined;
}

function holdsContainerValue(value: unknown): boolean {
  const pending = [value];
  while (pending.length > 0) {
    const next = pending.pop();
    if (containerValue(next) !== undefined) return true;
    if (typeof next === 'object' && next !== null) {
      pending.push(...Object.values(next));
    }
  }
  return false;
}

export function sameValue(left: unknown, right: unknown): boolean {
  const pending: Array<[unknown, unknown]> = [[left, right]];
  while (pending.length > 0) {
    const [a, b] = pending.pop()!;
    if (Object.is(a, b)) continue;
    if (
      typeof a !== 'object' ||
      typeof b !== 'object' ||
      a === null ||
      b === null ||
      Array.isArray(a) !== Array.isArray(b) ||
      a instanceof Uint8Array !== b instanceof Uint8Array
    ) {
      return false;
    }
    if (a instanceof Uint8Array && b instanceof Uint8Array) {
      if (!sameBytes(a, b)) return false;
      continue;
    }
    const keys = Object.keys(a);
    if (keys.length !== Object.keys(b).length) return false;
    for (const key of keys) {
      if (!Object.prototype.hasOwnProperty.call(b, key)) return false;
      pending.push([
        (a as Record<string, unknown>)[key],
        (b as Record<string, unknown>)[key],
      ]);
    }
  }
  return true;
}

export function release(document: LoroDoc): void {
  try {
    document.free();
  } catch {
    // A document that trapped while borrowed cannot be freed.
  }
}

/**
 * Checks the containers and tree nodes the operation at `counter` creates and
 * adds them to `created`: a container value must have a known type and the
 * operation's own ID, and a tree node the ID of the operation creating it.
 */
export function collectCreations(
  peer: PeerID,
  { container, content, counter }: JsonOp,
  created: Set<string>,
): void {
  const values =
    content.type === 'insert' && 'value' in content
      ? 'key' in content || !Array.isArray(content.value)
        ? [content.value]
        : content.value
      : content.type === 'set'
        ? [content.value]
        : [];
  values.forEach((value, index) => {
    const id = containerValue(value);
    if (id === undefined) {
      if (holdsContainerValue(value)) {
        throw new Error('Loro update nests a container in a value');
      }
      return;
    }
    if (
      !CONTAINER_TYPES.has(containerType(id)) ||
      id !== `cid:${counter + index}@${peer}:${containerType(id)}`
    ) {
      throw new Error('Loro update creates a container with a foreign ID');
    }
    created.add(id);
  });
  if (content.type === 'mark' && holdsContainerValue(content.style_value)) {
    throw new Error('Loro update nests a container in a value');
  }
  if (containerType(container) === 'Tree' && content.type === 'create') {
    if (content.target !== `${counter}@${peer}`) {
      throw new Error('Loro update creates a tree node with a foreign ID');
    }
    created.add(`cid:${content.target}:Map`);
    created.add(`${container} ${content.target}`);
  }
}

export function assertOperations(
  staged: LoroDoc,
  from: VersionVector,
  to: VersionVector,
): Set<ContainerID> {
  const { changes } = staged.exportJsonUpdates(from, to, false);
  const roots = new Set<ContainerID>();
  const created = new Set<string>();
  const written = new Map<PeerID, Array<readonly [number, ContainerID]>>();
  const createdElements = new Map<string, ContainerID>();
  for (const change of changes) {
    const { peer, counter: changeCounter } = opId(change.id);
    let ops = written.get(peer);
    if (ops === undefined) written.set(peer, (ops = []));
    for (const op of change.ops) {
      const { container, content, counter } = op;
      if (
        !CONTAINER_TYPES.has(containerType(container)) ||
        content.type === 'unknown'
      ) {
        throw new Error('Loro update writes to an unsupported container');
      }
      ops.push([counter, container]);
      if (container.startsWith('cid:root-')) roots.add(container);
      collectCreations(peer, op, created);
      if (
        containerType(container) === 'MovableList' &&
        content.type === 'insert' &&
        'value' in content &&
        Array.isArray(content.value)
      ) {
        const baseLamport = change.lamport + (counter - changeCounter);
        for (let offset = 0; offset < content.value.length; offset++) {
          createdElements.set(`L${baseLamport + offset}@${peer}`, container);
        }
      }
    }
  }
  const earlier = new Map<string, Set<string>>();
  const createdBy = (id: OpId): Set<string> => {
    const key = `${id.counter}@${id.peer}`;
    let creations = earlier.get(key);
    if (creations === undefined) {
      creations = new Set();
      for (const change of staged.exportJsonInIdSpan({ ...id, length: 1 })) {
        for (const op of change.ops) {
          if (op.counter <= id.counter) {
            collectCreations(id.peer, op, creations);
          }
        }
      }
      earlier.set(key, creations);
    }
    return creations;
  };
  const imported: Version = from.toJSON();
  const ownersOf = (id: OpId, length: number): ContainerID[] => {
    const ops = written.get(id.peer);
    if (ops === undefined || id.counter < (imported.get(id.peer) ?? 0)) {
      return staged.getChangedContainersIn(id, length);
    }
    let low = 0;
    let high = ops.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (ops[middle]![0] <= id.counter) low = middle + 1;
      else high = middle;
    }
    const owners = new Set<ContainerID>();
    for (
      let index = Math.max(low - 1, 0);
      index < ops.length && ops[index]![0] < id.counter + length;
      index++
    ) {
      owners.add(ops[index]![1]);
    }
    return [...owners];
  };
  for (const change of changes) {
    const { peer, counter: changeCounter } = opId(change.id);
    const past: Version = staged.frontiersToVV(change.deps.map(opId)).toJSON();
    const precedes = (id: OpId, counter: number, length = 1): boolean =>
      id.counter + length <= (past.get(id.peer) ?? 0) ||
      (id.peer === peer && id.counter + length <= counter);
    for (const { container, content, counter } of change.ops) {
      if (!container.startsWith('cid:root-')) {
        const creator = opId(container.slice(4, container.lastIndexOf(':')));
        if (
          !precedes(creator, counter) ||
          (!created.has(container) && !createdBy(creator).has(container))
        ) {
          throw new Error('Loro update writes to a container it cannot see');
        }
      }
      if (content.type === 'delete' && 'start_id' in content) {
        const start = opId(content.start_id);
        const length = Math.abs(content.len);
        const owners = precedes(start, counter, length)
          ? ownersOf(start, length)
          : [];
        if (owners.length !== 1 || owners[0] !== container) {
          throw new Error('Loro update deletes elements it cannot see');
        }
      }
      if (
        (content.type === 'move' || content.type === 'set') &&
        'elem_id' in content &&
        typeof content.elem_id === 'string'
      ) {
        const match = /^L(\d+)@(\d+)$/u.exec(content.elem_id);
        const opLamport = change.lamport + (counter - changeCounter);
        const elemLamport = match ? Number(match[1]) : Number.NaN;
        const elemPeer = match?.[2] as PeerID | undefined;
        const knownPeer =
          elemPeer !== undefined &&
          (elemPeer === peer || (past.get(elemPeer) ?? 0) > 0);
        const batchOwner = createdElements.get(content.elem_id);
        if (
          !match ||
          !Number.isSafeInteger(elemLamport) ||
          elemLamport >= opLamport ||
          !knownPeer ||
          (batchOwner !== undefined && batchOwner !== container)
        ) {
          throw new Error('Loro update modifies an element it cannot see');
        }
      }
      if (containerType(container) === 'Tree' && 'target' in content) {
        const parent = 'parent' in content ? content.parent : undefined;
        for (const node of [content.target, parent]) {
          if (node == null) continue;
          const key = `${container} ${node}`;
          if (
            !precedes(opId(node), counter + 1) ||
            (!created.has(key) && !createdBy(opId(node)).has(key))
          ) {
            throw new Error(
              'Loro update moves a tree node that does not exist',
            );
          }
        }
      }
    }
  }
  return roots;
}

export function assertKnownRoots(document: LoroDoc): ContainerID[] {
  const roots = Object.values(document.getShallowValue());
  if (roots.some((id) => !CONTAINER_TYPES.has(containerType(id)))) {
    throw new Error('Loro update registers an unsupported root container');
  }
  return roots;
}

export function validateImport(
  document: LoroDoc,
  updates: readonly Uint8Array[],
): void {
  const staged = document.fork();
  const reloaded = new LoroDoc();
  try {
    const from = staged.oplogVersion();
    for (const update of updates) {
      const stepFrom = staged.oplogVersion();
      const maxAllowed = new Map<string, number>(stepFrom.toJSON());
      const meta = decodeImportBlobMeta(update, false);
      for (const [peer, end] of meta.partialEndVersionVector.toJSON()) {
        const previous = maxAllowed.get(peer) ?? 0;
        if (end > previous) maxAllowed.set(peer, end);
      }
      staged.importBatch([update]);
      const stepVersion: Version = staged.oplogVersion().toJSON();
      for (const [peer, end] of stepVersion) {
        if (end > (maxAllowed.get(peer) ?? 0)) {
          throw new Error('Loro update advances an undeclared peer counter');
        }
      }
      if (
        staged.exportPendingUpdates() !== undefined ||
        !covers(stepVersion, rangeOf(update))
      ) {
        throw new Error('Loro update does not integrate with its dependencies');
      }
    }
    const to = staged.oplogVersion();
    const roots = assertOperations(staged, from, to);
    for (const id of assertKnownRoots(staged)) roots.add(id);
    reloaded.import(staged.export({ mode: 'snapshot' }));
    for (const id of assertKnownRoots(reloaded)) roots.add(id);
    if (reloaded.oplogVersion().compare(to) !== 0) {
      throw new Error('Loro update does not survive a snapshot round trip');
    }
    for (const id of roots) {
      if (
        !sameValue(
          reloaded.getContainerById(id)?.toJSON(),
          staged.getContainerById(id)?.toJSON(),
        )
      ) {
        throw new Error('Loro update does not survive a snapshot round trip');
      }
    }
  } finally {
    release(staged);
    release(reloaded);
  }
}
