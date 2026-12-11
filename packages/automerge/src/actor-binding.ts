import {
  clone,
  free,
  getActorId,
  getChangesMetaSince,
  load,
  type Change as BinaryChange,
  type Doc,
} from '@automerge/automerge';
import {
  CRDTActorBinding,
  CRDTActorBindingError,
  canonicalKeychain,
  isCRDTActorPrefix,
} from '@peerborne/core';
import {
  AUTOMERGE_DOCUMENT_CHUNK,
  automergeChangeActor,
  automergeChunkType,
  documentChunkActors,
} from './chunk-header.js';

const { toHex }: typeof canonicalKeychain = canonicalKeychain;

export function loadedDocumentActors(document: Doc<unknown>): Set<string> {
  return new Set(getChangesMetaSince(document, []).map(({ actor }) => actor));
}

export function automergeStateActors(
  state: BinaryChange[],
): ReadonlySet<string> {
  if (!Array.isArray(state))
    throw new CRDTActorBindingError('Automerge state must be a change list');
  const actors = new Set<string>();
  for (const chunk of state) {
    if (automergeChunkType(chunk) !== AUTOMERGE_DOCUMENT_CHUNK) {
      actors.add(automergeChangeActor(chunk));
      continue;
    }
    const table = documentChunkActors(chunk as Uint8Array);
    if (table !== undefined) {
      for (const actor of table) actors.add(actor);
      continue;
    }
    const loaded = load(chunk as Uint8Array);
    try {
      for (const actor of loadedDocumentActors(loaded)) actors.add(actor);
    } finally {
      free(loaded);
    }
  }
  return actors;
}

export function automergeActorFromDigest(digest: Uint8Array): string {
  return toHex(digest.subarray(0, 16));
}

export function attachAutomergeActorPrefix(
  changes: BinaryChange[],
  prefix: Uint8Array,
): BinaryChange[] {
  return [prefix as BinaryChange, ...changes];
}

export function detachAutomergeActorPrefix(
  changes: BinaryChange[],
): readonly [Uint8Array, BinaryChange[]] {
  if (
    !Array.isArray(changes) ||
    changes.length === 0 ||
    !isCRDTActorPrefix(changes[0])
  )
    throw new CRDTActorBindingError('Missing actor binding prefix');
  return [changes[0], changes.slice(1)];
}

export function automergeActorBinding<T>(): CRDTActorBinding<
  Doc<T>,
  BinaryChange[]
> {
  return {
    actorFromDigest: automergeActorFromDigest,
    localActor: (document) => getActorId(document),
    setLocalActor: (document, actor) => clone(document, actor),
    changeActors(changes) {
      if (!Array.isArray(changes))
        throw new CRDTActorBindingError('Automerge changes must be a list');
      return new Set(changes.map(automergeChangeActor));
    },
    stateActors: automergeStateActors,
    attach: attachAutomergeActorPrefix,
    detach: detachAutomergeActorPrefix,
  };
}
