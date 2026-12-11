import {
  decodeChange,
  encodeChange,
  getBackend,
  change,
  type Change as BinaryChange,
  type Doc,
} from '@automerge/automerge';
import { CRDTActorBindingError, canonicalKeychain } from '@peerborne/core';
import { sha256 } from './sha256.js';

const { toHex, equalBytes }: typeof canonicalKeychain = canonicalKeychain;

export const AUTOMERGE_MAGIC = [0x85, 0x6f, 0x4a, 0x83];
export const AUTOMERGE_DOCUMENT_CHUNK = 0;
export const AUTOMERGE_CHANGE_CHUNK = 1;
export const AUTOMERGE_HASH_BYTES = 32;

export type DecodedAutomergeChange = ReturnType<typeof decodeChange>;

export interface AutomergeChangeHeader {
  readonly hash: string;
  readonly deps: readonly string[];
}

export function automergeChunkType(chunk: unknown): number | undefined {
  return chunk instanceof Uint8Array &&
    chunk.byteLength > 9 &&
    AUTOMERGE_MAGIC.every((byte, index) => chunk[index] === byte)
    ? chunk[8]
    : undefined;
}

export function readAutomergeChunk<T>(
  chunk: Uint8Array,
  read: (next: {
    uleb(): number | undefined;
    skip(bytes: number): boolean;
    hex(bytes: number): string | undefined;
  }) => T | undefined,
): T | undefined {
  let offset = 9;
  const uleb = (): number | undefined => {
    let value = 0;
    for (let shift = 0; shift < 35; shift += 7) {
      const byte = chunk[offset];
      offset += 1;
      if (byte === undefined) return undefined;
      value += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) return value;
    }
    return undefined;
  };
  const length = uleb();
  if (length === undefined || offset + length !== chunk.byteLength)
    return undefined;
  return read({
    uleb,
    skip(bytes) {
      if (offset + bytes > chunk.byteLength) return false;
      offset += bytes;
      return true;
    },
    hex(bytes) {
      if (bytes === 0 || offset + bytes > chunk.byteLength) return undefined;
      const value = toHex(chunk.subarray(offset, offset + bytes));
      offset += bytes;
      return value;
    },
  });
}

export function automergeChunkLength(bytes: Uint8Array): number {
  let length = 0;
  for (let offset = 9, shift = 0; offset < bytes.byteLength; shift += 7) {
    const byte = bytes[offset++]!;
    length += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return Math.min(offset + length, bytes.byteLength);
  }
  return bytes.byteLength;
}

export function automergeChangeActor(changeBytes: unknown): string {
  if (!(changeBytes instanceof Uint8Array))
    throw new CRDTActorBindingError('Automerge change must be bytes');
  const actor =
    automergeChunkType(changeBytes) === AUTOMERGE_CHANGE_CHUNK
      ? readAutomergeChunk(changeBytes, ({ uleb, skip, hex }) => {
          const deps = uleb();
          if (deps === undefined || !skip(deps * AUTOMERGE_HASH_BYTES))
            return undefined;
          const size = uleb();
          return size === undefined ? undefined : hex(size);
        })
      : undefined;
  return actor ?? decodeChange(changeBytes).actor;
}

const automergeChangeHeaders = new WeakMap<
  BinaryChange,
  AutomergeChangeHeader
>();

function decodedChangeHeader(changeBytes: BinaryChange): AutomergeChangeHeader {
  const { hash, deps } = decodeChange(changeBytes);
  return { hash, deps };
}

function uncompressedChangeHeader(
  changeBytes: BinaryChange,
): AutomergeChangeHeader | undefined {
  if (automergeChunkType(changeBytes) !== AUTOMERGE_CHANGE_CHUNK)
    return undefined;
  const deps = readAutomergeChunk(changeBytes, ({ uleb, hex }) => {
    const count = uleb();
    if (count === undefined) return undefined;
    const hashes: string[] = [];
    for (let index = 0; index < count; index++) {
      const dependency = hex(AUTOMERGE_HASH_BYTES);
      if (dependency === undefined) return undefined;
      hashes.push(dependency);
    }
    return hashes;
  });
  if (deps === undefined) return undefined;
  const hash = sha256(changeBytes.subarray(8));
  return equalBytes(hash.subarray(0, 4), changeBytes.subarray(4, 8))
    ? { hash: toHex(hash), deps }
    : undefined;
}

export function automergeChangeHeader(
  changeBytes: BinaryChange,
): AutomergeChangeHeader {
  let header = automergeChangeHeaders.get(changeBytes);
  if (header === undefined) {
    header =
      uncompressedChangeHeader(changeBytes) ?? decodedChangeHeader(changeBytes);
    automergeChangeHeaders.set(changeBytes, header);
  }
  return header;
}

export function automergeChangeHash(changeBytes: BinaryChange): string {
  return automergeChangeHeader(changeBytes).hash;
}

export function isDecodableChange(changeBytes: BinaryChange): boolean {
  try {
    decodeChange(changeBytes);
    return true;
  } catch {
    return false;
  }
}

export function holdsChanges(
  document: Doc<unknown>,
  hashes: Iterable<string>,
): boolean {
  const backend = getBackend(document);
  for (const hash of hashes)
    if (!backend.getChangeMetaByHash(hash)) return false;
  return true;
}

export function isWritable(document: Doc<unknown>): boolean {
  try {
    change(document, () => {});
    return true;
  } catch {
    return false;
  }
}

export function documentChunkActors(chunk: Uint8Array): string[] | undefined {
  return readAutomergeChunk(chunk, ({ uleb, hex }) => {
    const count = uleb();
    if (count === undefined) return undefined;
    const actors: string[] = [];
    for (let index = 0; index < count; index++) {
      const size = uleb();
      const actor = size === undefined ? undefined : hex(size);
      if (actor === undefined) return undefined;
      actors.push(actor);
    }
    return actors;
  });
}

export function documentChunkHeads(chunk: unknown): string[] | undefined {
  if (automergeChunkType(chunk) !== AUTOMERGE_DOCUMENT_CHUNK) return undefined;
  return readAutomergeChunk(chunk as Uint8Array, ({ uleb, skip, hex }) => {
    const actors = uleb();
    if (actors === undefined) return undefined;
    for (let index = 0; index < actors; index++) {
      const size = uleb();
      if (size === undefined || !skip(size)) return undefined;
    }
    const count = uleb();
    if (count === undefined) return undefined;
    const heads: string[] = [];
    for (let index = 0; index < count; index++) {
      const head = hex(AUTOMERGE_HASH_BYTES);
      if (head === undefined) return undefined;
      heads.push(head);
    }
    return heads;
  });
}

export function encodesOnlyDecodedAutomergeFields(
  binaryChange: BinaryChange,
  decoded: DecodedAutomergeChange,
): boolean {
  const { actor, seq, startOp, time, message, deps, ops } = decoded;
  return equalBytes(
    binaryChange,
    encodeChange({ actor, author: null, seq, startOp, time, message, deps, ops }),
  );
}
