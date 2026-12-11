import { type Doc, encodeStateAsUpdateV2 } from 'yjs';

/**
 * Encode only integrated structs and deletions from `document`, omitting any
 * unintegrated remote operations buffered in `pendingStructs` or `pendingDs`.
 */
export function encodeIntegratedStateAsUpdateV2(
  document: Doc,
  targetStateVector?: Uint8Array,
): Uint8Array {
  const { pendingStructs, pendingDs } = document.store;
  if (pendingStructs === null && pendingDs === null)
    return encodeStateAsUpdateV2(document, targetStateVector);
  document.store.pendingStructs = null;
  document.store.pendingDs = null;
  try {
    return encodeStateAsUpdateV2(document, targetStateVector);
  } finally {
    document.store.pendingStructs = pendingStructs;
    document.store.pendingDs = pendingDs;
  }
}
