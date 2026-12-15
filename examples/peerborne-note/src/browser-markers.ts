const INTERRUPTED_ACCEPTANCE_KEY = 'peerborne-note-interrupted-acceptance';
const IDENTITY_MARKER_KEY = 'peerborne-note-identity';
const PERSISTENCE_KEY = 'peerborne-note-persistence';

export const INTERRUPTED_ACCEPTANCE_NOTICE =
  'An invitation accepted in this browser was interrupted before its note was saved here. Ask the person who shared it to remove the collaborator from their note, then send you a new link.';
export const INTERRUPTED_ACCEPTANCE_ERROR =
  'This browser already accepted this invitation, but the note was not saved here before the tab closed. Ask the person who shared it to remove the collaborator from their note, then send you a new link.';
export const IDENTITY_REPLACED_NOTICE =
  'This browser deleted Peerborne Note’s saved data, so it started with a new browser identity. Notes saved here before are no longer available in this browser.';
export const PERSISTENCE_DENIED_NOTICE =
  'This browser may clear saved notes if it runs low on storage.';
export const EVICTED_MESSAGE =
  'This browser deleted Peerborne Note’s saved data, including this note and this browser identity. New edits cannot be saved here. Copy the note text before you leave this page.';

export type PersistenceRecord = 'granted' | 'denied' | 'dismissed';

export function interruptedAcceptance(): string | undefined {
  try {
    return localStorage.getItem(INTERRUPTED_ACCEPTANCE_KEY) ?? undefined;
  } catch {
    return undefined;
  }
}

export function rememberAcceptance(documentId: string): void {
  try {
    localStorage.setItem(INTERRUPTED_ACCEPTANCE_KEY, documentId);
  } catch {}
}

export function forgetAcceptance(): void {
  try {
    localStorage.removeItem(INTERRUPTED_ACCEPTANCE_KEY);
  } catch {}
}

/** Record this identity's fingerprint, and report whether it replaced another. */
export function identityReplaced(fingerprint: string): boolean {
  try {
    const previous = localStorage.getItem(IDENTITY_MARKER_KEY);
    localStorage.setItem(IDENTITY_MARKER_KEY, fingerprint);
    return previous !== null && previous !== fingerprint;
  } catch {
    return false;
  }
}

export function storedPersistence(): string | null {
  try {
    return localStorage.getItem(PERSISTENCE_KEY);
  } catch {
    return null;
  }
}

export function rememberPersistence(
  record: PersistenceRecord | undefined,
): void {
  try {
    if (record) localStorage.setItem(PERSISTENCE_KEY, record);
    else localStorage.removeItem(PERSISTENCE_KEY);
  } catch {}
}

export async function persistentStorageGranted(): Promise<boolean> {
  const storage = navigator.storage;
  if (!storage?.persist) return false;
  try {
    return (await storage.persisted()) || (await storage.persist());
  } catch {
    return false;
  }
}
