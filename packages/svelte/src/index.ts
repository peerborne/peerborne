import { readable, type Readable } from 'svelte/store';
import type { DocumentSnapshot, DocumentStore } from '@peerborne/store';

/** A Svelte readable which opens only while browser subscribers are present. */
export function peerborneReadable<Doc, Change, PublicKey>(
  store: DocumentStore<Doc, Change, PublicKey>,
): Readable<DocumentSnapshot<Doc, PublicKey>> {
  return readable(store.getServerSnapshot(), (set) => {
    if (typeof window === 'undefined') return;
    let active = true;
    let release: (() => void) | undefined;
    const unsubscribe = store.subscribe(() => set(store.getSnapshot()));
    const current = store.getSnapshot();
    set(current);
    if (current.status === 'idle') {
      queueMicrotask(() => {
        if (!active) return;
        release = store.connect();
      });
    } else {
      release = store.connect();
    }
    return () => {
      active = false;
      unsubscribe();
      release?.();
    };
  });
}
