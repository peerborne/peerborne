import {
  acquireSingleTabLease as acquireNamedSingleTabLease,
  type SingleTabLease,
} from '../../shared/single-tab.js';

export type { SingleTabLease };

const LOCK_NAME = 'peerborne-note-active-tab';

export function acquireSingleTabLease(): Promise<SingleTabLease> {
  return acquireNamedSingleTabLease(LOCK_NAME);
}
