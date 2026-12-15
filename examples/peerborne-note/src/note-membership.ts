import {
  SubtleCrypto,
  type InvitationRole,
  type RemoveWriterOptions,
} from '@peerborne/core';
import { identityFingerprint } from './identity-store.js';

export interface NoteCollaborator {
  readonly fingerprint: string;
  readonly role: InvitationRole;
}

export interface NoteMembership {
  readonly founder: boolean;
  readonly canShare: boolean;
  readonly collaborator?: NoteCollaborator;
  readonly removalPending?: true;
}

export interface NoteMembershipDocument {
  readonly invitationEpoch: Uint8Array | undefined;
  getWriters(): Promise<CryptoKey[]>;
  getReaders(): Promise<CryptoKey[]>;
  assertCanCreateInitialInvitation(): Promise<void>;
  removeWriter(
    writer: CryptoKey,
    options?: RemoveWriterOptions,
  ): Promise<unknown>;
  removeReader(reader: CryptoKey): Promise<unknown>;
}

export function sameMembership(a: NoteMembership, b: NoteMembership): boolean {
  return (
    a.founder === b.founder &&
    a.canShare === b.canShare &&
    a.removalPending === b.removalPending &&
    a.collaborator?.fingerprint === b.collaborator?.fingerprint &&
    a.collaborator?.role === b.collaborator?.role
  );
}

export async function readNoteMembers(
  document: NoteMembershipDocument,
  owner: string,
): Promise<{
  founder: boolean;
  collaborators: { key: CryptoKey; writer: boolean }[];
}> {
  const auth = new SubtleCrypto();
  const [writers, readers] = await Promise.all([
    document.getWriters(),
    document.getReaders(),
  ]);
  const writerIds = new Set(
    await Promise.all(writers.map((key) => auth.serializePublicKey(key))),
  );
  const others = new Map<string, CryptoKey>();
  for (const key of [...readers, ...writers]) {
    const id = await auth.serializePublicKey(key);
    if (id !== owner && !others.has(id)) others.set(id, key);
  }
  return {
    founder: writerIds.has(owner) && document.invitationEpoch === undefined,
    collaborators: [...others].map(([id, key]) => ({
      key,
      writer: writerIds.has(id),
    })),
  };
}

export async function readNoteMembership(
  document: NoteMembershipDocument | undefined,
  owner: string,
  removalPending: boolean,
  removing: boolean,
): Promise<NoteMembership> {
  if (!document) return { founder: false, canShare: false };
  const { founder, collaborators } = await readNoteMembers(document, owner);
  let canShare = false;
  if (founder && collaborators.length === 0 && !removalPending && !removing) {
    try {
      await document.assertCanCreateInitialInvitation();
      canShare = true;
    } catch {}
  }
  const [collaborator] = collaborators;
  return {
    founder,
    canShare,
    ...(removalPending ? { removalPending: true } : {}),
    collaborator: collaborator && {
      fingerprint: await identityFingerprint(collaborator.key),
      role: collaborator.writer ? 'editor' : 'reader',
    },
  };
}

export async function revokeNoteCollaborators(
  document: NoteMembershipDocument,
  owner: string,
): Promise<void> {
  const { founder, collaborators } = await readNoteMembers(document, owner);
  if (!founder) {
    throw new Error('Only the founding browser can remove a collaborator');
  }
  for (const collaborator of collaborators) {
    if (collaborator.writer)
      await document.removeWriter(collaborator.key, {
        requireRemainingWriter: true,
      });
    await document.removeReader(collaborator.key);
  }
}
