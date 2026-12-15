import type { RefObject } from 'react';
import type { InvitationOfferV1, InvitationRole } from '@peerborne/core';
import type { SavedDocument } from './note-store.js';
import type { NoteMembership, NoteSyncStatus } from './peerborne-note.js';

export interface PendingInvitation {
  readonly bytes: Uint8Array;
  readonly offer: InvitationOfferV1;
  readonly issuerFingerprint: string;
}

export function syncLabel(status: NoteSyncStatus): string {
  if (!status.sharing) return 'Only in this browser';
  if (status.undelivered) return 'Some edits have not reached a peer yet';
  if (!status.relayConnected) return 'Offline · reconnecting';
  return status.peers > 0
    ? `Connected · ${status.peers} ${status.peers === 1 ? 'peer' : 'peers'} online`
    : 'Connected · no peers online';
}

export function secondsRemaining(expiresAtMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((expiresAtMs - nowMs) / 1000));
}

export function formatRemaining(seconds: number): string {
  if (seconds <= 0) return 'expired';
  const minutes = Math.floor(seconds / 60);
  const remainder = seconds % 60;
  return `${minutes}:${remainder.toString().padStart(2, '0')}`;
}

export function PageHeader({ fingerprint }: { readonly fingerprint?: string }) {
  return (
    <header className="site-header">
      <a className="brand" href="/" aria-label="Peerborne Note home">
        <span className="brand-mark" aria-hidden="true">
          <span />
          <span />
          <span />
        </span>
        <span>
          <strong>Peerborne</strong>
          <small>Note</small>
        </span>
      </a>
      {fingerprint ? (
        <div className="identity-chip" title="This browser's signing identity">
          <span className="status-dot" />
          <span>
            Browser identity
            <code>{fingerprint}</code>
          </span>
        </div>
      ) : null}
    </header>
  );
}

export function Footer() {
  return (
    <footer>
      <span>Alpha · Encrypted notes, carried by peers.</span>
      <nav aria-label="Project links">
        <a href="https://peerborne.io/concepts/limitations/">About this demo</a>
        <a href="https://peerborne.io/cookbook/invitations/">
          How invitations work
        </a>
        <a href="https://github.com/Peerborne/peerborne">Source</a>
      </nav>
    </footer>
  );
}

export function BootingScreen({ bootMessage }: { readonly bootMessage: string }) {
  return (
    <section className="panel centered" aria-live="polite">
      <div className="loader" aria-hidden="true" />
      <p className="eyebrow">Starting locally</p>
      <h1>Your browser is becoming a peer.</h1>
      <p>{bootMessage}</p>
    </section>
  );
}

export function BlockedScreen() {
  return (
    <section className="panel centered">
      <p className="eyebrow">Another tab is active</p>
      <h1>Use the existing Peerborne Note tab.</h1>
      <p>
        One active tab per browser profile protects the local identity and saved
        notes from concurrent access. A collaborator needs a different browser
        profile or device.
      </p>
    </section>
  );
}

export function FatalScreen() {
  return (
    <section className="panel centered">
      <p className="eyebrow">Initialization stopped safely</p>
      <h1>Your existing browser identity was not replaced.</h1>
      <p>
        Check that site storage is allowed and that this page is running on
        HTTPS or localhost, then reload.
      </p>
    </section>
  );
}

export function ReadyScreen({
  busy,
  savedNotes,
  onCreateNote,
  onOpenSavedNote,
}: {
  readonly busy: boolean;
  readonly savedNotes: readonly SavedDocument[];
  readonly onCreateNote: () => void;
  readonly onOpenSavedNote: (path: string) => void;
}) {
  return (
    <section className="hero-grid">
      <div className="hero-copy">
        <p className="eyebrow">No account. No install.</p>
        <h1>A shared note without a plaintext database.</h1>
        <p className="lede">
          Peerborne applies edits locally, encrypts document updates in this
          browser, and shares them directly with your collaborators.
        </p>
        <button
          className="primary large"
          disabled={busy}
          onClick={onCreateNote}
        >
          {busy ? 'Creating locally…' : 'Create a note'}
        </button>
      </div>
      <div className="boundary-card">
        <h2>Your notes</h2>
        {savedNotes.length > 0 ? (
          <ul>
            {savedNotes.map((note) => (
              <li key={note.path}>
                <button
                  disabled={busy}
                  onClick={() => onOpenSavedNote(note.path)}
                >
                  {note.createdAtMs === undefined
                    ? 'Open saved note'
                    : `Open note added ${new Date(
                        note.createdAtMs,
                      ).toLocaleString(undefined, {
                        dateStyle: 'medium',
                        timeStyle: 'medium',
                      })}`}
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p>
            Create a note to start writing. Your notes will be saved in this
            browser.
          </p>
        )}
      </div>
    </section>
  );
}

export function InvitationReviewScreen({
  pendingInvitation,
  invitationSeconds,
  busy,
  onAccept,
  onDecline,
}: {
  readonly pendingInvitation: PendingInvitation;
  readonly invitationSeconds: number;
  readonly busy: boolean;
  readonly onAccept: () => void;
  readonly onDecline: () => void;
}) {
  return (
    <section className="panel invitation-review">
      <p className="eyebrow">Invitation received</p>
      <h1>Review before this browser claims access.</h1>
      <div className="invitation-facts">
        <div>
          <span>Access</span>
          <strong>
            {pendingInvitation.offer.role === 'editor'
              ? 'Can edit'
              : 'Read only'}
          </strong>
        </div>
        <div>
          <span>Expires in</span>
          <strong>{formatRemaining(invitationSeconds)}</strong>
        </div>
        <div>
          <span>Claimed issuer fingerprint</span>
          <code>{pendingInvitation.issuerFingerprint}</code>
        </div>
      </div>
      <div className="warning-box">
        <strong>Only continue if you trust who sent this link.</strong>
        <p>
          The first valid claimant receives the selected role and retained note
          history. The issuer signature is verified during acceptance.
        </p>
      </div>
      <div className="button-row">
        <button
          className="primary"
          disabled={busy || invitationSeconds === 0}
          onClick={onAccept}
        >
          {busy ? 'Accepting securely…' : 'Accept invitation'}
        </button>
        <button className="secondary" disabled={busy} onClick={onDecline}>
          Decline
        </button>
      </div>
    </section>
  );
}

export function NoteSharePanel({
  role,
  membership,
  busy,
  confirmRemoval,
  shareRole,
  sharedRole,
  shareHref,
  shareSeconds,
  shareInputRef,
  onSetConfirmRemoval,
  onSetShareRole,
  onRemoveCollaborator,
  onCreateShareLink,
  onCopyShareLink,
}: {
  readonly role: InvitationRole | undefined;
  readonly membership: NoteMembership;
  readonly busy: boolean;
  readonly confirmRemoval: boolean;
  readonly shareRole: InvitationRole;
  readonly sharedRole: InvitationRole | undefined;
  readonly shareHref: string | undefined;
  readonly shareSeconds: number;
  readonly shareInputRef: RefObject<HTMLInputElement | null>;
  readonly onSetConfirmRemoval: (confirm: boolean) => void;
  readonly onSetShareRole: (role: InvitationRole) => void;
  readonly onRemoveCollaborator: () => void;
  readonly onCreateShareLink: () => void;
  readonly onCopyShareLink: () => void;
}) {
  if (membership.removalPending) {
    return (
      <aside className="share-panel">
        <h2>Collaborator removal is pending.</h2>
        <p>Finish the removal before editing or sharing this note.</p>
        <button
          className="primary full"
          disabled={busy}
          onClick={onRemoveCollaborator}
        >
          {busy ? 'Removing…' : 'Finish removal'}
        </button>
      </aside>
    );
  }
  if (membership.founder && membership.collaborator) {
    return (
      <aside className="share-panel">
        <p className="eyebrow">Shared note</p>
        <h2>One collaborator has access.</h2>
        <div className="collaborator">
          <span>
            {membership.collaborator.role === 'editor'
              ? 'Can edit'
              : 'Read only'}
          </span>
          <code>{membership.collaborator.fingerprint}</code>
        </div>
        <p className="collaborator-help">
          If they never finished joining, for example because their tab closed
          while accepting, remove them and send a new link. Removal changes the
          note key: they keep what they already received but cannot read later
          edits.
        </p>
        {confirmRemoval ? (
          <div className="button-row">
            <button
              className="primary"
              disabled={busy}
              onClick={onRemoveCollaborator}
            >
              {busy ? 'Removing…' : 'Confirm removal'}
            </button>
            <button
              className="secondary"
              disabled={busy}
              onClick={() => onSetConfirmRemoval(false)}
            >
              Keep collaborator
            </button>
          </div>
        ) : (
          <button
            className="secondary full"
            disabled={busy}
            onClick={() => onSetConfirmRemoval(true)}
          >
            Remove collaborator
          </button>
        )}
      </aside>
    );
  }
  if (membership.canShare || shareHref) {
    return (
      <aside className="share-panel">
        <p className="eyebrow">Share this note</p>
        <h2>Share while this tab stays open.</h2>
        {!shareHref ? (
          <>
            <fieldset>
              <legend>Choose the least access they need</legend>
              <label
                className={
                  shareRole === 'editor'
                    ? 'role-option selected'
                    : 'role-option'
                }
              >
                <input
                  type="radio"
                  name="share-role"
                  value="editor"
                  checked={shareRole === 'editor'}
                  disabled={busy}
                  onChange={() => onSetShareRole('editor')}
                />
                <span>
                  <strong>Editor</strong>
                  <small>Can read and publish changes</small>
                </span>
              </label>
              <label
                className={
                  shareRole === 'reader'
                    ? 'role-option selected'
                    : 'role-option'
                }
              >
                <input
                  type="radio"
                  name="share-role"
                  value="reader"
                  checked={shareRole === 'reader'}
                  disabled={busy}
                  onChange={() => onSetShareRole('reader')}
                />
                <span>
                  <strong>Reader</strong>
                  <small>Can read but cannot publish changes</small>
                </span>
              </label>
            </fieldset>
            <button
              className="primary full"
              disabled={busy}
              onClick={onCreateShareLink}
            >
              {busy ? 'Preparing invitation…' : 'Create 15-minute link'}
            </button>
          </>
        ) : (
          <div className="share-link">
            <label htmlFor="share-link">Invitation link</label>
            <p>
              Grants {sharedRole === 'reader' ? 'read-only' : 'editing'} access.
            </p>
            <input
              ref={shareInputRef}
              id="share-link"
              value={shareHref}
              readOnly
              aria-describedby="share-expiry"
            />
            <button className="primary full" onClick={onCopyShareLink}>
              Copy invitation
            </button>
            <p id="share-expiry">
              {shareSeconds > 0
                ? `Expires in ${formatRemaining(shareSeconds)}. First valid claimant wins.`
                : 'This invitation has expired.'}
            </p>
          </div>
        )}
        <div className="privacy-note">
          <span>
            Anyone with this link can claim the selected access until it
            expires.
          </span>
        </div>
      </aside>
    );
  }
  return (
    <aside className="share-panel boundary-only">
      <p className="eyebrow">Saved note</p>
      <h2>
        {role === 'reader'
          ? 'You can read this note.'
          : 'You can edit this note.'}
      </h2>
      <p>
        This note is saved in this browser. Return here to open it again.
      </p>
    </aside>
  );
}
