import {
  assertInvitationOfferUsable,
  decodeInvitationOffer,
  SubtleCrypto,
  type InvitationRole,
} from '@peerborne/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  EVICTED_MESSAGE,
  forgetAcceptance,
  IDENTITY_REPLACED_NOTICE,
  identityReplaced,
  INTERRUPTED_ACCEPTANCE_ERROR,
  INTERRUPTED_ACCEPTANCE_NOTICE,
  interruptedAcceptance,
  PERSISTENCE_DENIED_NOTICE,
  persistentStorageGranted,
  rememberAcceptance,
  rememberPersistence,
  storedPersistence,
} from './browser-markers.js';
import { getOrCreateIdentity, identityFingerprint } from './identity-store.js';
import {
  assertRelayMultiaddrForOrigin,
  assertTrustedRendezvous,
  clearInvitationFragment,
  type ConsumedInvitationFragment,
} from './invitation-link.js';
import {
  BlockedScreen,
  BootingScreen,
  FatalScreen,
  Footer,
  InvitationReviewScreen,
  NoteSharePanel,
  PageHeader,
  ReadyScreen,
  secondsRemaining,
  syncLabel,
  type PendingInvitation,
} from './NoteScreens.js';
import type { SavedDocument } from './note-store.js';
import {
  MAX_NOTE_CHARACTERS,
  PeerborneNoteSession,
  type NoteMembership,
  type NoteSyncStatus,
  type NoteVersion,
  type StorageStatus,
} from './peerborne-note.js';
import { NoteSharingError } from './sharing-error.js';
import { acquireSingleTabLease, type SingleTabLease } from './single-tab.js';
import { useNoteEditor } from './use-note-editor.js';

type Screen = 'booting' | 'blocked' | 'ready' | 'review' | 'note' | 'fatal';

interface AppProps {
  readonly initialFragment: ConsumedInvitationFragment;
}

const relayMultiaddr = import.meta.env.VITE_PEERBORNE_RELAY_MULTIADDR?.trim();

export default function App({ initialFragment }: AppProps) {
  const [screen, setScreen] = useState<Screen>('booting');
  const [bootMessage, setBootMessage] = useState(
    'Preparing a browser identity…',
  );
  const [errorMessage, setErrorMessage] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const [identityNotice, setIdentityNotice] = useState(false);
  const [persistenceNotice, setPersistenceNotice] = useState(false);
  const persistenceRequestedRef = useRef(false);
  const [identityId, setIdentityId] = useState<string>();
  const [session, setSession] = useState<PeerborneNoteSession>();
  const [savedNotes, setSavedNotes] = useState<SavedDocument[]>([]);
  const [storageError, setStorageError] = useState(false);
  const [pendingInvitation, setPendingInvitation] =
    useState<PendingInvitation>();
  const pendingBytesRef = useRef<Uint8Array | undefined>(undefined);
  const leaseRef = useRef<SingleTabLease | undefined>(undefined);

  const [storageState, setStorageState] = useState<StorageStatus>('saved');
  const [membership, setMembership] = useState<NoteMembership>({
    founder: false,
    canShare: false,
  });
  const [syncStatus, setSyncStatus] = useState<NoteSyncStatus>({
    sharing: false,
    relayConnected: false,
    peers: 0,
    undelivered: false,
  });
  const [confirmRemoval, setConfirmRemoval] = useState(false);

  const [busy, setBusy] = useState(false);
  const [shareRole, setShareRole] = useState<InvitationRole>('editor');
  const [sharedRole, setSharedRole] = useState<InvitationRole>();
  const [shareHref, setShareHref] = useState<string>();
  const shareInputRef = useRef<HTMLInputElement>(null);
  const [shareExpiresAtMs, setShareExpiresAtMs] = useState<number>();
  const [nowMs, setNowMs] = useState(Date.now());

  const handleSaveError = useCallback((message: string) => {
    setErrorMessage(message);
  }, []);
  const handleClearError = useCallback(() => {
    setErrorMessage(undefined);
  }, []);

  const editor = useNoteEditor({
    session,
    active: screen === 'note',
    onSaveError: handleSaveError,
    onClearError: handleClearError,
  });

  const showNote = (note: NoteVersion) => {
    editor.showNote(note);
    setConfirmRemoval(false);
  };

  useEffect(() => {
    let cancelled = false;
    let createdSession: PeerborneNoteSession | undefined;

    void (async () => {
      let unclaimedInvitationBytes: Uint8Array | undefined;
      try {
        if (
          !window.isSecureContext ||
          !window.crypto?.subtle ||
          !window.indexedDB
        ) {
          throw new Error(
            'Peerborne Note requires HTTPS or localhost with Web Crypto and IndexedDB',
          );
        }
        const lease = await acquireSingleTabLease();
        if (cancelled) {
          lease.release();
          return;
        }
        leaseRef.current = lease;
        if (!lease.acquired) {
          setScreen('blocked');
          return;
        }
        clearInvitationFragment(window.location, window.history);
        if (!lease.supported) {
          setNotice(
            'This browser cannot enforce the single-tab safety check. Keep only one Peerborne Note tab open.',
          );
        }

        setBootMessage('Restoring this browser’s signing identity…');
        const identity = await getOrCreateIdentity();
        const auth = new SubtleCrypto();
        const [fingerprint, serializedIdentity] = await Promise.all([
          identityFingerprint(identity.publicKey),
          auth.serializePublicKey(identity.publicKey),
        ]);
        if (cancelled) return;
        setIdentityId(fingerprint);
        if (identityReplaced(fingerprint)) {
          rememberPersistence(undefined);
          setIdentityNotice(true);
        }

        setBootMessage('Starting encrypted local storage and peer networking…');
        createdSession = await PeerborneNoteSession.initialize(
          identity,
          relayMultiaddr,
        );
        if (cancelled) {
          await createdSession.close();
          return;
        }
        setSession(createdSession);
        const saved = await createdSession.listSavedNotes();
        setSavedNotes(saved);
        const interrupted = interruptedAcceptance();
        if (
          interrupted !== undefined &&
          saved.some((note) => note.path === interrupted)
        )
          forgetAcceptance();
        else if (interrupted !== undefined && initialFragment.kind === 'none')
          setNotice(INTERRUPTED_ACCEPTANCE_NOTICE);

        if (initialFragment.kind === 'invalid') {
          setErrorMessage(
            'This invitation link is malformed. No network connection was attempted.',
          );
          setScreen('ready');
          return;
        }
        if (initialFragment.kind === 'none') {
          setScreen('ready');
          return;
        }

        assertRelayMultiaddrForOrigin(
          relayMultiaddr,
          window.location.protocol === 'https:',
        );
        const bytes = initialFragment.bytes;
        unclaimedInvitationBytes = bytes;
        const offer = decodeInvitationOffer(bytes);
        assertInvitationOfferUsable(offer);
        assertTrustedRendezvous(offer.rendezvous, relayMultiaddr);
        if (offer.issuer === serializedIdentity) {
          bytes.fill(0);
          unclaimedInvitationBytes = undefined;
          setErrorMessage(
            'This link was created by the same browser identity. Open it on another device, browser, or browser profile.',
          );
          setScreen('ready');
          return;
        }
        const issuerPublicKey = await auth.deserializePublicKey(offer.issuer);
        pendingBytesRef.current = bytes;
        unclaimedInvitationBytes = undefined;
        setPendingInvitation({
          bytes,
          offer,
          issuerFingerprint: await identityFingerprint(issuerPublicKey),
        });
        setScreen('review');
      } catch {
        unclaimedInvitationBytes?.fill(0);
        if (cancelled) return;
        if (initialFragment.kind === 'invite') {
          setErrorMessage(
            'This invitation is invalid, expired, or uses an untrusted rendezvous. No invitation was accepted.',
          );
          setScreen(createdSession ? 'ready' : 'fatal');
        } else {
          setErrorMessage(
            'Peerborne Note could not initialize secure browser storage. Existing identity data was left unchanged.',
          );
          setScreen('fatal');
        }
      }
    })();

    return () => {
      cancelled = true;
      pendingBytesRef.current?.fill(0);
      leaseRef.current?.release();
      if (createdSession) void createdSession.close();
    };
  }, [initialFragment]);

  useEffect(() => {
    if (!session) return;
    return session.onStorage((state) => {
      setStorageState(state);
      setStorageError(state === 'error');
      if (state === 'evicted') rememberPersistence(undefined);
    });
  }, [session]);

  useEffect(() => {
    if (
      screen !== 'note' ||
      storageState !== 'saved' ||
      persistenceRequestedRef.current
    )
      return;
    persistenceRequestedRef.current = true;
    void persistentStorageGranted().then((granted) => {
      if (granted) {
        rememberPersistence('granted');
        return;
      }
      if (storedPersistence() === 'dismissed') return;
      rememberPersistence('denied');
      setPersistenceNotice(true);
    });
  }, [screen, storageState]);

  const dismissPersistenceNotice = () => {
    rememberPersistence('dismissed');
    setPersistenceNotice(false);
  };

  useEffect(() => {
    if (!session) return;
    return session.onMembership(setMembership);
  }, [session]);

  useEffect(() => {
    if (!session) return;
    return session.onNetwork(setSyncStatus);
  }, [session]);

  useEffect(() => {
    if (membership.collaborator && shareHref) {
      setShareHref(undefined);
      setShareExpiresAtMs(undefined);
      setSharedRole(undefined);
      setNotice('Your collaborator accepted the invitation.');
    }
  }, [membership, shareHref]);

  useEffect(() => {
    if (!shareExpiresAtMs && !pendingInvitation) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [pendingInvitation, shareExpiresAtMs]);

  useEffect(() => {
    if (
      pendingInvitation &&
      secondsRemaining(pendingInvitation.offer.expiresAtMs, nowMs) === 0
    ) {
      pendingInvitation.bytes.fill(0);
      pendingBytesRef.current = undefined;
      setPendingInvitation(undefined);
      setErrorMessage('This invitation has expired and was discarded.');
      setScreen('ready');
    }
    if (
      shareHref &&
      shareExpiresAtMs !== undefined &&
      secondsRemaining(shareExpiresAtMs, nowMs) === 0
    ) {
      setShareHref(undefined);
      setShareExpiresAtMs(undefined);
      setSharedRole(undefined);
      setNotice(
        'The invitation expired. Create a new link if you still want to share.',
      );
      void session?.refreshMembership().catch(() => undefined);
    }
  }, [nowMs, pendingInvitation, session, shareExpiresAtMs, shareHref]);

  const createNote = async () => {
    if (!session) return;
    setBusy(true);
    setErrorMessage(undefined);
    try {
      showNote(await session.createNote());
      setScreen('note');
    } catch {
      if (session.currentNote) {
        showNote(session.currentNote);
        setScreen('note');
      } else setErrorMessage('A new local note could not be created.');
    } finally {
      setBusy(false);
    }
  };

  const openSavedNote = async (path: string) => {
    if (!session) return;
    setBusy(true);
    setErrorMessage(undefined);
    try {
      showNote(await session.openSavedNote(path));
      setScreen('note');
    } catch {
      setErrorMessage(
        'This saved note could not be opened. The note is still listed in this browser.',
      );
    } finally {
      setBusy(false);
    }
  };

  const acceptInvitation = async () => {
    if (!session || !pendingInvitation) return;
    setBusy(true);
    setErrorMessage(undefined);
    const documentId = pendingInvitation.offer.documentId;
    const interrupted = interruptedAcceptance() === documentId;
    rememberAcceptance(documentId);
    try {
      const note = await session.acceptInvitation(pendingInvitation.bytes);
      forgetAcceptance();
      pendingInvitation.bytes.fill(0);
      pendingBytesRef.current = undefined;
      setPendingInvitation(undefined);
      setNotice(undefined);
      showNote(note);
      setScreen('note');
    } catch {
      if (session.currentNote) {
        pendingInvitation.bytes.fill(0);
        pendingBytesRef.current = undefined;
        setPendingInvitation(undefined);
        showNote(session.currentNote);
        setScreen('note');
      } else {
        if (!interrupted) forgetAcceptance();
        setErrorMessage(
          interrupted
            ? INTERRUPTED_ACCEPTANCE_ERROR
            : 'The invitation could not be accepted. It may be expired or claimed, or the founding browser may be offline.',
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const dismissInvitation = () => {
    pendingInvitation?.bytes.fill(0);
    pendingBytesRef.current = undefined;
    setPendingInvitation(undefined);
    setErrorMessage(undefined);
    setScreen('ready');
  };

  const createShareLink = async () => {
    if (!session) return;
    setBusy(true);
    setErrorMessage(undefined);
    setNotice(
      'Connecting to the coordination relay and waiting for a reservation…',
    );
    try {
      assertRelayMultiaddrForOrigin(
        relayMultiaddr,
        window.location.protocol === 'https:',
      );
      const invitation = await session.createInvitation(
        shareRole,
        window.location.href,
        (event) => {
          if (event.type === 'retrying') {
            setNotice('The relay connection was interrupted. Retrying…');
            console.info('Peerborne Note relay retry', event);
          } else if (event.type === 'connected') {
            setNotice('Waiting for a relay reservation…');
          }
        },
      );
      setShareHref(invitation.href);
      setShareExpiresAtMs(invitation.offer.expiresAtMs);
      setSharedRole(invitation.offer.role);
      setNotice(
        'Invitation ready. Keep this tab open until the other browser accepts it.',
      );
    } catch (error) {
      setNotice(undefined);
      console.warn(
        'Peerborne Note sharing failed',
        error instanceof NoteSharingError
          ? error.diagnostic
          : { stage: 'preparation', errorType: 'OtherError' },
      );
      setErrorMessage(
        error instanceof NoteSharingError
          ? error.message
          : 'A share link could not be created. Check the relay configuration and connection, then try again.',
      );
    } finally {
      setBusy(false);
    }
  };

  const removeCollaborator = async () => {
    if (!session) return;
    setBusy(true);
    setErrorMessage(undefined);
    setNotice(undefined);
    try {
      await session.removeCollaborator();
      setNotice(
        'The collaborator was removed. Create a new link to share this note again.',
      );
    } catch {
      setErrorMessage(
        'Collaborator removal could not be completed. Check browser storage and the connection, then try again.',
      );
    } finally {
      setConfirmRemoval(false);
      setBusy(false);
    }
  };

  const copyShareLink = async () => {
    if (!shareHref) return;
    let copied = false;
    try {
      await navigator.clipboard.writeText(shareHref);
      copied = true;
    } catch {
      shareInputRef.current?.select();
      copied = document.execCommand('copy');
    }
    setNotice(
      copied
        ? 'Invitation copied. Send it through a channel you trust.'
        : 'Select and copy the invitation manually.',
    );
  };

  const invitationSeconds = pendingInvitation
    ? secondsRemaining(pendingInvitation.offer.expiresAtMs, nowMs)
    : 0;
  const shareSeconds = shareExpiresAtMs
    ? secondsRemaining(shareExpiresAtMs, nowMs)
    : 0;
  const role = session?.role;
  const saveLabel =
    editor.editFailed || storageState === 'error' || storageState === 'evicted'
      ? 'Unsaved changes'
      : editor.localPending || storageState === 'saving'
        ? 'Saving…'
        : 'Saved in this browser';

  return (
    <div className="page-shell">
      <PageHeader fingerprint={identityId} />
      <main>
        {errorMessage ? (
          <div className="message error" role="alert">
            {errorMessage}
          </div>
        ) : null}
        {storageState === 'evicted' ? (
          <div className="message error" role="alert">
            {EVICTED_MESSAGE}
          </div>
        ) : storageError && !membership.removalPending ? (
          <div className="message error" role="alert">
            This note could not be saved. Keep this tab open.{' '}
            <button
              onClick={() => {
                if (editor.hasUnsavedBody()) void editor.commit();
                else void session?.retrySave().catch(() => undefined);
              }}
            >
              Retry saving
            </button>
          </div>
        ) : null}
        {notice ? (
          <div className="message notice" role="status" aria-live="polite">
            {notice}
          </div>
        ) : null}
        {identityNotice ? (
          <div className="message notice" role="status" aria-live="polite">
            {IDENTITY_REPLACED_NOTICE}
          </div>
        ) : null}
        {persistenceNotice ? (
          <div className="message notice" role="status" aria-live="polite">
            {PERSISTENCE_DENIED_NOTICE}{' '}
            <button onClick={dismissPersistenceNotice}>Dismiss</button>
          </div>
        ) : null}

        {screen === 'booting' ? (
          <BootingScreen bootMessage={bootMessage} />
        ) : null}
        {screen === 'blocked' ? <BlockedScreen /> : null}
        {screen === 'fatal' ? <FatalScreen /> : null}
        {screen === 'ready' ? (
          <ReadyScreen
            busy={busy}
            savedNotes={savedNotes}
            onCreateNote={() => void createNote()}
            onOpenSavedNote={(path) => void openSavedNote(path)}
          />
        ) : null}
        {screen === 'review' && pendingInvitation ? (
          <InvitationReviewScreen
            pendingInvitation={pendingInvitation}
            invitationSeconds={invitationSeconds}
            busy={busy}
            onAccept={() => void acceptInvitation()}
            onDecline={dismissInvitation}
          />
        ) : null}

        {screen === 'note' && session ? (
          <section className="workspace">
            <div className="editor-panel">
              <div className="editor-heading">
                <div>
                  <p className="eyebrow">Encrypted note</p>
                  <h1>
                    {role === 'reader' ? 'Shared with you' : 'Write locally'}
                  </h1>
                </div>
                <div className="editor-status" aria-live="polite">
                  <span>{role === 'reader' ? 'Read only' : 'Editor'}</span>
                  <span>{syncLabel(syncStatus)}</span>
                  <span>{saveLabel}</span>
                </div>
              </div>
              <label htmlFor="note-body" className="visually-hidden">
                Note text
              </label>
              <textarea
                ref={editor.textareaRef}
                id="note-body"
                value={editor.body}
                maxLength={MAX_NOTE_CHARACTERS}
                readOnly={
                  role === 'reader' || membership.removalPending === true
                }
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                placeholder={
                  role === 'reader'
                    ? 'Waiting for note content…'
                    : 'Start with what matters…'
                }
                onChange={(event) => editor.editBody(event.currentTarget)}
                onCompositionStart={() => {
                  editor.composingRef.current = true;
                }}
                onCompositionEnd={(event) => {
                  editor.composingRef.current = false;
                  editor.editBody(event.currentTarget);
                }}
                onBlur={editor.flushBodyUpdate}
              />
              <div className="editor-meta">
                <span>
                  {editor.body.length.toLocaleString()} /{' '}
                  {MAX_NOTE_CHARACTERS.toLocaleString()} characters
                </span>
              </div>
            </div>

            <NoteSharePanel
              role={role}
              membership={membership}
              busy={busy}
              confirmRemoval={confirmRemoval}
              shareRole={shareRole}
              sharedRole={sharedRole}
              shareHref={shareHref}
              shareSeconds={shareSeconds}
              shareInputRef={shareInputRef}
              onSetConfirmRemoval={setConfirmRemoval}
              onSetShareRole={setShareRole}
              onRemoveCollaborator={() => void removeCollaborator()}
              onCreateShareLink={() => void createShareLink()}
              onCopyShareLink={() => void copyShareLink()}
            />
          </section>
        ) : null}
      </main>
      <Footer />
    </div>
  );
}
