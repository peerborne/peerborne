---
title: React integration
description: Use the current React hooks for a basic, single-identity Yjs document from repository workspaces.
---

**Status: Runnable from source for basic single-identity hooks; sharing is incomplete.**

Build and consume the repository workspaces as shown in the [quick start](../../getting-started/quick-start/), or install `@peerborne/react` `0.1.0` alpha packages when published. The current password-manager source typechecks, builds, and passes a Chromium startup smoke test:

```sh
yarn build
yarn workspace @peerborne/password-manager build
yarn test:e2e:password-manager
```

This evidence covers startup, not sharing or cross-browser convergence.

## Provide the current context shape

`usePeerborneDocumentState` requires four caches and four setters backed by React state:

```tsx
function SwarmDocumentProvider({ children }: { children: React.ReactNode }) {
  const [docCache, setDocCache] = React.useState<Record<string, any>>({});
  const [docDataCache, setDocDataCache] = React.useState<Record<string, any>>({});
  const [docReadersCache, setDocReadersCache] = React.useState<Record<string, any[]>>({});
  const [docWritersCache, setDocWritersCache] = React.useState<Record<string, any[]>>({});

  return (
    <PeerborneContext.Provider value={{
      docCache,
      docDataCache,
      docReadersCache,
      docWritersCache,
      setDocCache,
      setDocDataCache,
      setDocReadersCache,
      setDocWritersCache,
    }}>
      {children}
    </PeerborneContext.Provider>
  );
}
```

The default context setters are no-ops; omitting this provider prevents cache updates from driving renders.

## Initialize one identity

Create provider instances outside render, then pass stable ECDSA P-384 signing keys to the current hook signature:

```tsx
const crdt = new YjsProvider();
const serializer = new YjsJSONSerializer();
const auth = new SubtleCrypto();
const acl = new YjsACLProvider();
const keychain = new YjsKeychainProvider();

const swarm = usePeerborne(
  privateKey,
  publicKey,
  crdt,
  serializer,
  serializer,
  serializer,
  auth,
  acl,
  keychain,
  defaultConfig(defaultBootstrapConfig(
    import.meta.env.VITE_RELAY_MULTIADDR
      ? [import.meta.env.VITE_RELAY_MULTIADDR]
      : [],
  )),
);
```

The application must persist and restore the signing keys. New keys mean a new ACL identity. `usePeerborne` re-runs when key object identity changes, but it has no effect cleanup that stops the previous swarm; do not rotate or reconstruct keys during normal rendering.

## Open and change one document

```tsx
import type { Peerborne } from '@peerborne/core';
import type * as Y from 'yjs';

type YjsSwarm = Peerborne<
  Y.Doc,
  Uint8Array,
  (doc: Y.Doc) => void,
  CryptoKey,
  CryptoKey,
  CryptoKey
>;

function Note({ swarm }: { swarm: YjsSwarm }) {
  const [doc, changeDoc, acl, activationError] = usePeerborneDocumentState(
    swarm,
    '/notes/hello',
    'all',
    'create',
  );

  if (activationError) return <p>Could not open this note.</p>;
  if (!doc) return <p>Opening…</p>;

  return (
    <button onClick={() => {
      changeDoc((current: Y.Doc) => {
        current.getText('content').insert(0, 'Hello ');
      });
    }}>
      {doc.getText('content').toString()} ({acl.writers?.length ?? 0} writers)
    </button>
  );
}
```

The fourth argument, `'create'`, founds this path. The default `'open'` mode
loads the path from peers. That needs `resolveLoadSecurityCommitments` and
`resolveTrustedDocumentWriters` in the `usePeerborne` configuration. If no
connected peer can serve the path (a relay cannot), `activationError` is
`No document state is available…`; if one can and
`resolveLoadSecurityCommitments` is missing, it is a
`TrustedLoadSecurityCommitmentsError`. See
[Open existing documents](../../concepts/documents/#open-existing-documents).
This example's document is Yjs, which cannot be shared with another identity:
[invitations](../invitations/) require an Automerge document. For an Automerge
document from `acceptInvitation()`, pass the returned open document to
`createDocumentStore(document, { manageLifecycle: false })` and
`usePeerborneStore` from `@peerborne/react/store`.

The tuple is `[document | undefined, changeDoc, aclControls, activationError, deliveryFailure]`; `originFilter` is optionally `'all'`, `'remote'`, or `'local'`. `deliveryFailure` is the document's latest local change that is committed but not known to have reached a member, as `document.deliveryFailure` reports it; it is `undefined` again once there is evidence that a member holds the change or was sent it. See [Local changes that fail before publication](../../concepts/local-first/#local-changes-that-fail-before-publication). `activationError` is the `Error` from this hook's latest failed activation of the current path (opening or creating it, or reading its readers and writers). It is `undefined` until an activation fails, and it is cleared when an activation succeeds or the path, the `'open'` or `'create'` initialization mode, or `originFilter` changes. A hook whose activation failed retries only after another hook instance activates the same path, so render `activationError` to let users leave or correct a document that cannot be activated.

`changeDoc` returns `void`. It calls `documentRef.change()` without returning or catching its promise, so a rejection, such as an authorization, storage or signing failure or a retired document, becomes an unhandled promise rejection that the component cannot observe. A change that is committed but not delivered does not reject; it appears as `deliveryFailure`. `changeDoc` is also a no-op before the document ref reaches the cache. Use the direct document API when the UI must await and report failures.

## Lifecycle boundaries

Each document-hook instance unsubscribes on cleanup, and the last subscriber closes and evicts a document the hook opened. A later `'create'` mount of a path the node created opens it instead of founding another document with a new key. A document the hook created stays open after its last subscriber unmounts while its `deliveryFailure` is set, because closing it could discard the only copy, so a remount reuses it; it closes once there is evidence that a member holds the change or was sent it, and a later mount then opens the path from a peer. It also closes after 30 minutes without a subscriber, matching the store's default `undeliveredCloseDelay`; an undelivered change is then lost unless an [encrypted checkpoint](../../concepts/storage/#local-checkpoints) holds it. A retired created document is closed by its last subscriber. The open-task map deduplicates an in-flight open, including a rapid StrictMode remount. That is the only StrictMode guarantee: it is not a guarantee for swarm initialization, networking, mutations, or every side effect. A failed open or create leaves the open-task map at once, so a later mount or an `initialization` change starts a new activation, and a `'create'` hook that joins an in-flight open of the same path creates the document only if that open fails.

The ACL controls expose `resendReaderWelcome(user, readerKemPublicKey)`, which resends the Welcome to an identity that is already a reader, and `setKemKeyPair(keyPair)`, which installs the local KEM key pair on the open document. They cannot add a new identity, because a recipient added directly could never open the document; share an Automerge document with another identity through [an invitation](../invitations/). A Yjs or Loro document cannot be shared. See [Security](../../concepts/security/) for persistence and revocation limits.
