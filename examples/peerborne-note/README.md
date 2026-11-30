# Peerborne Note

Peerborne Note is a zero-install, two-browser demonstration of the initial
Peerborne invitation flow. It creates an encrypted Automerge document locally,
then uses a configured Circuit Relay rendezvous to invite one distinct browser
identity as an editor or reader.

Alpha source demo. See the [current limitations](https://peerborne.io/concepts/limitations/).

Notes are saved as encrypted, self-signed checkpoints in this browser. After a
refresh or browser restart, choose a saved note on the home screen. Signing,
KEM, and storage keys remain non-extractable browser key handles. Wait for
**Saved in this browser** before closing the tab. A failed write shows a retry
action, and damaged data is retained without an empty replacement. After the
first save the note asks the browser for persistent storage. If the browser
refuses, a dismissible notice says so; it returns only if the browser's answer
changes or its saved data is evicted. If the browser evicts the saved data, the editor reports it
instead of offering a retry, and the next load says that a new browser identity
replaced the earlier one.

Reopening a shared note reconnects to the relay and requests missed updates
using the saved reader/editor permissions. The founding identity can also
reopen an unshared note and create its first invitation. Browser tests close
and relaunch each side, make edits while it is closed, then verify catch-up and
fresh collaboration. A restored reader remains read-only.

Recovery still requires another member to be online. Missed group-key changes
and backup across devices remain separate work.

Two editors can type at the same time. Each edit is applied relative to the
note version the text area was last synchronized with, and edits that arrive
while you type are merged into the text area without moving your cursor. While
an input method is composing text, arriving edits are merged when the
composition ends. The status line shows the relay connection, online peers, and edits that did not
reach a peer. Leaving the page with unsaved text asks for confirmation.

The founding browser lists its collaborator's fingerprint and can remove the
collaborator, which rotates the note key and lets it create a new invitation.
The browser records removal intent before changing membership. If saving the
updated note fails, the founder can finish the removal in the same tab.
After a restart, reopening finishes a pending removal and saves the updated
checkpoint before the old membership can become active again.
Use this when a recipient's tab closed after accepting but before the note was
saved there: that recipient sees an explanation, and the original link cannot
be claimed again.

## Run locally

Build the library workspaces from the repository root, then provide a complete,
peer-ID-qualified relay multiaddr:

```sh
yarn build
VITE_PEERBORNE_RELAY_MULTIADDR=/dns4/relay.example.com/tcp/443/wss/p2p/12D3KooW... \
  yarn workspace @peerborne/peerborne-note start
```

The relay address is public deployment configuration, not a secret. Production
pages served over HTTPS require a `/wss/` relay address.

## Verify

```sh
yarn workspace @peerborne/peerborne-note test
yarn workspace @peerborne/peerborne-note build
yarn test:e2e:peerborne-note
yarn test:e2e:peerborne-note:relay
```

The focused tests cover canonical invitation fragments, the versioned
IndexedDB identity and encrypted checkpoint boundaries, and rebasing unsaved
text onto concurrent Automerge edits. Chromium tests verify note contents after
reload, edit/reopen, full browser-process relaunch, damaged storage,
failed-write retry, the unload guard, and single-tab ownership. The relay
variant also covers two editors typing at once and removing and re-inviting a
collaborator whose tab closed while accepting. The repository's separate NAT-isolated Playwright
suite is the end-to-end evidence for distinct-identity invitation acceptance
and bidirectional encrypted convergence; these utility tests do not replace it.

After deployment, the mandatory live gate uses separate browser contexts to
exercise editor and reader invitations, explicit acceptance, read-only UX, and
fresh edits through the public WSS relay, including full browser restarts and
catch-up of edits made while a collaborator was closed:

```sh
PEERBORNE_NOTE_LIVE_URL=https://try.peerborne.io/ \
  yarn test:e2e:peerborne-note:live
```

Hosted builds must fail closed when the relay configuration is absent or not a
complete DNS/TCP 443/WSS/peer-ID multiaddr. The deployment build also renders
the emitted `_headers` CSP with only that relay WebSocket origin:

```sh
VITE_PEERBORNE_RELAY_MULTIADDR=/dns4/relay.example.com/tcp/443/wss/p2p/12D3KooW... \
  yarn workspace @peerborne/peerborne-note build:deployment
```

Invitation preparation uses one 45-second relay deadline and at most three
transport attempts. Five-second retry delays respect the demo relay's burst
limit. Relay reservation and invitation creation failures have separate,
redacted console diagnostics; automatic retry stops before offer creation.

Opt in to the live stalled-WebSocket regression when verifying a deployment:

```sh
PEERBORNE_NOTE_LIVE_URL=https://try.peerborne.io/ \
PEERBORNE_NOTE_LIVE_FAULTS=1 yarn test:e2e:peerborne-note:live
```

The regression stalls the founder's first WebSocket, then requires a recovered
invitation and a real recipient edit through the relay. It records no keys,
invitation URLs, document contents, screenshots, or browser traces.

## Cloudflare Pages deployment

[`try.peerborne.io`](https://try.peerborne.io/) uses the `peerborne-note`
Cloudflare Pages project. It serves static HTML, JavaScript, CSS, and WebAssembly;
there are no Pages Functions, Workers scripts, or database bindings. Static
requests do not consume the Workers invocation allowance. See
[Cloudflare's static asset pricing](https://developers.cloudflare.com/workers/static-assets/billing-and-limitations/).

The checked-in [`.env.deployment`](.env.deployment) contains the public Render
relay multiaddr. It contains no credentials. If the relay identity changes,
update that address and rebuild. Never put the relay's private origin credential,
identity seed, or application keys in any `VITE_` variable.

From the repository root:

```sh
yarn install --immutable
yarn build
yarn workspace @peerborne/peerborne-note build:deployment
npx wrangler@4.156.0 login --scopes account:read user:read pages:write
yarn workspace @peerborne/peerborne-note deploy
```

The [Wrangler configuration](wrangler.toml) selects only the generated `dist-deployment`
directory. Local builds and smoke tests use `dist`, so they cannot replace
the deployable assets. The `deploy` command rebuilds in deployment mode before
uploading. The deployment build renders its existing `_headers` policy, allowing
connections only to this origin and the configured relay. The dial policy also
rejects other advertised relay addresses, including the server's local listeners.
The homepage is not cached; content-hashed assets have an immutable cache policy. No source maps or
private local data are uploaded.

The Pages project already exists. To reproduce it in a different Cloudflare
account, create it once from `examples/peerborne-note`:

```sh
npx wrangler@4.156.0 pages project create peerborne-note --production-branch main --force
```

In this Wrangler version, `--force` keeps new project creation on Pages instead
of delegating it to Workers. It is not needed for subsequent uploads. This is a
[Direct Upload project](https://developers.cloudflare.com/pages/get-started/direct-upload/);
updates use the deployment command above rather than automatic Git builds.

Add `try.peerborne.io` in the project's **Custom domains** tab and let Cloudflare
create its proxied CNAME. The hostname's custom Block rule permits GET/HEAD
requests for `/`, `/favicon.svg`, `/robots.txt`, `/assets/*`, and TLS certificate
challenges. It leaves other hostnames unchanged. The relay separately enforces
its connection and byte limits; its Free Render instance can sleep between visits.

Run the live gate after each deployment:

```sh
PEERBORNE_NOTE_LIVE_URL=https://try.peerborne.io/ yarn test:e2e:peerborne-note:live
```
