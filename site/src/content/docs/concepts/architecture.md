---
title: Architecture
description: How Peerborne is structured — packages, data flow, networking, and the sync model.
---

Peerborne composes several open-source subsystems into a coherent local-first stack. This page describes how the pieces fit together.

Trace the runtime and trust boundaries through the [interactive system specification](../system-specification/). Each stage links to its checked contracts, runtime evidence and remaining gaps.

## Runtime overview

![UI and React connect to an in-memory CRDT. Epoch keys feed encryption before local persistence and peer transport.](/diagrams/runtime.svg)

[Mermaid source](/diagrams/runtime.mmd). Change transactions are not a separate
durable batching WAL. Epoch and ACL primitives do not establish forward
secrecy; see [Epoch Transitions](../epoch-transitions/).

## Package dependency graph

![Peerborne core is the shared dependency of the Yjs and Automerge adapters and the React, Redux, and index integrations. Core composes libp2p, Helia and Bitswap, limited IPNS DHT record support, BeeKEM membership code, and an optional UCAN ACL provider that participates in authorization when selected by the application.](../../../assets/diagrams/package-dependencies.svg "Package dependencies: adapters and integrations point to core; core composes runtime primitives.")

## Data flow: writing a change

![A local CRDT mutation creates an encrypted CID-addressed stored payload and a separate signed-when-enabled, encrypted GossipSub sync envelope; receivers decrypt and authorize the envelope, apply inline history, and fetch only missing or deferred CID blocks for CID validation and decryption.](../../../assets/diagrams/change-pipeline.svg "Writing a change: separate encrypted storage and signed-when-enabled sync artifacts.")

The local replica changes before either outbound artifact is complete. First,
Peerborne serializes the change payload, encrypts it with the document key, and
stores that ciphertext in Helia under its CID. It then builds a separate
`CRDTSyncMessage` containing the new CID, inline change history, and any deferred
CID references. The complete sync message is signed when signing is enabled,
serialized, encrypted, and published through GossipSub; the publication is not
a CID-only announcement.

A receiving peer decrypts the GossipSub envelope before deserializing it and,
when signing is enabled, checking the outer signature against known authorized
writers. It applies inline history directly and fetches only missing or deferred
CID references. Helia validates fetched ciphertext against the requested CID;
Peerborne then decrypts and deserializes the stored change payload. Those stored
blocks do not carry their own writer signature or ACL decision.

`change()` resolves once the change is committed locally: its block is stored
and its signed sync message has become the retained change tree. Encrypting
and publishing the frame come after that. Their failure does not reject the
call; it is reported to `subscribeDeliveryFailures()` handlers and through
`deliveryFailure` and `subscribeDeliveryState()`, and the next frame or a sync
response carries the change. A failure before the commit, such as a storage or
signing error, rejects the call and discards the change: Automerge returns to
its state before the change, and a Yjs or Loro instance, which cannot undo an
in-place edit, is retired. There is no durable outbox or remote delivery
receipt. See [What `change()` covers](../local-first/#what-change-covers).

**Evidence boundary:** the component pipeline and its failure semantics are
implemented and covered by focused tests. A cross-NAT CI job verifies live
post-load Automerge mutations in both directions between two Chromium
processes through a Circuit Relay. Many-peer convergence, Yjs and Loro
documents between identities, and latency are not demonstrated in CI.

## Data flow: loading an existing document

![A V4 load captures locally trusted writers, group commitments, and a fresh challenge; authenticated authorities agree on a complete response digest before state is applied.](../../../assets/diagrams/initial-load.svg "Current V4 load authentication and response binding.")

Normal network loading uses V4 exclusively. Before probing, the loader captures
canonical trusted signing authorities and a locally resolved control/group
tuple. Each responder receives its own signed request with a fresh 32-byte
challenge and the responder's libp2p PeerId; responders refuse requests
addressed to another PeerId. Every load, including the first, and every
response a peer serves needs `resolveLoadSecurityCommitments`. Signing
authorities come from the local writer ACL or, when it is empty as on a first
load, from `resolveTrustedDocumentWriters`. Applications must supply
independently trusted state. The runtime does not yet verify an MLS genesis or
replay a newer control suffix from peers.

Quorum probes count each authenticated signing authority once across transport
PeerIds; a document with one trusted writer accepts one response from any of
its devices, and automatic catch-up on a writer replica accepts one response
from its only other writer. The agreed digest binds the document, served
frontier, captured tuple, and a response manifest containing change CIDs, node
kinds, edges, snapshot state and boundary, and keychain changes. The selected response must
echo the challenge sent to that responder, match the local tuple, verify under a
captured writer, and reproduce that digest before mutation; a first load's
snapshot must also be signed by a writer that the response's writer blocks
establish. Disabling quorum
allows one trusted signed V4 response; challenge, tuple, signature, and
frontier checks remain.

Quorum loads strip inline changes and prefetch the served tree's CIDs through
Helia before mutation. CID validation covers ciphertext bytes; signed manifests
bind the accompanying graph. A first load still drops a snapshot that cannot be
verified against a prior ACL and requires available change history. Later
provider failures can leave partial state; there is no rollback, and incomplete
bootstrap instances must be discarded.

Invitation acceptance uses its independently pinned issuer and a separate
challenge-bound catch-up protocol. It does not claim MLS control-log validation.
`document.create()` explicitly authorizes a new document at an application-owned
path. `open()` never converts a failed load or an empty peer response into a new
document. Focused adversarial tests cover these boundaries; a hostile real-peer
V4 quorum test remains outstanding.

## The sync model

Peerborne uses a **shadow sync graph** rather than putting its graph links inside
each stored block:

- Each `document.change()` call stores an encrypted serialized change payload in Helia; the CID addresses the resulting ciphertext.
- A separate `CRDTSyncMessage` names the new CID and carries an inline shadow change tree whose child keys reference earlier CIDs; older cross-links may be deferred to CID-only references.
- The complete sync message is signed when signing is enabled, then serialized, encrypted, and published through GossipSub.
- Receivers apply inline history and fetch only missing or deferred CID blocks on demand through the configured block-fetch path.
- The CRDT layer resolves concurrent edits without a consensus leader.

This model is **eventually consistent**: local edits apply immediately, remote edits merge when they arrive. There is no global ordering, no server-assigned sequence number, and no single source of truth.

## Peer-to-peer networking stack

![The application uses Peerborne core over libp2p and Helia. The diagram distinguishes the verified WebSocket, Circuit Relay, and GossipSub browser path from partially evidenced WebRTC, discovery, and NAT services and configured-only WebTransport. Browser defaults use PubSub discovery and IndexedDB; Node defaults add mDNS and use replaceable, process-local in-memory stores.](../../../assets/diagrams/networking-stack.svg "Networking stack: configured components labeled by current evidence.")

## Encryption and identity

![The application supplies separate ECDSA P-384 signing and ECDH P-256 KEM keys, while libp2p owns an independent Peer ID. Peerborne binds document ACLs to signing public keys and creates separate CID-addressed stored payload and GossipSub wire artifacts.](../../../assets/diagrams/encryption-identity.svg "Identity and encryption: application keys, transport identity, and artifacts have separate roles.")

Peerborne does not transmit private signing or KEM keys. Public identity keys
are exchanged as protocol inputs. When reader KEM enrollment is configured, a
writer sends a writer-signed Welcome whose recipient-bound ECIES-sealed payload
contains a visibility-filtered keychain delta and BeeKEM bootstrap data. Later
BeeKEM PathUpdates let surviving readers derive a new root, from which
Peerborne derives the next document epoch key. Applications still own identity
enrollment, private-key storage, backup, and recovery.

## Where infrastructure is needed

Peerborne documents can sync over peer-to-peer links, but most deployments need supporting infrastructure:

| Component | Required? | Purpose |
|---|---|---|
| **Relay node** | For browser peers | Bridges NAT; peers behind restrictive firewalls connect through it |
| **Bootstrap node** | For initial discovery | Provides a well-known entry point for the libp2p network |
| **STUN/TURN server** | For WebRTC direct connections | Helps peers establish direct browser-to-browser links |
| **Remote pinning** | Not implemented | Would persist encrypted blocks when all local peers go offline; no authenticated pin-request protocol or publisher exists |
| **Identity service** | Application responsibility | Peerborne does not provide user authentication or key management |

The relay server source is in `relay-server/`. The Docker Compose files in the repository root provide ready-to-run multi-node topologies for testing.

## Current limitations

See the [limitations page](../limitations/) for a complete list. Key architectural limitations to be aware of:

- **No durable outbox**: local blocks are stored in IndexedDB, but an unreachable peer may not receive the update; there is no delivery retry queue
- **No durable reconnect-and-replay guarantee**: libp2p may redial and explicit loads or later sync history may catch a peer up, but connection restoration and replay of every missed update are not guaranteed
- **No pass/fail performance budgets**: benchmarks exist but have no thresholds
- **Pinning is not implemented**: `PeerborneNode` has no document-announcement receiver and no authenticated publisher exists
- **Restart recovery needs an application checkpoint**: IndexedDB blocks alone do not reopen a closed document. Note and the password manager reopen documents from their encrypted checkpoints after a browser relaunch in CI; other applications must save and restore their own [encrypted checkpoints](../storage/#local-checkpoints)

## Next steps

- [Local-first design](../local-first/) — what "local-first" means in Peerborne
- [CRDT model](../crdts/) — how Yjs and Automerge integrate
- [Networking](../networking/) — transports, discovery, and NAT traversal
- [Security model](../security/) — threat model, encryption, and ACL
- [Storage](../storage/) — persistence, pinning, and recovery
