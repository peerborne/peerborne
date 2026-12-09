---
title: Integration status and candidates
description: Scope and acceptance boundaries for frontend and CRDT integrations.
---

Peerborne remains alpha software. The new integrations are part of the eleven
`0.1.0` `@peerborne/*` packages. Release acceptance also installs exact tarballs
in a clean npm project and runs the framework-free, framework, editor and SSR
examples against those packages. This establishes their named local browser
flows. Note has a separate bounded multi-peer/recovery gate; its results do not
establish those behaviors for every integration or production readiness.

Every example in this table uses a Yjs or Loro document, and those documents
cannot be shared with another identity: invitations require an Automerge
document, and no other path admits a collaborator. Live multi-peer behavior is
therefore not a pending acceptance test for the Loro and Yjs editor rows; it is
unavailable until those engines support invitations. The framework bindings
accept any Peerborne document, so they can carry an Automerge document shared
by invitation, but no integration example exercises that.

| Integration | Current scope | Remaining acceptance |
| --- | --- | --- |
| Plain web / document store | Dependency-free document snapshots, lifecycle/error/retirement tests, a managed remount over a real document with an undelivered change, and a plain DOM browser example | Live multi-peer behavior, restart recovery, and deployment acceptance |
| React | External-store hook, shared ownership, StrictMode test, and browser example | Live multi-peer behavior, restart recovery, and deployment acceptance |
| Vue | Shallow composable, SSR/lifecycle tests, and browser example | Live multi-peer behavior, restart recovery, and deployment acceptance |
| Svelte | Svelte 5 readable, server/lifecycle tests, and compiled browser example | Live multi-peer behavior, restart recovery, and deployment acceptance |
| Loro | Experimental provider: concurrency, snapshot, replay, reordered/corrupt updates, local browser mutation, and an in-process three-replica checkpoint restore with a change waiting for a missed dependency | Founder-only: no invitation path. Restart recovery and deployment acceptance |
| TanStack DB | Experimental collection adapter for `^1.0.0-rc.1.5`, tested with 1.0.0-rc.1.5; CRUD, rollback, retired-document failure, and browser exercise | Live multi-peer behavior, restart recovery, and deployment acceptance |
| CodeMirror | Mirrored Yjs bridge, failure/teardown tests, and actual CodeMirror typing | Founder-only: the Yjs bridge has no invitation path. Restart recovery and deployment acceptance |
| Tiptap / ProseMirror | Tiptap/ProseMirror collaboration over the shared editor bridge, with one identity | Founder-only: the Yjs bridge has no invitation path. Restart recovery and deployment acceptance |
| Monaco | Monaco binding, worker configuration, module-path alias, and typing acceptance | Founder-only: the Yjs bridge has no invitation path. Restart recovery and deployment acceptance |
| Zustand | Vanilla-API snapshot projection recipe with explicit cleanup | Live multi-peer behavior, restart recovery, and deployment acceptance |
| Jotai | Vanilla-API atom projection recipe with explicit cleanup | Live multi-peer behavior, restart recovery, and deployment acceptance |
| Next.js | Server-rendered starter and hydrated browser mutation, using webpack | Live multi-peer behavior, restart recovery, and deployment acceptance |
| TanStack Start | Server-rendered starter and hydrated browser mutation, using the Hono Node adapter | Live multi-peer behavior, restart recovery, and deployment acceptance |

## Additional candidates

[Yrs](https://github.com/y-crdt/y-crdt) is a Rust/native Yjs-family candidate.
Prove update-v2 and snapshot interoperability, then supply Peerborne's crypto,
membership, storage, and transport layers; CRDT byte compatibility alone is not
a native Peerborne client. [Diamond Types](https://github.com/josephg/diamond-types)
remains a text-focused candidate requiring a measured workload, browser/WASM,
snapshot, undo, cursor, and malformed-input evaluation.

Angular/RxJS, Solid, and Preact remain demand-led frontend candidates. Nuxt and
SvelteKit need complete application acceptance beyond underlying Vue/Svelte
server tests. Tailwind and shadcn/ui need styling recipes rather than Peerborne
adapters. A dedicated Vite plugin is deferred until recurring configuration
warrants one. The full runtime still needs browser dependency resolution;
no published CDN bundle is claimed.

Loro snapshots retain full application operation history. Use separate paths for separate engines. The example retains the existing Yjs ACL, keychain, and byte serializers; it does not provide content-history redaction. The provider validates each remote update and snapshot on a fork before importing it; see [limitations](../../concepts/limitations/) for its cost and what it does not detect.

TanStack DB currently copies and replaces the complete row snapshot per notification. Query-driven network sync, incremental projection, relational durability, and distributed transactions are not implemented.

Editor awareness/presence is not transported. A failed editor write halts the mirror queue; rebuild the mirror from authoritative state after handling the error.
