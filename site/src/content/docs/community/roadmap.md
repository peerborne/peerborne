---
title: Roadmap
description: Current development priorities and future directions for Peerborne.
---

Peerborne is under active development. This page tracks the most important gaps between the current implementation and a production-ready system.

## Priority gaps

These are the highest-impact areas of work. See the [help wanted page](../help-wanted/) for specific contribution opportunities.

### 1. Persistence and restart recovery

**Status: Not verified.** Documents store encrypted blocks in browser IndexedDB via Helia's blockstore, but complete close-reopen cycles have not been proven in CI. A browser tab refresh should restore documents without data loss.

What needs to happen:
- CI test that closes a browser, reopens it, and verifies document state
- CI test that persists state across multiple sessions
- CI test for IndexedDB quota handling and cleanup

### 2. Invitations, key exchange, and revocation

**Status: Initial online path verified.** A signed, expiring invitation onboards
one distinct collaborator through Circuit Relay and is exercised by a
two-browser CI job. Signed local checkpoints persist BeeKEM ratchet and leaf
bindings across same-replica restarts, while invitation offers and retry state
remain in-memory and larger groups (>2 members) are not yet supported.

What needs to happen:
- Automatic recovery for a surviving peer that misses a `PathUpdateV2`
- PathUpdate revocation tested with live peers
- Offline/delayed acceptance and durable replay protection
- Add-side BeeKEM updates for more than founder plus one collaborator

### 3. Partition and live convergence

**Status: Not proven.** Single-document convergence has been verified in CI, but system-level partition/rejoin scenarios (split network, make conflicting edits on both sides, heal partition, verify convergence) have no CI coverage.

What needs to happen:
- CI test for network partition → conflicting edits → heal → verify convergence
- CI test for multiple concurrent writers on different network paths
- CI test for slow/unreliable peer scenarios

### 4. Pinning publisher and restore

**Status: Not implemented.** The core commit path has no authenticated pinning publisher. No generic IPFS pinning client exists. Blocks can be stored but cannot be recovered into a working document without the full key and graph state.

What needs to happen:
- A versioned, domain-separated, writer-authorized, replay-protected publish protocol with explicit local pin policy
- Publisher integration so every block write fires an authorized pinning event
- Generic pinning client (e.g., to a remote IPFS node or S3-compatible store)
- Restore flow with CI verification (pin → destroy local state → restore from remote)

### 5. Relay identity, failover, and scale

**Status: Limited.** The relay server now persists an app-managed identity,
publishes local readiness, and has bounded transport, reservation, topic, and
stream controls with unit coverage. Hosted restart behavior, relay meshing,
failover, capacity, abuse resistance, and production scale remain unverified.

What needs to happen:
- Deployment smoke that verifies the same public peer ID after a hosted restart
- Documented identity backup, restore, and intentional rotation procedure
- Relay meshing for multi-relay deployments
- CI test for relay failover (kill one relay, verify peers reconnect through another)

### 6. External package publication

**Status: First release pending.** The eleven `@peerborne/*` packages are prepared
as `0.1.0` source workspaces and remain unpublished. Packed-package validation
covers ESM and native CommonJS loading on Node.js 26.13.1, TypeScript NodeNext
declarations, and a Vite build. The release workflow validates artifacts before
the protected `npm-publish` job. See the
[release guide](https://github.com/Peerborne/peerborne/blob/main/RELEASING.md)
for bootstrap authorization and publishing controls.

What needs to happen:
- First `0.1.0` release published from a reviewed `v0.1.0` tag
- External consumer validation (import from npm, build, run)
- Configure trusted publishing for all eleven packages and revoke the bootstrap token after verification

### 7. Documentation and snippet tests

**Status: Ongoing.** Documentation code snippets are not validated against the actual API. Examples compile but cookbook snippets may drift.

What needs to happen:
- TypeScript snippet extraction and validation pipeline
- CI check that all code blocks in docs match the current API surface

### 8. Benchmark budgets

**Status: Runner fixed; budgets not implemented.** Benchmark suites execute as ESM for convergence simulation, CRDT sync latency, crypto overhead, blind-index performance, bloom-filter scaling, and v2 index-query scaling. No pass/fail thresholds exist.

What needs to happen:
- Establish baseline metrics in CI
- Set pass/fail thresholds for regressions

### 9. Distributed search integration

**Status: Protocol/orchestration foundation implemented; end-to-end integration deferred.** Signed manifests, expiring advertisements, direct request/response codecs, replay guards, a transport adapter, and candidate verification/merge exist. They are not registered on production libp2p nodes.

What needs to happen:
- Collection search-membership and dedicated key-epoch distribution
- Production advertisement and direct-query libp2p handlers
- Authorized document resolver over the normal secure load path
- Automatic blind-token materialization and replacement advertisement publication
- Hostile multi-peer CI for omission, lies, replay, rotation, restart, and partition/rejoin

### 10. Examples as complete showcases

**Status: Partial.** Four examples verify single-browser startup. Peerborne Note
adds a deliberately bounded founder-plus-one invitation experience, while the
browser-test harness drives the dedicated NAT-isolated distinct-identity
invitation and live bidirectional convergence job. Note and the password
manager reopen documents from their own encrypted checkpoints after a browser
relaunch. None establishes complete identity verification, general restart
recovery, revocation UX, or availability.

What needs to happen:
- Multi-browser CI tests for each example
- Document sharing flow in wiki-swarm
- Key exchange and permission management in password-manager
- Offline → online → convergence in browser-test
- Hosted two-browser acceptance and restart checks for Peerborne Note

### 11. Transport abstraction and Reticulum adapter

**Status: Planned; not currently supported.** The core currently constructs Helia/libp2p networking directly. Reticulum is not a configuration switch for that stack, so claiming support would be premature.

What needs to happen:
- Separate document synchronization from the current Helia/libp2p transport implementation
- Define bounded message, retry, acknowledgement, and durable-outbox behavior
- Build a companion adapter over [Reticulum Links and Resources](https://reticulum.network/manual/understanding.html) or LXMF
- Verify two intermittently connected peers can edit during a partition, exchange encrypted state after reconnecting, and converge
- Document the metadata, identity, throughput, and operational trade-offs of the adapter

## Completed recently

- Use Peerborne package, API, wire, key-derivation, Redux, and IndexedDB identifiers throughout
- Documentation site with Starlight (concepts, cookbook, API reference, community)
- Cross-NAT distinct-identity invitation and live bidirectional convergence verified in CI
- Release workflow with secretless validation and gated publishing
- Community contributor guide with Docker readiness helpers

## How to contribute

See the [contributing guide](../contributing/) for setup instructions and the [help wanted page](../help-wanted/) for specific tasks. The [feature audit](https://github.com/Peerborne/peerborne/blob/main/docs/feature-audit.md) is the definitive capability map — every claim should be backed by CI evidence.
