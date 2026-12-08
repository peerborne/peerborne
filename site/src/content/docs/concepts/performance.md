---
title: Performance
description: Performance characteristics, benchmarks, tuning guidance, and current limitations.
---

Peerborne makes several deliberate performance tradeoffs to balance security, consistency, and resource use. This page documents the design decisions, benchmark suites, and tuning guidance.

## Measure the client work

Peerborne has no established linear-scaling guarantee, total document memory
cap, or browser frame budget. CRDT deltas, bounded block fetching, cache limits,
and opt-in snapshots control specific costs; they do not bound the whole app.
Change transactions combine mutations into one delta and sync message. They
are not a durable batching WAL or a guarantee of batched disk I/O.

For an application workload, record the commit, browser/runtime, hardware,
encoded bytes, edit history, peak memory, and latency distributions. Measure
local mutation, crypto, storage, transport, merge, and UI rendering separately.
Include cold opens, repeated deletes, several open documents, and reconnects.
The [offline persistence runbook](../../runbooks/offline-persistence/) covers
origin quota and recovery checks.

## Design decisions

### Load concurrency cap

On a quorum-bound full load, Peerborne strips inline changes, enumerates the
served change-tree CIDs, and drains at most eight concurrent Helia
`blockstore.get()` calls before invoking `sync()`. Successful gets may populate
the local blockstore; the gate precedes CRDT/ACL mutation, not every local
storage write. The same eight-worker cap also bounds the hash-only block
prefetch of tracked bootstrap and invitation catch-up loads (including
quorum-disabled loads) and the missing-block fetch pool during sync; only the
exhaustive prefetch after inline changes are stripped is quorum-specific.

Source: [`peerborne-document.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/peerborne-document.ts) — `LOAD_PREFETCH_MAX_CONCURRENCY` and the bounded worker pool for blockstore fetches.

### Load quorum defaults

When enabled (the default), document open probes at most `loadQuorumK` distinct
currently connected peer IDs. Effective K is
`min(loadQuorumK, deduplicatedConnectedPeerCount)`. With K ≥ 2, the default Q
is `floor(K / 2) + 1`; an explicit Q is a hard floor and is never reduced. Effective K = 1 is
rejected unless `loadQuorumAllowSinglePeer` is explicitly enabled. A document
with one trusted writer instead accepts one response from any of its devices,
and automatic catch-up on a writer replica accepts one response from its only
other writer.

Q distinct authenticated writer authorities must agree on a digest covering
the locally trusted security tuple, document, served frontier, and response
manifest. Peerborne binds the selected response to that digest and
the fresh request challenge before mutation. Many transport PeerIds sharing
one credential count once; independently controlled trusted authorities are
still an application requirement:

| Parameter | Default | Rationale |
|-----------|---------|-----------|
| `loadQuorumK` | 3 | Caps the connected peers probed; fewer connected peers reduce effective K |
| `loadQuorumQ` | Majority of effective K | `floor(K / 2) + 1`; an explicit value is never lowered |
| `loadQuorumTimeoutMs` | 5000 | Per-peer probe timeout; peer probes run in parallel. A load response waits this long for its first bytes and between chunks; the whole transfer may take longer while it moves at 128 KiB/s or more, up to twice this plus 80 s for one peer's snapshot-load and doc-load together |
| `loadQuorumAllowSinglePeer` | `false` | Requires an explicit opt-in before effective K = 1 can pass; not needed for a single-writer document or for catch-up from a writer replica's only other writer |

Source: [`peerborne-config.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/peerborne-config.ts). Focused tests cover pure decisions and orchestration with mocked probes; they are not a hostile real-network quorum test.

### Parallel deserialization

Both CRDT adapters use parallel deserialization for cold-cache performance to reduce time-to-interactive when opening large documents:

- [`peerborne-automerge.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/peerborne-automerge.ts)
- [`peerborne-yjs.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/yjs/src/peerborne-yjs.ts)

### Remote change batching

Automerge's `applyChanges()` walks every object a change edits, so applying
one small remote edit to a long text costs time in proportion to the text, and
the document's state queue applies one GossipSub frame at a time. Frames that
wait back to back in the queue are therefore applied in one step when the
provider implements `remoteChangeBatch()`, as the Automerge provider does.
Each frame is verified first: its writer signature, the actor binding of every
change it adds, and that it adds only inline document changes this replica
neither waits for nor refused. Automerge applies the leading frames whose
changes integrate once the earlier frames have, without releasing a change it
holds waiting. Each frame then still runs through the ordinary sync path in
order, so recorded nodes, tips, held frames, refusals and update notifications
match applying the frames one at a time. A frame with a snapshot, a keychain
or ACL change, a block to fetch, or changes that wait for a later frame is
applied alone. When the sync path refuses a frame, applies something the
batch did not plan, or fails, or when compaction is about to take a snapshot,
the batch ends and the document is rebuilt from the batch's base with what
the frames applied, as one by one.

While a batch is applied, `document` still returns the document from before
it, and remote update handlers run once the batch's document is settled, so
each sees the document after the batch and never a change the frames did not
apply. If the instance closes or stops accepting work during a batch, the
handlers of frames it applied are not called. One queue slot applies at most
one batch of up to 32 frames and 4 MiB; the frames after it return to their
own slots, so state operations queued ahead of those slots run between
batches. A local edit queued behind a burst waits for the batch ahead of it.
Yjs and Loro apply each frame on its own.

Source: [`peerborne-document.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/peerborne-document.ts) and [`peerborne-automerge.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/peerborne-automerge.ts). [`batched-remote-changes.fixture.mjs`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/batched-remote-changes.fixture.mjs) compares batched and one-by-one replicas for forged, unauthorized, out-of-order, removed-writer, conflicting-actor, failing, trimmed, compacting and stopped frames, the batch caps and the document getter, and [`batched-remote-changes-properties.fixture.mjs`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/batched-remote-changes-properties.fixture.mjs) does so for generated frame sequences.

### Large Automerge documents

Automerge 3 keeps a document's operations rather than its encoded changes, so
it rebuilds a change from the operations whenever one is requested, and
`decodeChange()` turns every operation of a change into a JavaScript object.
On a document of several megabytes, each such call can block for seconds. The
Automerge provider avoids them where it can:

- It reads a change's hash and dependencies from the header of an uncompressed
  change chunk and hashes the chunk with SHA-256, as Automerge does, accepting
  the hash only when it matches the chunk's checksum. It decodes other chunks.
  A batch of remote frames still ends before a frame whose change Automerge
  cannot decode.
- It looks up a change's metadata, not the change, to test whether a document
  holds it.
- It merges a snapshot into a document that has changes of its own by applying
  the changes of whichever of the two has fewer operations to the other. A
  document that holds changes queued for missing dependencies still receives
  the snapshot's changes.
- A snapshot holds the document's history and not the changes it queued for
  missing dependencies, which `save()` would append and the snapshot's actor
  table would not list. A snapshot that holds such changes anyway gives the
  document only its history, applied change by change.
- When it checks whether the changes after a checkpoint's snapshot are small
  enough to store instead of a full save, it stops rebuilding them once they
  exceed an eighth of the snapshot.

Loading a snapshot, making a large local change, and encoding it for
publication still take time in proportion to the operations involved.

Source: [`peerborne-automerge.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/peerborne-automerge.ts). [`provider-properties.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/provider-properties.test.ts) compares these paths with decoding each change, rebuilding the changes and merging each snapshot into the document for generated histories, delivery orders and corrupted frames. [`peerborne-automerge.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/automerge/src/peerborne-automerge.test.ts) checks that a change queued in a snapshot under an actor its table does not list never reaches the document.

### Revocation latency

Focused BeeKEM tests show that a removed reader's leaf (blanked in the tree) cannot derive the root
produced by the corresponding PathUpdate. This avoids the primitive-level flaw
of encrypting a successor key under a predecessor key already known to the
removed reader. It is not an end-to-end revocation guarantee: PathUpdate
delivery is best-effort, BeeKEM state survives a restart only through an
application-saved checkpoint, and multi-peer partition/rejoin revocation is not
verified. Source:
[`peerborne-document.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/peerborne-document.ts)
and [`wire-protocols.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/wire-protocols.ts).
The removed-member cases in
[`beekem-revocation.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/beekem-revocation.test.ts)
and the encoded-delivery cases in
[`beekem-revocation-wire.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/beekem-revocation-wire.test.ts)
provide the focused evidence for that primitive property.

### GC and bounded caches

- **LRU cache**: Used for document change blocks and key material. Limits unbounded memory growth. Verified by [`lru-cache.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/lru-cache.test.ts).
- **Compaction**: Automatic snapshot triggering is disabled by default. A writer can still call `snapshot()` manually when the CRDT provider supports snapshots, and always snapshots and prunes once its retained sync tree reaches 256 levels, which keeps published messages near that depth. With `pruneAfterSnapshot`, snapshot creation prunes the in-memory served sync tree while retaining recent document nodes and preserving ACL nodes. Helia block deletion remains off by default (`gcAfterPrune: false`); when enabled, eligible pruned-block deletion is scheduled asynchronously. Focused tests cover configuration and pruning/GC helper decisions; long-running concurrent multi-peer compaction is not exercised.
- **React hook caches**: Module-level task and subscriber-count caches with ref-counting eviction. Verified by [`hooks-cache.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/react/src/hooks-cache.test.ts) and [`hooks-lifecycle.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/react/src/hooks-lifecycle.test.ts).

### Local index execution

V2 memory indexes use sorted compound-key arrays with binary-search lookup; incremental insert/delete can still shift `O(N)` entries. IndexedDB uses compound secondary indexes and bounded cursors. Equality/range lookup visits the selected range, but `first` is not yet an early-termination guarantee and `count: 'exact'` exhausts all matches. Execution metadata reports rows visited and whether sorting stayed in index order. See the [indexing design](https://github.com/Peerborne/peerborne/blob/main/docs/indexing-design.md).

## Benchmark suites

Peerborne includes six benchmark suites across two packages. Each suite uses a statistical runner that reports min, max, mean, median, p99, and standard deviation with warmup iterations and optional memory-delta tracking.

The charts below are generated from the committed
[`benchmark-snapshot.json`](https://github.com/Peerborne/peerborne/blob/main/site/src/data/benchmark-snapshot.json)
snapshot. It was collected on Apple M5 hardware with 32 GB RAM, Node.js
22.19.0, and macOS arm64. Most points use 20 timed iterations; the convergence
suite uses four and the blind-index field series uses ten because those suites
intentionally reduce the requested count for their more expensive cases.

Treat the values as a directional, single-machine snapshot—not a performance
guarantee or a comparison with other systems. The convergence chart is a local
simulation, not a browser, relay, or wide-area network measurement. Square markers show
means and capped whiskers show p99. No chart establishes a pass/fail budget.

### Core benchmarks

Source: [`packages/core/src/__benchmarks__/`](https://github.com/Peerborne/peerborne/tree/main/packages/core/src/__benchmarks__)

| Suite | File | What it measures |
|-------|------|-----------------|
| **CRDT Sync Latency** | [`crdt-sync-latency.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/__benchmarks__/crdt-sync-latency.ts) | Per-operation latency of the change pipeline at payload sizes 1 KB to 1 MB: ECDSA P-384 sign/verify, AES-GCM encrypt/decrypt, combined sign+encrypt and decrypt+verify pipelines, JSON serialize/deserialize |
| **Crypto Overhead** | [`crypto-overhead.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/__benchmarks__/crypto-overhead.ts) | Key generation cost (ECDSA P-384, AES-GCM-256), key rotation at 10 KB, plaintext vs encrypted change propagation across sizes, isolated crypto operation overhead |
| **Convergence Simulation** | [`convergence-simulation.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/__benchmarks__/convergence-simulation.ts) | Simulated multi-peer convergence: 2–32 peers making concurrent edits through the full sign-encrypt-broadcast-decrypt-verify pipeline, measures time-to-convergence, message count, and bandwidth |

![Line chart of mean sign-and-encrypt and decrypt-and-verify latency from 1 KB to 1 MB, with p99 whiskers.](../../../assets/charts/crdt-pipeline-latency.svg "Mean signed-and-encrypted change latency by payload size; whiskers show p99.")

![Line chart comparing mean plaintext and encrypted synthetic pipeline latency from 1 KB to 1 MB, with p99 whiskers.](../../../assets/charts/crypto-pipeline-overhead.svg "Mean plaintext and encrypted pipeline latency by payload size; whiskers show p99.")

![Line chart of local simulated convergence latency from two to 32 peers on a logarithmic latency axis, with p99 whiskers.](../../../assets/charts/convergence-scaling.svg "Local simulated convergence latency by peer count on a logarithmic axis; whiskers show p99.")

### Index benchmarks

Source: [`packages/index/src/__benchmarks__/`](https://github.com/Peerborne/peerborne/tree/main/packages/index/src/__benchmarks__)

| Suite | File | What it measures |
|-------|------|-----------------|
| **Index Query Scaling** | [`index-query-scaling.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/index/src/__benchmarks__/index-query-scaling.ts) | Query latency vs index size: 100–100K documents. Exact-match, range, prefix, compound, and sorted queries against MemoryIndexStorage, plus single-document update cost and full-scan baseline |
| **Bloom Filter Scaling** | [`bloom-filter-scaling.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/index/src/__benchmarks__/bloom-filter-scaling.ts) | Insert throughput at filter sizes 1K–1M bits, positive/negative query time, false-positive rate at fill counts 100–10K, serialization/deserialization time, CRDT merge (join) time, memory footprint |
| **Blind Index Performance** | [`blind-index-perf.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/index/src/__benchmarks__/blind-index-perf.ts) | Encrypted search operations: field-key derivation (HKDF), single/compound token generation, token match/mismatch comparison, field-count scaling (1–16 fields), batch throughput (100 tokens) |

![Line chart comparing mean exact-match, prefix, and compound local index query latency from 100 to 10,000 documents, with p99 whiskers.](../../../assets/charts/index-query-scaling.svg "Mean local index-query latency by document count; whiskers show p99.")

![Line chart comparing the mean cost to insert 1,000 items and merge filters across Bloom filter sizes from 1 Kb to 1 Mb, with p99 whiskers.](../../../assets/charts/bloom-filter-scaling.svg "Mean Bloom-filter insertion and merge latency by filter size; whiskers show p99.")

![Line chart of mean blind-index key derivation and tokenization latency from one to 16 fields, with p99 whiskers.](../../../assets/charts/blind-index-scaling.svg "Mean blind-index key derivation and tokenization latency by field count; whiskers show p99.")

## Performance-aware tests

Several test suites exercise performance-critical paths:

| Test suite | Path | What it covers |
|-----------|------|----------------|
| Load quorum | [`load-quorum.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/load-quorum.test.ts) | Quorum decision logic, hash-binding comparison, config validation |
| Load quorum orchestrator | [`load-quorum-orchestrator.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/load-quorum-orchestrator.test.ts) | Multi-peer quorum scenarios including timeout and insufficient-response paths |
| LRU cache | [`lru-cache.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/lru-cache.test.ts) | Eviction correctness, capacity bounds, size tracking |
| Blockstore GC | [`blockstore-gc.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/blockstore-gc.test.ts) | CID collection, deletable-filtering, tree-shape coverage |
| Compaction | [`compaction.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/compaction.test.ts) | Config defaults, GC decision logic, prune+GC integration |
| Network statistics | [`network-stats.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/network-stats.test.ts) | Message/byte counters, connection tracking, snapshot isolation |
| React hook caches | [`hooks-cache.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/react/src/hooks-cache.test.ts) and [`hooks-lifecycle.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/react/src/hooks-lifecycle.test.ts) | Cache population, ref-counted eviction, per-document isolation |
| Cross-NAT throughput | [`nat-resilience.spec.ts`](https://github.com/Peerborne/peerborne/blob/main/e2e/integration/nat-resilience.spec.ts) | 10-message bidirectional burst across NAT boundaries with delivery threshold |

## Document size guidance

- **~1 MB threshold**: Consider splitting documents when encoded state exceeds ~1 MB. Decoding and encoding cost degrades with very large documents.
- **Browser limits**: Tens of MB may cause performance issues in browsers.
- **Tombstone accumulation**: Operations that frequently delete and re-add items in Y.Array create permanent tombstones (~40–80 bytes each) that grow document size monotonically. Batch mutations in [Yjs transactions](https://docs.yjs.dev/getting-started/working-with-shared-types#transactions) to reduce overhead.
- **Nesting depth**: Keep nested types to 2–3 levels.

See the [Yjs schema design cookbook](../../cookbook/yjs-schema-design/) for detailed guidance on document structure and size management.

## Network latency

- Local CRDT mutations become visible before the outbound storage/publication
  pipeline completes, so the local UI does not wait for a network round trip.
- No end-to-end update-latency budget is enforced, and relay-backed live
  post-load browser propagation is not yet an acceptance test.
- WebTransport and direct DCUtR/WebRTC paths are configured but do not yet have
  transport-specific Peerborne synchronization evidence in CI; the current
  cross-NAT document proof uses Circuit Relay for initial history load.

## Relay tuning

When operating a Circuit Relay server under load:

- Increase `ulimit -n` for many concurrent connections.
- Set `NODE_OPTIONS=--max-old-space-size=4096` for memory headroom.
- Monitor event loop lag.
- For large deployments, tune GossipSub parameters (`D`, `Dlo`, `Dhi`, `heartbeatInterval`) in [`relay-server/src/index.ts`](https://github.com/Peerborne/peerborne/blob/main/relay-server/src/index.ts).
- Client-side: `circuitRelayTransport({ reservationConcurrency: 1 })` — increase for redundancy at the cost of additional relay connections.

See the [running a relay cookbook](../../cookbook/running-a-relay/) for setup instructions.

## Network statistics

`NetworkStats` provides counters for messages/bytes sent and received, document open/close lifecycle events, and connection tracking. Applications can use `snapshot()` to inspect current state. Verified by [`network-stats.test.ts`](https://github.com/Peerborne/peerborne/blob/main/packages/core/src/network-stats.test.ts).

## Current limitations

- **No pass/fail performance budgets.** Benchmarks exist but have no thresholds in CI. A regression that doubles latency would not be caught automatically.
- **Bundle size.** The core barrel eagerly imports the complete networking/storage stack. Example application bundles are approximately 2.0 MB minified.
- **No automated bottleneck detection.** There is no profiling or flame-graph generation in CI.

## Running benchmarks

```sh
# Core benchmarks
yarn workspace @peerborne/core benchmark --iterations 100

# Index benchmarks; bound the largest query dataset for a smoke run
yarn workspace @peerborne/index benchmark --iterations 100
yarn workspace @peerborne/index benchmark --iterations 1 --max-documents 100
```

Both suites output Markdown tables with statistical summaries. The `--iterations` flag controls the sample count (default 100); `--max-documents` bounds index-query scaling only.

To replace the committed measurement snapshot and regenerate its SVG charts,
run both suites with the recorded parameters, then collect and render:

```sh
yarn workspace @peerborne/core benchmark --iterations 20
yarn workspace @peerborne/index benchmark --iterations 20 --max-documents 10000
yarn workspace @peerborne/site benchmarks:snapshot --core-iterations 20 --index-iterations 20 --max-documents 10000
yarn workspace @peerborne/site charts:generate
yarn workspace @peerborne/site charts:test
```

Benchmark collection is intentionally separate from SVG rendering. Rerunning a
benchmark produces new measurements; rendering the same committed JSON snapshot
must produce byte-identical charts, which the site build checks.
