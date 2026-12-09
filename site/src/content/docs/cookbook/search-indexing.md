---
title: Searching encrypted documents
description: Build versioned local indexes and understand the trust boundary for distributed candidate search.
---

![Two-lane Peerborne search architecture: verified local queries run over authorized, decrypted documents, while distributed peers return untrusted candidate references that must pass the requester's normal secure document load and complete local predicate recheck.](../../../assets/diagrams/search-architecture.svg "Local search is verified; distributed peers provide candidates that require secure local rechecking.")

**Evidence boundary.** The local lane is implemented over documents already loaded, decrypted, and authorized locally by the requesting peer. The distributed lane represents protocol and orchestration foundations, not an end-to-end network feature: production libp2p handlers, membership and key distribution, and an `AuthorizedDocumentResolver` are not integrated into that path; multi-peer acceptance is not tested, and no global completeness or exact-count guarantee is claimed.

## Local materialized indexes

**Status: Runnable from source.** V2 local schemas, planners, memory/IndexedDB physical keys, cursor pagination, malformed-value handling, and lifecycle integration have focused tests. React bindings use the same version 2 query contract. These APIs index decrypted documents already available to the local application; they are not a network crawler.

Use the repository workspace after following the [quick start](../../getting-started/quick-start/), or `@peerborne/index` `0.1.0` alpha packages when published.

Define named physical keys, wait for storage readiness, update the projection, and query with the serializable v2 AST:

```ts
import * as Y from 'yjs';
import type { IndexDefinition } from '@peerborne/index';
import { IndexManager, MemoryIndexStorage } from '@peerborne/index';

const definition: IndexDefinition = {
  version: 2,
  name: 'articles',
  collectionPrefix: '/articles/',
  fields: [
    { path: 'title', type: 'string', required: true },
    { path: 'author', type: 'string', required: true },
  ],
  indexes: [
    { name: 'by_author_title', fields: ['author', 'title'] },
  ],
};
const manager = new IndexManager<Y.Doc>(
  new MemoryIndexStorage(),
  (doc) => doc.getMap('meta').toJSON(),
);
const article = new Y.Doc();
article.getMap('meta').set('title', 'Local-first search');
article.getMap('meta').set('author', 'Alice');

await manager.defineIndex(definition);
await manager.updateIndex('/articles/local-first', article);
const result = await manager.query({
  version: 2,
  indexName: 'articles',
  where: { kind: 'field', path: 'author', operator: 'eq', value: 'Alice' },
  orderBy: [{ path: 'title', direction: 'asc' }],
  first: 20,
  select: ['title', 'author'],
  count: 'none',
  consistency: 'indexed',
});
```

`PeerborneIndexIntegration.trackDocument(docRef)` returns a readiness promise that waits for the document's current state to be indexed. A repeated call for the same path subscribes the given handle in place of the previous one and re-indexes its current state, so pass the new handle after a close and reopen. Await it before the first query. `untrackDocument()` returns the removal promise and ignores a handle that a newer one replaced; `dispose()` waits for queued index work. Untrack or dispose subscriptions during teardown.

V2 rejects unindexed scans by default. Set `allowScan: true` only when a full local projection scan is an intentional cost. Results include chosen physical keys, scan and sort strategy, rows visited, schema generation, storage mode, cursor state, and explicit count semantics. Index definitions and queries must declare `version: 2`; other versions and unknown query fields are rejected.

Every field in a physical key must be `required`. Optional fields remain materialized and can be projected or tested during an explicitly allowed full scan, but are not auto-indexed. This prevents a compound index from silently omitting documents whose trailing key field is absent.

V2 defaults to memory storage. To use `IDBIndexStorage`, set `storageMode: 'cleartext-local'` explicitly: field values and ordering keys are readable at rest even though the source CRDT history is encrypted. Changing the canonical schema or generation clears incompatible persisted rows, but `defineIndex()` cannot repopulate them because it does not own the source documents. Re-track the collection or call `rebuildIndex()` with its current documents before querying. Persisted rows without a matching current schema identity are discarded. Reopening a matching schema validates its rows and removes malformed or wrong-prefix rows. Malformed documents default to exclusion with bounded diagnostics that never include the offending value.

### Gate React queries after definition readiness

Do not call the query hook in the same component before asynchronous definitions are ready. Gate a child component instead:

```tsx
import { useDefineIndexes, useIndexQuery } from '@peerborne/index/react';

function SearchRoot({ manager }: { manager: IndexManager<Y.Doc> }) {
  const ready = useDefineIndexes(manager, [definition]);
  return ready ? <ReadySearch manager={manager} /> : <p>Preparing index…</p>;
}

function ReadySearch({ manager }: { manager: IndexManager<Y.Doc> }) {
  const result = useIndexQuery(manager, {
    version: 2,
    indexName: 'articles',
    where: { kind: 'field', path: 'author', operator: 'eq', value: 'Alice' },
    count: 'exact',
  });
  return <p>{result?.count.kind === 'verified' ? result.count.value : '…'} result(s)</p>;
}
```

`useIndexQuery` returns `undefined` until its first result and when its target index is removed. `useDefineIndexes` removes its indexes on cleanup, which clears stored entries. Treat the local index as a rebuildable cache, not source data.

## Blind-index primitives

**Status: Illustrative pattern.** `SubtleBlindIndexProvider` and `BlindIndexQuery` implement tested equality-token primitives. The normal document change API does not automatically derive, attach, distribute, rotate, or query tokens.

```ts
import {
  BlindIndexQuery,
  SubtleBlindIndexProvider,
} from '@peerborne/index';
import type { BlindIndexEntry } from '@peerborne/index';

const provider = new SubtleBlindIndexProvider();
const rawKeyMaterial = crypto.getRandomValues(new Uint8Array(32));
const fieldKey = await provider.deriveFieldKeyFromRaw(
  rawKeyMaterial,
  'author',
);
const token = await provider.computeToken(fieldKey, 'Alice');
const entries: BlindIndexEntry[] = [
  {
    documentPath: '/articles/local-first',
    blindIndexTokens: { author: token },
  },
];
const query = new BlindIndexQuery(provider);
const matches = await query.exactMatch(fieldKey, 'author', 'Alice', entries);
```

Applications must define authenticated token transport and key distribution. Deterministic equality tokens leak equality/frequency information and permit confirmation attacks to holders of the field key.

## Distributed candidate search

**Status: Protocol and orchestration primitives implemented; production networking remains incomplete.** The package includes signed collection manifests, signed expiring replacement Bloom advertisements, bounded signed direct-query codecs, replay guards, a transport adapter, and a federation coordinator. Production libp2p handlers, collection search-membership/key distribution, blind-token publication, and an authorized `PeerborneDocument` resolver are not yet wired.

A remote response is an untrusted candidate list, even when signed. The requester must load each nominated document through normal signature, ACL, history, and decryption checks, extract only declared fields, and re-evaluate the complete predicate. Remote ordering, counts, continuations, and exhaustion claims are advisory. Distributed coverage stays partial and counts are verified lower bounds because a malicious or offline peer can omit matches.
Authorized candidate resolution is concurrency-, per-document timeout-, and total-budget-bounded and receives an abort signal; adapters should propagate that signal through document loading.

`PlaintextDistributedQueryEncoder` reveals the AST to the recipient. `BlindEqualityRequestEncoder` sends caller-derived opaque terms but supports equality-style routing only and still leaks equality/frequency information to search-key holders. No encoder is selected implicitly.

Plaintext candidate requests strip the global cursor/projection, request no remote count, and cannot set `allowScan: true`; the responder must still impose its own deadline, stream, byte, and CPU budgets. Exact federated counts are computed only as verified lower bounds after candidate documents pass local authorization.

The routing registry authenticates source peers, bounds fill/rate/size, enforces monotonic sequences, expires snapshots, and replaces previous state. An accepted advertisement still cannot prove that a peer has a matching document.

See the complete [local and distributed indexing design](https://github.com/Peerborne/peerborne/blob/main/docs/indexing-design.md) for planner rules, performance semantics, threat analysis, and the remaining integration sequence.

## Verify

```sh
yarn workspace @peerborne/index test
```

The benchmark runner executes as ESM, and its index-query suite exercises v2 physical keys. Use `--max-documents 100` for a bounded smoke run. Results remain informational and have no pass/fail performance budget. Distributed network integration remains incomplete; see [Limitations](../../concepts/limitations/) and [Designing Yjs schemas](../yjs-schema-design/).
