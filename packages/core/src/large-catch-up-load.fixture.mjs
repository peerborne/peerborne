import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createLibp2p } from 'libp2p';
import { webSockets } from '@libp2p/websockets';
import {
  circuitRelayServer,
  circuitRelayTransport,
} from '@libp2p/circuit-relay-v2';
import { identify } from '@libp2p/identify';
import { ping } from '@libp2p/ping';
import { gossipsub } from '@libp2p/gossipsub';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  LOAD_SECURITY_STATE_VERSION,
  MAX_GOSSIP_SYNC_MESSAGE_BYTES,
  Peerborne,
  PeerborneDocument,
  SubtleCrypto,
  documentTopic,
} from '@peerborne/core';
import {
  AutomergeACLProvider,
  AutomergeJSONSerializer,
  AutomergeKeychainProvider,
  AutomergeProvider,
} from '@peerborne/automerge';

const warnings = [];
for (const method of ['log', 'info', 'debug', 'error'])
  console[method] = () => {};
console.warn = (...args) => warnings.push(args.join(' '));

const antiEntropy = {
  intervalMs: 6_000,
  minRequestIntervalMs: 2_000,
  loadAfterMs: 4_000,
  loadIntervalMs: 8_000,
};

// Waits poll the condition itself. Their deadlines only bound a failure, so
// a loaded machine that is slow to converge does not fail.
async function until(label, predicate, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(100);
  }
}

const commitments = () => ({
  version: LOAD_SECURITY_STATE_VERSION,
  controlHead: new Uint8Array(32).fill(1),
  groupId: 'large-catch-up-load',
  epoch: 0n,
  treeHash: new Uint8Array(32).fill(2),
  confirmedTranscriptHash: new Uint8Array(32).fill(3),
});

async function network(t, path) {
  const relay = await createLibp2p({
    addresses: { listen: ['/ip4/127.0.0.1/tcp/0/ws'] },
    transports: [webSockets()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    connectionGater: { denyDialMultiaddr: async () => false },
    services: {
      identify: identify(),
      relay: circuitRelayServer({
        reservations: {
          applyDefaultLimit: true,
          defaultDataLimit: 512n * 1024n * 1024n,
          defaultDurationLimit: 10 * 60 * 1000,
        },
      }),
      pubsub: gossipsub({
        allowPublishToZeroTopicPeers: true,
        canRelayMessage: true,
        floodPublish: true,
        scoreParams: { IPColocationFactorWhitelist: new Set(['127.0.0.1']) },
      }),
    },
  });
  relay.services.pubsub.subscribe(
    documentTopic(path, DEFAULT_DOCUMENT_TOPIC_PREFIX),
  );
  const peers = [];
  t.after(async () => {
    for (const joined of peers.reverse()) await joined.stop();
    await relay.stop().catch(() => {});
  });
  const relayAddress = String(relay.getMultiaddrs()[0]);
  return async (options = {}) => {
    const joined = await peer(relayAddress, options);
    peers.push(joined);
    return joined;
  };
}

function stack() {
  const serializer = new AutomergeJSONSerializer();
  return [
    new AutomergeProvider(),
    serializer,
    new AutomergeACLProvider(),
    new AutomergeKeychainProvider(),
  ];
}

async function peer(relayAddress, { identity, config = {} } = {}) {
  identity ??= await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['sign', 'verify'],
  );
  const kem = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const [provider, serializer, acl, keychain] = stack();
  const swarm = new Peerborne(
    identity.privateKey,
    identity.publicKey,
    provider,
    serializer,
    serializer,
    serializer,
    new SubtleCrypto(),
    acl,
    keychain,
  );
  const gate = { offline: false };
  await swarm.initialize({
    helia: {
      blockstore: new MemoryBlockstore(),
      datastore: new MemoryDatastore(),
      libp2p: {
        addresses: { listen: ['/p2p-circuit'] },
        transports: [
          circuitRelayTransport({ reservationConcurrency: 1 }),
          webSockets(),
        ],
        connectionEncrypters: [noise()],
        streamMuxers: [yamux()],
        services: {
          identify: identify(),
          ping: ping(),
          pubsub: gossipsub({
            allowPublishToZeroTopicPeers: true,
            runOnLimitedConnection: true,
            emitSelf: false,
            canRelayMessage: true,
            globalSignaturePolicy: 'StrictSign',
          }),
        },
        connectionGater: {
          denyDialMultiaddr: async () => gate.offline,
          denyInboundConnection: async () => gate.offline,
        },
      },
    },
    pubsubDocumentPrefix: DEFAULT_DOCUMENT_TOPIC_PREFIX,
    enableTopicValidators: true,
    resolveLoadSecurityCommitments: commitments,
    ...config,
  });
  await swarm.connect([relayAddress]);
  let circuit;
  await until('circuit reservation', () => {
    circuit = swarm.libp2p
      .getMultiaddrs()
      .map(String)
      .find((address) => address.includes('/p2p-circuit'));
    return circuit !== undefined;
  });
  let stopped = false;
  return {
    swarm,
    identity,
    kem,
    circuit,
    doc: (path) => swarm.doc(path),
    async offline() {
      gate.offline = true;
      await Promise.all(
        swarm.libp2p.getConnections().map((c) => c.close().catch(() => {})),
      );
      await until(
        'disconnected',
        () => swarm.libp2p.getConnections().length === 0,
      );
    },
    async online() {
      gate.offline = false;
      await swarm.connect([relayAddress]);
    },
    async stop() {
      if (stopped) return;
      stopped = true;
      await swarm.heliaNode.stop().catch(() => {});
    },
  };
}

const set = (document, key, value) =>
  document.change((draft) => {
    draft[key] = value;
  });

const get = (document, key) => document.document?.[key];

// Incompressible bytes whose first byte names the edit.
function largeValue(bytes, edit) {
  const value = new Uint8Array(bytes);
  for (let offset = 0; offset < bytes; offset += 65_536)
    crypto.getRandomValues(value.subarray(offset, offset + 65_536));
  value[0] = edit;
  return value;
}

const holds = (document, keys) =>
  Object.entries(keys).every(([key, value]) => get(document, key) === value);

const invite = (founder, document) =>
  document.createInvitation({
    role: 'editor',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {},
  });

// The hint a sync request lists for each snapshot its requester holds.
const snapshotHint = async (snapshot) =>
  Buffer.from(
    await crypto.subtle.digest('SHA-256', snapshot.signature),
  ).toString('hex');

// The doc-load handler's default budget from reading the request to writing
// the response.
const LOAD_HANDLER_BUDGET_MS = 5_000;

test('a founder whose merged snapshot exceeds a catch-up reply serves the editor that missed it by a load within the handler budget', async (t) => {
  const path = `/large-catch-up-load/${crypto.randomUUID()}`;
  const join = await network(t, path);
  const writers = [];
  const config = { antiEntropy, resolveTrustedDocumentWriters: () => writers };
  const f = await join({ config });
  writers.push(f.identity.publicKey);
  const fd = f.doc(path);
  await fd.setKemKeyPair(f.kem);
  await fd.create();
  fd.historyVisibility = 'full_history';
  await set(fd, 'body', 'v0');
  const c = await join({ config });
  const cd = await c.swarm.acceptInvitation(await invite(f, fd), c.kem);
  await until('C sees v0', () => get(cd, 'body') === 'v0');

  // Both writers pass half a frame while partitioned, so both snapshot and
  // prune. The founder's snapshot alone exceeds a catch-up reply.
  await c.offline();
  const expected = { body: 'v0' };
  for (let i = 0; i < 5; i++) {
    await set(fd, 'large-f', largeValue(600_000, i));
    await set(fd, `f${i}`, i);
    expected[`f${i}`] = i;
  }
  for (let i = 0; i < 3; i++) {
    await set(cd, 'large-c', largeValue(600_000, i));
    await set(cd, `c${i}`, i);
    expected[`c${i}`] = i;
  }
  assert.notEqual(fd._latestSnapshot, undefined);
  assert.notEqual(cd._latestSnapshot, undefined);
  const editorSnapshot = await cd._snapshotId(cd._latestSnapshot);

  // A catch-up reply that leaves out a snapshot its requester lacks carries
  // changes the requester cannot apply, and each such reply costs it the
  // time the load it needs has to finish in.
  let repliesWithoutNeededSnapshot = 0;
  const handleSyncRequest = fd._handleSyncRequest.bind(fd);
  fd._handleSyncRequest = async (request, ...rest) => {
    const before = fd._lastSyncResponseAt;
    const snapshot = fd._latestSnapshot;
    const needed =
      snapshot !== undefined &&
      !request.knownSnapshots.includes(await snapshotHint(snapshot)) &&
      fd._syncMessageSerializer.serializeSyncMessage({
        documentId: path,
        signatureContext: 'ordinary-sync-v1',
        snapshot,
      }).byteLength > MAX_GOSSIP_SYNC_MESSAGE_BYTES;
    await handleSyncRequest(request, ...rest);
    if (needed && fd._lastSyncResponseAt !== before)
      repliesWithoutNeededSnapshot++;
  };
  const loads = [];
  const handleLoad = fd._handleLoadRequestData.bind(fd);
  fd._handleLoadRequestData = async (...args) => {
    const started = performance.now();
    try {
      return await handleLoad(...args);
    } finally {
      loads.push(performance.now() - started);
    }
  };

  await c.online();
  await c.swarm.connect([f.circuit]);
  const large = (document, key) => get(document, key)?.[0];
  await until(
    'both writers hold every edit',
    () =>
      holds(fd, expected) &&
      holds(cd, expected) &&
      [fd, cd].every(
        (document) =>
          large(document, 'large-f') === 4 && large(document, 'large-c') === 2,
      ),
    150_000,
  );

  assert.ok(
    (await fd._snapshotsHeld()).includes(editorSnapshot),
    "the founder holds a snapshot that includes the editor's",
  );
  assert.equal(repliesWithoutNeededSnapshot, 0);
  assert.ok(loads.length > 0, 'the editor loaded from the founder');
  assert.ok(
    Math.max(...loads) < LOAD_HANDLER_BUDGET_MS,
    `a doc-load response took ${Math.round(Math.max(...loads))} ms`,
  );
  assert.deepEqual(
    warnings.filter((line) => line.includes('post-read processing timed out')),
    [],
  );
  for (const document of [fd, cd])
    assert.equal(
      document._crdtProvider.hasPendingChanges(document._document),
      false,
    );
});
