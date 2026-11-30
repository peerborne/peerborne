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
  Peerborne,
  SubtleCrypto,
  documentTopic,
} from '@peerborne/core';
import {
  AutomergeACLProvider,
  AutomergeJSONSerializer,
  AutomergeKeychainProvider,
  AutomergeProvider,
} from '@peerborne/automerge';
import {
  YjsACLProvider,
  YjsJSONSerializer,
  YjsKeychainProvider,
  YjsProvider,
} from '@peerborne/yjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const antiEntropy = {
  intervalMs: 6_000,
  minRequestIntervalMs: 2_000,
  loadAfterMs: 4_000,
  loadIntervalMs: 8_000,
};

// Each mode makes both replicas snapshot and prune while disconnected.
const modes = {
  // Neither side enables compaction; 270 changes pass the depth bound of 256.
  depth: { edits: 270, config: {} },
  // The fourth 400 KB overwrite pushes the retained tree past half a frame.
  // The values are bytes, a single CRDT value, so the CRDT work stays small.
  size: { edits: 5, bytes: 400_000, config: {} },
  periodic: {
    edits: 12,
    config: {
      compaction: {
        enabled: true,
        snapshotInterval: 10,
        minChangesBeforeSnapshot: 10,
        pruneAfterSnapshot: true,
        keepRecentNodes: 2,
        gcAfterPrune: true,
      },
    },
  },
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
  groupId: 'divergent-compaction',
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
  return async (adapter, options = {}) => {
    const joined = await peer(relayAddress, adapter, options);
    peers.push(joined);
    return joined;
  };
}

function stack(adapter) {
  if (adapter === 'automerge') {
    const serializer = new AutomergeJSONSerializer();
    return [
      new AutomergeProvider(),
      serializer,
      new AutomergeACLProvider(),
      new AutomergeKeychainProvider(),
    ];
  }
  return [
    new YjsProvider(),
    new YjsJSONSerializer(),
    new YjsACLProvider(),
    new YjsKeychainProvider(),
  ];
}

async function peer(relayAddress, adapter, { identity, config = {} } = {}) {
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
  const [provider, serializer, acl, keychain] = stack(adapter);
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
    adapter,
    swarm,
    identity,
    kem,
    circuit,
    doc(path) {
      const document = swarm.doc(path);
      if (adapter === 'yjs') document.document.getMap('root');
      return document;
    },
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

const isYjs = (document) => typeof document.document?.getMap === 'function';

const set = (document, key, value) =>
  isYjs(document)
    ? document.change((draft) => draft.getMap('root').set(key, value))
    : document.change((draft) => {
        draft[key] = value;
      });

const get = (document, key) =>
  isYjs(document)
    ? document.document.getMap('root').get(key)
    : document.document?.[key];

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

async function device(join, source, sourceDocument, path, config) {
  const joined = await join(source.adapter, {
    identity: source.identity,
    config,
  });
  const document = joined.doc(path);
  document._keychain.merge(sourceDocument._keychain.history());
  await document._keychain.keys();
  await joined.swarm.connect([source.circuit]);
  await document.open();
  return [joined, document];
}

const invite = (founder, document) =>
  document.createInvitation({
    role: 'editor',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {},
  });

const snapshotId = (document) => document._snapshotId(document._latestSnapshot);

// Automerge writers are two members, except with size-bound snapshots: their
// merged state exceeds a catch-up reply, and a load from a single member needs
// it to be the only trusted writer. Yjs writers are two devices of one member,
// since Yjs documents cannot be shared by invitation.
for (const adapter of ['automerge', 'yjs'])
  for (const [mode, { edits, bytes, config: compaction }] of Object.entries(
    modes,
  ))
    test(`${adapter}: two writers whose ${mode}-bound snapshots diverged while disconnected converge and keep editing`, async (t) => {
      const path = `/divergent-compaction/${adapter}-${mode}-${crypto.randomUUID()}`;
      const join = await network(t, path);
      const writers = [];
      const config = {
        ...compaction,
        antiEntropy,
        // A loaded machine can take longer than the 5 s default to answer a
        // load that carries a merged snapshot of several megabytes.
        loadQuorumTimeoutMs: 30_000,
        resolveTrustedDocumentWriters: () => writers,
      };
      const a = await join(adapter, { config });
      writers.push(a.identity.publicKey);
      const ad = a.doc(path);
      let b, bd;
      if (adapter === 'automerge' && bytes === undefined) {
        await ad.setKemKeyPair(a.kem);
        await ad.create();
        ad.historyVisibility = 'full_history';
        await set(ad, 'body', 'v0');
        b = await join(adapter, { config });
        bd = await b.swarm.acceptInvitation(await invite(a, ad), b.kem);
      } else {
        await ad.create();
        await set(ad, 'body', 'v0');
        [b, bd] = await device(join, a, ad, path, config);
      }
      await until('B sees v0', () => get(bd, 'body') === 'v0');

      await b.offline();
      const expected = { body: 'v0' };
      for (let i = 0; i < edits; i++) {
        if (bytes !== undefined) {
          await set(ad, 'large-a', largeValue(bytes, i));
          await set(bd, 'large-b', largeValue(bytes, i));
        }
        await set(ad, `a${i}`, i);
        await set(bd, `b${i}`, i);
        expected[`a${i}`] = i;
        expected[`b${i}`] = i;
      }
      assert.notEqual(ad._latestSnapshot, undefined);
      assert.notEqual(bd._latestSnapshot, undefined);
      const diverged = [await snapshotId(ad), await snapshotId(bd)];
      assert.notEqual(diverged[0], diverged[1]);

      await b.online();
      await b.swarm.connect([a.circuit]);
      const large = (document, key) => get(document, key)?.[0];
      await until(
        'both writers hold every edit',
        () =>
          holds(ad, expected) &&
          holds(bd, expected) &&
          (bytes === undefined ||
            [ad, bd].every(
              (document) =>
                large(document, 'large-a') === edits - 1 &&
                large(document, 'large-b') === edits - 1,
            )),
        150_000,
      );
      for (const document of [ad, bd]) {
        assert.equal(
          document._crdtProvider.hasPendingChanges(document._document),
          false,
        );
        const held = await document._snapshotsHeld();
        for (const id of diverged)
          assert.ok(
            held.includes(id),
            'a replica keeps holding both diverged snapshots',
          );
      }

      await set(ad, 'afterA', 1);
      await set(bd, 'afterB', 1);
      expected.afterA = 1;
      expected.afterB = 1;
      await until(
        'both writers keep editing',
        () => holds(ad, expected) && holds(bd, expected),
      );

      // A load carries one tree, so the next change joins both branches.
      await set(ad, 'joined', 1);
      expected.joined = 1;
      await until('B sees the joining change', () => holds(bd, expected));
      const [, cd] = await device(join, a, ad, path, {
        ...config,
        loadQuorumEnabled: false,
      });
      await until('a new device loads every edit', () => holds(cd, expected));
    });
