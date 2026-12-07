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
import { CID } from 'multiformats/cid';
import {
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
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

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// Every explicit snapshot prunes the tree to its newest change, and the
// founder deletes the blocks of its own pruned changes.
const compaction = {
  enabled: false,
  pruneAfterSnapshot: true,
  gcAfterPrune: true,
  keepRecentNodes: 1,
};

async function until(label, predicate, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(100);
  }
}

async function within(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error(`${label} did not settle within ${ms} ms`)),
          ms,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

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
          defaultDataLimit: 64n * 1024n * 1024n,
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
    for (const { swarm } of peers.reverse())
      await swarm.heliaNode.stop().catch(() => {});
    await relay.stop().catch(() => {});
  });
  const relayAddress = String(relay.getMultiaddrs()[0]);
  return async (config = {}) => {
    const joined = await peer(relayAddress, config);
    peers.push(joined);
    return joined;
  };
}

async function peer(relayAddress, config) {
  const identity = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['sign', 'verify'],
  );
  const kem = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const serializer = new AutomergeJSONSerializer();
  const swarm = new Peerborne(
    identity.privateKey,
    identity.publicKey,
    new AutomergeProvider(),
    serializer,
    serializer,
    serializer,
    new SubtleCrypto(),
    new AutomergeACLProvider(),
    new AutomergeKeychainProvider(),
  );
  const blockstore = new MemoryBlockstore();
  await swarm.initialize({
    helia: {
      blockstore,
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
        connectionGater: { denyDialMultiaddr: async () => false },
      },
    },
    pubsubDocumentPrefix: DEFAULT_DOCUMENT_TOPIC_PREFIX,
    enableTopicValidators: true,
    loadQuorumEnabled: false,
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
  return { swarm, identity, kem, circuit, blockstore };
}

const set = (document, key, value) =>
  document.change((draft) => {
    draft[key] = value;
  });
const get = (document, key) => document.document?.[key];

/**
 * A founder whose retained tree cites blocks of its own pruned changes
 * without their changes: a snapshot prunes the tree, the recent tips keep
 * their blocks from garbage collection, and the next change cross-links them.
 */
async function foundedWithCitedBlocks(founder, path) {
  const document = founder.swarm.doc(path);
  await document.setKemKeyPair(founder.kem);
  await document.create();
  document.historyVisibility = 'full_history';
  const expected = {};
  for (let i = 0; i < 5; i++) {
    await set(document, `before${i}`, i);
    expected[`before${i}`] = i;
  }
  await document.snapshot();
  await document.collectGarbage();
  await set(document, 'cited', 1);
  expected.cited = 1;
  const cited = Object.entries(document._lastSyncMessage.changes.children)
    .filter(([, node]) => node.change === undefined)
    .map(([cid]) => cid);
  assert.ok(cited.length > 0);
  for (const cid of cited) {
    assert.ok(document._ownBlocks.has(cid));
    assert.ok(await founder.blockstore.has(CID.parse(cid)));
  }
  return { document, cited, expected };
}

/**
 * Retire the cited changes from the recent tips, snapshot and collect, as
 * automatic compaction may at any time after a bootstrap was built.
 */
async function compactPast(document, expected) {
  for (let i = 0; i < 4; i++) {
    await set(document, `after${i}`, i);
    expected[`after${i}`] = i;
  }
  await document.snapshot();
  await document.collectGarbage();
}

async function holdsEveryEdit(founder, cited, joined, expected) {
  for (const cid of cited)
    assert.ok(await founder.blockstore.has(CID.parse(cid)));
  await until('the new member holds every edit', () =>
    Object.entries(expected).every(
      ([key, value]) => get(joined, key) === value,
    ),
  );
  assert.equal(joined._crdtProvider.hasPendingChanges(joined._document), false);
}

test('automerge: an acceptance sent after the founder collected garbage still completes', async (t) => {
  const path = `/invitation-bootstrap-gc/sent-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join({ compaction });
  const member = await join();
  const { document, cited, expected } = await foundedWithCitedBlocks(
    founder,
    path,
  );
  let checkpoints = 0;
  const offer = await document.createInvitation({
    role: 'editor',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      if (checkpoints++ === 0) await compactPast(document, expected);
    },
  });
  const joined = await within(
    member.swarm.acceptInvitation(offer, member.kem),
    30_000,
    'acceptInvitation',
  );
  await holdsEveryEdit(founder, cited, joined, expected);
});

test('automerge: a retry served the cached acceptance after the founder collected garbage completes', async (t) => {
  const path = `/invitation-bootstrap-gc/retry-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join({ compaction });
  const member = await join();
  const { document, cited, expected } = await foundedWithCitedBlocks(
    founder,
    path,
  );
  let bootstraps = 0;
  const build = document.buildInvitationBootstrap.bind(document);
  document.buildInvitationBootstrap = (...args) => {
    bootstraps++;
    return build(...args);
  };
  const open = member.swarm.doc.bind(member.swarm);
  let attempts = 0;
  member.swarm.doc = (...args) => {
    const candidate = open(...args);
    if (attempts++ === 0)
      candidate.acceptInvitationBootstrap = async () => {
        throw new Error('The recipient stopped before applying its bootstrap');
      };
    return candidate;
  };
  const offer = await document.createInvitation({
    role: 'editor',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {},
  });
  await assert.rejects(member.swarm.acceptInvitation(offer, member.kem));
  await compactPast(document, expected);

  const joined = await within(
    member.swarm.acceptInvitation(offer, member.kem),
    30_000,
    'acceptInvitation',
  );
  assert.equal(bootstraps, 1);
  await holdsEveryEdit(founder, cited, joined, expected);
});
