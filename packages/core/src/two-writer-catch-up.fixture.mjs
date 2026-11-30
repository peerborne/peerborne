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
import { syntheticText } from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const config = {
  antiEntropy: {
    intervalMs: 20_000,
    minRequestIntervalMs: 2_000,
    loadAfterMs: 3_000,
    loadIntervalMs: 5_000,
  },
  loadQuorumTimeoutMs: 30_000,
};

// Each edit fits one frame; together they exceed any sync reply.
const EDIT_SIZES = [605_536, 748_504, 431_094, 628_179, 720_417];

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
  groupId: 'two-writer-catch-up',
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
    for (const joined of peers.reverse())
      await joined.swarm.heliaNode.stop().catch(() => {});
    await relay.stop().catch(() => {});
  });
  const relayAddress = String(relay.getMultiaddrs()[0]);
  return async () => {
    const joined = await peer(relayAddress);
    peers.push(joined);
    return joined;
  };
}

async function peer(relayAddress) {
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
  const circuit = () =>
    swarm.libp2p
      .getMultiaddrs()
      .map(String)
      .find((address) => address.includes('/p2p-circuit'));
  await until('circuit reservation', () => circuit() !== undefined);
  return {
    swarm,
    identity,
    kem,
    get circuit() {
      return circuit();
    },
    get peerId() {
      return swarm.libp2p.peerId.toString();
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
    async online(...others) {
      gate.offline = false;
      await swarm.connect([relayAddress]);
      await until('circuit reservation', () => circuit() !== undefined);
      for (const other of others) await swarm.connect([other.circuit]);
    },
  };
}

const get = (document, key) => document.document?.[key];
const set = (document, key, value) =>
  document.change((draft) => {
    draft[key] = value;
  });
const holds = (document, values) =>
  Object.entries(values).every(([key, value]) => get(document, key) === value);
const writerCount = async (document) =>
  (await document._writers.users()).length;

async function founded(join, path) {
  const founder = await join();
  const fd = founder.swarm.doc(path);
  await fd.setKemKeyPair(founder.kem);
  await fd.create();
  fd.historyVisibility = 'full_history';
  await set(fd, 'body', 'v0');
  const editor = await join();
  const cd = await editor.swarm.acceptInvitation(
    await invite(founder, fd),
    editor.kem,
  );
  await until('the editor opens', () => get(cd, 'body') === 'v0');
  await until(
    'the editor sees both writers',
    async () => (await writerCount(cd)) === 2,
  );
  return { founder, fd, editors: [[editor, cd]] };
}

const invite = (founder, document) =>
  document.createInvitation({
    role: 'editor',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {},
  });

// Record the sole-writer witness of each advertisement and load.
function observe(document) {
  const advertisements = [];
  const loads = [];
  const advertise = document._antiEntropy.advertisement.bind(
    document._antiEntropy,
  );
  document._antiEntropy.advertisement = (member, peer, head, writer, sole) => {
    advertisements.push({ member, peer, writer, sole });
    advertise(member, peer, head, writer, sole);
  };
  const load = document._loadAuthenticated.bind(document);
  document._loadAuthenticated = async (peer, signal, soleWriter, ...rest) => {
    const call = { peer: String(peer), sole: soleWriter !== undefined };
    loads.push(call);
    call.loaded = await load(peer, signal, soleWriter, ...rest);
    return call.loaded;
  };
  return { advertisements, loads };
}

// Count the loads a document answers with its state.
function served(document) {
  const counts = { loads: 0 };
  for (const name of [
    'handleLoadRequestData',
    'handleSnapshotLoadRequestData',
  ]) {
    const handle = document[name].bind(document);
    document[name] = async (...args) => {
      counts.loads++;
      return handle(...args);
    };
  }
  return counts;
}

// A catch-up load succeeded, and only the founder answered one.
function assertLoadedFromFounder(seen, atFounder, ...others) {
  assert(
    seen.loads.some(({ loaded }) => loaded),
    'a catch-up load succeeds',
  );
  assert(atFounder.loads > 0, 'the founder serves the load');
  for (const other of others) assert.equal(other.loads, 0);
}

async function largeEdits(document) {
  const values = {};
  for (const [i, size] of EDIT_SIZES.entries()) {
    values[`large${i}`] = syntheticText(size, 20 + i);
    await set(document, `large${i}`, values[`large${i}`]);
  }
  return values;
}

const serialized = (key) => new SubtleCrypto().serializePublicKey(key);

test('automerge: a collaborator that missed large edits loads them from the founder, its only other writer', async (t) => {
  const path = `/two-writer-catch-up/pair-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const {
    founder,
    fd,
    editors: [[collaborator, cd]],
  } = await founded(join, path);
  const seen = observe(cd);
  const atFounder = served(fd);
  await collaborator.offline();
  const values = await largeEdits(fd);
  await collaborator.online(founder);
  await until(
    'the collaborator loads the missed edits',
    () => holds(cd, values),
    180_000,
  );
  assertLoadedFromFounder(seen, atFounder);
  assert.equal(cd.antiEntropyStatus.lastLoad?.outcome, 'loaded');
  assert.equal(cd.antiEntropyStatus.gap, false);
  await set(cd, 'after', 'large');
  await until('live sync resumes', () => get(fd, 'after') === 'large');
});

test("automerge: a removed collaborator is never loaded from, and the founder is its replacement's only other writer", async (t) => {
  const path = `/two-writer-catch-up/removed-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const {
    founder,
    fd,
    editors: [[removed, rd]],
  } = await founded(join, path);
  await removed.offline();
  await set(rd, 'stale', 1);
  await fd.removeWriter(removed.identity.publicKey);
  await fd.removeReader(removed.identity.publicKey);
  const replacement = await join();
  const cd = await replacement.swarm.acceptInvitation(
    await invite(founder, fd),
    replacement.kem,
  );
  await until('the replacement opens', () => get(cd, 'body') === 'v0');
  await until(
    'the replacement sees two writers',
    async () => (await writerCount(cd)) === 2,
  );
  const atFounder = observe(fd);
  const atReplacement = observe(cd);
  const servedByFounder = served(fd);
  const servedByRemoved = served(rd);
  const removedKey = await serialized(removed.identity.publicKey);
  const requests = rd.antiEntropyStatus.requests;
  await removed.online(founder, replacement);
  await until(
    'the removed collaborator asks with its newer head',
    () => rd.antiEntropyStatus.requests > requests,
  );
  await delay(config.antiEntropy.loadAfterMs + 5_000);
  for (const seen of [atFounder, atReplacement]) {
    assert.deepEqual(
      seen.advertisements.filter(({ member }) => member === removedKey),
      [],
    );
    assert(seen.loads.every(({ peer }) => peer !== removed.peerId));
  }
  assert.equal(get(fd, 'stale'), undefined);
  assert.equal(get(cd, 'stale'), undefined);

  await replacement.offline();
  const values = await largeEdits(fd);
  await replacement.online(founder);
  await until(
    'the replacement loads the missed edits',
    () => holds(cd, values),
    180_000,
  );
  assertLoadedFromFounder(atReplacement, servedByFounder, servedByRemoved);
  assert(atReplacement.loads.every(({ peer }) => peer !== removed.peerId));
  assert.equal(get(cd, 'stale'), undefined);
});
