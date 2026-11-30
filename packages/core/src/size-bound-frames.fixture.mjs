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
  MAX_CHANGE_FRAME_BYTES,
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
import { syntheticText } from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const antiEntropy = {
  intervalMs: 4_000,
  minRequestIntervalMs: 2_000,
  loadAfterMs: 4_000,
  loadIntervalMs: 8_000,
};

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
  groupId: 'size-bound-frames',
  epoch: 0n,
  treeHash: new Uint8Array(32).fill(2),
  confirmedTranscriptHash: new Uint8Array(32).fill(3),
});

async function relayNode(t, path) {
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
  t.after(() => relay.stop().catch(() => {}));
  return String(relay.getMultiaddrs()[0]);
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
  const serializer = new YjsJSONSerializer();
  return [
    new YjsProvider(),
    serializer,
    new YjsACLProvider(),
    new YjsKeychainProvider(),
  ];
}

async function peer(t, relayAddress, adapter, { identity, config }) {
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
    antiEntropy,
    ...config,
  });
  t.after(() => swarm.heliaNode.stop().catch(() => {}));
  await swarm.connect([relayAddress]);
  let circuit;
  await until('circuit reservation', () => {
    circuit = swarm.libp2p
      .getMultiaddrs()
      .map(String)
      .find((address) => address.includes('/p2p-circuit'));
    return circuit !== undefined;
  });
  const frames = [];
  const pubsub = swarm.libp2p.services.pubsub;
  const publish = pubsub.publish.bind(pubsub);
  pubsub.publish = (topic, data, options) => {
    frames.push(data.byteLength);
    return publish(topic, data, options);
  };
  return {
    swarm,
    identity,
    kem,
    circuit,
    frames,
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
  };
}

const isYjs = (document) => typeof document.document?.getMap === 'function';
const get = (document, key) =>
  isYjs(document)
    ? document.document.getMap('root').get(key)
    : document.document?.[key];
const set = (document, key, value) =>
  isYjs(document)
    ? document.change((draft) => draft.getMap('root').set(key, value))
    : document.change((draft) => {
        draft[key] = value;
      });

function retainedFrameBytes(document) {
  const message = document._lastSyncMessage;
  return message === undefined
    ? 0
    : document._syncMessageSerializer.serializeSyncMessage(message).byteLength;
}

function describes(document, cid) {
  const message = document._lastSyncMessage;
  const pending = [[message.changeId, message.changes]];
  while (pending.length > 0) {
    const [id, node] = pending.pop();
    if (id === cid) return true;
    if (node.children) pending.push(...Object.entries(node.children));
  }
  return false;
}

async function writers(t, adapter) {
  const path = `/size-bound-frames/${adapter}-${crypto.randomUUID()}`;
  const relayAddress = await relayNode(t, path);
  const trusted = [];
  const config =
    adapter === 'yjs' ? { resolveTrustedDocumentWriters: () => trusted } : {};
  const a = await peer(t, relayAddress, adapter, { config });
  trusted.push(a.identity.publicKey);
  const source = a.swarm.doc(path);
  if (isYjs(source)) source.document.getMap('root');
  else await source.setKemKeyPair(a.kem);
  await source.create();
  if (!isYjs(source)) source.historyVisibility = 'full_history';
  await set(source, 'body', 'v0');
  let b;
  let target;
  if (isYjs(source)) {
    b = await peer(t, relayAddress, adapter, {
      identity: a.identity,
      config,
    });
    target = b.swarm.doc(path);
    target.document.getMap('root');
    target._keychain.merge(source._keychain.history());
    await target._keychain.keys();
    await b.swarm.connect([a.circuit]);
    await target.open();
  } else {
    b = await peer(t, relayAddress, adapter, { config });
    const offer = await source.createInvitation({
      role: 'editor',
      rendezvous: [a.circuit],
      beforeAcceptance: async () => {},
    });
    target = await b.swarm.acceptInvitation(offer, b.kem);
  }
  await until('the replica opens', () => get(target, 'body') === 'v0');
  return { a, b, source, target };
}

for (const adapter of ['yjs', 'automerge'])
  for (const concurrent of [false, true])
    test(`${adapter}: a concurrent large edit carried inline is pruned, and later large edits fit one frame${concurrent ? ' while both writers are online' : ''}`, async (t) => {
      const { a, b, source, target } = await writers(t, adapter);
      const edits = [];
      const edit = async (document, key, length, seed) => {
        const value = syntheticText(length, seed);
        edits.push([key, value]);
        await set(document, key, value);
        assert.equal(document._oversizedEditClose, undefined);
        assert(retainedFrameBytes(document) <= MAX_CHANGE_FRAME_BYTES);
      };
      if (concurrent) {
        await Promise.all([
          edit(source, 'a1', 10_000, 1),
          edit(target, 'b1', 1_200_000, 2),
        ]);
      } else {
        await b.offline();
        await edit(source, 'a1', 10_000, 1);
        await edit(target, 'b1', 1_200_000, 2);
        await b.online();
      }
      const b1 = target._lastSyncMessage.changeId;
      await until('A receives b1', () => get(source, 'b1') !== undefined);
      await until('B receives a1', () => get(target, 'a1') !== undefined);
      await edit(source, 'a2', 10_000, 3);
      assert(describes(source, b1), 'the tree carries b1');
      await edit(source, 'a3', 10_000, 4);
      await edit(source, 'a4', 300_000, 5);
      assert(source.latestSnapshot !== undefined, 'the writer compacts');
      assert(!describes(source, b1), 'the compaction prunes b1');
      await until('B receives a4', () => get(target, 'a4') !== undefined);
      await edit(source, 'a5', 1_250_000, 6);
      await edit(target, 'b2', 1_250_000, 7);
      await until('both replicas converge', () =>
        edits.every(
          ([key, value]) =>
            get(source, key) === value && get(target, key) === value,
        ),
      );
      for (const bytes of [...a.frames, ...b.frames])
        assert(bytes < 4 * 1024 * 1024);
    });
