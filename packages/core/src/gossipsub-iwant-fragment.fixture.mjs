import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import 'fake-indexeddb/auto';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { gossipsub } from '@libp2p/gossipsub';
import { identify } from '@libp2p/identify';
import { tcp } from '@libp2p/tcp';
import { createLibp2p } from 'libp2p';
import { MAX_DOCUMENT_SECURITY_FRAME_BYTES } from './document-security-wire.ts';
import { MAX_GOSSIP_SYNC_MESSAGE_BYTES } from './gossip-frame.ts';
import { RPC } from '@libp2p/gossipsub/message';
import {
  defaultBootstrapConfig,
  defaultConfig,
  fragmentGossipSubRpc,
} from './peerborne-config.ts';
import { defaultNodeConfig } from './peerborne-node.ts';

const TOPIC = '/peerborne/document/v3/iwant-fragment';
// Two default-mode frames and four coordinated frames, 11 MiB in all.
const SIZES = [
  MAX_GOSSIP_SYNC_MESSAGE_BYTES,
  MAX_GOSSIP_SYNC_MESSAGE_BYTES,
  ...Array(4).fill(MAX_DOCUMENT_SECURITY_FRAME_BYTES),
];

async function until(description, predicate, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${description}`);
    await delay(20);
  }
}

function node(pubsub, listen = false) {
  return createLibp2p({
    addresses: { listen: listen ? ['/ip4/127.0.0.1/tcp/0'] : [] },
    transports: [tcp()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    services: { identify: identify(), pubsub },
  });
}

const peerbornePubsub = () =>
  defaultNodeConfig(defaultBootstrapConfig([])).helia.libp2p.services.pubsub;

// A hub that already meshes with D_hi peers prunes the rest, and they receive
// frames only by asking for the ones the hub's IHAVE gossip announces.
test('a gossip-only member receives frames whose IWANT reply exceeds one RPC', async () => {
  const hub = await node(peerbornePubsub(), true);
  const author = await node(peerbornePubsub());
  const member = await node(
    gossipsub({
      D: 0,
      Dlo: 0,
      Dhi: 0,
      Dout: 0,
      emitSelf: false,
      globalSignaturePolicy: 'StrictSign',
      scoreParams: { IPColocationFactorWeight: 0 },
    }),
  );
  try {
    const received = [];
    member.services.pubsub.addEventListener('message', (event) =>
      received.push(event.detail.data),
    );
    let pruned = false;
    member.services.pubsub.addEventListener('gossipsub:prune', (event) => {
      if (event.detail.direction === 'outbound') pruned = true;
    });
    for (const peer of [hub, author, member])
      peer.services.pubsub.subscribe(TOPIC);
    await author.dial(hub.getMultiaddrs()[0]);
    await member.dial(hub.getMultiaddrs()[0]);
    await until('the member to leave the hub mesh', () => pruned);
    await until('the author to see the hub subscribe', () =>
      author.services.pubsub
        .getSubscribers(TOPIC)
        .some((peer) => peer.equals(hub.peerId)),
    );

    const frames = SIZES.map((size, index) =>
      new Uint8Array(size).fill(index + 1),
    );
    for (const frame of frames) {
      const { recipients } = await author.services.pubsub.publish(TOPIC, frame);
      assert.deepEqual(
        recipients.map((peer) => peer.toString()),
        [hub.peerId.toString()],
      );
    }
    await until(
      'the member to receive every frame',
      () => received.length === frames.length,
    );
    assert.deepEqual(
      received.map((data) => [data[0], data.length]).sort(([a], [b]) => a - b),
      frames.map((frame) => [frame[0], frame.length]),
    );
    assert.deepEqual(member.services.pubsub.getMeshPeers(TOPIC), []);
    assert.ok(
      !hub.services.pubsub
        .getMeshPeers(TOPIC)
        .includes(member.peerId.toString()),
    );
  } finally {
    await Promise.all([member.stop(), author.stop(), hub.stop()]);
  }
});

test('fragmentGossipSubRpc and default configs fragment >4 MiB outbound RPCs without a Yarn patch', () => {
  const payload = new Uint8Array(1_600_000).fill(0x5a);
  const rpc = {
    subscriptions: [{ subscribe: true, topic: TOPIC }],
    messages: [
      { topic: TOPIC, data: payload },
      { topic: TOPIC, data: payload },
      { topic: TOPIC, data: payload },
    ],
    control: {
      ihave: [{ topicID: TOPIC, messageIDs: [new Uint8Array([1, 2, 3])] }],
      iwant: [{ messageIDs: [new Uint8Array([4, 5, 6])] }],
      graft: [{ topicID: TOPIC }],
      prune: [],
      idontwant: [],
    },
  };
  const limit = 4 * 1024 * 1024;
  assert.ok(RPC.encode(rpc).length > limit);
  const { rpcs, dropped } = fragmentGossipSubRpc(rpc, limit);
  assert.equal(dropped, 0);
  assert.ok(rpcs.length >= 2);
  for (const part of rpcs) {
    assert.ok(RPC.encode(part).length <= limit);
  }

  const oversized = fragmentGossipSubRpc(
    {
      subscriptions: [{ subscribe: true, topic: TOPIC }],
      messages: [
        { topic: TOPIC, data: new Uint8Array(2048) },
        { topic: TOPIC, data: new Uint8Array(128) },
      ],
    },
    1024,
  );
  assert.equal(oversized.dropped, 1);
  assert.equal(oversized.rpcs.length, 1);
  assert.equal(oversized.rpcs[0].messages.length, 1);

  const mockComponents = {
    peerId: {
      toString: () => '12D3KooWTestPeer',
      toMultihash: () => ({ bytes: new Uint8Array([1, 2, 3]) }),
      publicKey: { type: 'Ed25519', raw: new Uint8Array(32) },
    },
    registrar: { handle() {}, unhandle() {}, register() {}, unregister() {} },
    connectionManager: { getConnections: () => [] },
    peerStore: {},
    events: new EventTarget(),
    logger: {
      forComponent: () => Object.assign(() => {}, { error() {}, trace() {} }),
    },
    metrics: undefined,
  };

  for (const factory of [
    defaultConfig(defaultBootstrapConfig([])).helia.libp2p.services.pubsub,
    defaultNodeConfig(defaultBootstrapConfig([])).helia.libp2p.services.pubsub,
  ]) {
    const service = factory(mockComponents);
    const pushed = [];
    service.streamsOutbound.set('peer-1', {
      push(data) {
        pushed.push(data);
        return true;
      },
    });
    const ok = service.sendRpc('peer-1', {
      subscriptions: [],
      messages: [
        { topic: TOPIC, data: payload },
        { topic: TOPIC, data: payload },
        { topic: TOPIC, data: payload },
      ],
    });
    assert.equal(ok, true);
    assert.ok(pushed.length >= 2);
    for (const frame of pushed) {
      assert.ok(frame.byteLength <= limit);
    }
  }
});
