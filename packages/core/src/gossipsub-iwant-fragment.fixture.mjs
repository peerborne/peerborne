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
import { defaultBootstrapConfig } from './peerborne-config.ts';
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
