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
import { multiaddr } from '@multiformats/multiaddr';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  Peerborne,
  SubtleCrypto,
  documentTopic,
  invitationCatchUpV1,
} from '@peerborne/core';
import {
  AutomergeACLProvider,
  AutomergeJSONSerializer,
  AutomergeKeychainProvider,
  AutomergeProvider,
} from '@peerborne/automerge';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// Sync requests and their replies are each limited to one per two seconds.
const wallClock = Date.now.bind(Date);
let clockSkewMs = 0;
Date.now = () => wallClock() + clockSkewMs;
const later = () => {
  clockSkewMs += 2_500;
};

// No IHAVE gossip: a frame published before a peer subscribed never reaches
// it, as once the message cache has moved on.
const withoutGossip = { mcacheGossip: 0, Dlazy: 0, gossipFactor: 0 };

async function until(label, predicate, timeoutMs = 30_000) {
  const deadline = wallClock() + timeoutMs;
  while (!(await predicate())) {
    if (wallClock() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(100);
  }
}

async function relayNode(path) {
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
        ...withoutGossip,
      }),
    },
  });
  relay.services.pubsub.subscribe(
    documentTopic(path, DEFAULT_DOCUMENT_TOPIC_PREFIX),
  );
  return relay;
}

async function peer(relayAddress, keys = {}) {
  const identity =
    keys.identity ??
    (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign', 'verify'],
    ));
  const kem =
    keys.kem ??
    (await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    ));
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
            ...withoutGossip,
          }),
        },
        connectionGater: { denyDialMultiaddr: async () => false },
      },
    },
    pubsubDocumentPrefix: DEFAULT_DOCUMENT_TOPIC_PREFIX,
    enableTopicValidators: true,
    loadQuorumEnabled: false,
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
  return {
    swarm,
    identity,
    kem,
    circuit,
    serializer,
    peerId: swarm.libp2p.peerId.toString(),
  };
}

async function network(t, path) {
  const relay = await relayNode(path);
  const peers = [];
  t.after(async () => {
    for (const { swarm } of peers.reverse())
      await swarm.heliaNode.stop().catch(() => {});
    await relay.stop().catch(() => {});
  });
  const relayAddress = String(relay.getMultiaddrs()[0]);
  return async (keys) => {
    const joined = await peer(relayAddress, keys);
    peers.push(joined);
    return joined;
  };
}

const set = (document, key, value) =>
  document.change((draft) => {
    draft[key] = value;
  });
const get = (document, key) => document.document?.[key];
const contents = (document) => JSON.parse(JSON.stringify(document.document));

async function founded(founder, path) {
  const document = founder.swarm.doc(path);
  await document.setKemKeyPair(founder.kem);
  await document.create();
  document.historyVisibility = 'full_history';
  await set(document, 'body', 'v0');
  return document;
}

/**
 * Record the founder-signed bootstrap and catch-up messages that the
 * recipient's invitation document applies.
 */
function captureInvitation(member) {
  const captured = {};
  const open = member.swarm.doc.bind(member.swarm);
  member.swarm.doc = (...args) => {
    const document = open(...args);
    const sync = document._syncUnlocked.bind(document);
    document._syncUnlocked = (message, verify, context, ...rest) => {
      if (context !== 'ordinary-sync-v1') captured[context] = message;
      return sync(message, verify, context, ...rest);
    };
    return document;
  };
  return captured;
}

/** Send `member`'s own signed catch-up request; returns the response bytes. */
async function requestCatchUp(member, document, founder) {
  const session = document._addressLoadSession(
    await document._captureLoadSession(founder.identity.publicKey),
    founder.peerId,
  );
  const request = await document._serializeInitialLoadRequest(session);
  const stream = await member.swarm.libp2p.dialProtocol(
    multiaddr(founder.circuit),
    invitationCatchUpV1,
    { runOnLimitedConnection: true },
  );
  stream.send(request);
  await stream.close();
  let bytes = 0;
  try {
    for await (const chunk of stream) bytes += chunk.byteLength;
  } catch {}
  return bytes;
}

/** The founder device reopens from `checkpoint` under a new process. */
async function reopen(join, founder, path, checkpoint) {
  await founder.swarm.heliaNode.stop();
  const restarted = await join({
    identity: founder.identity,
    kem: founder.kem,
  });
  const restored = restarted.swarm.doc(path);
  await restored.setKemKeyPair(founder.kem);
  await restored.restorePlaintextCheckpoint(checkpoint);
  await restored.open();
  return [restarted, restored];
}

test('automerge: a founder reopened from its latest checkpoint holds the edit its new reader received in the catch-up', async (t) => {
  const path = `/invitation-checkpoint/crash-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join();
  const member = await join();
  const document = await founded(founder, path);
  const saved = [];
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      saved.push(await document.exportPlaintextCheckpoint());
      if (saved.length === 1) await set(document, 'unsaved', 1);
    },
  });
  const joined = await member.swarm.acceptInvitation(offer, member.kem);
  assert.equal(get(joined, 'unsaved'), 1);

  const [restarted, restored] = await reopen(join, founder, path, saved.at(-1));
  assert.equal(get(restored, 'unsaved'), 1);
  assert.equal(await requestCatchUp(member, joined, restarted), 0);
  await set(restored, 'after', 2);
  await until(
    'the reader receives a later edit',
    () => get(joined, 'after') === 2,
  );
  assert.deepEqual(contents(restored), contents(joined));
});

test('automerge: a second checkpoint slower than the load deadline still completes the acceptance', async (t) => {
  const path = `/invitation-checkpoint/slow-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join();
  const member = await join();
  const document = await founded(founder, path);
  const saved = [];
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      if (saved.length === 1) await delay(6_500);
      saved.push(await document.exportPlaintextCheckpoint());
      if (saved.length === 1) await set(document, 'unsaved', 1);
    },
  });
  const joined = await member.swarm.acceptInvitation(offer, member.kem);
  assert.equal(saved.length, 2);
  assert.equal(get(joined, 'unsaved'), 1);

  const [, restored] = await reopen(join, founder, path, saved.at(-1));
  assert.equal(get(restored, 'unsaved'), 1);
  await set(restored, 'after', 2);
  await until(
    'the reader receives a later edit',
    () => get(joined, 'after') === 2,
  );
  assert.deepEqual(contents(restored), contents(joined));
});

test('automerge: a declined catch-up fails the acceptance, and the recipient completes it by retrying', async (t) => {
  const path = `/invitation-checkpoint/declined-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join();
  const member = await join();
  const document = await founded(founder, path);
  const saved = [];
  let failures = 1;
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      if (saved.length === 1 && failures-- > 0)
        throw new Error('Checkpoint storage is unavailable');
      saved.push(await document.exportPlaintextCheckpoint());
      if (saved.length === 1) await set(document, 'unsaved', 1);
    },
  });
  await assert.rejects(member.swarm.acceptInvitation(offer, member.kem));
  assert.equal(member.swarm.hasLocalDocument(path), false);
  assert.equal(saved.length, 1);

  const joined = await member.swarm.acceptInvitation(offer, member.kem);
  assert.equal(saved.length, 2);
  assert.equal(get(joined, 'unsaved'), 1);
  const [, restored] = await reopen(join, founder, path, saved.at(-1));
  assert.equal(get(restored, 'unsaved'), 1);
});

test('automerge: an edit made while the new reader catches up returns to a reopened founder from the reader', async (t) => {
  const path = `/invitation-checkpoint/pending-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join();
  const member = await join();
  const document = await founded(founder, path);
  const topic = documentTopic(path, DEFAULT_DOCUMENT_TOPIC_PREFIX);
  const saved = [];
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      saved.push(await document.exportPlaintextCheckpoint());
      if (saved.length === 1) {
        await set(document, 'unsaved', 1);
        return;
      }
      await until('the reader subscribes', () =>
        founder.swarm.libp2p.services.pubsub
          .getSubscribers(topic)
          .some((subscriber) => subscriber.toString() === member.peerId),
      );
      await set(document, 'pending', 2);
    },
  });
  const joined = await member.swarm.acceptInvitation(offer, member.kem);
  await until(
    'the reader holds the pending edit',
    () => get(joined, 'pending') === 2,
  );

  const [, restored] = await reopen(join, founder, path, saved.at(-1));
  assert.equal(get(restored, 'unsaved'), 1);
  assert.equal(get(restored, 'pending'), undefined);
  await until('the founder recovers the pending edit', async () => {
    if (get(restored, 'pending') === 2) return true;
    later();
    await restored.requestSync();
    await delay(400);
    return get(restored, 'pending') === 2;
  });
  await set(restored, 'after', 3);
  await until(
    'the reader receives a later edit',
    () => get(joined, 'after') === 3,
  );
  assert.deepEqual(contents(restored), contents(joined));
});

test('automerge: a tampered bootstrap is refused before any catch-up or second checkpoint', async (t) => {
  const path = `/invitation-checkpoint/tampered-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join();
  const member = await join();
  const document = await founded(founder, path);
  const build = document.buildInvitationBootstrap.bind(document);
  document.buildInvitationBootstrap = async (...args) => {
    const bundle = await build(...args);
    const encryptedBootstrap = bundle.encryptedBootstrap.slice();
    encryptedBootstrap[encryptedBootstrap.length - 1] ^= 1;
    return { ...bundle, encryptedBootstrap };
  };
  let catchUps = 0;
  const serve = document.handleInvitationCatchUpRequestData.bind(document);
  document.handleInvitationCatchUpRequestData = (...args) => {
    catchUps++;
    return serve(...args);
  };
  const saved = [];
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      saved.push(await document.exportPlaintextCheckpoint());
      await set(document, 'unsaved', saved.length);
    },
  });
  await assert.rejects(member.swarm.acceptInvitation(offer, member.kem));
  assert.equal(catchUps, 0);
  assert.equal(saved.length, 1);
  assert.equal(member.swarm.hasLocalDocument(path), false);
});

test('automerge: a catch-up checkpoints only changed state, and a removed reader replays nothing into the next epoch', async (t) => {
  const path = `/invitation-checkpoint/replay-${crypto.randomUUID()}`;
  const join = await network(t, path);
  const founder = await join();
  const member = await join();
  const document = await founded(founder, path);
  const captured = captureInvitation(member);
  const saved = [];
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: async () => {
      saved.push(await document.exportPlaintextCheckpoint());
      if (saved.length === 1) await set(document, 'unsaved', 1);
    },
  });
  const joined = await member.swarm.acceptInvitation(offer, member.kem);
  assert.equal(get(joined, 'unsaved'), 1);
  assert.equal(saved.length, 2);
  const bootstrap = captured['invitation-bootstrap-v1'];
  const catchUp = captured['invitation-catch-up-v1'];
  assert.ok(bootstrap && catchUp);

  assert.ok((await requestCatchUp(member, joined, founder)) > 0);
  assert.equal(saved.length, 2);
  await set(document, 'later', 2);
  assert.ok((await requestCatchUp(member, joined, founder)) > 0);
  assert.equal(saved.length, 3);

  await document.removeReader(member.identity.publicKey);
  assert.equal(await document._readers.check(member.identity.publicKey), false);
  assert.equal(await requestCatchUp(member, joined, founder), 0);
  assert.equal(saved.length, 3);

  const state = contents(document);
  const heads = document._currentFrontier().sort();
  const hex = (bytes) => Buffer.from(bytes).toString('hex');
  const received = new Set();
  const decrypt = document._decryptGossipFrame.bind(document);
  document._decryptGossipFrame = (frame) => {
    received.add(hex(frame));
    return decrypt(frame);
  };
  const replayed = [];
  const pubsub = member.swarm.libp2p.services.pubsub;
  const publish = pubsub.publish.bind(pubsub);
  pubsub.publish = (topic, frame) => {
    replayed.push(hex(frame));
    return publish(topic, frame);
  };
  for (const message of [
    bootstrap,
    { ...bootstrap, signatureContext: 'ordinary-sync-v1' },
    catchUp,
    {
      documentId: catchUp.documentId,
      signatureContext: 'ordinary-sync-v1',
      changeId: catchUp.changeId,
      changes: catchUp.changes,
      signature: catchUp.signature,
    },
  ])
    await joined._publishSyncBytes(
      member.serializer.serializeSyncMessage(message),
    );
  pubsub.publish = publish;
  assert.equal(replayed.length, 4);
  await until('the founder receives every replayed frame', () =>
    replayed.every((frame) => received.has(frame)),
  );
  await delay(1_000);
  assert.equal(await document._readers.check(member.identity.publicKey), false);
  assert.deepEqual(contents(document), state);
  assert.deepEqual(document._currentFrontier().sort(), heads);
});
