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

for (const method of ['log', 'info', 'debug', 'warn'])
  console[method] = () => {};

// Every explicit snapshot prunes the founder's tree to its newest change, so
// a recipient that rejects the snapshot lacks the history beneath it.
const compaction = { pruneAfterSnapshot: true, keepRecentNodes: 1 };
const unstored = async () => {};

async function until(label, predicate, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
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
      }),
    },
  });
  relay.services.pubsub.subscribe(
    documentTopic(path, DEFAULT_DOCUMENT_TOPIC_PREFIX),
  );
  return relay;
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
  return { swarm, identity, kem, circuit };
}

async function network(t, path, configs) {
  const relay = await relayNode(path);
  const peers = [];
  t.after(async () => {
    for (const { swarm } of peers.reverse())
      await swarm.heliaNode.stop().catch(() => {});
    await relay.stop().catch(() => {});
  });
  const relayAddress = String(relay.getMultiaddrs()[0]);
  for (const config of configs) peers.push(await peer(relayAddress, config));
  return [...peers];
}

const hex = (bytes) => Buffer.from(bytes).toString('hex');
// More edits than the recent tips a later change cross-links, so the
// oldest are conveyed only by the snapshot.
const edits = Object.fromEntries(
  Array.from({ length: 10 }, (_, index) => [`e${index}`, index]),
);

/** A founder whose own snapshot pruned the history beneath its newest edit. */
async function prunedFounder(founder, path) {
  const document = founder.swarm.doc(path);
  await document.setKemKeyPair(founder.kem);
  await document.create();
  document.historyVisibility = 'full_history';
  for (const [key, value] of Object.entries(edits))
    await document.change((draft) => {
      draft[key] = value;
    });
  await document.snapshot();
  return document;
}

/**
 * A founder that adopted its editor's snapshot over its own pruned history
 * and then revoked that editor, so the current writers no longer verify its
 * latest snapshot.
 */
async function revokedSnapshotFounder(founder, editor, path) {
  const document = await prunedFounder(founder, path);
  const former = await editor.swarm.acceptInvitation(
    await document.createInvitation({
      role: 'editor',
      rendezvous: [founder.circuit],
      beforeAcceptance: unstored,
    }),
    editor.kem,
  );
  await until('editor state', () => former.document?.e9 === 9);
  await former.change((draft) => {
    draft.fromEditor = 'joined';
  });
  await until('editor edit', () => document.document.fromEditor === 'joined');
  const signed = hex((await former.snapshot()).signature);
  await until('founder adopts the editor snapshot', async () => {
    await document.requestSync().catch(() => {});
    return hex(document._latestSnapshot?.signature ?? []) === signed;
  });
  await document.removeWriter(editor.identity.publicKey);
  await document.removeReader(editor.identity.publicKey);
  return { document, signed };
}

/** Record how many delivered nodes each bootstrap leaves waiting. */
function waitingBeforeCatchUp(member) {
  const seen = [];
  const open = member.swarm.doc.bind(member.swarm);
  member.swarm.doc = (...args) => {
    const candidate = open(...args);
    const catchUp = candidate._loadInvitationCatchUp.bind(candidate);
    candidate._loadInvitationCatchUp = (...catchUpArgs) => {
      seen.push(candidate._waiting?.entries.size ?? 0);
      return catchUp(...catchUpArgs);
    };
    return candidate;
  };
  return seen;
}

async function rejectsIncomplete(promise) {
  await assert.rejects(promise, (error) => {
    assert.equal(error.name, 'InvitationStateIncompleteError');
    assert.ok(error.waiting > 0);
    return true;
  });
}

test('a re-invited reader refuses a stale founder bootstrap and catch-up whose snapshot the current writers do not verify, then completes on retry', async (t) => {
  const path = `/incomplete/stale-${crypto.randomUUID()}`;
  const [founder, removed, replacement] = await network(t, path, [
    { compaction },
    {},
    {},
  ]);
  const { document, signed } = await revokedSnapshotFounder(
    founder,
    removed,
    path,
  );
  // A founder that predates replacing such a snapshot serves it as it is.
  document._isSnapshotServable = async () => true;
  let bootstraps = 0;
  const build = document.buildInvitationBootstrap.bind(document);
  document.buildInvitationBootstrap = (...args) => {
    bootstraps++;
    return build(...args);
  };
  const offer = await document.createInvitation({
    role: 'reader',
    rendezvous: [founder.circuit],
    beforeAcceptance: unstored,
  });

  await rejectsIncomplete(
    replacement.swarm.acceptInvitation(offer, replacement.kem),
  );
  assert.equal(replacement.swarm._documentRegistry.has(path), false);
  assert.equal(
    await document._readers.check(replacement.identity.publicKey),
    true,
  );
  assert.equal(hex(document._latestSnapshot.signature), signed);

  delete document._isSnapshotServable;
  const joined = await replacement.swarm.acceptInvitation(
    offer,
    replacement.kem,
  );
  assert.equal(bootstraps, 1);
  assert.notEqual(hex(joined._latestSnapshot.signature), signed);
  assert.deepEqual({ ...joined.document }, { ...edits, fromEditor: 'joined' });
  assert.equal(joined._crdtProvider.hasPendingChanges(joined._document), false);
});

test('a bootstrap whose changes wait on a snapshot the catch-up delivers completes', async (t) => {
  const path = `/incomplete/catch-up-${crypto.randomUUID()}`;
  const [founder, removed, replacement] = await network(t, path, [
    { compaction },
    {},
    {},
  ]);
  const { document, signed } = await revokedSnapshotFounder(
    founder,
    removed,
    path,
  );
  document._isSnapshotServable = async () => true;
  const waiting = waitingBeforeCatchUp(replacement);
  const joined = await replacement.swarm.acceptInvitation(
    await document.createInvitation({
      role: 'reader',
      rendezvous: [founder.circuit],
      beforeAcceptance: async () => {
        delete document._isSnapshotServable;
      },
    }),
    replacement.kem,
  );
  assert.equal(waiting.length, 1);
  assert.ok(waiting[0] > 0);
  assert.notEqual(hex(document._latestSnapshot.signature), signed);
  assert.equal(
    hex(joined._latestSnapshot.signature),
    hex(document._latestSnapshot.signature),
  );
  assert.deepEqual({ ...joined.document }, { ...edits, fromEditor: 'joined' });
  assert.equal(joined._crdtProvider.hasPendingChanges(joined._document), false);
});

test('a founder that serves a snapshot with a forged signature over pruned history cannot report a join', async (t) => {
  const path = `/incomplete/forged-${crypto.randomUUID()}`;
  const [founder, member] = await network(t, path, [{ compaction }, {}]);
  const document = await prunedFounder(founder, path);
  await document.change((draft) => {
    draft.after = 'snapshot';
  });
  const signature = new Uint8Array(document._latestSnapshot.signature);
  signature[signature.length - 1] ^= 1;
  document._latestSnapshot = { ...document._latestSnapshot, signature };
  document._isSnapshotServable = async () => true;

  await rejectsIncomplete(
    member.swarm.acceptInvitation(
      await document.createInvitation({
        role: 'editor',
        rendezvous: [founder.circuit],
        beforeAcceptance: unstored,
      }),
      member.kem,
    ),
  );
  assert.equal(member.swarm._documentRegistry.has(path), false);
});

test('a founder that withholds its snapshot over pruned history cannot report a join', async (t) => {
  const path = `/incomplete/withheld-${crypto.randomUUID()}`;
  const [founder, member] = await network(t, path, [{ compaction }, {}]);
  const document = await prunedFounder(founder, path);
  await document.change((draft) => {
    draft.after = 'snapshot';
  });
  document._latestSnapshot = undefined;

  await rejectsIncomplete(
    member.swarm.acceptInvitation(
      await document.createInvitation({
        role: 'reader',
        rendezvous: [founder.circuit],
        beforeAcceptance: unstored,
      }),
      member.kem,
    ),
  );
  assert.equal(member.swarm._documentRegistry.has(path), false);
});
