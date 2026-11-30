import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { gossipsub } from '@libp2p/gossipsub';
import { identify } from '@libp2p/identify';
import { tcp } from '@libp2p/tcp';
import { createLibp2p } from 'libp2p';
import { testChanges, testCRDT } from './__testutils__/coordinated-document.ts';
import { coordinatedGroupFixture } from './__testutils__/coordinated-group.ts';

const COORDINATED_TOPIC = 'peerborne/coordinated/v1/';

async function until(description, predicate, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await predicate()) return;
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${description}`);
    await delay(100);
  }
}

/** GossipSub as relay-server configures it, subscribing to coordinated topics its peers join. */
async function startRelay() {
  const relay = await createLibp2p({
    addresses: { listen: ['/ip4/127.0.0.1/tcp/0'] },
    transports: [tcp()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    connectionGater: { denyDialMultiaddr: async () => false },
    // Every member connects from loopback.
    connectionManager: { inboundConnectionThreshold: 10_000 },
    services: {
      identify: identify(),
      pubsub: gossipsub({
        allowPublishToZeroTopicPeers: true,
        canRelayMessage: true,
        floodPublish: true,
        maxTopicBytesPerPeer: 64 * 1024,
        scoreParams: { IPColocationFactorWeight: 0 },
      }),
    },
  });
  const pubsub = relay.services.pubsub;
  pubsub.addEventListener('subscription-change', ({ detail }) => {
    for (const { topic, subscribe } of detail.subscriptions)
      if (
        subscribe &&
        topic.startsWith(COORDINATED_TOPIC) &&
        !pubsub.getTopics().includes(topic)
      )
        pubsub.subscribe(topic);
  });
  return relay;
}

/** A member node that reaches others only through the relay, and can go offline. */
async function startMember() {
  const state = { offline: false };
  const deny = async () => state.offline;
  const node = await createLibp2p({
    addresses: { listen: ['/ip4/127.0.0.1/tcp/0'] },
    transports: [tcp()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    connectionGater: {
      denyDialMultiaddr: deny,
      denyDialPeer: deny,
      denyInboundConnection: deny,
      denyOutboundConnection: deny,
      denyInboundEncryptedConnection: deny,
      denyOutboundEncryptedConnection: deny,
    },
    services: {
      identify: identify(),
      pubsub: gossipsub({
        allowPublishToZeroTopicPeers: true,
        emitSelf: false,
        globalSignaturePolicy: 'StrictSign',
        scoreParams: { IPColocationFactorWeight: 0 },
      }),
    },
  });
  return { node, state };
}

const mergingCRDT = {
  ...testCRDT,
  createDocumentSession(initial) {
    const session = testCRDT.createDocumentSession(initial);
    return Object.assign(session, {
      prepareMergeSnapshot: (snapshot) =>
        session.prepareSnapshot([
          ...new Set([...session.document, ...snapshot]),
        ]),
    });
  },
};

/** Three members: the controller 0 and writers 1 and 2, each connected only to the relay. */
async function relayGroup(t) {
  const relay = await startRelay();
  const address = relay.getMultiaddrs()[0];
  const members = [];
  for (let index = 0; index < 3; index++) members.push(await startMember());
  for (const { node } of members) await node.dial(address);
  const g = await coordinatedGroupFixture(mergingCRDT, testChanges, {
    members: 3,
    catchUp: true,
    nodes: members.map(({ node }) => node),
    now: () => Date.now(),
  });
  t.after(async () => {
    await g.close().catch(() => {});
    for (const { node } of members) await node.stop().catch(() => {});
    await relay.stop().catch(() => {});
  });
  const all = [0, 1, 2];
  await g.addMember(1);
  await g.addMember(2);
  for (const index of all) await g.open(index);
  const topic = g.doc(0)._topic;
  await until('every member to see the relay on the topic', () =>
    members.every(
      ({ node }) => node.services.pubsub.getSubscribers(topic).length > 0,
    ),
  );
  let next = 0;
  const edit = (index) => {
    const value = ++next;
    return g.doc(index).change((document) => {
      document.push(value);
    });
  };
  const values = (index) =>
    [...new Set(g.doc(index).document)].sort((a, b) => a - b);
  const converged = () =>
    all.every((index) => values(index).join() === values(0).join());
  for (const index of all) await edit(index);
  await until(
    'the initial edits to converge',
    () =>
      converged() &&
      values(0).length === 3 &&
      all.every((index) => !g.doc(index)._coordinated.needsJoinCatchUp()),
  );
  const offline = async (index) => {
    members[index].state.offline = true;
    await Promise.all(
      members[index].node
        .getConnections()
        .map((connection) => connection.close()),
    );
  };
  const online = async (index) => {
    members[index].state.offline = false;
    await members[index].node.dial(address);
  };
  return {
    g,
    all,
    edit,
    values,
    converged,
    offline,
    online,
    total: () => next,
  };
}

/**
 * Member 1 writes while only the relay is online, so GossipSub hands every
 * frame to a peer that is not a member. The others then return, and nobody
 * edits again.
 */
async function writeWhileOnlyTheRelayListens(
  t,
  edits,
  { restart = false } = {},
) {
  const group = await relayGroup(t);
  const { g, edit, values, converged, offline, online, total } = group;
  await offline(0);
  await offline(2);
  for (let count = 0; count < edits; count++) await edit(1);
  assert.deepEqual(await g.doc(1).retrySecurityPublications(), {
    sent: 0,
    pending: true,
    dropped: 0,
  });
  if (restart) {
    await g.doc(1).close();
    await g.open(1);
    assert.equal(values(1).length, total());
  }
  await online(0);
  await online(2);
  await until(
    'the returning members to receive every frame',
    () => converged() && values(0).length === total(),
    90_000,
  );
  // The members' requests after applying the frames show their heads.
  await until(
    'the writer to release its outbox',
    async () => !(await g.doc(1).retrySecurityPublications()).pending,
  );
  await edit(2);
  await until(
    'a later edit to converge',
    () => converged() && values(1).length === total(),
  );
}

test('a writer’s 80 edits that only the relay received reach members that return', (t) =>
  writeWhileOnlyTheRelayListens(t, 80));

test('a writer’s 160 edits that only the relay received reach members that return', (t) =>
  writeWhileOnlyTheRelayListens(t, 160));

// The journal folds its entries into a checkpoint after 127 of them.
test('a writer that restarts past a journal checkpoint still delivers edits only the relay received', (t) =>
  writeWhileOnlyTheRelayListens(t, 140, { restart: true }));
