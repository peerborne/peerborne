import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  documentFixture,
  linkLoads,
  project,
  publishedMessage,
  syntheticText,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const antiEntropy = {
  intervalMs: 20_000,
  minRequestIntervalMs: 2_000,
  peerCooldownMs: 5_000,
  loadAfterMs: 2_000,
  loadIntervalMs: 4_000,
};

// Four of these exceed a catch-up reply's 3.5 MiB but fit a 10 MiB load.
const LARGE = { automerge: 1_000_000, yjs: 800_000, loro: 700_000 };

async function until(label, predicate, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(50);
  }
}

const set = (fixture, adapter, key, value) =>
  fixture.document.change(
    adapter === 'automerge'
      ? (doc) => {
          doc.root ??= {};
          doc.root[key] = value;
        }
      : (doc) => doc.getMap('root').set(key, value),
  );

const has = (fixture, adapter, key) =>
  (adapter === 'automerge'
    ? (project(fixture).root ?? {})
    : fixture.document.document.getMap('root').toJSON())[key] !== undefined;

const peerOf = (fixture) => fixture.helia.libp2p.peerId.toString();

const loaded = (event) => event.type === 'load' && event.outcome === 'loaded';

// A writer's load notice opened the gap or joined the request it triggered.
const noticed = (event) =>
  (event.type === 'gap' && event.trigger === 'load-notice') ||
  (event.type === 'request' && event.triggers.includes('load-notice'));

async function snapshotHint(snapshot) {
  const digest = await crypto.subtle.digest('SHA-256', snapshot.signature);
  return Buffer.from(digest).toString('hex');
}

/**
 * GossipSub stand-in: a fixture's frames reach the fixtures it sends to,
 * published by its own PeerId. Linking two fixtures sends both ways and
 * reports each one's subscription to the other, as a reconnection does.
 */
function network() {
  const links = new Map();
  const send = (from, to) => {
    links.set(from, new Set([...(links.get(from) ?? []), to]));
    from.setPublish(async (topic, bytes) => {
      for (const target of links.get(from) ?? [])
        target.helia.libp2p.services.pubsub.dispatchEvent(
          new CustomEvent('message', {
            detail: {
              topic,
              data: bytes.slice(),
              type: 'signed',
              from: from.helia.libp2p.peerId,
            },
          }),
        );
    });
  };
  return {
    send,
    link(a, b) {
      send(a, b);
      send(b, a);
      a.document._antiEntropy?.peerSubscribed(peerOf(b), true);
      b.document._antiEntropy?.peerSubscribed(peerOf(a), true);
    },
    cut(a, b) {
      links.get(a)?.delete(b);
      links.get(b)?.delete(a);
    },
  };
}

/** An unopened device of `identity` that runs automatic catch-up. */
async function device(adapter, index, identity, path, blockstore) {
  const fixture = await documentFixture({
    adapter,
    index,
    identity,
    path,
    blockstore: blockstore ?? new MemoryBlockstore(),
    datastore: new MemoryDatastore(),
    open: false,
  });
  fixture.document.swarm._config = {
    ...fixture.document.swarm._config,
    antiEntropy,
  };
  fixture.events = [];
  fixture.document.subscribeToAntiEntropy('test', (event) =>
    fixture.events.push(event),
  );
  return fixture;
}

async function adopt(target, source) {
  target.document._writers.merge(source.document._writers.current());
  target.document._keychain.merge(source.document._keychain.history());
  await target.document._keychain.keys();
}

async function scenario(t, adapter, name) {
  const path = `/snapshot-only-${adapter}-${name}`;
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const f = await device(adapter, 1, undefined, path);
  fixtures.push(f);
  await f.document.create();
  await set(f, adapter, 'e_F_init', 1);
  const f2 = await device(adapter, 2, f.identity, path);
  fixtures.push(f2);
  await adopt(f2, f);
  assert.equal(await f2.document.sync(await publishedMessage(f)), true);
  await f2.document.open();
  return { f, f2, path, fixtures, net: network() };
}

/**
 * Founder device F2 edits while partitioned from F, restarts from a
 * checkpoint taken after that edit, so its later Yjs edits use a new client
 * and depend on nothing it made before, and makes edits whose snapshot no
 * catch-up reply can carry. Compaction prunes the first edit from its tree.
 * F2 then makes edits that reach F, over a link both ways unless `oneWay`.
 */
async function snapshotOnlyTail(t, adapter, { oneWay = false } = {}) {
  const {
    f,
    f2: original,
    path,
    fixtures,
    net,
  } = await scenario(t, adapter, 'restart');
  await set(original, adapter, 'e_F2_small', 1);
  const checkpoint = await original.document.exportPlaintextCheckpoint();
  await original.close();
  fixtures.splice(fixtures.indexOf(original), 1);
  const f2 = await device(adapter, 3, f.identity, path, original.blockstore);
  fixtures.push(f2);
  await f2.document.restorePlaintextCheckpoint(checkpoint);
  await f2.document.open();
  for (let index = 1; index <= 4; index++)
    await set(
      f2,
      adapter,
      `e_F2_b${index}`,
      syntheticText(LARGE[adapter], 10 + index),
    );
  assert.notEqual(f2.document._latestSnapshot, undefined);

  linkLoads(f, f2);
  if (oneWay) net.send(f2, f);
  else net.link(f, f2);
  await set(f2, adapter, 'e_F2_tail', 2);
  return { f, f2, net, path, fixtures };
}

for (const adapter of ['yjs', 'automerge', 'loro']) {
  test(`${adapter}: a device that holds a restored writer's head loads the edits only its snapshot carries`, async (t) => {
    const { f, f2 } = await snapshotOnlyTail(t, adapter);
    await until('F holds the edit only the snapshot carries', () =>
      has(f, adapter, 'e_F2_small'),
    );
    assert.equal(has(f, adapter, 'e_F2_tail'), true);
    assert.equal(has(f2, adapter, 'e_F2_small'), true);
    await until('F closes its gap', () => !f.document.antiEntropyStatus.gap);
    await until('F records its load', () => f.events.some(loaded));
    if (adapter === 'yjs') {
      assert.ok(f.events.some(noticed));
      assert.ok(
        f.events.some((event) => loaded(event) && event.peer === peerOf(f2)),
      );
    }
  });
}

test('yjs: a third device that loaded from the lagging device loads the missing edit from the writer', async (t) => {
  const adapter = 'yjs';
  const { f, f2, net, path, fixtures } = await snapshotOnlyTail(t, adapter, {
    oneWay: true,
  });
  await until('F holds the tail', () => has(f, adapter, 'e_F2_tail'));
  await set(f2, adapter, 'e_F2_head', 3);
  await until("F holds F2's head", () => has(f, adapter, 'e_F2_head'));
  net.cut(f2, f);
  // F's next edit carries F2's head, so a device that loads from F holds it.
  await set(f, adapter, 'e_F_after', 1);

  const f3 = await device(adapter, 4, f.identity, path);
  fixtures.push(f3);
  await adopt(f3, f);
  linkLoads(f3, f);
  await f3.document.open();
  assert.equal(has(f, adapter, 'e_F2_small'), false);
  assert.equal(has(f3, adapter, 'e_F2_small'), false);
  assert.equal(has(f3, adapter, 'e_F_after'), true);
  assert.equal(
    f3.document._holdsChange(f2.document._lastSyncMessage.changeId),
    true,
  );

  linkLoads(f3, f2);
  net.link(f3, f2);
  await until('the third device holds the missing edit', () =>
    has(f3, adapter, 'e_F2_small'),
  );
  await until('the third device records its load from F2', () =>
    f3.events.some((event) => loaded(event) && event.peer === peerOf(f2)),
  );
  assert.ok(f3.events.some(noticed));
});

test("yjs: a device that already holds a writer's state answers its load notice without loading", async (t) => {
  const adapter = 'yjs';
  const { f, f2, net } = await scenario(t, adapter, 'covered');
  linkLoads(f, f2);
  net.link(f, f2);
  let notices = 0;
  const pubsub = f2.helia.libp2p.services.pubsub;
  const publish = pubsub.publish;
  pubsub.publish = async (topic, bytes) => {
    const raw = await f2.document._decryptGossipFrame(bytes);
    if (
      raw !== undefined &&
      new TextDecoder().decode(raw.subarray(0, 32)).includes('load-notice')
    )
      notices++;
    return publish(topic, bytes);
  };
  for (let index = 1; index <= 4; index++)
    await set(f2, adapter, `e_F2_b${index}`, syntheticText(LARGE.yjs, index));
  await until('F holds every edit', () => has(f, adapter, 'e_F2_b4'));
  assert.notEqual(f2.document._latestSnapshot, undefined);
  await until('F2 sends a load notice', () => notices > 0);
  await until('F lists the noticed snapshot as known', async () =>
    f.document._knownSyncSnapshots.has(
      await snapshotHint(f2.document._latestSnapshot),
    ),
  );
  const sent = notices;
  f.document._lastSyncRequestAt = 0;
  await f.document.requestSync();
  await delay(500);
  assert.equal(notices, sent);
  assert.equal(f.document.antiEntropyStatus.gap, false);
  assert.equal(f.document.antiEntropyStatus.loads, 0);
  assert.ok(!f.events.some((event) => event.type === 'gap'));
});
