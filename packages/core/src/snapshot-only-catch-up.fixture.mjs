import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import { MAX_GOSSIP_SYNC_MESSAGE_BYTES } from '@peerborne/core';
import {
  documentFixture,
  linkLoads,
  project,
  publishedMessage,
  signingIdentity,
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

// Four of these make a catch-up reply exceed 3.5 MiB, as each scenario
// checks, and fit a 10 MiB load. Smaller documents load faster.
const LARGE = { automerge: 700_000, yjs: 800_000, loro: 450_000 };

// Waits poll their condition; the deadline only bounds a failure on a
// loaded machine, where loading these documents takes tens of seconds.
async function until(label, predicate, timeoutMs = 180_000) {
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
  target.document._readers.merge(source.document._readers.current());
  target.document._keychain.merge(source.document._keychain.history());
  await target.document._keychain.keys();
}

/** The load notices `fixture` publishes, as their decoded fields. */
function watchNotices(fixture) {
  const sent = [];
  const pubsub = fixture.helia.libp2p.services.pubsub;
  const publish = pubsub.publish;
  pubsub.publish = async (topic, bytes) => {
    const raw = await fixture.document._decryptGossipFrame(bytes);
    const text = raw === undefined ? '' : new TextDecoder().decode(raw);
    if (text.startsWith('\u0000peerborne/load-notice/1\u0000'))
      sent.push(JSON.parse(text.slice(text.indexOf('['))));
    return publish(topic, bytes);
  };
  return sent;
}

/**
 * Founder device F with a second founder device F2, and with `editor`, a
 * collaborator writer device E.
 */
async function scenario(t, adapter, name, { editor = false } = {}) {
  const path = `/snapshot-only-${adapter}-${name}`;
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const f = await device(adapter, 1, undefined, path);
  fixtures.push(f);
  await f.document.create();
  const editorIdentity = editor ? await signingIdentity() : undefined;
  if (editorIdentity) {
    await f.document._readers.add(editorIdentity.publicKey);
    await f.document._writers.add(editorIdentity.publicKey);
  }
  await set(f, adapter, 'e_F_init', 1);
  const devices = [[2, f.identity]];
  if (editorIdentity) devices.push([5, editorIdentity]);
  const joined = [];
  for (const [index, identity] of devices) {
    const fixture = await device(adapter, index, identity, path);
    fixtures.push(fixture);
    await adopt(fixture, f);
    assert.equal(await fixture.document.sync(await publishedMessage(f)), true);
    await fixture.document.open();
    joined.push(fixture);
  }
  return { f, f2: joined[0], e: joined[1], path, fixtures, net: network() };
}

/**
 * Founder device F2 edits while partitioned from F, restarts from a
 * checkpoint taken after that edit, so its later Yjs edits use a new client
 * and depend on nothing it made before, and makes edits whose snapshot no
 * catch-up reply can carry. Compaction prunes the first edit from its tree.
 * F2 then makes edits that reach F, over a link both ways unless `oneWay`.
 * `fragmented` also gives F2 a text with more separate deletions than a
 * notice can describe, and `editor` adds a collaborator writer device E.
 */
async function snapshotOnlyTail(
  t,
  adapter,
  { oneWay = false, fragmented = false, editor = false } = {},
) {
  const {
    f,
    f2: original,
    e,
    path,
    fixtures,
    net,
  } = await scenario(
    t,
    adapter,
    `restart${fragmented ? '-fragmented' : ''}${editor ? '-editor' : ''}`,
    { editor },
  );
  await set(original, adapter, 'e_F2_small', 1);
  const checkpoint = await original.document.exportPlaintextCheckpoint();
  await original.close();
  fixtures.splice(fixtures.indexOf(original), 1);
  const f2 = await device(adapter, 3, f.identity, path, original.blockstore);
  fixtures.push(f2);
  await f2.document.restorePlaintextCheckpoint(checkpoint);
  await f2.document.open();
  if (fragmented) {
    await f2.document.change((doc) =>
      doc.getText('text').insert(0, 'ab'.repeat(20_000)),
    );
    await f2.document.change((doc) => {
      const text = doc.getText('text');
      for (let index = 0; index < 20_000; index++) text.delete(index + 1, 1);
    });
  }
  for (let index = 1; index <= 4; index++)
    await set(
      f2,
      adapter,
      `e_F2_b${index}`,
      syntheticText(LARGE[adapter], 10 + index),
    );
  assert.notEqual(f2.document._latestSnapshot, undefined);
  assert.ok(
    f2.serializer.serializeSyncMessage({
      ...f2.document._lastSyncMessage,
      snapshot: f2.document._latestSnapshot,
    }).byteLength > MAX_GOSSIP_SYNC_MESSAGE_BYTES,
  );
  const notices = watchNotices(f2);

  linkLoads(f, f2);
  if (oneWay) net.send(f2, f);
  else net.link(f, f2);
  if (e) {
    linkLoads(e, f2);
    net.link(e, f2);
  }
  await set(f2, adapter, 'e_F2_tail', 2);
  return { f, f2, e, net, path, fixtures, notices };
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

for (const adapter of ['yjs', 'automerge'])
  test(`${adapter}: beside a collaborator, a founder device loads from its other device the edits only that device's snapshot carries`, async (t) => {
    const { f, f2, e } = await snapshotOnlyTail(t, adapter, { editor: true });
    assert.equal((await f.document._writers.users()).length, 2);
    await until('F and the collaborator hold the missing edit', () =>
      [f, e].every((fixture) => has(fixture, adapter, 'e_F2_small')),
    );
    await until('F records its load from F2', () =>
      f.events.some((event) => loaded(event) && event.peer === peerOf(f2)),
    );
    // The collaborator's only other writer is the founder, so it may load
    // from whichever peer serves the founder's state.
    await until('the collaborator records its load', () =>
      e.events.some(loaded),
    );
    await until('F closes its gap', () => !f.document.antiEntropyStatus.gap);
  });

test('yjs: a writer whose deletions are too many to describe still makes a lagging device load', async (t) => {
  const adapter = 'yjs';
  const { f, f2, notices } = await snapshotOnlyTail(t, adapter, {
    fragmented: true,
  });
  await until('F holds the edit only the snapshot carries', () =>
    has(f, adapter, 'e_F2_small'),
  );
  assert.ok(notices.length > 0);
  assert.ok(notices.every((fields) => fields[9] === ''));
  assert.ok(
    f2.document._crdtProvider.encodeVersion(f2.document._document).byteLength >
      16 * 1024,
  );
  assert.equal(
    f.document.document.getText('text').toString(),
    f2.document.document.getText('text').toString(),
  );
  await until('F closes its gap', () => !f.document.antiEntropyStatus.gap);
  const loads = f.document.antiEntropyStatus.loads;
  f.document._lastSyncRequestAt = 0;
  await f.document.requestSync();
  await delay(2_000);
  assert.equal(f.document.antiEntropyStatus.gap, false);
  assert.equal(f.document.antiEntropyStatus.loads, loads);
});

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

test("yjs: a device that already holds a writer's state answers its load notices without loading or listing their snapshot", async (t) => {
  const adapter = 'yjs';
  const { f, f2, net } = await scenario(t, adapter, 'covered');
  const notices = watchNotices(f2);
  linkLoads(f, f2);
  net.link(f, f2);
  for (let index = 1; index <= 4; index++)
    await set(f2, adapter, `e_F2_b${index}`, syntheticText(LARGE.yjs, index));
  await until('F holds every edit', () => has(f, adapter, 'e_F2_b4'));
  assert.notEqual(f2.document._latestSnapshot, undefined);
  await until(
    'F remembers a covered notice',
    () => f.document._coveredLoadNotices.size > 0,
  );
  assert.equal(
    f.document._knownSyncSnapshots.has(
      await snapshotHint(f2.document._latestSnapshot),
    ),
    false,
  );
  const verify = f.document._loadNoticeRole;
  let verifications = 0;
  f.document._loadNoticeRole = (...args) => {
    verifications++;
    return verify.apply(f.document, args);
  };
  // F2 answers one requester at most once every 2 s.
  await delay(2_100);
  const sent = notices.length;
  f.document._lastSyncRequestAt = 0;
  await f.document.requestSync();
  await until('F2 answers with another notice', () => notices.length > sent);
  await delay(200);
  assert.equal(verifications, 0);
  assert.equal(f.document.antiEntropyStatus.gap, false);
  assert.equal(f.document.antiEntropyStatus.loads, 0);
  assert.ok(!f.events.some((event) => event.type === 'gap'));
});
