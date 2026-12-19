import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  A,
  documentFixture,
  linkLoads,
  project,
  publishedMessage,
  replicaOf,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const compaction = { pruneAfterSnapshot: true, keepRecentNodes: 1 };

const set = (fixture, adapter, key, value) =>
  fixture.document.change(
    adapter === 'automerge'
      ? (doc) => {
          doc[key] = value;
        }
      : (doc) => doc.getMap('root').set(key, value),
  );

const contents = (fixture) =>
  typeof fixture.document.document.getMap === 'function'
    ? fixture.document.document.getMap('root').toJSON()
    : project(fixture);

for (const adapter of ['yjs', 'automerge']) {
  test(`${adapter}: a device that adopted another's pruned tree serves the changes only it still holds`, async (t) => {
    const fixtures = [];
    t.after(() =>
      Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
    );
    // Two tabs of one origin share a block store, so each can serve every
    // block the other stored.
    const stores = {
      blockstore: new MemoryBlockstore(),
      datastore: new MemoryDatastore(),
    };
    const a = await documentFixture({
      adapter,
      index: 1,
      compaction,
      ...stores,
    });
    fixtures.push(a);
    await set(a, adapter, 'base', 0);
    const checkpoint = await a.document.exportPlaintextCheckpoint();
    const b = await replicaOf(a, 2, { adapter, ...stores });
    fixtures.push(b);

    await set(a, adapter, 'k0', 0);
    await a.document.snapshot();
    assert.equal(
      await b.document.sync(
        await signedMessage(a, {
          changeId: a.document._lastSyncMessage.changeId,
          changes: a.document._lastSyncMessage.changes,
          snapshot: a.document._latestSnapshot,
        }),
      ),
      true,
    );
    const edits = ['x1', 'x2', 'x3', 'x4', 'x5', 'x6'];
    for (const key of edits) {
      await set(a, adapter, key, 1);
      assert.equal(await b.document.sync(await publishedMessage(a)), true);
    }
    // The first tab prunes its tree under a snapshot the second never
    // receives, and the second adopts the pruned tree its next change
    // carries, which no longer describes the earliest of those changes.
    await a.document.snapshot();
    await set(a, adapter, 'y', 2);
    assert.equal(await b.document.sync(await publishedMessage(a)), true);
    assert.equal(
      b.document._lastSyncMessage.changeId,
      a.document._lastSyncMessage.changeId,
    );
    assert.deepEqual(contents(b), {
      base: 0,
      k0: 0,
      ...Object.fromEntries(edits.map((key) => [key, 1])),
      y: 2,
    });

    // The first tab reopens from a checkpoint taken before any of them and
    // loads from the second.
    await a.close();
    fixtures.splice(fixtures.indexOf(a), 1);
    const restored = await documentFixture({
      adapter,
      index: 3,
      identity: a.identity,
      path: a.document.documentPath,
      open: false,
      ...stores,
    });
    fixtures.push(restored);
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    linkLoads(restored, b);

    assert.equal(await restored.document.load(), true);
    assert.deepEqual(contents(restored), contents(b));
    assert.notEqual(
      restored.document._crdtProvider.hasPendingChanges?.(
        restored.document._document,
      ),
      true,
    );
  });
}

for (const adapter of ['yjs', 'automerge']) {
  test(`${adapter}: a writer restored from a checkpoint serves a load without snapshotting again`, async (t) => {
    const fixtures = [];
    t.after(() =>
      Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
    );
    const stores = {
      blockstore: new MemoryBlockstore(),
      datastore: new MemoryDatastore(),
    };
    const a = await documentFixture({
      adapter,
      index: 1,
      compaction,
      ...stores,
    });
    fixtures.push(a);
    await set(a, adapter, 'base', 0);
    const device = await replicaOf(a, 2, { adapter, ...stores });
    fixtures.push(device);
    for (let i = 0; i < 5; i++) await set(a, adapter, `before${i}`, i);
    await a.document.snapshot();
    for (let i = 0; i < 2; i++) await set(a, adapter, `after${i}`, i);
    const checkpoint = await a.document.exportPlaintextCheckpoint();
    await a.close();
    fixtures.splice(fixtures.indexOf(a), 1);
    const restored = await documentFixture({
      adapter,
      index: 3,
      identity: a.identity,
      path: a.document.documentPath,
      compaction,
      open: false,
      ...stores,
    });
    fixtures.push(restored);
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    const snapshot = restored.document._latestSnapshot;
    linkLoads(device, restored);

    assert.equal(await device.document.load(), true);
    assert.equal(restored.document._latestSnapshot, snapshot);
    assert.deepEqual(contents(device), contents(restored));
  });
}

const withoutChange = (node, cid) => {
  const copy = { kind: node.kind };
  if (node.change !== undefined) copy.change = node.change;
  if (node.children === undefined || node.children === false) {
    if (node.children === false) copy.children = false;
    return copy;
  }
  const children = Object.entries(node.children)
    .filter(([child]) => child !== cid)
    .map(([child, sub]) => [child, withoutChange(sub, cid)]);
  if (children.length > 0) copy.children = Object.fromEntries(children);
  return copy;
};

// Pseudorandom printable text of `length` characters, which compression
// barely shrinks.
const noise = (seed, length) => {
  let x = seed;
  const chars = [];
  for (let i = 0; i < length; i++) {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    chars.push(String.fromCharCode(33 + ((x >>> 16) % 94)));
  }
  return chars.join('');
};

/**
 * An author's seven changes, a second device that misses the first, so the
 * changes of the frames at the `waiting` indexes wait until the frame at
 * index `supplier` supplies it, and the author reopened from a checkpoint
 * taken before the last two. Each change sets a value of `size` characters,
 * or a number without one, and `waited` sees the second device before the
 * supplying frame arrives.
 */
async function waitedInSeveralFrames(
  t,
  adapter,
  { waiting, supplier, size, waited = () => {} },
) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const a = await documentFixture({ adapter, index: 1 });
  fixtures.push(a);
  await set(a, adapter, 'base', 0);
  const b = await replicaOf(a, 2, { adapter });
  fixtures.push(b);
  const frames = [];
  let checkpoint;
  for (let i = 1; i <= 7; i++) {
    if (i === 6) checkpoint = await a.document.exportPlaintextCheckpoint();
    await set(a, adapter, `k${i}`, size === undefined ? i : noise(i, size));
    frames.push(await publishedMessage(a));
  }
  const newest = contents(a).k7;

  const missing = frames[0].changeId;
  for (const frame of waiting.map((index) => frames[index]))
    assert.equal(
      await b.document.sync(
        await signedMessage(a, {
          changeId: frame.changeId,
          changes: withoutChange(frame.changes, missing),
        }),
      ),
      true,
    );
  assert.equal(contents(b).k7, undefined);
  waited(b, frames);
  assert.equal(await b.document.sync(frames[supplier]), true);
  assert.equal(contents(b).k7, newest);

  await a.close();
  fixtures.splice(fixtures.indexOf(a), 1);
  const restored = await documentFixture({
    adapter,
    index: 3,
    identity: a.identity,
    path: a.document.documentPath,
    open: false,
  });
  fixtures.push(restored);
  await restored.document.restorePlaintextCheckpoint(checkpoint);
  await restored.document.open();
  assert.equal(contents(restored).k5, contents(b).k5);
  assert.equal(contents(restored).k6, undefined);
  return { b, restored, frames };
}

const peerOf = (fixture) => fixture.helia.libp2p.peerId.toString();

// A GossipSub frame `from` published, through `target`'s own receive path.
function deliver(target, frame, from) {
  target.helia.libp2p.services.pubsub.dispatchEvent(
    new CustomEvent('message', {
      detail: {
        type: 'signed',
        from: { toString: () => peerOf(from) },
        topic: target.document._topic,
        data: frame.slice(),
      },
    }),
  );
}

// GossipSub between two fixtures: each publication reaches the other through
// its document's own receive path.
function link(...fixtures) {
  for (const fixture of fixtures)
    fixture.setPublish(async (_topic, bytes) => {
      const others = fixtures.filter((other) => other !== fixture);
      for (const other of others) deliver(other, bytes, fixture);
      return { recipients: others.map(peerOf) };
    });
}

// The frame the author would publish for `message` with `missing` pruned.
async function prunedFrame(author, message, missing) {
  await author.document._publishSyncBytes(
    author.serializer.serializeSyncMessage(
      await signedMessage(author, {
        changeId: message.changeId,
        changes: withoutChange(message.changes, missing),
      }),
    ),
  );
  return author.stats.lastFrame;
}

async function until(label, predicate) {
  const deadline = Date.now() + 10_000;
  while (!predicate()) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(20);
  }
}

async function answersSyncRequest(b, restored, frames) {
  assert.equal(b.document._lastSyncMessage.changeId, frames[4].changeId);
  const published = b.stats.publishedFrames;
  link(restored, b);

  await restored.document.requestSync();
  await until(
    'the second device replies',
    () => b.stats.publishedFrames > published,
  );
  const reply = await publishedMessage(b);
  assert.equal(reply.changeId, frames[6].changeId);
  await until(
    'the author recovers its changes',
    () => contents(restored).k7 === contents(b).k7,
  );
  assert.deepEqual(contents(restored), contents(b));
}

for (const adapter of ['yjs', 'automerge']) {
  test(`${adapter}: a device whose waiting changes arrived in several frames answers their restored author's sync request with the newest`, async (t) => {
    // Five changes wait in one frame and the last in another, until the frame
    // of the author's last change before its checkpoint supplies them.
    const { b, restored, frames } = await waitedInSeveralFrames(t, adapter, {
      waiting: [5, 6],
      supplier: 4,
    });
    await answersSyncRequest(b, restored, frames);
  });

  test(`${adapter}: a device keeps the newest waiting history when an earlier part of it arrives again`, async (t) => {
    // Six changes wait in the newest frame, and an earlier frame then
    // delivers three of them again, as an author that reopened from an
    // earlier checkpoint replies. Their two histories exceed a change frame.
    const { b, restored, frames } = await waitedInSeveralFrames(t, adapter, {
      waiting: [6, 3],
      supplier: 4,
      size: 170_000,
      waited: (b, frames) => {
        const kept = b.document._waitingNodes;
        assert.equal(kept.has(frames[6].changeId), true);
        assert.equal(kept.has(frames[3].changeId), false);
      },
    });
    await answersSyncRequest(b, restored, frames);
  });

  test(`${adapter}: a device whose waiting changes arrived in several frames carries the newest to their restored author`, async (t) => {
    // Four changes wait in one frame, then one in each of two later frames.
    const { b, restored } = await waitedInSeveralFrames(t, adapter, {
      waiting: [4, 5, 6],
      supplier: 0,
    });
    await set(b, adapter, 'next', 8);
    assert.equal(await restored.document.sync(await publishedMessage(b)), true);
    assert.deepEqual(contents(restored), contents(b));
  });

  test(`${adapter}: a device names only the newest of its integrated waiting changes as a head`, async (t) => {
    // The waiting k6 and k7 cite k5 and k6, which the frame that supplies
    // k1 to k5 does not.
    const { b, frames } = await waitedInSeveralFrames(t, adapter, {
      waiting: [5, 6],
      supplier: 4,
    });
    assert.deepEqual(b.document._currentFrontier(), [frames[6].changeId]);
  });
}

/**
 * An author's seven changes, a member that `join` adds and that receives the
 * sixth and seventh as GossipSub frames missing the first, so they wait until
 * the fifth's frame supplies it, and the author reopened from a checkpoint
 * taken before the sixth and linked to the member.
 */
async function waitedOnGossip(t, adapter, join) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const a = await documentFixture({ adapter, index: 1 });
  fixtures.push(a);
  const member = await join(a);
  fixtures.push(member);
  const frames = [];
  const published = [];
  let checkpoint;
  for (let i = 1; i <= 7; i++) {
    if (i === 6) checkpoint = await a.document.exportPlaintextCheckpoint();
    await set(a, adapter, `k${i}`, i);
    published.push(a.stats.lastFrame);
    frames.push(await publishedMessage(a));
  }
  const missing = frames[0].changeId;
  for (const index of [5, 6]) {
    deliver(member, await prunedFrame(a, frames[index], missing), a);
    await until(`k${index + 1} waits`, () =>
      member.document._isWaiting(frames[index].changeId),
    );
  }
  deliver(member, published[4], a);
  await until('the waiting changes integrate', () => contents(member).k7 === 7);

  await a.close();
  fixtures.splice(fixtures.indexOf(a), 1);
  const restored = await documentFixture({
    adapter,
    index: 3,
    identity: a.identity,
    path: a.document.documentPath,
    open: false,
  });
  fixtures.push(restored);
  await restored.document.restorePlaintextCheckpoint(checkpoint);
  await restored.document.open();
  assert.equal(contents(restored).k6, undefined);
  link(restored, member);
  return { member, restored, frames };
}

for (const adapter of ['yjs', 'automerge']) {
  test(`${adapter}: a device returns its restored author a frame that waited once later tips displace it`, async (t) => {
    const { member, restored, frames } = await waitedOnGossip(
      t,
      adapter,
      async (a) => {
        await set(a, adapter, 'base', 0);
        return replicaOf(a, 2, { adapter });
      },
    );
    for (let i = 1; i <= 4; i++) {
      await set(restored, adapter, `r${i}`, i);
      await until(`r${i} arrives`, () => contents(member)[`r${i}`] === i);
    }
    const k7 = frames[6].changeId;
    assert.equal(
      member.document._recentTips.some(({ cid }) => cid === k7),
      false,
    );

    await restored.document.requestSync();
    await until(
      'the author recovers its changes',
      () => contents(restored).k7 === 7,
    );
    assert.deepEqual(contents(restored), contents(member));
  });

  test(`${adapter}: a reader returns its restored author a frame that waited`, async (t) => {
    const { member, restored } = await waitedOnGossip(t, adapter, async (a) => {
      const identity = await signingIdentity();
      await a.document._readers.add(identity.publicKey);
      await set(a, adapter, 'base', 0);
      const reader = await documentFixture({
        adapter,
        index: 2,
        identity,
        path: a.document.documentPath,
        open: false,
      });
      reader.document._writers.merge(a.document._writers.current());
      reader.document._readers.merge(a.document._readers.current());
      reader.document._keychain.merge(a.document._keychain.history());
      await reader.document._keychain.keys();
      assert.equal(await reader.document.sync(await publishedMessage(a)), true);
      await reader.document.open();
      return reader;
    });

    await restored.document.requestSync();
    await until(
      'the author recovers its changes',
      () => contents(restored).k7 === 7,
    );
    assert.deepEqual(contents(restored), contents(member));
  });

  test(`${adapter}: a device carries an integrated waiting change whose only kept history is a stuck change's`, async (t) => {
    const fixtures = [];
    t.after(() =>
      Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
    );
    const a = await documentFixture({ adapter, index: 1 });
    fixtures.push(a);
    await set(a, adapter, 'base', 0);
    const [b, c] = await Promise.all(
      [2, 3].map((index) => replicaOf(a, index, { adapter })),
    );
    fixtures.push(b, c);
    // The second device never receives this change of the third.
    await set(c, adapter, 'c0', 0);
    const c0 = (await publishedMessage(c)).changeId;
    const frames = [];
    let checkpoint;
    for (let i = 1; i <= 5; i++) {
      if (i === 3) checkpoint = await a.document.exportPlaintextCheckpoint();
      // Automerge sets each as one value rather than as 280,000 characters.
      const value = noise(i, 280_000);
      await set(
        a,
        adapter,
        `k${i}`,
        i === 1
          ? 1
          : adapter === 'automerge'
            ? new A.ImmutableString(value)
            : value,
      );
      frames.push(await publishedMessage(a));
    }
    const [k1, k5] = [frames[0].changeId, frames[4].changeId];

    // The third device carries k2 to k5 in its next change, which waits for
    // c0 at the second device as k2 to k5 wait for k1. Its history leaves no
    // room for k5's own.
    for (const frame of frames)
      assert.equal(await c.document.sync(frame), true);
    await set(c, adapter, 's', 0);
    const stuck = await publishedMessage(c);
    assert.notEqual(stuck.changes.children[k5]?.change, undefined);
    assert.equal(
      await b.document.sync(
        await signedMessage(c, {
          changeId: stuck.changeId,
          changes: withoutChange(withoutChange(stuck.changes, c0), k1),
        }),
      ),
      true,
    );
    assert.equal(b.document._waitingNodes.has(stuck.changeId), true);
    assert.equal(b.document._waitingNodes.has(k5), false);

    assert.equal(await b.document.sync(frames[0]), true);
    assert.equal(contents(b).k5, contents(a).k5);
    assert.equal(b.document._isWaiting(stuck.changeId), true);
    assert.equal(b.document._tipNodes?.has(k5), true);

    await a.close();
    fixtures.splice(fixtures.indexOf(a), 1);
    const restored = await documentFixture({
      adapter,
      index: 4,
      identity: a.identity,
      path: a.document.documentPath,
      open: false,
    });
    fixtures.push(restored);
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    assert.equal(contents(restored).k3, undefined);
    await set(b, adapter, 'next', 6);
    assert.equal(await restored.document.sync(await publishedMessage(b)), true);
    assert.deepEqual(contents(restored), contents(b));
  });
}

// Yjs integrates a change that sets a new key without its device's other
// changes, so a frame can deliver separate waiting branches under a root that
// does not wait.
test("yjs: a device keeps a waiting change's own history once the history describing it is displaced", async (t) => {
  const adapter = 'yjs';
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const a = await documentFixture({ adapter, index: 1 });
  fixtures.push(a);
  await set(a, adapter, 'base', 0);
  const [b, c, d] = await Promise.all(
    [2, 3, 4].map((index) => replicaOf(a, index, { adapter })),
  );
  fixtures.push(b, c, d);
  const frames = [];
  for (let i = 1; i <= 7; i++) {
    await set(a, adapter, `k${i}`, i <= 5 ? i : noise(i, 450_000));
    frames.push(await publishedMessage(a));
  }
  const missing = frames[0].changeId;
  const [k5, k7] = [frames[4].changeId, frames[6].changeId];

  // The second device keeps the newest history, which describes k2 to k7,
  // while they wait for k1.
  assert.equal(
    await b.document.sync(
      await signedMessage(a, {
        changeId: k7,
        changes: withoutChange(frames[6].changes, missing),
      }),
    ),
    true,
  );
  assert.equal(b.document._waitingNodes.has(k7), true);

  // A third device overwrites k1 with a large value, and a fourth that holds
  // k1 to k5 and that change sets a new key. Its frame delivers k2 to k5
  // again beside the large change, which also waits for k1 and whose
  // history leaves no room for the one that describes k2 to k5.
  assert.equal(await c.document.sync(frames[0]), true);
  await set(c, adapter, 'k1', noise(8, 600_000));
  const large = await publishedMessage(c);
  for (const frame of [...frames.slice(0, 5), large])
    assert.equal(await d.document.sync(frame), true);
  await set(d, adapter, 'other', 0);
  const other = await publishedMessage(d);
  assert.equal(
    await b.document.sync(
      await signedMessage(d, {
        changeId: other.changeId,
        changes: withoutChange(other.changes, missing),
      }),
    ),
    true,
  );
  const kept = b.document._waitingNodes;
  assert.equal(kept.has(k7), false);
  assert.equal(kept.has(large.changeId), true);
  assert.equal(kept.has(k5), true);

  assert.equal(await b.document.sync(frames[0]), true);
  assert.equal(contents(b).k5, 5);
  assert.equal(b.document._tipNodes.has(k5), true);
});

test('yjs: an out-of-order update waiting in pendingStructs stays unrecorded and out of snapshots', async (t) => {
  const a = await documentFixture({ adapter: 'yjs', index: 1, compaction });
  t.after(() => a.close());
  await a.document.change((doc) => {
    doc.getArray('items').insert(0, ['a']);
  });
  const b = await replicaOf(a, 2, { adapter: 'yjs', compaction });
  t.after(() => b.close());

  await a.document.change((doc) => {
    doc.getArray('items').insert(1, ['b']);
  });
  const missingFrame = await publishedMessage(a);
  await a.document.change((doc) => {
    doc.getArray('items').insert(2, ['c']);
  });
  const dependentFrame = await publishedMessage(a);
  const dependentId = dependentFrame.changeId;
  const prunedDependent = await signedMessage(a, {
    changeId: dependentId,
    changes: {
      kind: dependentFrame.changes.kind,
      change: dependentFrame.changes.change,
    },
  });

  assert.equal(await b.document.sync(prunedDependent), true);
  assert.equal(b.document._hashes.has(dependentId), false);
  assert.notEqual(b.document._lastSyncMessage.changeId, dependentId);
  assert.equal(
    b.document._crdtProvider.hasPendingChanges(b.document._document),
    true,
  );

  const snapshot = await b.document.snapshot();
  const c = await replicaOf(a, 3, { adapter: 'yjs', compaction });
  t.after(() => c.close());
  assert.equal(
    await c.document.sync(
      await signedMessage(b, {
        changeId: b.document._lastSyncMessage.changeId,
        changes: b.document._lastSyncMessage.changes,
        snapshot,
      }),
    ),
    true,
  );
  assert.equal(
    c.document._crdtProvider.hasPendingChanges(c.document._document),
    false,
  );

  assert.equal(await b.document.sync(missingFrame), true);
  assert.equal(b.document._hashes.has(dependentId), true);
  assert.equal(
    b.document._crdtProvider.hasPendingChanges(b.document._document),
    false,
  );
  assert.deepEqual(b.document.document.getArray('items').toJSON(), [
    'a',
    'b',
    'c',
  ]);
});
