import assert from 'node:assert/strict';
import test from 'node:test';
import {
  documentFixture,
  project,
  replicaOf,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const compaction = { pruneAfterSnapshot: true, keepRecentNodes: 1 };

const edit = (adapter, key, value) =>
  adapter === 'yjs'
    ? (doc) => doc.getMap('root').set(key, value)
    : (doc) => {
        doc[key] = value;
      };

const keys = (fixture) =>
  Object.keys(
    fixture.document.document.getMap ? project(fixture).root : project(fixture),
  );

// Two writers that each changed and snapshotted the document while
// disconnected, so each pruned history only its own snapshot covers.
async function diverged(adapter) {
  const a = await documentFixture({ adapter, index: 1, compaction });
  await a.document.change(edit(adapter, 'base', 0));
  const b = await replicaOf(a, 2, { adapter, compaction });
  for (const [fixture, prefix] of [
    [a, 'a'],
    [b, 'b'],
  ]) {
    for (let i = 0; i < 3; i++)
      await fixture.document.change(edit(adapter, `${prefix}${i}`, i));
    await fixture.document.snapshot();
  }
  return { a, b };
}

const reply = (fixture, snapshot = fixture.document._latestSnapshot) =>
  signedMessage(fixture, {
    changeId: fixture.document._lastSyncMessage.changeId,
    changes: fixture.document._lastSyncMessage.changes,
    snapshot,
  });

const id = (fixture, snapshot = fixture.document._latestSnapshot) =>
  fixture.document._snapshotId(snapshot);

const everyEdit = ['base', 'a0', 'a1', 'a2', 'b0', 'b1', 'b2'];

for (const adapter of ['yjs', 'automerge']) {
  test(`${adapter}: a writer keeps its snapshot beside one that does not include it, and snapshots both`, async (t) => {
    const { a, b } = await diverged(adapter);
    t.after(() => Promise.all([a.close(), b.close()]));
    const [aId, bId] = [await id(a), await id(b)];

    assert.equal(await b.document.sync(await reply(a)), true);
    const merged = b.document._latestSnapshot;
    assert.notEqual(await id(b), bId);
    assert.deepEqual(merged.includes.slice(0, 2), [bId, aId]);
    assert.ok(everyEdit.every((key) => keys(b).includes(key)));

    assert.equal(await a.document.sync(await reply(b)), true);
    assert.equal(await id(a), await id(b));
    assert.equal(a.document._snapshotMergePending, false);
    assert.ok(everyEdit.every((key) => keys(a).includes(key)));
    for (const fixture of [a, b])
      assert.deepEqual(
        (await fixture.document._snapshotsHeld()).slice(0, 3).sort(),
        [await id(b), aId, bId].sort(),
      );
  });

  test(`${adapter}: a reader applies both diverged snapshots and keeps one`, async (t) => {
    const { a, b } = await diverged(adapter);
    const reader = await documentFixture({
      adapter,
      index: 3,
      identity: await signingIdentity(),
      path: a.document.documentPath,
      compaction,
      open: false,
    });
    t.after(() => Promise.all([a.close(), b.close(), reader.close()]));
    reader.document._writers.merge(a.document._writers.current());
    reader.document._keychain.merge(a.document._keychain.history());
    await reader.document._keychain.keys();
    assert.equal(await reader.document.sync(await reply(a)), true);
    assert.equal(await reader.document.sync(await reply(b)), true);
    assert.equal(reader.document._snapshotMergePending, false);
    assert.ok([await id(a), await id(b)].includes(await id(reader)));
    assert.deepEqual(
      (await reader.document._snapshotsHeld()).sort(),
      [await id(a), await id(b)].sort(),
    );
    assert.ok(everyEdit.every((key) => keys(reader).includes(key)));
  });

  test(`${adapter}: a replayed snapshot that a writer holds changes nothing`, async (t) => {
    const { a, b } = await diverged(adapter);
    t.after(() => Promise.all([a.close(), b.close()]));
    const message = await reply(a);
    assert.equal(await b.document.sync(message), true);
    const merged = b.document._latestSnapshot;
    const held = await b.document._snapshotsHeld();
    for (const replayed of [message, await reply(a)]) {
      assert.equal(await b.document.sync(replayed), true);
      assert.equal(b.document._latestSnapshot, merged);
      assert.deepEqual(await b.document._snapshotsHeld(), held);
    }
  });

  test(`${adapter}: a snapshot whose included list was changed after signing is rejected`, async (t) => {
    const { a, b } = await diverged(adapter);
    t.after(() => Promise.all([a.close(), b.close()]));
    const own = b.document._latestSnapshot;
    const forged = {
      ...a.document._latestSnapshot,
      includes: [await id(b)],
    };
    assert.equal(await b.document.sync(await reply(a, forged)), true);
    assert.equal(b.document._latestSnapshot, own);
    assert.equal(b.document._snapshotMergePending, false);
    assert.deepEqual(await b.document._snapshotsHeld(), [await id(b)]);
  });

  test(`${adapter}: a snapshot with a malformed included list is rejected`, async (t) => {
    const { a, b } = await diverged(adapter);
    t.after(() => Promise.all([a.close(), b.close()]));
    const own = b.document._latestSnapshot;
    for (const includes of [
      'not-a-list',
      [(await id(b)).toUpperCase()],
      [(await id(b)).slice(2)],
      [await id(b), await id(b)],
      Array.from({ length: 33 }, (_, i) => i.toString(16).padStart(64, '0')),
    ]) {
      const malformed = { ...a.document._latestSnapshot, includes };
      await b.document.sync(await reply(a, malformed));
      assert.equal(b.document._latestSnapshot, own);
      assert.equal(b.document._snapshotMergePending, false);
      assert.ok(!keys(b).includes('a0'));
    }
  });

  test(`${adapter}: a checkpoint keeps the snapshots a merged snapshot includes`, async (t) => {
    const { a, b } = await diverged(adapter);
    assert.equal(await b.document.sync(await reply(a)), true);
    const held = await b.document._snapshotsHeld();
    const saved = await b.document.exportPlaintextCheckpoint();
    const restored = await documentFixture({
      adapter,
      index: 3,
      identity: b.identity,
      path: b.document.documentPath,
      compaction,
      open: false,
    });
    t.after(() => Promise.all([a.close(), b.close(), restored.close()]));
    await restored.document.restorePlaintextCheckpoint(saved);
    assert.deepEqual(await restored.document._snapshotsHeld(), held);
    const before = restored.document._latestSnapshot;
    assert.equal(await restored.document.sync(await reply(a)), true);
    assert.equal(restored.document._latestSnapshot, before);
  });
}
