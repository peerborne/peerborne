import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  documentFixture,
  project,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const adapters = ['automerge', 'yjs'];
const compaction = { pruneAfterSnapshot: true, keepRecentNodes: 1 };

// Sync requests and their replies are each limited to one per two seconds.
const wallClock = Date.now.bind(Date);
let clockSkewMs = 0;
Date.now = () => wallClock() + clockSkewMs;
const later = () => {
  clockSkewMs += 2_500;
};

async function until(label, predicate, timeoutMs = 10_000) {
  const deadline = wallClock() + timeoutMs;
  while (!(await predicate())) {
    if (wallClock() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(20);
  }
}

const settle = () => delay(300);

const peerOf = (fixture) => fixture.helia.libp2p.peerId.toString();

// GossipSub between fixtures: a publication reaches every other member
// through its document's own receive path.
class Mesh {
  members = new Set();
  sent = new Map();

  join(...fixtures) {
    for (const fixture of fixtures) {
      this.members.add(fixture);
      this.sent.set(fixture, []);
      fixture.setPublish(async (_topic, bytes) => {
        const frame = bytes.slice();
        this.sent.get(fixture).push(frame);
        const recipients = [...this.members].filter(
          (other) => other !== fixture,
        );
        for (const other of recipients)
          other.helia.libp2p.services.pubsub.dispatchEvent(
            new CustomEvent('message', {
              detail: {
                type: 'signed',
                from: { toString: () => peerOf(fixture) },
                topic: other.document._topic,
                data: frame,
              },
            }),
          );
        return { recipients: recipients.map(peerOf) };
      });
    }
  }
}

function set(fixture, adapter, key, value) {
  return fixture.document.change(
    adapter === 'automerge'
      ? (doc) => {
          doc[key] = value;
        }
      : (doc) => doc.getMap('root').set(key, value),
  );
}

function contents(fixture) {
  const { document } = fixture.document;
  return typeof document.getMap === 'function'
    ? document.getMap('root').toJSON()
    : project(fixture);
}

const pending = (fixture) =>
  fixture.document._crdtProvider.hasPendingChanges?.(
    fixture.document._document,
  ) === true;

const decrypt = async (fixture, frame) =>
  fixture.serializer.deserializeSyncMessage(
    await fixture.document._decryptGossipFrame(frame),
  );

const hex = (bytes) => Buffer.from(bytes).toString('hex');

// More edits than the recent tips a later change cross-links, so the oldest
// are conveyed only by a snapshot once the founder prunes them.
const edits = Array.from({ length: 10 }, (_, index) => `e${index}`);

/**
 * A founder whose latest snapshot its editor signed over the founder's own
 * pruned history, after which the founder removed that editor as a writer.
 * The editor has applied its removal, so it no longer answers a request as a
 * writer. The reader joined at the start and has missed everything since.
 */
async function revokedSnapshot(t, adapter) {
  const path = `/revoked-snapshot-reply/${adapter}-${crypto.randomUUID()}`;
  const fixtures = new Set();
  t.after(() =>
    Promise.all(
      [...fixtures].map((fixture) => fixture.close().catch(() => {})),
    ),
  );
  const founder = await documentFixture({
    adapter,
    index: 1,
    path,
    compaction,
    blockstore: new MemoryBlockstore(),
    datastore: new MemoryDatastore(),
  });
  fixtures.add(founder);
  const [editorIdentity, readerIdentity] = await Promise.all([
    signingIdentity(),
    signingIdentity(),
  ]);
  await founder.document._readers.add(editorIdentity.publicKey);
  await founder.document._writers.add(editorIdentity.publicKey);
  await founder.document._readers.add(readerIdentity.publicKey);
  await set(founder, adapter, 'init', 1);
  const initial = founder.stats.lastFrame;
  const member = async (identity, index) => {
    const fixture = await documentFixture({
      adapter,
      index,
      identity,
      path,
      compaction,
      open: false,
    });
    fixtures.add(fixture);
    fixture.document._writers.merge(founder.document._writers.current());
    fixture.document._readers.merge(founder.document._readers.current());
    fixture.document._keychain.merge(founder.document._keychain.history());
    await fixture.document._keychain.keys();
    assert.equal(
      await fixture.document.sync(await decrypt(founder, initial)),
      true,
    );
    await fixture.document.open();
    return fixture;
  };
  const editor = await member(editorIdentity, 2);
  const reader = await member(readerIdentity, 3);
  for (const [index, key] of edits.entries())
    await set(founder, adapter, key, index);
  await founder.document.snapshot();
  const reply = (fixture) =>
    signedMessage(fixture, {
      changeId: fixture.document._lastSyncMessage.changeId,
      changes: fixture.document._lastSyncMessage.changes,
      snapshot: fixture.document._latestSnapshot,
    });
  assert.equal(await editor.document.sync(await reply(founder)), true);
  const mesh = new Mesh();
  mesh.join(founder, editor);
  await set(editor, adapter, 'fromEditor', 'joined');
  await until(
    'the founder holds the editor change',
    () => contents(founder).fromEditor === 'joined',
  );
  const editorSnapshot = await editor.document.snapshot();
  assert.equal(await founder.document.sync(await reply(editor)), true);
  assert.equal(
    hex(founder.document._latestSnapshot.signature),
    hex(editorSnapshot.signature),
  );

  await founder.document.removeWriter(editorIdentity.publicKey);
  assert.equal(
    await founder.document._isSnapshotServable(
      founder.document._latestSnapshot,
    ),
    false,
  );
  await until(
    'the editor applies its removal',
    async () =>
      (await editor.document._writers.check(editorIdentity.publicKey)) ===
      false,
  );
  mesh.join(reader);
  return { founder, editor, reader, mesh, editorSnapshot };
}

const expected = {
  init: 1,
  ...Object.fromEntries(edits.map((key, index) => [key, index])),
  fromEditor: 'joined',
};

async function reply(founder, mesh, before) {
  const sent = mesh.sent.get(founder).slice(before);
  assert.equal(sent.length, 1);
  return decrypt(founder, sent[0]);
}

for (const adapter of adapters) {
  test(`${adapter}: a writer replies with its own snapshot in place of one a removed writer signed`, async (t) => {
    const { founder, editor, reader, mesh, editorSnapshot } =
      await revokedSnapshot(t, adapter);
    const before = mesh.sent.get(founder).length;
    const editorReplies = mesh.sent.get(editor).length;

    await reader.document.requestSync();
    await until(
      'the founder replies',
      () => mesh.sent.get(founder).length > before,
    );
    const { snapshot } = await reply(founder, mesh, before);
    assert.ok(snapshot);
    assert.notEqual(hex(snapshot.signature), hex(editorSnapshot.signature));
    assert.equal(
      hex(snapshot.signature),
      hex(founder.document._latestSnapshot.signature),
    );
    assert.equal(
      await founder.document._isSnapshotServable(
        founder.document._latestSnapshot,
      ),
      true,
    );
    await until('the reader holds every edit', () =>
      Object.entries(expected).every(
        ([key, value]) => contents(reader)[key] === value,
      ),
    );
    assert.equal(pending(reader), false);
    assert.equal(
      hex(reader.document._latestSnapshot.signature),
      hex(snapshot.signature),
    );
    await settle();
    assert.equal(mesh.sent.get(editor).length, editorReplies);
  });

  test(`${adapter}: a writer whose snapshot spacing has not passed leaves the unverifiable snapshot out, and replaces it once it has`, async (t) => {
    const { founder, reader, mesh, editorSnapshot } = await revokedSnapshot(
      t,
      adapter,
    );
    founder.document._loadCoverageNotBefore = Date.now() + 60_000;
    let before = mesh.sent.get(founder).length;

    await reader.document.requestSync();
    await until(
      'the founder replies',
      () => mesh.sent.get(founder).length > before,
    );
    const first = await reply(founder, mesh, before);
    assert.equal(first.snapshot, undefined);
    assert.equal(
      hex(founder.document._latestSnapshot.signature),
      hex(editorSnapshot.signature),
    );
    await settle();
    assert.equal(reader.document._latestSnapshot, undefined);
    assert.notDeepEqual(contents(reader), expected);

    clockSkewMs += 60_000;
    later();
    before = mesh.sent.get(founder).length;
    await reader.document.requestSync();
    await until(
      'the founder replies again',
      () => mesh.sent.get(founder).length > before,
    );
    const second = await reply(founder, mesh, before);
    assert.ok(second.snapshot);
    assert.notEqual(
      hex(second.snapshot.signature),
      hex(editorSnapshot.signature),
    );
    await until('the reader holds every edit', () =>
      Object.entries(expected).every(
        ([key, value]) => contents(reader)[key] === value,
      ),
    );
    assert.equal(pending(reader), false);
  });
}
