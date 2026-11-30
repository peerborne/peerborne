import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Base64 } from 'js-base64';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import { syncRequestSigningPayload } from './sync-request.ts';
import {
  documentFixture,
  project,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn'])
  console[method] = () => {};

const adapters = ['automerge', 'yjs', 'loro'];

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
// through its document's own receive path, or waits while split.
class Mesh {
  members = new Set();
  sent = new Map();
  held = [];
  split = false;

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
          if (this.split) this.held.push([other, frame, fixture]);
          else this.deliver(other, frame, fixture);
        return { recipients: recipients.map(peerOf) };
      });
    }
  }

  leave(fixture) {
    this.members.delete(fixture);
  }

  heal() {
    this.split = false;
    for (const [target, frame, from] of this.held.splice(0))
      if (this.members.has(target)) this.deliver(target, frame, from);
  }

  deliver(target, data, from) {
    target.helia.libp2p.services.pubsub.dispatchEvent(
      new CustomEvent('message', {
        detail: {
          type: 'signed',
          from: { toString: () => peerOf(from) },
          topic: target.document._topic,
          data,
        },
      }),
    );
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

const get = (fixture, key) => contents(fixture)[key];

const isWriter = async (fixture, member) =>
  (await fixture.document._writers.check(member.identity.publicKey)) === true;

async function writerKeys(fixture) {
  const keys = await fixture.document._writers.users();
  return (
    await Promise.all(keys.map((key) => fixture.auth.serializePublicKey(key)))
  ).sort();
}

/**
 * A founder and collaborators of the given roles, each a separate identity
 * with its own PeerId, joined through the founder's state, and the founder's
 * checkpoint before any of the scenario's changes.
 */
async function founded(t, adapter, path, roles) {
  const fixtures = new Set();
  t.after(() =>
    Promise.all(
      [...fixtures].map((fixture) => fixture.close().catch(() => {})),
    ),
  );
  const stores = {
    blockstore: new MemoryBlockstore(),
    datastore: new MemoryDatastore(),
  };
  const mesh = new Mesh();
  const founder = await documentFixture({ adapter, index: 1, path, ...stores });
  fixtures.add(founder);
  const identities = await Promise.all(roles.map(() => signingIdentity()));
  for (const [index, role] of roles.entries()) {
    await founder.document._readers.add(identities[index].publicKey);
    if (role === 'editor')
      await founder.document._writers.add(identities[index].publicKey);
  }
  await set(founder, adapter, 'init', 1);
  const initial = founder.stats.lastFrame;
  const collaborators = [];
  for (const [index, identity] of identities.entries()) {
    const member = await documentFixture({
      adapter,
      index: index + 2,
      identity,
      path,
      open: false,
    });
    fixtures.add(member);
    member.document._writers.merge(founder.document._writers.current());
    member.document._readers.merge(founder.document._readers.current());
    member.document._keychain.merge(founder.document._keychain.history());
    await member.document._keychain.keys();
    const raw = await founder.document._decryptGossipFrame(initial);
    assert.equal(
      await member.document.sync(
        founder.serializer.deserializeSyncMessage(raw),
      ),
      true,
    );
    await member.document.open();
    collaborators.push(member);
  }
  mesh.join(founder, ...collaborators);
  const checkpoint = await founder.document.exportPlaintextCheckpoint();
  // The founder's device reopens from `checkpoint` with the same PeerId and
  // stores, as after a crash before its next checkpoint save completed.
  const reopen = async (previous) => {
    mesh.leave(previous);
    await previous.close();
    fixtures.delete(previous);
    const restored = await documentFixture({
      adapter,
      index: 1,
      identity: previous.identity,
      path,
      open: false,
      ...stores,
    });
    fixtures.add(restored);
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    mesh.join(restored);
    return restored;
  };
  return { founder, collaborators, mesh, reopen };
}

/** A sync request signed by `identity`, published from `fixture`'s PeerId. */
async function signedRequest(fixture, identity, knownTips) {
  const unsigned = {
    documentId: fixture.document.documentPath,
    requester: await fixture.auth.serializePublicKey(identity.publicKey),
    requesterPeer: peerOf(fixture),
    requestId: crypto.randomUUID().replaceAll('-', ''),
    issuedAtMs: Date.now(),
    knownTips,
    knownSnapshots: [],
  };
  return {
    ...unsigned,
    signature: Base64.fromUint8Array(
      await fixture.auth.sign(
        syncRequestSigningPayload(unsigned),
        identity.privateKey,
      ),
    ),
  };
}

const decrypt = async (fixture, frame) =>
  fixture.serializer.deserializeSyncMessage(
    await fixture.document._decryptGossipFrame(frame),
  );

for (const adapter of adapters) {
  test(`${adapter}: a writer recovers a change only a reader holds after reopening from an earlier checkpoint`, async (t) => {
    const {
      founder,
      collaborators: [reader],
      mesh,
      reopen,
    } = await founded(t, adapter, '/stale-restore-reader', ['reader']);
    await set(founder, adapter, 'unsaved', 2);
    const unsaved = founder.stats.lastFrame;
    await until(
      'the reader holds the unsaved change',
      () => get(reader, 'unsaved') === 2,
    );

    const restored = await reopen(founder);
    assert.equal(get(restored, 'unsaved'), undefined);
    await set(restored, adapter, 'after', 3);
    await until(
      'the reader holds the later change',
      () => get(reader, 'after') === 3,
    );
    assert.equal(reader.document._currentFrontier().length, 2);

    await restored.document.requestSync();
    await until(
      'the writer recovers its change',
      () => get(restored, 'unsaved') === 2,
    );
    assert.deepEqual(contents(restored), contents(reader));
    assert.deepEqual(mesh.sent.get(reader), [unsaved]);

    later();
    await restored.document.requestSync();
    await settle();
    assert.equal(mesh.sent.get(reader).length, 1);
  });

  test(`${adapter}: a writer serves a concurrent branch the requester lacks without editing again`, async (t) => {
    const {
      founder,
      collaborators: [editor],
      mesh,
      reopen,
    } = await founded(t, adapter, '/stale-restore-editor', ['editor']);
    mesh.split = true;
    await set(founder, adapter, 'founder', 1);
    const branch = founder.document._lastSyncMessage.changeId;
    await set(editor, adapter, 'editor', 2);
    mesh.heal();
    await until(
      'both writers hold both branches',
      () => get(founder, 'editor') === 2 && get(editor, 'founder') === 1,
    );

    const restored = await reopen(founder);
    await restored.document.requestSync();
    await until(
      'the writer receives the editor branch',
      () => get(restored, 'editor') === 2,
    );
    assert.equal(get(restored, 'founder'), undefined);

    later();
    await restored.document.requestSync();
    await until(
      'the writer recovers its own branch',
      () => get(restored, 'founder') === 1,
    );
    assert.deepEqual(contents(restored), contents(editor));
    const reply = await decrypt(editor, mesh.sent.get(editor).at(-1));
    assert.equal(reply.changeId, branch);
    assert.equal(reply.snapshot, undefined);
  });

  test(`${adapter}: a writer recovers its own writer removal from the demoted member`, async (t) => {
    const {
      founder,
      collaborators: [member],
      reopen,
    } = await founded(t, adapter, '/stale-restore-demotion', ['editor']);
    await founder.document.removeWriter(member.identity.publicKey);
    await until(
      'the member applies its demotion',
      async () => !(await isWriter(member, member)),
    );

    const restored = await reopen(founder);
    assert.equal(await isWriter(restored, member), true);
    await assert.rejects(
      restored.document.removeReader(member.identity.publicKey),
      /still an authorized writer/,
    );

    await restored.document.requestSync();
    await until(
      'the founder recovers the removal',
      async () => !(await isWriter(restored, member)),
    );
    assert.deepEqual(await writerKeys(restored), await writerKeys(member));
  });
}

test('a writer that keeps no history for a concurrent branch re-serves the requester its own frame', async (t) => {
  const adapter = 'automerge';
  const {
    founder,
    collaborators: [editor],
    mesh,
    reopen,
  } = await founded(t, adapter, '/stale-restore-editor-frame', ['editor']);
  mesh.split = true;
  await set(founder, adapter, 'founder', 1);
  const branch = founder.stats.lastFrame;
  await set(editor, adapter, 'editor', 2);
  mesh.heal();
  await until(
    'the editor holds the founder branch',
    () => get(editor, 'founder') === 1,
  );

  const restored = await reopen(founder);
  await restored.document.requestSync();
  await until(
    'the writer receives the editor branch',
    () => get(restored, 'editor') === 2,
  );
  editor.document._tipNodes = undefined;
  later();
  await restored.document.requestSync();
  await until(
    'the writer recovers its own branch',
    () => get(restored, 'founder') === 1,
  );
  assert.deepEqual(mesh.sent.get(editor).at(-1), branch);
});

test('a reader serves no forged or altered frame, and the writer then recovers the original', async (t) => {
  const adapter = 'automerge';
  const {
    founder,
    collaborators: [reader],
    mesh,
    reopen,
  } = await founded(t, adapter, '/stale-restore-forgery', ['reader']);
  await set(founder, adapter, 'unsaved', 2);
  const unsaved = founder.stats.lastFrame;
  await until(
    'the reader holds the unsaved change',
    () => get(reader, 'unsaved') === 2,
  );
  const restored = await reopen(founder);
  const state = contents(restored);
  const original = await decrypt(reader, unsaved);

  const flipped = unsaved.slice();
  flipped[flipped.length - 1] ^= 1;
  mesh.deliver(restored, flipped, reader);
  const { signature: _signature, ...fields } = original;
  await reader.document._publishSyncBytes(
    reader.serializer.serializeSyncMessage(await signedMessage(reader, fields)),
  );
  await reader.document._publishSyncBytes(
    reader.serializer.serializeSyncMessage({
      ...original,
      changes: { ...original.changes, children: undefined },
    }),
  );
  await settle();
  assert.equal(get(restored, 'unsaved'), undefined);
  assert.deepEqual(contents(restored), state);

  mesh.sent.get(reader).length = 0;
  later();
  await restored.document.requestSync();
  await until(
    'the writer recovers its change',
    () => get(restored, 'unsaved') === 2,
  );
  assert.deepEqual(mesh.sent.get(reader), [unsaved]);
});

test('a reader re-serves a frame only to its current writer signer', async (t) => {
  const adapter = 'automerge';
  const {
    founder,
    collaborators: [editor, reader],
    mesh,
  } = await founded(t, adapter, '/stale-restore-removed', ['editor', 'reader']);
  const [init] = reader.document._currentFrontier();
  mesh.leave(founder);
  await set(editor, adapter, 'editor', 1);
  const edit = editor.stats.lastFrame;
  await until(
    'the reader holds the editor change',
    () => get(reader, 'editor') === 1,
  );
  mesh.join(founder);

  const handle = async (identity, from) => {
    const before = mesh.sent.get(reader).length;
    await reader.document._handleSyncRequest(
      await signedRequest(from, identity, [init]),
      () => true,
      peerOf(from),
    );
    later();
    return mesh.sent.get(reader).slice(before);
  };
  assert.deepEqual(await handle(founder.identity, founder), []);
  assert.deepEqual(await handle(reader.identity, reader), []);
  assert.deepEqual(await handle(editor.identity, editor), [edit]);
  assert.equal(get(founder, 'editor'), undefined);

  await founder.document.removeWriter(editor.identity.publicKey);
  await until(
    'the reader applies the removal',
    async () => !(await isWriter(reader, editor)),
  );
  assert.deepEqual(await handle(editor.identity, editor), []);

  mesh.deliver(founder, edit, reader);
  await settle();
  assert.equal(get(founder, 'editor'), undefined);
});

test('an old frame or a repeated request changes nothing after a recovery', async (t) => {
  const adapter = 'automerge';
  const {
    founder,
    collaborators: [reader],
    mesh,
    reopen,
  } = await founded(t, adapter, '/stale-restore-replay', ['reader']);
  const { publicKey: member } = await signingIdentity();
  await founder.document._publishPreparedWriterChange(
    await founder.document._prepareWriterAdd(member),
    'addWriter',
  );
  const addition = founder.stats.lastFrame;
  await founder.document._readers.add(member);
  await founder.document.removeWriter(member);
  const removal = founder.stats.lastFrame;
  await until(
    'the reader applies the removal',
    async () => (await reader.document._writers.users()).length === 1,
  );

  const restored = await reopen(founder);
  assert.equal((await restored.document._writers.users()).length, 1);
  const request = await signedRequest(
    restored,
    restored.identity,
    restored.document._currentFrontier(),
  );
  await reader.document._handleSyncRequest(
    request,
    () => true,
    peerOf(restored),
  );
  await until(
    'the writer recovers the addition and the removal',
    async () =>
      restored.document._hashes.has(
        (await decrypt(reader, addition)).changeId,
      ) &&
      restored.document._hashes.has((await decrypt(reader, removal)).changeId),
  );
  assert.equal(await restored.document._writers.check(member), false);
  assert.deepEqual(mesh.sent.get(reader), [removal]);

  later();
  await reader.document._handleSyncRequest(
    request,
    () => true,
    peerOf(restored),
  );
  assert.deepEqual(mesh.sent.get(reader), [removal]);

  const state = contents(restored);
  const heads = restored.document._currentFrontier().sort();
  for (const frame of [addition, removal, addition])
    mesh.deliver(restored, frame, reader);
  await settle();
  assert.equal(await restored.document._writers.check(member), false);
  assert.deepEqual(contents(restored), state);
  assert.deepEqual(restored.document._currentFrontier().sort(), heads);
});
