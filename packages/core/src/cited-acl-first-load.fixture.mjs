import assert from 'node:assert/strict';
import test from 'node:test';
import { CID } from 'multiformats/cid';
import {
  documentFixture,
  linkLoads,
  project,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// More changes than a writer's retained tree holds, so the writer snapshots
// and prunes, and its oldest edits reach a loader only in that snapshot.
const EDITS = 300;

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

/** Whether each writer ACL node in `node`'s tree is carried inline anywhere. */
function writerNodes(id, node, inline = new Map()) {
  if (node.kind === 'writer')
    inline.set(id, inline.get(id) === true || node.change !== undefined);
  for (const [cid, child] of Object.entries(node.children ?? {}))
    writerNodes(cid, child, inline);
  return inline;
}

/** An unopened device of `writer`'s identity that loads from `responder`. */
async function device(adapter, writer, index, responder, loadQuorumEnabled) {
  const fixture = await documentFixture({
    adapter,
    index,
    identity: writer.identity,
    path: writer.document.documentPath,
    open: false,
  });
  fixture.document._keychain.merge(writer.document._keychain.history());
  await fixture.document._keychain.keys();
  linkLoads(fixture, responder);
  const { swarm } = fixture.document;
  swarm._loadTrustPolicy = Object.freeze({
    ...swarm._loadTrustPolicy,
    resolveTrustedDocumentWriters: () => [writer.identity.publicKey],
  });
  swarm._config = { ...swarm._config, loadQuorumEnabled };
  return fixture;
}

/**
 * A writer past its first snapshot, and another of its devices that loaded
 * with the quorum. That load fetches every change as a block, so the device
 * serves a tree that cites them, the writer ACL node included.
 */
async function quorumLoaded(t, adapter) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const writer = await documentFixture({ adapter, index: 1 });
  fixtures.push(writer);
  for (let i = 0; i < EDITS; i++) await set(writer, adapter, `k${i}`, i);
  assert.notEqual(writer.document._latestSnapshot, undefined);

  const quorum = await device(adapter, writer, 2, writer, true);
  fixtures.push(quorum);
  // Helia stores a block it fetched, so this device can serve it in turn.
  const blockstore = quorum.document.swarm.heliaNode.blockstore;
  const get = blockstore.get.bind(blockstore);
  blockstore.get = async function* (cid, options) {
    const held = await blockstore.has(cid);
    const chunks = [];
    for await (const chunk of get(cid, options)) {
      chunks.push(chunk);
      yield chunk;
    }
    if (!held) await blockstore.put(cid, Buffer.concat(chunks));
  };
  assert.equal(await quorum.document.load(), true);
  const { message } = quorum.document._captureLoadResponseState();
  const writers = writerNodes(message.changeId, message.changes);
  assert.deepEqual([...writers.values()], [false]);
  const [acl] = writers.keys();
  return {
    writer,
    quorum,
    acl: CID.parse(acl),
    loader: async () => {
      const loader = await device(adapter, writer, 3, quorum, false);
      fixtures.push(loader);
      return loader;
    },
  };
}

for (const adapter of ['automerge', 'yjs']) {
  test(`${adapter}: a first load without the quorum applies a snapshot whose writer only a cited ACL block adds`, async (t) => {
    const { writer, loader } = await quorumLoaded(t, adapter);
    const single = await loader();
    assert.equal(await single.document.load(), true);
    assert.notEqual(
      single.document._latestSnapshot,
      undefined,
      'the loader applied the snapshot',
    );
    assert.deepEqual(contents(single), contents(writer));
    assert.equal(
      single.provider.hasPendingChanges(single.document._document),
      false,
    );
  });
}

for (const fault of ['unavailable', 'undecryptable']) {
  test(`yjs: a first load without the quorum skips a responder whose cited ACL block is ${fault} and leaves the loader unchanged`, async (t) => {
    const { writer, quorum, acl, loader } = await quorumLoaded(t, 'yjs');
    const block = Buffer.concat(
      await Array.fromAsync(quorum.blockstore.get(acl)),
    );
    // The Bitswap stand-in does not hash what it serves, so flipped bytes
    // reach decryption, as a block under a key the loader lacks would.
    if (fault === 'unavailable') await quorum.blockstore.delete(acl);
    else
      await quorum.blockstore.put(
        acl,
        block.map((byte) => byte ^ 0xff),
      );

    const single = await loader();
    assert.equal(await single.document.load(), false);
    assert.equal(single.document._bootstrapLoadApplicationState, 'pristine');
    assert.equal(single.document._hashes.size, 0);
    assert.equal((await single.document._writers.users()).length, 0);

    await quorum.blockstore.put(acl, block);
    assert.equal(await single.document.load(), true);
    assert.deepEqual(contents(single), contents(writer));
  });
}
