import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import {
  documentFixture,
  linkLoads,
  project,
  replicaOf,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// Bitswap: a block this store lacks comes from the peer's store.
class PeerBlockstore extends MemoryBlockstore {
  peer = undefined;
  *get(key, options) {
    if (!super.has(key) && this.peer?.has(key)) {
      yield* this.peer.get(key, options);
      return;
    }
    yield* super.get(key, options);
  }
}

// More changes than the 128 a depth-bound snapshot keeps in the tree.
const MISSED = 300;

const set = (fixture, adapter, key, value) =>
  fixture.document.change(
    adapter === 'automerge'
      ? (doc) => {
          doc[key] = value;
        }
      : (doc) => doc.getMap('root').set(key, value),
  );

const keys = (fixture) =>
  Object.keys(
    typeof fixture.document.document.getMap === 'function'
      ? fixture.document.document.getMap('root').toJSON()
      : project(fixture),
  );

async function until(label, predicate, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(20);
  }
}

const deliver =
  (from, ...to) =>
  async (topic, bytes) => {
    for (const target of to)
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
  };

const heldAndWaiting = (fixture) =>
  [...(fixture.document._waiting?.entries.keys() ?? [])].filter((cid) =>
    fixture.document._hashes.has(cid),
  );

for (const adapter of ['automerge', 'loro', 'yjs']) {
  test(`${adapter}: a device that receives a writer's frame before the reply that carries its snapshot records the writer's later changes`, async (t) => {
    const fixtures = [];
    t.after(() =>
      Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
    );
    const writerStore = new PeerBlockstore();
    const lagging = new PeerBlockstore();
    writerStore.peer = lagging;
    lagging.peer = writerStore;
    const writer = await documentFixture({
      adapter,
      index: 1,
      blockstore: writerStore,
    });
    fixtures.push(writer);
    await set(writer, adapter, 'base', 0);
    const device = await replicaOf(writer, 2, { adapter, blockstore: lagging });
    const newcomer = await replicaOf(writer, 3, { adapter });
    fixtures.push(device, newcomer);

    for (let i = 0; i < MISSED; i++)
      await set(writer, adapter, `missed${i}`, i);
    assert.notEqual(writer.document._latestSnapshot, undefined);

    // The writer's next frame arrives first, then the device asks for the
    // reply that carries the writer's snapshot.
    writer.setPublish(deliver(writer, device));
    device.setPublish(deliver(device, writer));
    await set(writer, adapter, 'next', 1);
    await until('the device receives the frame', () =>
      device.document._isDelivered(writer.document._lastSyncMessage.changeId),
    );
    await device.document.requestSync();
    await until(
      'the device catches up',
      () => keys(device).length === keys(writer).length,
    );

    const later = [];
    for (let i = 0; i < 3; i++) {
      await set(writer, adapter, `later${i}`, i);
      later.push(writer.document._lastSyncMessage.changeId);
    }
    await until('the device applies the later changes', () =>
      keys(device).includes('later2'),
    );
    assert.deepEqual(heldAndWaiting(device), []);
    assert.deepEqual(
      later.filter((cid) => !device.document._hashes.has(cid)),
      [],
    );

    // Once the writer has left, a device that loads from this one gets
    // every change, and then this one's own later changes.
    writer.setPublish(async () => {});
    await writer.close();
    fixtures.splice(fixtures.indexOf(writer), 1);
    linkLoads(newcomer, device);
    assert.equal(await newcomer.document.load(), true);
    assert.deepEqual(keys(newcomer).sort(), keys(device).sort());

    device.setPublish(deliver(device, newcomer));
    await set(device, adapter, 'own', 1);
    await until('the newcomer receives the device change', () =>
      keys(newcomer).includes('own'),
    );
  });
}
