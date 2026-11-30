import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import {
  documentFixture,
  project,
  replicaOf,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// A block this replica lacks is read from the other replica's blockstore, as
// Bitswap would fetch it from a connected peer.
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

const path = '/partitioned-writers';

const set = (adapter, key, value) => (doc) => {
  if (adapter === 'yjs') doc.getMap('root').set(key, value);
  else (doc.root ??= {})[key] = value;
};

const keys = (fixture) => Object.keys(project(fixture).root ?? {});

const missing = (from, to) => {
  const held = new Set(keys(to));
  return keys(from).filter((key) => !held.has(key));
};

// One writer and either a second device of the same member or a second
// member, with the default compaction settings.
async function writers(adapter, members) {
  const vStore = new PeerBlockstore();
  const wStore = new PeerBlockstore();
  const identity = await signingIdentity();
  const v = await documentFixture({
    adapter,
    index: 1,
    identity,
    path,
    blockstore: vStore,
  });
  await v.document.change(set(adapter, 'base', 1));
  if (members === 1)
    return {
      v,
      vStore,
      w: await replicaOf(v, 2, { adapter, blockstore: wStore }),
      wStore,
    };
  const wIdentity = await signingIdentity();
  await v.document._writers.add(wIdentity.publicKey);
  v.document._invalidateWriterKeyCache();
  await v.document.change(set(adapter, 'base2', 1));
  const w = await documentFixture({
    adapter,
    index: 2,
    identity: wIdentity,
    path,
    blockstore: wStore,
    open: false,
  });
  w.document._writers.merge(v.document._writers.current());
  w.document._keychain.merge(v.document._keychain.history());
  await w.document._keychain.keys();
  const raw = await v.document._decryptGossipFrame(v.stats.lastFrame);
  assert.equal(
    await w.document.sync(v.serializer.deserializeSyncMessage(raw)),
    true,
  );
  await w.document.open();
  return { v, vStore, w, wStore };
}

// The latest snapshot and retained tree, as a catch-up reply or load
// response carries them, applied by a replica that holds nothing yet and
// fetches the blocks they cite from the source.
async function newcomer(adapter, source, sourceStore, index) {
  const blockstore = new PeerBlockstore();
  blockstore.peer = sourceStore;
  const replica = await documentFixture({
    adapter,
    index,
    identity: source.identity,
    path,
    blockstore,
    open: false,
  });
  replica.document._writers.merge(source.document._writers.current());
  replica.document._keychain.merge(source.document._keychain.history());
  await replica.document._keychain.keys();
  assert.equal(
    await replica.document.sync(
      await signedMessage(source, {
        changeId: source.document._lastSyncMessage.changeId,
        changes: source.document._lastSyncMessage.changes,
        snapshot: source.document._latestSnapshot,
      }),
    ),
    true,
  );
  return replica;
}

for (const adapter of ['yjs', 'automerge'])
  for (const members of [1, 2])
    test(`${adapter}: ${members === 1 ? 'two devices of one member' : 'two members'} that each crossed the depth bound while partitioned converge over catch-up`, async (t) => {
      const { v, vStore, w, wStore } = await writers(adapter, members);
      const replicas = [v, w];
      t.after(() => Promise.all(replicas.map((replica) => replica.close())));
      // Both pass the depth bound of 256, W with the higher compacted count.
      for (let i = 0; i < 270; i++)
        await v.document.change(set(adapter, `v${i}`, i));
      for (let i = 0; i < 300; i++)
        await w.document.change(set(adapter, `w${i}`, i));
      assert.notEqual(v.document._latestSnapshot, undefined);
      assert.notEqual(w.document._latestSnapshot, undefined);

      vStore.peer = wStore;
      wStore.peer = vStore;
      const deliver = (from, to) => async (topic, bytes) => {
        to.helia.libp2p.services.pubsub.dispatchEvent(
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
      v.setPublish(deliver(v, w));
      w.setPublish(deliver(w, v));
      // Both writers ask each other to catch up until each holds every edit
      // the other does.
      const converge = async () => {
        const deadline = Date.now() + 240_000;
        while (missing(v, w).length > 0 || missing(w, v).length > 0) {
          if (Date.now() > deadline)
            throw new Error(
              `W lacks ${missing(v, w).length} and V lacks ${missing(w, v).length} of the other's edits`,
            );
          for (const replica of [w, v]) {
            await replica.document.requestSync().catch(() => {});
            await delay(300);
          }
          await delay(2_000);
        }
      };

      await v.document.change(set(adapter, 'v-after', 1));
      await w.document.change(set(adapter, 'w-after', 1));
      await converge();

      // V keeps editing past its next depth-bound snapshot.
      const merged = v.document._latestSnapshot;
      for (let i = 0; i < 140; i++)
        await v.document.change(set(adapter, `vm${i}`, i));
      assert.notEqual(v.document._latestSnapshot, merged);
      await v.document.change(set(adapter, 'v-final', 1));
      await w.document.change(set(adapter, 'w-final', 1));
      await converge();
      for (const replica of replicas)
        assert.equal(
          replica.document._crdtProvider.hasPendingChanges(
            replica.document._document,
          ),
          false,
        );

      // Each writer serves both partitioned histories, and V its later edits.
      const partitioned = (key) => /^(v|w)\d+$/.test(key);
      const own = (key) => /^vm\d+$/.test(key);
      for (const [source, store, index, served] of [
        [v, vStore, 7, (key) => partitioned(key) || own(key)],
        [w, wStore, 8, partitioned],
      ]) {
        const replica = await newcomer(adapter, source, store, index);
        replicas.push(replica);
        assert.deepEqual(missing(source, replica).filter(served), []);
        assert.equal(
          keys(replica).filter(served).length,
          source === v ? 710 : 570,
        );
      }
    });
