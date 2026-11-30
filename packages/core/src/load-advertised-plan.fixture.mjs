import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import {
  createInitialLoadChallenge,
  initialLoadRequestSignaturePayload,
  loadAdvertisementHash,
} from '@peerborne/core';
import {
  documentFixture,
  linkLoads,
  project,
  publishACLChange,
  receiveEncrypted,
  replicaOf,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// The default load probe timeout and shared-protocol handler deadline.
const DEADLINE_MS = 5_000;
const BURST_FRAMES = 10;
const FRAME_MS = 600;
const ADVERTISED_RESPONSE_TTL_MS = 30_000;
const MAX_ADVERTISED_RESPONSES = 16;
const MAX_ADVERTISED_RESPONSE_BYTES = 32 * 1024 * 1024;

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

const pending = (fixture) =>
  fixture.document._crdtProvider.hasPendingChanges?.(
    fixture.document._document,
  ) === true;

/**
 * A sole writer, a second device of it that edits as a collaborator, and a
 * third device that loads the document from the writer alone.
 */
async function soleWriter(t, adapter, compaction = {}) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const path = `/load-advertised-plan/${adapter}`;
  const writer = await documentFixture({ adapter, index: 1, path });
  fixtures.push(writer);
  const frames = [];
  writer.setPublish(async (_topic, bytes) => {
    frames.push(bytes.slice());
  });
  await set(writer, adapter, 'base', 0);
  const collaborator = await replicaOf(writer, 3, { adapter });
  fixtures.push(collaborator);
  const device = await documentFixture({
    adapter,
    index: 2,
    identity: writer.identity,
    path,
    compaction,
    open: false,
  });
  fixtures.push(device);
  device.document._writers.merge(writer.document._writers.current());
  device.document._keychain.merge(writer.document._keychain.history());
  await device.document._keychain.keys();
  linkLoads(device, writer);
  fetchesFrom(device, collaborator);
  return { path, writer, collaborator, device, frames };
}

/**
 * Let `loader` read a block it lacks from `holder`, as Bitswap would from a
 * connected peer, without making `holder` a load responder. A writer's
 * served tree can name a collaborator's change that only its author stores.
 */
function fetchesFrom(loader, holder) {
  const blockstore = loader.document.swarm.heliaNode.blockstore;
  const get = blockstore.get.bind(blockstore);
  blockstore.get = async function* (cid, options) {
    if (!(await blockstore.has(cid)) && (await holder.blockstore.has(cid))) {
      yield* holder.blockstore.get(cid, options);
      return;
    }
    yield* get(cid, options);
  };
}

/** Count the load protocols `fixture` serves and how long each takes. */
function served(fixture) {
  const calls = {};
  const durations = [];
  for (const name of [
    'handleSecurityAdvertiseRequestData',
    'handleSnapshotLoadRequestData',
    'handleLoadRequestData',
  ]) {
    const handle = fixture.document[name].bind(fixture.document);
    calls[name] = 0;
    fixture.document[name] = async (...args) => {
      calls[name]++;
      const started = performance.now();
      try {
        return await handle(...args);
      } finally {
        durations.push(performance.now() - started);
      }
    };
  }
  return { calls, durations };
}

/** Run `between` after each advertisement the writer answers. */
function afterAdvertising(fixture, between) {
  const advertise = fixture.document.handleSecurityAdvertiseRequestData.bind(
    fixture.document,
  );
  fixture.document.handleSecurityAdvertiseRequestData = async (...args) => {
    await advertise(...args);
    await between();
  };
}

for (const adapter of ['automerge', 'yjs', 'loro']) {
  for (const protocol of ['doc-load', 'snapshot-load']) {
    test(`${adapter}: a ${protocol} from a writer that applies changes after advertising serves the advertised state and converges`, async (t) => {
      const snapshots = protocol === 'snapshot-load';
      const { writer, collaborator, device, frames } = await soleWriter(
        t,
        adapter,
        snapshots ? { enabled: true } : {},
      );
      if (snapshots) await writer.document.snapshot();
      const advertised = contents(writer);
      const later = [];
      afterAdvertising(writer, async () => {
        const before = frames.length;
        await set(writer, adapter, 'local', 1);
        later.push(...frames.slice(before));
        await set(collaborator, adapter, 'remote', 2);
        later.push(collaborator.stats.lastFrame);
        assert.equal(
          await receiveEncrypted(writer, collaborator.stats.lastFrame),
          true,
        );
      });
      const { calls } = served(writer);

      assert.equal(await device.document.open(), true);
      assert.deepEqual(contents(device), advertised);
      assert.equal(calls.handleSecurityAdvertiseRequestData, 1);
      assert.equal(calls.handleSnapshotLoadRequestData, snapshots ? 1 : 0);
      assert.equal(calls.handleLoadRequestData, snapshots ? 0 : 1);

      for (const frame of later)
        assert.equal(await receiveEncrypted(device, frame), true);
      assert.deepEqual(contents(device), contents(writer));
      assert.deepEqual(contents(device), {
        ...advertised,
        local: 1,
        remote: 2,
      });
      assert.equal(pending(device), false);
    });
  }

  test(`${adapter}: a writer applying a burst of frames serves a load ahead of the frames still queued, within the deadline`, async (t) => {
    const { writer, collaborator, device } = await soleWriter(t, adapter);
    const burst = [];
    for (let i = 0; i < BURST_FRAMES; i++) {
      await set(collaborator, adapter, `burst${i}`, i);
      burst.push(collaborator.stats.lastFrame);
    }
    // Each frame holds the state queue for a fixed time, so the burst takes
    // longer to drain than the load deadline.
    let applied = 0;
    const syncUnlocked = writer.document._syncUnlocked.bind(writer.document);
    writer.document._syncUnlocked = async (...args) => {
      await delay(FRAME_MS);
      try {
        return await syncUnlocked(...args);
      } finally {
        applied++;
      }
    };
    const draining = Promise.all(
      burst.map((frame) => receiveEncrypted(writer, frame)),
    );
    const { calls, durations } = served(writer);

    const loaded = await device.document.open().catch((error) => error);
    const appliedWhenLoaded = applied;
    await draining;

    assert.equal(loaded, true);
    assert.ok(
      appliedWhenLoaded < BURST_FRAMES / 2,
      `the load waited for ${appliedWhenLoaded} of ${BURST_FRAMES} frames`,
    );
    assert.equal(calls.handleSecurityAdvertiseRequestData, 1);
    assert.equal(calls.handleLoadRequestData, 1);
    assert.ok(
      Math.max(...durations) < DEADLINE_MS,
      `a response took ${Math.round(Math.max(...durations))} ms`,
    );
    for (const frame of burst) await receiveEncrypted(device, frame);
    assert.deepEqual(contents(device), contents(writer));
    assert.equal(
      contents(writer)[`burst${BURST_FRAMES - 1}`],
      BURST_FRAMES - 1,
    );
    assert.equal(pending(device), false);
  });
}

/** Sign a load request for `writer` as `identity`. */
async function loadRequest(writer, path, identity, challenge) {
  const responder = writer.helia.libp2p.peerId.toString();
  const signature = writer.document._serializeSignature(
    await writer.auth.sign(
      initialLoadRequestSignaturePayload(path, challenge, responder),
      identity.privateKey,
    ),
  );
  return { documentId: path, loadChallenge: challenge, responder, signature };
}

/** Call a load handler of `writer` and decrypt its response, if any. */
async function serve(writer, handler, request) {
  const chunks = [];
  await writer.document[handler](request, {
    send: (chunk) => {
      chunks.push(new Uint8Array(chunk));
      return true;
    },
    onDrain: async () => {},
    close: async () => {},
  });
  if (chunks.length === 0) return undefined;
  const bytes = new Uint8Array(Buffer.concat(chunks));
  const keyIDLength = writer.document._keychainProvider.keyIDLength;
  const header = keyIDLength + writer.auth.nonceBytes;
  const keyID = bytes.slice(0, keyIDLength);
  const plaintext = await writer.auth.decrypt(
    bytes.slice(header),
    writer.document._keychain.getKey(keyID),
    bytes.slice(keyIDLength, header),
    writer.document._payloadAAD(keyID, 'response'),
  );
  return writer.serializer.deserializeSyncMessage(plaintext);
}

const hex = (bytes) => Buffer.from(bytes).toString('hex');

async function advertisedDigest(writer, request) {
  return hex(
    (await serve(writer, 'handleSecurityAdvertiseRequestData', request))
      .tipsHash,
  );
}

/** The digest a loader derives from a served load response. */
async function servedDigest(writer, path, handler, request) {
  const message = await serve(writer, handler, request);
  if (message === undefined) return undefined;
  return hex(
    await loadAdvertisementHash(
      path,
      message.tips,
      message.loadSecurityState,
      await writer.document._loadResponseManifestHash(message),
    ),
  );
}

/** A writer with two readers that its second device admitted. */
async function readersOfWriter(t) {
  const adapter = 'yjs';
  const { path, writer, collaborator, device } = await soleWriter(t, adapter, {
    enabled: true,
  });
  const readers = [await signingIdentity(), await signingIdentity()];
  for (const reader of readers) {
    await publishACLChange(collaborator, 'reader', (acl) =>
      acl.add(reader.publicKey),
    );
    assert.equal(
      await receiveEncrypted(writer, collaborator.stats.lastFrame),
      true,
    );
  }
  await writer.document.snapshot();
  assert.ok(device);
  const request = (identity, challenge = createInitialLoadChallenge()) =>
    loadRequest(writer, path, identity, challenge);
  const change = (key) => set(writer, adapter, key, 1);
  return { path, writer, collaborator, readers, request, change };
}

test('a doc-load and snapshot-load for an advertised request return its digest after the writer changes', async (t) => {
  const { path, writer, readers, request, change } = await readersOfWriter(t);
  const asked = await request(readers[0]);
  const digest = await advertisedDigest(writer, asked);
  await change('after');

  assert.equal(
    await servedDigest(writer, path, 'handleSnapshotLoadRequestData', asked),
    digest,
  );
  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', asked),
    digest,
  );
});

test('an advertised plan is not served to another requester or for another challenge', async (t) => {
  const { path, writer, readers, request, change } = await readersOfWriter(t);
  const asked = await request(readers[0]);
  const digest = await advertisedDigest(writer, asked);
  await change('after');

  const otherRequester = await request(readers[1], asked.loadChallenge);
  const otherChallenge = await request(readers[0]);
  for (const handler of [
    'handleLoadRequestData',
    'handleSnapshotLoadRequestData',
  ]) {
    for (const other of [otherRequester, otherChallenge]) {
      const fresh = await servedDigest(writer, path, handler, other);
      assert.notEqual(fresh, undefined);
      assert.notEqual(fresh, digest);
    }
  }
  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', asked),
    digest,
  );
});

test('an advertised plan is not served after the requester loses access', async (t) => {
  const { path, writer, collaborator, readers, request } =
    await readersOfWriter(t);
  const asked = await request(readers[0]);
  await advertisedDigest(writer, asked);
  await publishACLChange(collaborator, 'reader', (acl) =>
    acl.remove(readers[0].publicKey),
  );
  assert.equal(
    await receiveEncrypted(writer, collaborator.stats.lastFrame),
    true,
  );

  for (const handler of [
    'handleLoadRequestData',
    'handleSnapshotLoadRequestData',
  ])
    assert.equal(await servedDigest(writer, path, handler, asked), undefined);
});

test('an advertised plan is not sent once the requester loses access while it is being sent', async (t) => {
  const { path, writer, collaborator, readers, request } =
    await readersOfWriter(t);
  const asked = await request(readers[0]);
  await advertisedDigest(writer, asked);
  await publishACLChange(collaborator, 'reader', (acl) =>
    acl.remove(readers[0].publicKey),
  );
  const removal = collaborator.stats.lastFrame;
  const encrypt = writer.auth.encrypt;
  let removed = false;
  writer.auth.encrypt = async function (...args) {
    if (!removed) {
      removed = true;
      assert.equal(await receiveEncrypted(writer, removal), true);
    }
    return encrypt.apply(this, args);
  };
  t.after(() => {
    writer.auth.encrypt = encrypt;
  });

  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', asked),
    undefined,
  );
  assert.equal(removed, true);
});

test('an ACL change after advertising invalidates the advertised plan for every requester', async (t) => {
  const { path, writer, collaborator, readers, request } =
    await readersOfWriter(t);
  const asked = await request(readers[0]);
  const digest = await advertisedDigest(writer, asked);
  await publishACLChange(collaborator, 'reader', (acl) =>
    acl.remove(readers[1].publicKey),
  );
  assert.equal(
    await receiveEncrypted(writer, collaborator.stats.lastFrame),
    true,
  );

  const fresh = await servedDigest(
    writer,
    path,
    'handleLoadRequestData',
    asked,
  );
  assert.notEqual(fresh, undefined);
  assert.notEqual(fresh, digest);
  assert.equal(writer.document._advertisedLoadResponseCache.size, 0);
});

test('an advertised plan is not served after its TTL', async (t) => {
  const { path, writer, readers, request, change } = await readersOfWriter(t);
  const now = performance.now.bind(performance);
  let skew = 0;
  performance.now = () => now() + skew;
  t.after(() => {
    performance.now = now;
  });
  const asked = await request(readers[0]);
  const digest = await advertisedDigest(writer, asked);
  await change('after');

  skew = ADVERTISED_RESPONSE_TTL_MS - 1_000;
  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', asked),
    digest,
  );
  skew = ADVERTISED_RESPONSE_TTL_MS;
  const fresh = await servedDigest(
    writer,
    path,
    'handleLoadRequestData',
    asked,
  );
  assert.notEqual(fresh, undefined);
  assert.notEqual(fresh, digest);
});

test('advertised plans stay bounded under a flood of advertise requests', async (t) => {
  const { path, writer, readers, request, change } = await readersOfWriter(t);
  const responses = () => writer.document._advertisedLoadResponseCache;
  let last;
  let digest;
  for (let i = 0; i < 4 * MAX_ADVERTISED_RESPONSES; i++) {
    last = await request(readers[i % 2]);
    digest = await advertisedDigest(writer, last);
    assert.ok(responses().size <= MAX_ADVERTISED_RESPONSES);
    assert.ok(responses().byteLength <= MAX_ADVERTISED_RESPONSE_BYTES);
    assert.equal(responses().isPreparing(), false);
  }
  assert.equal(responses().size, MAX_ADVERTISED_RESPONSES);
  await change('after');
  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', last),
    digest,
  );
});
