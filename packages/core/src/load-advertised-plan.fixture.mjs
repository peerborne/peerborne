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
  syntheticText,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// The default load probe timeout and shared-protocol handler deadline.
const DEADLINE_MS = 5_000;
const BURST_FRAMES = 10;
const FRAME_MS = 600;
const ADVERTISED_RESPONSE_TTL_MS = 30_000;
const MAX_ADVERTISED_RESPONSES = 16;
const MAX_RESPONSES_PER_SIGNER = 4;
const MAX_ADVERTISED_RESPONSE_BYTES = 64 * 1024 * 1024;

const gcCompaction = {
  enabled: true,
  snapshotInterval: 1_000,
  minChangesBeforeSnapshot: 1,
  pruneAfterSnapshot: true,
  keepRecentNodes: 1,
  gcAfterPrune: true,
};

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
async function soleWriter(
  t,
  adapter,
  compaction = {},
  { writerCompaction = {}, devices: deviceCount = 1 } = {},
) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const path = `/load-advertised-plan/${adapter}`;
  const writer = await documentFixture({
    adapter,
    index: 1,
    path,
    compaction: writerCompaction,
  });
  fixtures.push(writer);
  const frames = [];
  writer.setPublish(async (_topic, bytes) => {
    frames.push(bytes.slice());
  });
  await set(writer, adapter, 'base', 0);
  const collaborator = await replicaOf(writer, 3, { adapter });
  fixtures.push(collaborator);
  const devices = [];
  for (let index = 0; index < deviceCount; index++) {
    const device = await documentFixture({
      adapter,
      index: index === 0 ? 2 : 10 + index,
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
    devices.push(device);
  }
  return { path, writer, collaborator, device: devices[0], devices, frames };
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
async function readersOfWriter(t, options = {}) {
  const adapter = 'yjs';
  const { path, writer, collaborator, device } = await soleWriter(
    t,
    adapter,
    { enabled: true },
    options,
  );
  const readers = [await signingIdentity(), await signingIdentity()];
  for (const reader of readers) await admit(writer, collaborator, reader);
  await writer.document.snapshot();
  const request = (identity, challenge = createInitialLoadChallenge()) =>
    loadRequest(writer, path, identity, challenge);
  const change = (key) => set(writer, adapter, key, 1);
  return { path, writer, collaborator, device, readers, request, change };
}

/** Have the writer's second device publish an ACL change the writer merges. */
async function remoteACLChange(writer, collaborator, kind, stage) {
  await publishACLChange(collaborator, kind, stage);
  assert.equal(
    await receiveEncrypted(writer, collaborator.stats.lastFrame),
    true,
  );
}

const admit = (writer, collaborator, reader) =>
  remoteACLChange(writer, collaborator, 'reader', (acl) =>
    acl.add(reader.publicKey),
  );

const revoke = (writer, collaborator, reader) =>
  remoteACLChange(writer, collaborator, 'reader', (acl) =>
    acl.remove(reader.publicKey),
  );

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
  await revoke(writer, collaborator, readers[0]);

  for (const handler of [
    'handleLoadRequestData',
    'handleSnapshotLoadRequestData',
  ])
    assert.equal(await servedDigest(writer, path, handler, asked), undefined);
});

test('an advertised plan is declined when an ACL change lands while it is being sent', async (t) => {
  const { path, writer, collaborator, readers, request } =
    await readersOfWriter(t);
  const asked = await request(readers[0]);
  await advertisedDigest(writer, asked);
  await publishACLChange(collaborator, 'reader', (acl) =>
    acl.remove(readers[1].publicKey),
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

for (const [name, apply] of [
  [
    'a reader removal',
    ({ writer, collaborator, readers }) =>
      revoke(writer, collaborator, readers[1]),
  ],
  [
    'a reader addition',
    async ({ writer, collaborator }) =>
      admit(writer, collaborator, await signingIdentity()),
  ],
  [
    'a writer addition',
    async ({ writer, collaborator }) => {
      const added = await signingIdentity();
      await remoteACLChange(writer, collaborator, 'writer', (acl) =>
        acl.add(added.publicKey),
      );
    },
  ],
  [
    'a history visibility change',
    ({ writer }) => {
      writer.document.historyVisibility = 'full_history';
    },
  ],
])
  test(`${name} after advertising invalidates the advertised plan`, async (t) => {
    const setup = await readersOfWriter(t);
    const { path, writer, readers, request } = setup;
    const asked = await request(readers[0]);
    await advertisedDigest(writer, asked);
    await apply(setup);

    assert.equal(writer.document._advertisedLoadResponseCache.size, 1);
    assert.notEqual(
      await servedDigest(writer, path, 'handleLoadRequestData', asked),
      undefined,
    );
    assert.equal(writer.document._advertisedLoadResponseCache.size, 0);
  });

test("an advertised plan is not served across a change to the application's security commitments", async (t) => {
  const { path, writer, readers, request } = await readersOfWriter(t);
  const asked = await request(readers[0]);
  await advertisedDigest(writer, asked);
  const policy = writer.document.swarm._loadTrustPolicy;
  writer.document.swarm._loadTrustPolicy = Object.freeze({
    resolveLoadSecurityCommitments: () => ({
      ...policy.resolveLoadSecurityCommitments(),
      epoch: 1n,
    }),
  });

  const message = await serve(writer, 'handleLoadRequestData', asked);
  assert.equal(message.loadSecurityState.epoch, 1n);
  assert.equal(writer.document._advertisedLoadResponseCache.size, 0);
});

test('a doc-load during an ACL merge waits for it and does not serve the plan advertised before it', async (t) => {
  const { path, writer, collaborator, readers, request } =
    await readersOfWriter(t);
  const asked = await request(readers[0]);
  const digest = await advertisedDigest(writer, asked);
  await publishACLChange(collaborator, 'reader', (acl) =>
    acl.remove(readers[1].publicKey),
  );
  const removal = collaborator.stats.lastFrame;
  const acl = writer.document._readers;
  const merge = acl.merge.bind(acl);
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let merging = false;
  acl.merge = async (changes) => {
    merging = true;
    await gate;
    return merge(changes);
  };
  const queue = writer.document._mutationQueue;
  const runNext = queue.runNext.bind(queue);
  queue.runNext = (operation) => {
    release();
    return runNext(operation);
  };
  t.after(() => {
    acl.merge = merge;
    queue.runNext = runNext;
  });

  const applying = receiveEncrypted(writer, removal);
  let served;
  try {
    for (let i = 0; i < 1_000 && !merging; i++) await delay(1);
    assert.equal(merging, true);
    served = await servedDigest(writer, path, 'handleLoadRequestData', asked);
  } finally {
    release();
  }
  assert.equal(await applying, true);

  assert.notEqual(served, undefined);
  assert.notEqual(served, digest);
});

test('a plan captured ahead of a queued ACL change is not served after it applies', async (t) => {
  const { path, writer, collaborator, readers, request } =
    await readersOfWriter(t);
  await publishACLChange(collaborator, 'reader', (acl) =>
    acl.remove(readers[1].publicKey),
  );
  const removal = collaborator.stats.lastFrame;
  let release;
  const held = writer.document._mutationQueue.run(
    () => new Promise((resolve) => (release = resolve)),
  );
  const applying = receiveEncrypted(writer, removal);
  const asked = await request(readers[0]);
  const advertising = advertisedDigest(writer, asked);
  await delay(20);
  release();
  await held;
  const digest = await advertising;
  assert.equal(await applying, true);

  const served = await servedDigest(
    writer,
    path,
    'handleLoadRequestData',
    asked,
  );
  assert.notEqual(served, undefined);
  assert.notEqual(served, digest);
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

test("a flood of advertise requests stays bounded and does not evict another requester's plan", async (t) => {
  const { path, writer, readers, request, change } = await readersOfWriter(t);
  const responses = () => writer.document._advertisedLoadResponseCache;
  const victim = await request(writer.identity);
  const victimDigest = await advertisedDigest(writer, victim);
  let last;
  let digest;
  for (let i = 0; i < 4 * MAX_ADVERTISED_RESPONSES; i++) {
    last = await request(readers[i % 2]);
    digest = await advertisedDigest(writer, last);
    assert.ok(responses().size <= 1 + 2 * MAX_RESPONSES_PER_SIGNER);
    assert.ok(responses()._budget.byteLength <= MAX_ADVERTISED_RESPONSE_BYTES);
    assert.equal(responses().preparing, 0);
  }
  assert.equal(responses().size, 1 + 2 * MAX_RESPONSES_PER_SIGNER);
  await change('after');
  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', last),
    digest,
  );
  assert.equal(
    await servedDigest(writer, path, 'handleLoadRequestData', victim),
    victimDigest,
  );
});

test("a requester's advertisements beyond its limit are answered, displacing its oldest in preparation", async (t) => {
  const { writer, readers, request } = await readersOfWriter(t);
  const sign = writer.document._signAsWriterUnconditional.bind(writer.document);
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  writer.document._signAsWriterUnconditional = async (...args) => {
    await gate;
    return sign(...args);
  };
  const preparing = () =>
    writer.document._advertisedLoadResponseCache?.preparing ?? 0;
  const requests = [];
  const advertisements = [];
  try {
    for (let index = 0; index <= MAX_RESPONSES_PER_SIGNER; index++) {
      const asked = await request(readers[0]);
      requests.push(asked);
      const expected = Math.min(index + 1, MAX_RESPONSES_PER_SIGNER);
      advertisements.push(
        serve(writer, 'handleSecurityAdvertiseRequestData', asked),
      );
      for (let i = 0; i < 1_000 && preparing() !== expected; i++)
        await delay(1);
      assert.equal(preparing(), expected);
      await delay(5);
    }
    assert.equal(preparing(), MAX_RESPONSES_PER_SIGNER);
  } finally {
    release();
  }
  for (const advertisement of await Promise.all(advertisements))
    assert.notEqual(advertisement, undefined);

  const responses = writer.document._advertisedLoadResponseCache;
  const retained = (asked) =>
    responses.has(hex(asked.loadChallenge), asked.signature);
  assert.equal(retained(requests[0]), false);
  for (const asked of requests.slice(1)) assert.equal(retained(asked), true);
  assert.equal(responses.preparing, 0);
});

test('more devices of one writer than its per-key limit load from it at once', async (t) => {
  const { writer, devices } = await soleWriter(
    t,
    'yjs',
    {},
    {
      devices: MAX_RESPONSES_PER_SIGNER + 2,
    },
  );
  const sign = writer.document._signAsWriterUnconditional.bind(writer.document);
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  writer.document._signAsWriterUnconditional = async (...args) => {
    await gate;
    return sign(...args);
  };
  const advertise = writer.document.handleSecurityAdvertiseRequestData.bind(
    writer.document,
  );
  let advertising = 0;
  writer.document.handleSecurityAdvertiseRequestData = (...args) => {
    advertising++;
    return advertise(...args);
  };
  const loads = devices.map((device) =>
    device.document.open().catch((error) => error),
  );
  try {
    for (let i = 0; i < 1_000 && advertising < devices.length; i++)
      await delay(1);
    assert.equal(advertising, devices.length);
    await delay(20);
  } finally {
    release();
  }
  for (const loaded of await Promise.all(loads)) assert.equal(loaded, true);
  for (const device of devices)
    assert.deepEqual(contents(device), contents(writer));
});

test('an advertisement still being prepared when the document closes retains nothing', async (t) => {
  const { writer, readers, request } = await readersOfWriter(t);
  const sign = writer.document._signAsWriterUnconditional.bind(writer.document);
  let signed = 0;
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let paused;
  const pausedPromise = new Promise((resolve) => (paused = resolve));
  writer.document._signAsWriterUnconditional = async (...args) => {
    if (++signed === 2) {
      paused();
      await gate;
    }
    return sign(...args);
  };
  const advertising = serve(
    writer,
    'handleSecurityAdvertiseRequestData',
    await request(readers[0]),
  ).catch(() => undefined);
  let responses;
  try {
    assert.equal(
      await Promise.race([pausedPromise, delay(5_000).then(() => 'timeout')]),
      undefined,
    );
    responses = writer.document._advertisedLoadResponseCache;
    await writer.document.close();
  } finally {
    release();
  }
  await advertising;

  assert.equal(responses.size, 0);
  assert.equal(responses.preparing, 0);
  assert.equal(responses._budget.byteLength, 0);
});

test("a node's documents share one advertised-response budget", async (t) => {
  const { writer } = await readersOfWriter(t);
  const other = writer.document.swarm.doc('/load-advertised-plan/other');
  assert.equal(
    other._advertisedLoadResponses()._budget,
    writer.document._advertisedLoadResponses()._budget,
  );
});

test('a writer collecting garbage under a stream of advertise requests keeps the blocks its advertised plan names and deletes the others', async (t) => {
  const { writer, device, readers, request, change } = await readersOfWriter(
    t,
    { writerCompaction: gcCompaction },
  );
  for (let i = 0; i < 4; i++) await change(`kept${i}`);
  const document = writer.document;
  const owned = (cids) => cids.filter((cid) => document._ownBlocks.has(cid));
  const blockstore = document.swarm.heliaNode.blockstore;
  const remove = blockstore.delete.bind(blockstore);
  let advertised = [];
  const pruned = [];
  let flooding = false;
  afterAdvertising(writer, async () => {
    if (flooding) return;
    flooding = true;
    advertised = owned(
      document._loadResponseFootprint(document._captureLoadResponseState())
        .cids,
    );
    for (let i = 0; i < 10; i++) {
      await change(`pruned${i}`);
      pruned.push(document._lastSyncMessage.changeId);
    }
    // Deletions wait until the advertise requests are under way, so the
    // collection runs while their responses are captured and retained.
    let releaseDeletions;
    const deletions = new Promise((resolve) => (releaseDeletions = resolve));
    blockstore.delete = async (...args) => {
      await deletions;
      return remove(...args);
    };
    await document.snapshot();
    const flood = Array.from({ length: 6 }, async (_, i) =>
      advertisedDigest(writer, await request(readers[i % 2])).catch(
        () => undefined,
      ),
    );
    await delay(20);
    releaseDeletions();
    await document.collectGarbage();
    await Promise.all(flood);
  });
  t.after(() => {
    blockstore.delete = remove;
  });

  assert.equal(await device.document.open(), true);
  assert.ok(advertised.length > 1);
  for (const cid of advertised)
    assert.equal(await document._holdsBlock(cid), true);
  const kept = new Set([
    ...document._loadResponseFootprint(document._captureLoadResponseState())
      .cids,
    ...document._recentTips.map(({ cid }) => cid),
    ...document._advertisedLoadResponseCache.protectedCids(),
  ]);
  const collectable = pruned.filter((cid) => !kept.has(cid));
  assert.ok(collectable.length >= 3);
  for (const cid of collectable)
    assert.equal(await document._holdsBlock(cid), false);
});

test('a writer whose state exceeds twice the load limit declines advertisements and loads with the size warning', async (t) => {
  const { path, writer } = await soleWriter(t, 'yjs');
  for (let i = 0; i < 19; i++)
    await set(writer, 'yjs', `large${i}`, syntheticText(1_200_000, i));
  await writer.document.snapshot();
  const warn = console.warn;
  const error = console.error;
  const warnings = [];
  const errors = [];
  console.warn = (...args) => warnings.push(args.join(' '));
  console.error = (...args) => errors.push(args.join(' '));
  t.after(() => {
    console.warn = warn;
    console.error = error;
  });

  for (const handler of [
    'handleSecurityAdvertiseRequestData',
    'handleSnapshotLoadRequestData',
    'handleLoadRequestData',
  ]) {
    const response = await serve(
      writer,
      handler,
      await loadRequest(
        writer,
        path,
        writer.identity,
        createInitialLoadChallenge(),
      ),
    );
    assert.equal(response, undefined, handler);
  }

  const size = /is (\d+) bytes, over the 10485760-byte load limit/;
  const sizes = warnings
    .filter((line) => size.test(line))
    .map((line) => Number(size.exec(line)[1]));
  assert.equal(sizes.length, 3, warnings.join('\n'));
  for (const bytes of sizes) assert.ok(bytes > 20 * 1024 * 1024);
  assert.deepEqual(errors, []);
  assert.equal(writer.document._advertisedLoadResponseCache.size, 0);
});
