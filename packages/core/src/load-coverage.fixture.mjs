import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  createInitialLoadChallenge,
  initialLoadRequestSignaturePayload,
} from '@peerborne/core';
import {
  documentFixture,
  linkLoads,
  project,
  publishACLChange,
  publishedMessage,
  replicaOf,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

// The default load probe timeout and shared-protocol handler deadline.
const DEADLINE_MS = 5_000;
const FLOOD = 24;
const INLINE_MS = 1_000;
const MIN_SPACING_MS = 1_000;
const SPACING_FACTOR = 4;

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

const pending = (fixture) =>
  fixture.document._crdtProvider.hasPendingChanges?.(
    fixture.document._document,
  ) === true;

async function until(label, predicate, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(20);
  }
}

/**
 * Two devices of one writer sharing a block store, as two tabs of one origin
 * do. The second, `holder`, adopts the first's pruned tree under a snapshot
 * it never receives, so it holds changes that neither its tree nor its own
 * snapshot conveys, and needs a snapshot that covers them to serve every
 * change it holds. `checkpoint` predates those changes; `reader` may load
 * the document.
 */
async function adoptedTree(t, adapter) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const stores = {
    blockstore: new MemoryBlockstore(),
    datastore: new MemoryDatastore(),
  };
  const source = await documentFixture({
    adapter,
    index: 1,
    compaction,
    ...stores,
  });
  fixtures.push(source);
  await set(source, adapter, 'base', 0);
  const checkpoint = await source.document.exportPlaintextCheckpoint();
  const holder = await replicaOf(source, 2, { adapter, ...stores });
  fixtures.push(holder);
  const reader = await signingIdentity();
  await publishACLChange(source, 'reader', (acl) => acl.add(reader.publicKey));
  assert.equal(
    await holder.document.sync(await publishedMessage(source)),
    true,
  );

  await set(source, adapter, 'k0', 0);
  await source.document.snapshot();
  assert.equal(
    await holder.document.sync(
      await signedMessage(source, {
        changeId: source.document._lastSyncMessage.changeId,
        changes: source.document._lastSyncMessage.changes,
        snapshot: source.document._latestSnapshot,
      }),
    ),
    true,
  );
  let round = 0;
  const adoptPrunedTree = async () => {
    round++;
    for (let i = 0; i < 6; i++) {
      await set(source, adapter, `x${round}_${i}`, i);
      assert.equal(
        await holder.document.sync(await publishedMessage(source)),
        true,
      );
    }
    await source.document.snapshot();
    await set(source, adapter, `y${round}`, round);
    assert.equal(
      await holder.document.sync(await publishedMessage(source)),
      true,
    );
    assert.equal(
      holder.document._lastSyncMessage.changeId,
      source.document._lastSyncMessage.changeId,
    );
    assert.ok((await holder.document._unservableChanges(true)) > 0);
  };
  await adoptPrunedTree();
  return {
    stores,
    fixtures,
    source,
    holder,
    reader,
    checkpoint,
    adoptPrunedTree,
  };
}

/** Record each snapshot `fixture` takes, optionally holding it at a gate. */
function snapshots(fixture, { before } = {}) {
  const taken = [];
  let gate;
  const snapshotUnlocked = fixture.document._snapshotUnlocked.bind(
    fixture.document,
  );
  fixture.document._snapshotUnlocked = async (...args) => {
    const entry = { started: performance.now() };
    taken.push(entry);
    await before?.();
    await gate?.promise;
    try {
      return await snapshotUnlocked(...args);
    } finally {
      entry.finished = performance.now();
    }
  };
  return {
    taken,
    hold() {
      let release;
      gate = { promise: new Promise((resolve) => (release = resolve)) };
      gate.release = release;
    },
    release() {
      gate?.release();
      gate = undefined;
    },
  };
}

/** Time each security advertisement `fixture` answers. */
function advertising(fixture) {
  const durations = [];
  const handle = fixture.document.handleSecurityAdvertiseRequestData.bind(
    fixture.document,
  );
  fixture.document.handleSecurityAdvertiseRequestData = async (...args) => {
    const started = performance.now();
    try {
      return await handle(...args);
    } finally {
      durations.push(performance.now() - started);
    }
  };
  return durations;
}

const coverageSettled = (fixture) =>
  fixture.document._loadCoverageRequestedAt === undefined &&
  fixture.document._loadCoverage === undefined &&
  fixture.document._loadCoverageTimer === undefined;

async function loadRequest(holder, identity) {
  const path = holder.document.documentPath;
  const challenge = createInitialLoadChallenge();
  const responder = holder.helia.libp2p.peerId.toString();
  const signature = holder.document._serializeSignature(
    await holder.auth.sign(
      initialLoadRequestSignaturePayload(path, challenge, responder),
      identity.privateKey,
    ),
  );
  return { documentId: path, loadChallenge: challenge, responder, signature };
}

/** Have `holder` answer `request` with `handler`; the response, or undefined. */
async function respond(holder, handler, request) {
  const chunks = [];
  const stream = {
    send: (chunk) => {
      chunks.push(new Uint8Array(chunk));
      return true;
    },
    onDrain: async () => {},
    close: async () => {},
  };
  await handler.call(
    holder.document,
    request,
    stream,
    undefined,
    async () => {},
  );
  if (chunks.length === 0) return undefined;
  const bytes = new Uint8Array(Buffer.concat(chunks));
  const keyIDLength = holder.document._keychainProvider.keyIDLength;
  const header = keyIDLength + holder.auth.nonceBytes;
  const keyID = bytes.slice(0, keyIDLength);
  const plaintext = await holder.auth.decrypt(
    bytes.slice(header),
    holder.document._keychain.getKey(keyID),
    bytes.slice(keyIDLength, header),
    holder.document._payloadAAD(keyID, 'response'),
  );
  return holder.serializer.deserializeSyncMessage(plaintext);
}

/** Ask `holder` for a security advertisement; its digest, or undefined. */
async function advertise(holder, request) {
  const response = await respond(
    holder,
    holder.document.handleSecurityAdvertiseRequestData,
    request,
  );
  return response && Buffer.from(response.tipsHash).toString('hex');
}

const catchUp = (holder, request) =>
  respond(holder, holder.document.handleInvitationCatchUpRequestData, request);

const flood = async (holder, identity) =>
  Promise.all(
    Array.from({ length: FLOOD }, async () =>
      advertise(holder, await loadRequest(holder, identity)),
    ),
  );

for (const adapter of ['automerge', 'yjs']) {
  test(`${adapter}: a writer whose snapshots outlast a load request serves the probe and load without one, then covers what it held back`, async (t) => {
    const { stores, fixtures, source, holder, checkpoint } = await adoptedTree(
      t,
      adapter,
    );
    const expected = contents(holder);
    await source.close();
    fixtures.splice(fixtures.indexOf(source), 1);
    const loader = await documentFixture({
      adapter,
      index: 3,
      identity: source.identity,
      path: source.document.documentPath,
      open: false,
      ...stores,
    });
    fixtures.push(loader);
    await loader.document.restorePlaintextCheckpoint(checkpoint);
    await loader.document.open();
    linkLoads(loader, holder);
    // Its snapshots take longer than a load request may, as those of a large
    // Automerge document on a busy machine do.
    holder.document._lastSnapshotMs = DEADLINE_MS + 1_000;
    const { taken } = snapshots(holder, {
      before: () => delay(DEADLINE_MS + 1_000),
    });
    const durations = advertising(holder);

    assert.equal(await loader.document.load(), true);
    assert.equal(durations.length, 1);
    assert.ok(
      durations[0] < DEADLINE_MS,
      `the advertisement took ${Math.round(durations[0])} ms`,
    );
    assert.equal(taken.length, 0);
    assert.notDeepEqual(contents(loader), expected);

    await until('the covering snapshot', () => coverageSettled(holder));
    assert.equal(taken.length, 1);
    assert.equal(await loader.document.load(), true);
    assert.equal(durations.length, 2);
    assert.ok(
      durations[1] < DEADLINE_MS,
      `the advertisement took ${Math.round(durations[1])} ms`,
    );
    assert.equal(taken.length, 1);
    assert.deepEqual(contents(loader), expected);
    assert.equal(pending(loader), false);
  });
}

test('a probe that waited for the state queue serves what it can instead of taking a snapshot', async (t) => {
  const { holder, reader } = await adoptedTree(t, 'automerge');
  const placeholder = await documentFixture({
    adapter: 'automerge',
    index: 9,
    open: false,
  });
  t.after(() => placeholder.close().catch(() => {}));
  linkLoads(placeholder, holder);
  const { taken } = snapshots(holder);

  const busy = holder.document._runStateMutation(() => delay(INLINE_MS + 500));
  const digest = await advertise(holder, await loadRequest(holder, reader));
  await busy;
  assert.notEqual(digest, undefined);
  assert.equal(taken.length, 0);
  assert.equal(coverageSettled(holder), false);

  await until('the covering snapshot', () => coverageSettled(holder));
  assert.equal(taken.length, 1);
  assert.equal(await holder.document._unservableChanges(true), 0);
  assert.notEqual(
    await advertise(holder, await loadRequest(holder, reader)),
    digest,
  );
  assert.equal(taken.length, 1);
});

test('an invitation catch-up right after a covering snapshot still takes the snapshot it needs', async (t) => {
  const { holder, reader, adoptPrunedTree } = await adoptedTree(t, 'automerge');
  const placeholder = await documentFixture({
    adapter: 'automerge',
    index: 9,
    open: false,
  });
  t.after(() => placeholder.close().catch(() => {}));
  linkLoads(placeholder, holder);
  const { taken, hold, release } = snapshots(holder);

  hold();
  const probing = advertise(holder, await loadRequest(holder, reader));
  await until('the covering snapshot to start', () => taken.length === 1);
  await delay(1_500);
  release();
  assert.notEqual(await probing, undefined);
  await adoptPrunedTree();
  assert.ok(Date.now() < holder.document._loadCoverageNotBefore);

  const reply = await catchUp(holder, await loadRequest(holder, reader));
  assert.notEqual(reply, undefined);
  assert.equal(
    reply.snapshot?.lastChangeNodeCID,
    holder.document._lastSyncMessage.changeId,
  );
  assert.equal(taken.length, 2);
  assert.equal(await holder.document._unservableChanges(true), 0);
  assert.equal(taken.length, 2);
  assert.equal(await holder.document._unservableChanges(true), 0);
});

test('a probe whose tree cites blocks the writer does not store takes the snapshot, at most once per spacing', async (t) => {
  const { holder, reader, adoptPrunedTree } = await adoptedTree(t, 'automerge');
  const placeholder = await documentFixture({
    adapter: 'automerge',
    index: 9,
    open: false,
  });
  t.after(() => placeholder.close().catch(() => {}));
  linkLoads(placeholder, holder);
  holder.document._lastSnapshotMs = DEADLINE_MS + 1_000;
  holder.document._holdsBlock = async () => false;
  assert.ok((await holder.document._unservableChanges(false)) > 0);
  const { taken } = snapshots(holder, { before: () => delay(1_500) });

  const covered = await advertise(holder, await loadRequest(holder, reader));
  assert.notEqual(covered, undefined);
  assert.equal(taken.length, 1);

  await adoptPrunedTree();
  assert.ok((await holder.document._unservableChanges(false)) > 0);
  assert.equal(
    await advertise(holder, await loadRequest(holder, reader)),
    undefined,
  );
  assert.equal(taken.length, 1);
  await until('the covering snapshot', () => coverageSettled(holder));
  assert.equal(taken.length, 2);
  const later = await advertise(holder, await loadRequest(holder, reader));
  assert.notEqual(later, undefined);
  assert.notEqual(later, covered);
  assert.equal(taken.length, 2);
});

test('a flood of probes from a reader or an outsider cannot make a writer snapshot repeatedly', async (t) => {
  const adapter = 'automerge';
  const { holder, reader, adoptPrunedTree } = await adoptedTree(t, adapter);
  const placeholder = await documentFixture({ adapter, index: 9, open: false });
  t.after(() => placeholder.close().catch(() => {}));
  linkLoads(placeholder, holder);
  const { taken, hold, release } = snapshots(holder);

  const outsider = await signingIdentity();
  assert.deepEqual(await flood(holder, outsider), Array(FLOOD).fill(undefined));
  assert.equal(taken.length, 0);
  assert.equal(coverageSettled(holder), true);

  // The first probe covers the changes itself, and the rest of the flood
  // waits for that one snapshot.
  hold();
  const flooding = flood(holder, reader);
  await until('the covering snapshot to start', () => taken.length === 1);
  await delay(1_500);
  release();
  const covered = await flooding;
  assert.equal(taken.length, 1);
  assert.equal(await holder.document._unservableChanges(true), 0);
  assert.equal(coverageSettled(holder), true);
  assert.equal(new Set(covered).size, 1);
  assert.notEqual(covered[0], undefined);

  // Changes adopted after it need another snapshot. Every probe is answered
  // at once, and the snapshot is taken in the background, four times as
  // long after the last one as that took however many probes ask for it.
  await adoptPrunedTree();
  const partial = await flood(holder, reader);
  assert.equal(taken.length, 1);
  assert.equal(new Set(partial).size, 1);
  assert.notEqual(partial[0], undefined);
  assert.notEqual(partial[0], covered[0]);
  assert.equal(coverageSettled(holder), false);
  await until('the next covering snapshot', () => coverageSettled(holder));
  assert.equal(taken.length, 2);
  const [first, second] = taken;
  assert.ok(
    second.started - first.finished >=
      Math.max(
        MIN_SPACING_MS,
        SPACING_FACTOR * (first.finished - first.started),
      ) -
        50,
    `the next snapshot started ${Math.round(second.started - first.finished)} ms after one that took ${Math.round(first.finished - first.started)} ms`,
  );
  const complete = await flood(holder, reader);
  assert.equal(taken.length, 2);
  assert.equal(new Set(complete).size, 1);
  assert.notEqual(complete[0], partial[0]);
});
