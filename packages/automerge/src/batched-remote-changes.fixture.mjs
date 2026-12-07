import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { deriveCRDTActorDigest } from '@peerborne/core';
import {
  A,
  actorRegistration,
  authoredChange,
  documentFixture,
  replicaOf,
  signedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';
import {
  decode,
  edits,
  outcome,
  receive,
  subscribe,
  watch,
} from '../../../verification/batched-remote-changes.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const adapter = 'automerge';

async function network(t, options = {}) {
  const path = `/batched-remote-changes/${crypto.randomUUID()}`;
  const writer = await documentFixture({ adapter, index: 1, path });
  const fixtures = [writer];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  await writer.document.change((doc) => {
    doc.text = 'base';
    doc.log = [];
  });
  const join = async (index, joinOptions = {}) => {
    const fixture = await replicaOf(writer, index, {
      adapter,
      ...joinOptions,
    });
    fixtures.push(fixture);
    return fixture;
  };
  const device = await join(2);
  const serial = await join(3, options);
  const batched = await join(4, options);
  return { path, writer, device, serial, batched, join, fixtures };
}

const typing = (index) => (doc) => {
  A.splice(doc, ['text'], 0, 0, String(index));
  doc.log.push(index);
};
const append = (entry) => () => (doc) => {
  doc.log.push(entry);
};

async function compare(serial, batched, deliveries) {
  const serialSeen = subscribe(serial);
  const batchedSeen = subscribe(batched);
  const calls = watch(batched);
  const serialResults = await receive(serial, deliveries, false);
  const batchedResults = await receive(batched, deliveries, true);
  assert.deepEqual(batchedResults, serialResults);
  assert.deepEqual(outcome(batched, batchedSeen), outcome(serial, serialSeen));
  return { calls, results: serialResults, batchedSeen, serialSeen };
}

test('a burst of frames applies in one batch with the outcome and handler order of one-by-one application', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 6, typing);
  const { calls, results, batchedSeen, serialSeen } = await compare(
    serial,
    batched,
    deliveries,
  );
  assert.deepEqual(results, Array(6).fill({ applied: true }));
  assert.deepEqual(calls, { batches: [6], single: 0 });
  assert.equal(serialSeen.length, 6);
  // Handlers run once the batch is settled, in frame order.
  for (const { text } of batchedSeen) assert.equal(text, '543210base');
  assert.deepEqual(
    serialSeen.map(({ text }) => text),
    ['0base', '10base', '210base', '3210base', '43210base', '543210base'],
  );
});

test('a forged, unauthorized or actor-forged frame ends a batch and is refused as when applied alone', async (t) => {
  const { path, writer, device, serial, batched, fixtures } = await network(t);
  const deliveries = await edits(device, 8, typing);
  const forged = await decode(device, deliveries[1]);
  forged.signature = (await decode(device, deliveries[0])).signature;

  const outsider = await documentFixture({ adapter, index: 9, path });
  fixtures.push(outsider);
  const { signature: _, ...unsigned } = await decode(device, deliveries[3]);
  const unauthorized = await signedMessage(outsider, unsigned);

  const original = await decode(device, deliveries[5]);
  const [, bare] = writer.provider.actorBinding.detach(original.changes.change);
  const { registration } = await actorRegistration(writer);
  const rebound = await authoredChange(writer, registration, bare);
  const reboundMessage = await signedMessage(writer, {
    changeId: await writer.document._putBlock(rebound, 'document'),
    changes: { kind: 'document', change: rebound },
  });

  const { calls, results } = await compare(serial, batched, [
    deliveries[0],
    { message: forged },
    deliveries[2],
    { message: unauthorized },
    deliveries[4],
    { message: reboundMessage },
    deliveries[6],
    deliveries[7],
  ]);
  assert.deepEqual(
    results.map((result) => result.applied ?? result.error),
    [true, false, true, false, true, 'CRDTActorBindingError', true, true],
  );
  assert.deepEqual(calls.batches, [2]);
  assert.deepEqual(
    A.toJS(batched.document.document).log,
    [0, 1, 2, 3, 4, 5, 6, 7],
  );
});

/**
 * `other`'s change reaches only the writer, and four changes from `relay`
 * retire it from the writer's recent tips, so the writer's next change
 * depends on it without citing it. `other` lacks the writer's latest change,
 * so the writer does not adopt its tree.
 */
async function hiddenDependencies(t) {
  const { writer, serial, batched, join } = await network(t);
  const other = await join(5);
  const relay = await join(6);
  const receivers = [serial, batched];
  const hidden = async () => {
    const latest = await edits(writer, 1, append('writer'));
    for (const fixture of [relay, ...receivers])
      await receive(fixture, latest, false);
    const [change] = await edits(other, 1, append('other'));
    await receive(writer, [change], false);
    const evicting = await edits(relay, 4, append('relay'));
    for (const fixture of [writer, ...receivers])
      await receive(fixture, evicting, false);
    const [dependent] = await edits(writer, 1, append('writer'));
    const { changes } = await decode(writer, dependent);
    const cited = JSON.stringify(changes);
    const { changeId } = await decode(other, change);
    assert.equal(cited.includes(changeId), false);
    return { change, dependent };
  };
  return { serial, batched, relay, hidden };
}

test('frames that wait for a later frame or release a buffered change are applied one by one', async (t) => {
  const { serial, batched, relay, hidden } = await hiddenDependencies(t);
  const first = await hidden();
  const later = await edits(relay, 4, append('later'));
  const { calls } = await compare(serial, batched, [
    later[0],
    later[1],
    first.dependent,
    later[2],
    first.change,
    later[3],
  ]);
  assert.deepEqual(calls.batches, [2, undefined, 1, undefined]);

  const second = await hidden();
  await receive(serial, [second.dependent], false);
  await receive(batched, [second.dependent], false);
  assert.ok(A.getMissingDeps(batched.document.document, []).length > 0);
  const more = await edits(relay, 3, append('more'));
  const released = await compare(serial, batched, [
    more[0],
    more[1],
    second.change,
    more[2],
  ]);
  assert.deepEqual(released.calls.batches, [2, undefined]);
  assert.deepEqual(A.getMissingDeps(batched.document.document, []), []);
});

test('frames from a writer removed earlier in the burst are refused as when applied alone', async (t) => {
  const path = `/batched-remote-changes/${crypto.randomUUID()}`;
  const founder = await documentFixture({ adapter, index: 1, path });
  const fixtures = [founder];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const identity = await signingIdentity();
  await founder.document._readers.add(identity.publicKey);
  await founder.document._writers.add(identity.publicKey);
  await founder.document.change((doc) => {
    doc.log = [];
  });
  const initial = founder.stats.lastFrame;
  const editor = await documentFixture({
    adapter,
    index: 2,
    identity,
    path,
    open: false,
  });
  fixtures.push(editor);
  editor.document._writers.merge(founder.document._writers.current());
  editor.document._readers.merge(founder.document._readers.current());
  editor.document._keychain.merge(founder.document._keychain.history());
  await editor.document._keychain.keys();
  const raw = await founder.document._decryptGossipFrame(initial);
  assert.equal(
    await editor.document.sync(founder.serializer.deserializeSyncMessage(raw)),
    true,
  );
  await editor.document.open();
  const serial = await replicaOf(founder, 3, { adapter });
  const batched = await replicaOf(founder, 4, { adapter });
  fixtures.push(serial, batched);

  const editorFrames = await edits(editor, 4, append('editor'));
  const founderFrames = await edits(founder, 2, append('founder'));
  const removal = [];
  founder.setPublish(async (_topic, bytes) => {
    removal.push({ frame: bytes.slice() });
  });
  await founder.document.removeWriter(identity.publicKey);
  assert.equal(removal.length, 1);

  const { calls, results } = await compare(serial, batched, [
    editorFrames[0],
    founderFrames[0],
    removal[0],
    editorFrames[1],
    editorFrames[2],
    founderFrames[1],
    editorFrames[3],
  ]);
  assert.deepEqual(
    results.map(({ applied }) => applied),
    [true, true, true, false, false, true, false],
  );
  assert.deepEqual(calls.batches, [2]);
  assert.deepEqual(A.toJS(batched.document.document).log.sort(), [
    'editor',
    'founder',
    'founder',
  ]);
});

test('a planned frame the sync path refuses or fails on leaves the document of one-by-one application', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 6, typing);
  const roots = await Promise.all(
    deliveries.map(
      async (delivery) => (await decode(device, delivery)).changeId,
    ),
  );
  for (const { document } of [serial, batched]) {
    const sync = document._syncUnlocked.bind(document);
    document._syncUnlocked = async (message, ...rest) => {
      if (message.changeId === roots[1] || message.changeId === roots[5])
        return false;
      if (message.changeId === roots[3]) throw new Error('failed before');
      return sync(message, ...rest);
    };
    const hold = document._holdFrame.bind(document);
    document._holdFrame = async (message, ...rest) => {
      if (message.changeId === roots[4]) throw new Error('failed after');
      return hold(message, ...rest);
    };
  }
  const { calls, results, batchedSeen } = await compare(
    serial,
    batched,
    deliveries,
  );
  assert.deepEqual(
    results.map((result) => result.applied ?? result.error),
    [true, false, true, 'Error', 'Error', false],
  );
  assert.deepEqual(calls.batches, [6, 2, 4, 2, 2, 2]);
  assert.equal(calls.single, 0);
  // The refused last frame's change is in no document a handler sees.
  assert.deepEqual(
    batchedSeen.map(({ text }) => text),
    ['0base', '210base', '43210base'],
  );
  assert.equal(A.toJS(batched.document.document).text, '43210base');
});

test('a batched frame that fails while applying its changes leaves the document one-by-one application leaves', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 5, typing);
  const roots = await Promise.all(
    deliveries.map(
      async (delivery) => (await decode(device, delivery)).changeId,
    ),
  );
  for (const { document } of [serial, batched]) {
    const sync = document._syncUnlocked.bind(document);
    document._syncUnlocked = async (message, ...rest) =>
      message.changeId === roots[1] ? false : sync(message, ...rest);
    // The second frame carries the first frame's change after its own.
    const holds = document._holdsWaitingChange.bind(document);
    let failed = false;
    document._holdsWaitingChange = (current, cid, changes) => {
      if (cid === roots[1] && !failed) {
        failed = true;
        throw new Error('failed while applying');
      }
      return holds(current, cid, changes);
    };
  }
  const { calls, results, batchedSeen } = await compare(
    serial,
    batched,
    deliveries,
  );
  assert.deepEqual(
    results.map((result) => result.applied ?? result.error),
    [true, false, 'Error', true, true],
  );
  assert.deepEqual(calls.batches, [5, 2, 3, 1, undefined]);
  assert.deepEqual(
    batchedSeen.map(({ text }) => text),
    ['0base', '3210base', '43210base'],
  );
});

test('a batch settles to the one-by-one document before a frame compacts', async (t) => {
  const compaction = {
    enabled: true,
    snapshotInterval: 3,
    minChangesBeforeSnapshot: 1,
  };
  const { device, serial, batched } = await network(t, { compaction });
  const deliveries = await edits(device, 7, typing);
  const snapshots = new Map();
  for (const fixture of [serial, batched]) {
    const taken = [];
    snapshots.set(fixture, taken);
    const snapshot = fixture.document._snapshotUnlocked.bind(fixture.document);
    fixture.document._snapshotUnlocked = async (...args) => {
      taken.push(A.toJS(fixture.document._document).text);
      return snapshot(...args);
    };
  }
  await compare(serial, batched, deliveries);
  assert.ok(snapshots.get(serial).length > 0);
  assert.deepEqual(snapshots.get(batched), snapshots.get(serial));
  assert.equal(
    batched.document._latestSnapshot.lastChangeNodeCID,
    serial.document._latestSnapshot.lastChangeNodeCID,
  );
});

test('frames delivered through GossipSub ingress are batched with the one-by-one outcome', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 8, typing);
  const roots = await Promise.all(
    deliveries.map(
      async (delivery) => (await decode(device, delivery)).changeId,
    ),
  );
  const { document } = batched;
  // Frames decrypt concurrently, so they can reach the state queue out of
  // publication order. They arrive while the queue is busy, as in a burst.
  const arrived = [];
  const sync = document._syncGossipMessage.bind(document);
  document._syncGossipMessage = (message, ...rest) => {
    const applied = sync(message, ...rest);
    arrived.push({
      delivery: deliveries[roots.indexOf(message.changeId)],
      result: applied.then(
        (value) => ({ applied: value }),
        (error) => ({ error: error.name }),
      ),
    });
    return applied;
  };
  let resume;
  const busy = document._runStateMutation(
    () => new Promise((resolve) => (resume = resolve)),
  );
  const serialSeen = subscribe(serial);
  const batchedSeen = subscribe(batched);
  const calls = watch(batched);
  const pubsub = batched.helia.libp2p.services.pubsub;
  for (const { frame } of deliveries)
    pubsub.dispatchEvent(
      new CustomEvent('message', {
        detail: { topic: document._topic, data: frame },
      }),
    );
  const deadline = Date.now() + 30_000;
  while (arrived.length < deliveries.length) {
    assert.ok(Date.now() < deadline, 'frames did not reach the state queue');
    await delay(10);
  }
  resume();
  await busy;
  const results = await Promise.all(arrived.map(({ result }) => result));
  assert.deepEqual(
    results,
    await receive(
      serial,
      arrived.map(({ delivery }) => delivery),
      false,
    ),
  );
  assert.deepEqual(outcome(batched, batchedSeen), outcome(serial, serialSeen));
  assert.deepEqual(calls, { batches: [8], single: 0 });
});

/** Run `callback` after each frame `fixture` passes to the sync path. */
function afterEachFrame(fixture, callback) {
  const { document } = fixture;
  const sync = document._syncUnlocked.bind(document);
  let frames = 0;
  document._syncUnlocked = async (...args) => {
    try {
      return await sync(...args);
    } finally {
      callback(frames++);
    }
  };
}

test('the document getter shows only settled documents while a batch is applied', async (t) => {
  const compaction = {
    enabled: true,
    snapshotInterval: 3,
    minChangesBeforeSnapshot: 1,
  };
  const { device, serial, batched } = await network(t, { compaction });
  const deliveries = await edits(device, 7, typing);
  const roots = await Promise.all(
    deliveries.map(
      async (delivery) => (await decode(device, delivery)).changeId,
    ),
  );
  for (const { document } of [serial, batched]) {
    const sync = document._syncUnlocked.bind(document);
    document._syncUnlocked = async (message, ...rest) =>
      message.changeId === roots[2] ? false : sync(message, ...rest);
  }
  const states = [A.toJS(serial.document.document).text];
  const observed = [];
  const observe = () => observed.push(A.toJS(batched.document.document).text);
  const { document } = batched;
  for (const name of [
    '_syncUnlocked',
    '_maybeCompact',
    '_holdsWaitingChange',
  ]) {
    const original = document[name].bind(document);
    document[name] = (...args) => {
      observe();
      return original(...args);
    };
  }
  const polling = setInterval(observe, 0);
  try {
    assert.deepEqual(
      (
        await receive(serial, deliveries, false, () =>
          states.push(A.toJS(serial.document.document).text),
        )
      ).map(({ applied }) => applied),
      [true, true, false, true, true, true, true],
    );
    await receive(batched, deliveries, true);
  } finally {
    clearInterval(polling);
  }
  observe();
  let floor = 0;
  for (const text of observed) {
    const index = states.indexOf(text, floor);
    assert.ok(index >= 0, `the getter showed ${text} after ${states[floor]}`);
    floor = index;
  }
  assert.equal(observed.at(-1), states.at(-1));
  assert.ok(observed.includes('base') && observed.includes('10base'));
});

test('a change the batch did not plan for a frame settles the batch first', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 4, typing);
  const { changeId: first } = await decode(device, deliveries[0]);
  // Forgetting a recorded node, as trimming does, makes a later frame that
  // carries it apply it again.
  for (const { document } of [serial, batched]) {
    const trim = document._trimKnownChanges.bind(document);
    let forgotten = false;
    document._trimKnownChanges = () => {
      trim();
      if (!forgotten && document._hashes.delete(first)) forgotten = true;
    };
  }
  const { calls } = await compare(serial, batched, deliveries);
  assert.deepEqual(calls, { batches: [4, 3], single: 2 });
});

test('frames that bind one actor to different registrations do not share a batch', async (t) => {
  const { path, writer, serial, batched, join } = await network(t);
  const fresh = await join(7);
  const deliveries = await edits(fresh, 2, typing);
  const actor = A.getActorId(fresh.document.document);
  const { registration } = await actorRegistration(writer);
  const digest = Buffer.from(
    await deriveCRDTActorDigest(path, registration),
  ).toString('hex');
  // The writer's new registration derives the actor `fresh` already writes
  // under, as a digest collision would.
  for (const { provider } of [serial, batched]) {
    const binding = provider.actorBinding;
    const derive = binding.actorFromDigest.bind(binding);
    binding.actorFromDigest = (value) =>
      Buffer.from(value).toString('hex') === digest ? actor : derive(value);
  }
  const current = fresh.document.document;
  const forged = A.change(A.clone(current, { actor }), (doc) => {
    doc.log.push('forged');
  });
  const change = await authoredChange(
    writer,
    registration,
    A.getChanges(current, forged),
  );
  const conflicting = await signedMessage(writer, {
    changeId: await writer.document._putBlock(change, 'document'),
    changes: { kind: 'document', change },
  });
  const { calls, results } = await compare(serial, batched, [
    ...deliveries,
    { message: conflicting },
  ]);
  assert.deepEqual(
    results.map((result) => result.applied ?? result.error),
    [true, true, 'CRDTActorBindingError'],
  );
  assert.deepEqual(calls.batches, [2]);
});

test('frames left when the queue stops admitting work mid-batch wait in their own slots', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 4, typing);
  let resume;
  const resumed = new Promise((resolve) => (resume = resolve));
  const guard = {
    acceptsWork: true,
    acceptsSetup: true,
    acquire: () => resumed,
    assertAcceptsWork() {
      if (!this.acceptsWork) throw new Error('Document instance stopped');
    },
  };
  batched.document._beekemForkGuard = guard;
  afterEachFrame(batched, (frame) => {
    if (frame !== 1) return;
    guard.acceptsWork = false;
    setTimeout(() => {
      guard.acceptsWork = true;
      resume();
    }, 20);
  });
  const serialSeen = subscribe(serial);
  const batchedSeen = subscribe(batched);
  const calls = watch(batched);
  const serialResults = await receive(serial, deliveries, false);
  const batchedResults = await receive(batched, deliveries, true);
  batched.document._beekemForkGuard = undefined;
  assert.deepEqual(batchedResults, serialResults);
  const { notified: serialNotified, ...expected } = outcome(serial, serialSeen);
  const { notified, ...actual } = outcome(batched, batchedSeen);
  assert.deepEqual(actual, expected);
  // Handlers of frames applied before the instance stopped are not called.
  assert.deepEqual(notified, serialNotified.slice(2));
  assert.deepEqual(calls.batches, [4, 2, 2]);
});

test('a slot applies at most 32 frames and 4 MiB of frames', async (t) => {
  const { device, serial, batched } = await network(t);
  const deliveries = await edits(device, 33, typing);
  const { calls } = await compare(serial, batched, deliveries);
  assert.deepEqual(calls, { batches: [32], single: 1 });

  const large = (await edits(device, 4, typing)).map((delivery) => ({
    ...delivery,
    frameBytes: 1.5 * 1024 * 1024,
  }));
  const sized = await compare(serial, batched, large);
  assert.deepEqual(sized.calls, { batches: [2, 2], single: 0 });
});

test('a batched frame that fails while applying keeps its changes when a buffered change prevents copying the document', async (t) => {
  const { serial, batched, relay, hidden } = await hiddenDependencies(t);
  const { dependent } = await hidden();
  for (const fixture of [serial, batched])
    await receive(fixture, [dependent], false);
  assert.equal(
    serial.provider.cloneDocument(serial.document._document),
    undefined,
  );
  const deliveries = await edits(relay, 3, append('relay'));
  const roots = await Promise.all(
    deliveries.map(
      async (delivery) => (await decode(relay, delivery)).changeId,
    ),
  );
  // The last frame carries the undelivered frame's change after its own.
  for (const { document } of [serial, batched]) {
    const holds = document._holdsWaitingChange.bind(document);
    document._holdsWaitingChange = (current, cid, changes) => {
      if (cid === roots[1]) throw new Error('failed while applying');
      return holds(current, cid, changes);
    };
  }
  const { calls, results } = await compare(serial, batched, [
    deliveries[0],
    deliveries[2],
  ]);
  assert.deepEqual(
    results.map((result) => result.applied ?? result.error),
    [true, 'Error'],
  );
  assert.deepEqual(calls, { batches: [2, 1], single: 1 });
  assert.ok(A.getMissingDeps(batched.document.document, []).length > 1);
});
