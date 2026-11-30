import assert from 'node:assert/strict';
import test from 'node:test';
import fc from 'fast-check';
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
} from '../../../verification/batched-remote-changes.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const adapter = 'automerge';

const scenario = fc.record({
  edits: fc.array(
    fc.record({
      author: fc.nat({ max: 1 }),
      position: fc.nat(),
      text: fc.string({ minLength: 1, maxLength: 3 }),
    }),
    { minLength: 2, maxLength: 8 },
  ),
  deliveries: fc.array(
    fc.record({
      edit: fc.nat(),
      fault: fc.constantFrom(
        undefined,
        undefined,
        undefined,
        'stripped',
        'stripped',
        'signature',
        'outsider',
        'intruder',
        'refuse',
        'fail-before',
        'fail-during',
        'fail-after',
      ),
    }),
    { minLength: 2, maxLength: 12 },
  ),
  groups: fc.array(fc.integer({ min: 1, max: 6 }), {
    minLength: 1,
    maxLength: 12,
  }),
  snapshotInterval: fc.option(fc.integer({ min: 2, max: 4 }), {
    nil: undefined,
  }),
});

/**
 * Make the sync path refuse or fail on the deliveries `faults` names, by
 * position, and call `observe` before each frame.
 */
function inject(fixture, faults, observe = () => {}) {
  const { document } = fixture;
  let current = -1;
  let checks = 0;
  const sync = document._syncUnlocked.bind(document);
  document._syncUnlocked = async (...args) => {
    observe();
    current++;
    checks = 0;
    if (faults[current] === 'refuse') return false;
    if (faults[current] === 'fail-before')
      throw new Error('failed before applying');
    return sync(...args);
  };
  const holds = document._holdsWaitingChange.bind(document);
  document._holdsWaitingChange = (...args) => {
    if (faults[current] === 'fail-during' && ++checks === 2)
      throw new Error('failed while applying');
    return holds(...args);
  };
  const hold = document._holdFrame.bind(document);
  document._holdFrame = async (...args) => {
    if (faults[current] === 'fail-after')
      throw new Error('failed after applying');
    return hold(...args);
  };
  const snapshots = [];
  const snapshot = document._snapshotUnlocked.bind(document);
  document._snapshotUnlocked = async (...args) => {
    snapshots.push(A.toJS(document._document).text);
    return snapshot(...args);
  };
  return snapshots;
}

const text = (fixture) => A.toJS(fixture.document.document).text;

/**
 * Two writers edit without seeing each other's changes. One replica applies
 * their frames one at a time; another receives the same frames in bursts.
 * Frames are reordered and duplicated, and some are forged, re-signed by a
 * non-writer, carry a non-writer's change, are re-signed by their author
 * without the earlier changes they carry so their changes wait for a later
 * frame, or are refused or fail in the sync path before, while or after
 * applying their changes. Replicas may compact.
 */
async function check({ edits: plan, deliveries, groups, snapshotInterval }) {
  const path = `/batched-remote-changes-properties/${crypto.randomUUID()}`;
  const writer = await documentFixture({ adapter, index: 1, path });
  const fixtures = [writer];
  try {
    const identity = await signingIdentity();
    await writer.document._readers.add(identity.publicKey);
    await writer.document._writers.add(identity.publicKey);
    await writer.document.change((doc) => {
      doc.text = 'base';
    });
    const initial = writer.stats.lastFrame;
    const device = await replicaOf(writer, 2, { adapter });
    fixtures.push(device);
    const second = await documentFixture({
      adapter,
      index: 3,
      identity,
      path,
      open: false,
    });
    fixtures.push(second);
    second.document._writers.merge(writer.document._writers.current());
    second.document._readers.merge(writer.document._readers.current());
    second.document._keychain.merge(writer.document._keychain.history());
    await second.document._keychain.keys();
    assert.equal(
      await second.document.sync(
        writer.serializer.deserializeSyncMessage(
          await writer.document._decryptGossipFrame(initial),
        ),
      ),
      true,
    );
    await second.document.open();
    const outsider = await documentFixture({ adapter, index: 9, path });
    fixtures.push(outsider);
    const compaction =
      snapshotInterval === undefined
        ? {}
        : { enabled: true, snapshotInterval, minChangesBeforeSnapshot: 1 };
    const serial = await replicaOf(writer, 4, { adapter, compaction });
    const batched = await replicaOf(writer, 5, { adapter, compaction });
    fixtures.push(serial, batched);

    const authors = [device, second];
    const frames = [];
    for (const { author, position, text } of plan) {
      const [frame] = await edits(authors[author], 1, () => (doc) => {
        A.splice(doc, ['text'], position % (doc.text.length + 1), 0, text);
      });
      frames.push({ ...frame, author: authors[author] });
    }
    const intruders = new Set();
    const sequence = [];
    for (const { edit, fault } of deliveries) {
      const delivery = frames[edit % frames.length];
      if (fault === 'intruder') {
        const { registration, actor } = await actorRegistration(outsider);
        const base = writer.document.document;
        const bare = A.getChanges(
          base,
          A.change(A.clone(base, { actor }), (doc) => {
            A.splice(doc, ['text'], 0, 0, 'intruder');
          }),
        );
        intruders.add(A.decodeChange(bare[0]).hash);
        const change = await authoredChange(outsider, registration, bare);
        sequence.push({
          message: await signedMessage(outsider, {
            changeId: await outsider.document._putBlock(change, 'document'),
            changes: { kind: 'document', change },
          }),
        });
        continue;
      }
      if (!['stripped', 'signature', 'outsider'].includes(fault)) {
        sequence.push(delivery);
        continue;
      }
      const { signature, ...unsigned } = await decode(device, delivery);
      if (fault === 'stripped') {
        const { kind, change } = unsigned.changes;
        sequence.push({
          message: await signedMessage(delivery.author, {
            ...unsigned,
            changes: { kind, change },
          }),
        });
      } else if (fault === 'signature') {
        const other = frames[(edit + 1) % frames.length];
        const { signature: forged } = await decode(device, other);
        sequence.push({
          message: { ...unsigned, signature: forged ?? signature },
        });
      } else {
        sequence.push({ message: await signedMessage(outsider, unsigned) });
      }
    }

    const faults = deliveries.map(({ fault }) => fault);
    const states = [text(serial)];
    const observed = [];
    const serialSnapshots = inject(serial, faults);
    const batchedSnapshots = inject(batched, faults, () =>
      observed.push(text(batched)),
    );
    const batchedInputs = [];
    const batch = batched.provider.remoteChangeBatch.bind(batched.provider);
    batched.provider.remoteChangeBatch = (document, frames) => {
      for (const sets of frames)
        for (const changes of sets)
          for (const change of changes)
            batchedInputs.push(A.decodeChange(change).hash);
      return batch(document, frames);
    };
    const serialSeen = [];
    serial.document.subscribe(
      'batched-remote-changes',
      (document, _readers, _writers, hashes) => {
        serialSeen.push({
          hashes: [...hashes],
          text: A.toJS(document).text,
          delivery: states.length - 1,
        });
      },
      'remote',
    );
    const batchedSeen = subscribe(batched);
    const serialResults = await receive(serial, sequence, false, () =>
      states.push(text(serial)),
    );
    const batchedResults = [];
    for (let start = 0, group = 0; start < sequence.length; group++) {
      const size = groups[group % groups.length];
      batchedResults.push(
        ...(await receive(batched, sequence.slice(start, start + size), true)),
      );
      observed.push(text(batched));
      start += size;
    }
    assert.deepEqual(batchedResults, serialResults);
    assert.deepEqual(
      outcome(batched, batchedSeen),
      outcome(serial, serialSeen),
    );
    assert.deepEqual(batchedSnapshots, serialSnapshots);
    assert.equal(
      batchedInputs.some((hash) => intruders.has(hash)),
      false,
      'a batch applied a change no writer signed',
    );
    // Each handler sees the document one-by-one application holds after its
    // frame or a later one, and the getter never moves backwards.
    for (const [index, { text: seen }] of batchedSeen.entries())
      assert.ok(
        states.indexOf(seen, serialSeen[index].delivery + 1) >= 0,
        `a handler saw ${seen}`,
      );
    let floor = 0;
    for (const seen of observed) {
      floor = states.indexOf(seen, floor);
      assert.ok(floor >= 0, `the getter showed ${seen}`);
    }
  } finally {
    await Promise.all(
      fixtures.map((fixture) => fixture.close().catch(() => {})),
    );
  }
}

test('automerge: frames applied in bursts leave the replica one-by-one application leaves', async () => {
  await fc.assert(fc.asyncProperty(scenario, check), {
    seed: 7411,
    numRuns: 100,
  });
});
