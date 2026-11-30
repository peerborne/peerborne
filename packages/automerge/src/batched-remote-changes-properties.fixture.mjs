import assert from 'node:assert/strict';
import test from 'node:test';
import fc from 'fast-check';
import {
  A,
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
      ),
    }),
    { minLength: 2, maxLength: 12 },
  ),
  groups: fc.array(fc.integer({ min: 1, max: 6 }), {
    minLength: 1,
    maxLength: 12,
  }),
});

/**
 * Two writers edit without seeing each other's changes. One replica applies
 * their frames one at a time; another receives the same frames in bursts.
 * Frames are reordered and duplicated, and some are forged, re-signed by a
 * non-writer, or re-signed by their author without the earlier changes they
 * carry, so their changes wait for a frame that may come later.
 */
async function check({ edits: plan, deliveries, groups }) {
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
    const serial = await replicaOf(writer, 4, { adapter });
    const batched = await replicaOf(writer, 5, { adapter });
    fixtures.push(serial, batched);

    const authors = [device, second];
    const frames = [];
    for (const { author, position, text } of plan) {
      const [frame] = await edits(authors[author], 1, () => (doc) => {
        A.splice(doc, ['text'], position % (doc.text.length + 1), 0, text);
      });
      frames.push({ ...frame, author: authors[author] });
    }
    const sequence = [];
    for (const { edit, fault } of deliveries) {
      const delivery = frames[edit % frames.length];
      if (fault === undefined) {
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

    const serialSeen = subscribe(serial);
    const batchedSeen = subscribe(batched);
    const serialResults = await receive(serial, sequence, false);
    const batchedResults = [];
    for (let start = 0, group = 0; start < sequence.length; group++) {
      const size = groups[group % groups.length];
      batchedResults.push(
        ...(await receive(batched, sequence.slice(start, start + size), true)),
      );
      start += size;
    }
    assert.deepEqual(batchedResults, serialResults);
    assert.deepEqual(
      outcome(batched, batchedSeen),
      outcome(serial, serialSeen),
    );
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
