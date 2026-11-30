import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import fc from 'fast-check';
import { MAX_CHANGE_FRAME_BYTES } from '@peerborne/core';
import {
  documentFixture,
  replicaOf,
  syntheticText,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

async function until(label, predicate, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (!(await predicate())) {
    if (Date.now() > deadline)
      throw new Error(`Timed out waiting for ${label}`);
    await delay(10);
  }
}

const isYjs = (fixture) =>
  typeof fixture.document.document?.getMap === 'function';
const get = (fixture, key) =>
  isYjs(fixture)
    ? fixture.document.document.getMap('root').get(key)
    : fixture.document.document?.[key];
const set = (fixture, key, value) =>
  isYjs(fixture)
    ? fixture.document.change((draft) => draft.getMap('root').set(key, value))
    : fixture.document.change((draft) => {
        draft[key] = value;
      });

// Up to 1.25 MB of text stays under the per-change frame cap for both
// adapters' JSON serializers.
const editLength = fc.oneof(
  { weight: 2, arbitrary: fc.integer({ min: 1, max: 20_000 }) },
  { weight: 2, arbitrary: fc.integer({ min: 20_000, max: 400_000 }) },
  { weight: 3, arbitrary: fc.integer({ min: 400_000, max: 1_250_000 }) },
);
const rounds = fc.array(
  fc
    .tuple(
      fc.option(editLength, { nil: undefined }),
      fc.option(editLength, { nil: undefined }),
    )
    .filter(([a, b]) => a !== undefined || b !== undefined),
  { minLength: 2, maxLength: 5 },
);

/**
 * Two replicas of one writer over a held transport: both edit before either
 * receives the other's frame, then every frame is delivered through
 * production GossipSub ingress.
 */
async function concurrentEdits(adapter, plan, seed) {
  const a = await documentFixture({
    adapter,
    index: 1,
    path: `/size-bound-properties/${crypto.randomUUID()}`,
  });
  const replicas = [a];
  try {
    await set(a, 'start', 'v0');
    const b = await replicaOf(a, 2, { adapter });
    replicas.push(b);
    const held = new Map([
      [a, []],
      [b, []],
    ]);
    a.setPublish(async (_topic, bytes) => held.get(b).push(bytes.slice()));
    b.setPublish(async (_topic, bytes) => held.get(a).push(bytes.slice()));
    const written = [];
    for (const [round, lengths] of plan.entries()) {
      const edits = [];
      for (const [index, length] of lengths.entries()) {
        if (length === undefined) continue;
        const fixture = index === 0 ? a : b;
        const key = `${index === 0 ? 'a' : 'b'}${round}`;
        const value = syntheticText(length, seed + round * 2 + index);
        edits.push(set(fixture, key, value));
        written.push([key, value]);
      }
      await Promise.all(edits);
      for (const fixture of replicas) {
        assert.equal(fixture.document._oversizedEditClose, undefined);
        const message = fixture.document._lastSyncMessage;
        assert(
          fixture.document._syncMessageSerializer.serializeSyncMessage(message)
            .byteLength <= MAX_CHANGE_FRAME_BYTES,
        );
      }
      for (const [fixture, frames] of held)
        for (const data of frames.splice(0))
          fixture.helia.libp2p.services.pubsub.dispatchEvent(
            new CustomEvent('message', {
              detail: { topic: fixture.document._topic, data },
            }),
          );
      await until('both replicas converge', () =>
        written.every(
          ([key, value]) => get(a, key) === value && get(b, key) === value,
        ),
      );
    }
  } finally {
    for (const fixture of replicas) await fixture.close().catch(() => {});
  }
}

for (const adapter of ['yjs', 'automerge'])
  test(`${adapter}: concurrent edits under the per-change cap never retire a writer and converge`, async () => {
    await fc.assert(
      fc.asyncProperty(rounds, fc.nat({ max: 1_000 }), (plan, offset) =>
        concurrentEdits(adapter, plan, offset * 16),
      ),
      {
        seed: adapter === 'yjs' ? 718 : 719,
        numRuns: adapter === 'yjs' ? 40 : 4,
      },
    );
  });
