import { test } from '@jest/globals';
import { fileURLToPath } from 'node:url';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

const fixture = (name: string) =>
  runNodeTestFixture(
    fileURLToPath(new URL(name, import.meta.url)),
    110_000,
    undefined,
    ['--test-timeout=100000'],
  );

test('a managed store keeps an undelivered offline edit across a remount of a real document', async () => {
  await fixture('./managed-remount.fixture.mjs');
}, 120_000);

test('with the default GossipSub options, a managed store keeps an edit that reached no member peer', async () => {
  await fixture('./offline-remount.fixture.mjs');
}, 120_000);

test('over a circuit relay, only evidence from a member clears a delivery failure', async () => {
  await fixture('./relay-delivery.fixture.mjs');
}, 120_000);
