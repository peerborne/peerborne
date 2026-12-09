import { test } from '@jest/globals';
import { fileURLToPath } from 'node:url';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('PeerborneDocument replicas reject crafted Loro payloads and stay in sync', async () => {
  await runNodeTestFixture(
    fileURLToPath(
      new URL('./peerborne-validation.fixture.mjs', import.meta.url),
    ),
    60_000,
  );
}, 70_000);
