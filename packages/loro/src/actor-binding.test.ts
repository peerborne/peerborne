import { test } from '@jest/globals';
import { fileURLToPath } from 'node:url';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('Loro peer IDs stay bound to the signers that registered them', async () => {
  await runNodeTestFixture(
    fileURLToPath(new URL('./actor-binding.fixture.mjs', import.meta.url)),
    60_000,
  );
}, 70_000);
