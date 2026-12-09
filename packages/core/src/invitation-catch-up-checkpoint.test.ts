import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('a founder checkpoints every change its new member receives outside a frame, and refuses tampered or replayed invitations', async () => {
  await runNodeTestFixture(
    `${__dirname}/invitation-catch-up-checkpoint.fixture.mjs`,
    240_000,
  );
}, 250_000);
