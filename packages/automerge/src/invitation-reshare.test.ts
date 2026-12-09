import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('direct onboarding, re-sharing, failed acceptances, and founder crash recovery hold across real nodes', async () => {
  await runNodeTestFixture(
    `${__dirname}/invitation-reshare.fixture.mjs`,
    90_000,
  );
}, 100_000);
