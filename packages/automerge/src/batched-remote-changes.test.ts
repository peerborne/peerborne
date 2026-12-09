import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('bursts of GossipSub frames apply in batches with the outcome of one-by-one application', async () => {
  await runNodeTestFixture(
    `${__dirname}/batched-remote-changes.fixture.mjs`,
    60_000,
  );
}, 70_000);
