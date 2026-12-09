import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('a writer removal after a rejected publication and retry converges through PeerborneDocument', async () => {
  await runNodeTestFixture(
    `${__dirname}/acl-publication-retry.fixture.mjs`,
    60_000,
  );
}, 70_000);
