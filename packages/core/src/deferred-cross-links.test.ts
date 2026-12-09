import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('re-sharing, catch-up and opening do not wait on blocks only an absent peer stored', async () => {
  await runNodeTestFixture(
    `${__dirname}/deferred-cross-links.fixture.mjs`,
    240_000,
  );
}, 250_000);
