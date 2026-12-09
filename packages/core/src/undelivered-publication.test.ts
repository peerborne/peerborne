import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('a change whose frame reaches no peer is kept and reported until a later frame reaches one', async () => {
  await runNodeTestFixture(
    `${__dirname}/undelivered-publication.fixture.mjs`,
    60_000,
  );
}, 70_000);
