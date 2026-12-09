import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('checks native sync-request framing, authentication, replay bounds and writer response confinement', async () => {
  await runNodeTestFixture(
    `${__dirname}/sync-request-native.fixture.mjs`,
    60_000,
    undefined,
    ['--import', 'tsx'],
  );
}, 70_000);
