import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('checks the native document block read boundaries', async () => {
  await runNodeTestFixture(
    `${__dirname}/document-block-reader.fixture.mjs`,
    60_000,
    undefined,
    ['--import', 'tsx'],
  );
}, 70_000);
