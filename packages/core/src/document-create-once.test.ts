import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('a node creates a document path once, and a fresh instance must open it', async () => {
  await runNodeTestFixture(
    `${__dirname}/document-create-once.fixture.mjs`,
    60_000,
  );
}, 70_000);
