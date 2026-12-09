import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('after a local change fails before publication, Automerge, Yjs and Loro writers converge with a replica', async () => {
  await runNodeTestFixture(
    `${__dirname}/local-change-failure.fixture.mjs`,
    60_000,
  );
}, 70_000);
