import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('Yjs document checkpoint export, pinned restore, fork quarantine, and replacement hold across restarts', async () => {
  await runNodeTestFixture(
    `${__dirname}/document-checkpoint.fixture.mjs`,
    90_000,
  );
}, 100_000);
