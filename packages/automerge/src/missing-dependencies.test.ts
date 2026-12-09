import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('replicas buffer, checkpoint and recover changes with missing Automerge dependencies', async () => {
  await runNodeTestFixture(
    `${__dirname}/missing-dependencies.fixture.mjs`,
    60_000,
  );
}, 70_000);
