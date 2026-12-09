import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('a writer that reopens from an earlier checkpoint recovers changes and ACL changes only its collaborators hold', async () => {
  await runNodeTestFixture(
    `${__dirname}/stale-restore-recovery.fixture.mjs`,
    90_000,
    undefined,
    ['--import', 'tsx'],
  );
}, 100_000);
