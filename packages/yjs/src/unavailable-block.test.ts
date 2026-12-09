import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('a replica missing a block whose author is offline keeps working', async () => {
  await runNodeTestFixture(
    `${__dirname}/unavailable-block.fixture.mjs`,
    60_000,
  );
}, 70_000);
