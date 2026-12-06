import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('concurrent large edits between real nodes never retire a writer for frame size', async () => {
  await runNodeTestFixture(
    `${__dirname}/size-bound-frames.fixture.mjs`,
    240_000,
  );
}, 250_000);
