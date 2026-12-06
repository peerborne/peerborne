import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('generated concurrent edits under the per-change cap never retire a writer and converge', async () => {
  await runNodeTestFixture(
    `${__dirname}/size-bound-frames-properties.fixture.mjs`,
    240_000,
  );
}, 250_000);
