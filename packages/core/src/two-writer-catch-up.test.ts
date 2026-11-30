import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a writer that missed large edits loads them from its only other writer, never from a removed one',
  () =>
    runNodeTestFixture(`${__dirname}/two-writer-catch-up.fixture.mjs`, 540_000),
  550_000,
);
