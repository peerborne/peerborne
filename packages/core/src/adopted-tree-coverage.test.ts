import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a Yjs or Automerge device that adopted a pruned tree serves the changes only it holds',
  () =>
    runNodeTestFixture(
      `${__dirname}/adopted-tree-coverage.fixture.mjs`,
      60_000,
    ),
  70_000,
);
