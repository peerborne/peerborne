import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  "a writer's catch-up load on local evidence loads from its only other writer",
  () =>
    runNodeTestFixture(`${__dirname}/two-writer-local-gap.fixture.mjs`, 60_000),
  70_000,
);
