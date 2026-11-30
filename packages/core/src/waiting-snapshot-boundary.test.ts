import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  "an Automerge, Loro or Yjs device records a writer's changes once a snapshot covers what they waited for",
  () =>
    runNodeTestFixture(
      `${__dirname}/waiting-snapshot-boundary.fixture.mjs`,
      120_000,
    ),
  130_000,
);
