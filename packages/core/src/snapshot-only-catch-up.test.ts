import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  "an Automerge, Loro or Yjs device that holds a restored writer's head loads the edits only that writer's snapshot carries, beside a collaborator too, and so does a device that loaded from it",
  () =>
    runNodeTestFixture(
      `${__dirname}/snapshot-only-catch-up.fixture.mjs`,
      420_000,
    ),
  430_000,
);
