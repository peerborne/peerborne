import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

const fixture = `${__dirname}/snapshot-only-catch-up.fixture.mjs`;

// Each adapter's loads have their own budget, since a loaded runner takes
// tens of seconds to load a large Automerge document.
test(
  "a Loro or Yjs device that holds a restored writer's head loads the edits only that writer's snapshot carries, beside a collaborator too, and so does a device that loaded from it",
  () => runNodeTestFixture(fixture, 600_000, '^(yjs|loro): '),
  610_000,
);

test(
  "an Automerge device that holds a restored writer's head loads the edits only that writer's snapshot carries, beside a collaborator too",
  () => runNodeTestFixture(fixture, 600_000, '^automerge: '),
  610_000,
);
