import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a Yjs or Automerge replica replaces its snapshot only with one that includes it',
  () =>
    runNodeTestFixture(
      `${__dirname}/snapshot-supersession.fixture.mjs`,
      60_000,
    ),
  70_000,
);
