import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a sync reply never carries a latest snapshot that a since-removed writer signed',
  () =>
    runNodeTestFixture(
      `${__dirname}/revoked-snapshot-reply.fixture.mjs`,
      60_000,
    ),
  70_000,
);
