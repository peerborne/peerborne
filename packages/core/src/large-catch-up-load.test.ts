import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a founder whose merged snapshot exceeds a catch-up reply serves a lagging editor by a load within the handler budget',
  () =>
    runNodeTestFixture(`${__dirname}/large-catch-up-load.fixture.mjs`, 240_000),
  250_000,
);
