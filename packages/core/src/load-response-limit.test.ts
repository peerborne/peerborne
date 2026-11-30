import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a writer reports a load response over the load limit',
  () =>
    runNodeTestFixture(`${__dirname}/load-response-limit.fixture.mjs`, 120_000),
  130_000,
);
