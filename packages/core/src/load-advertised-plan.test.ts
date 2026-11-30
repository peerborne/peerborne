import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a writer serves the load response it advertised, without waiting behind its state queue',
  () =>
    runNodeTestFixture(`${__dirname}/load-advertised-plan.fixture.mjs`, 90_000),
  100_000,
);
