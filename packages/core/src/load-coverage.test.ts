import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'a writer answers load probes without a slow covering snapshot, and a flood of probes cannot make it snapshot repeatedly',
  () => runNodeTestFixture(`${__dirname}/load-coverage.fixture.mjs`, 90_000),
  100_000,
);
