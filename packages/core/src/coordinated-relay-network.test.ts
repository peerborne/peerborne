import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test.each([
  ['80 edits', '80 edits'],
  [
    'edits across a writer restart past a checkpoint',
    'restarts past a journal checkpoint',
  ],
])(
  '%s that only a relay received reach returning members over real libp2p',
  (_name, pattern) =>
    runNodeTestFixture(
      `${__dirname}/coordinated-relay-network.fixture.mjs`,
      110_000,
      pattern,
      ['--import', 'tsx'],
    ),
  120_000,
);
