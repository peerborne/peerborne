import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test.each([
  ['yjs', 'two devices of one member'],
  ['yjs', 'two members'],
  ['automerge', 'two devices of one member'],
  ['automerge', 'two members'],
])(
  '%s writers that are %s and each crossed the depth bound while partitioned converge and serve a newcomer every edit',
  (adapter, writers) =>
    runNodeTestFixture(
      `${__dirname}/partitioned-writers.fixture.mjs`,
      300_000,
      `^${adapter}: ${writers} that `,
    ),
  310_000,
);
