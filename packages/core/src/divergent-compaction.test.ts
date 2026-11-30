import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test.each([
  ['automerge', 'depth'],
  ['automerge', 'size'],
  ['automerge', 'periodic'],
  ['yjs', 'depth'],
  ['yjs', 'size'],
  ['yjs', 'periodic'],
])(
  '%s writers whose %s-bound snapshots diverged while disconnected converge and keep editing',
  (adapter, mode) =>
    runNodeTestFixture(
      `${__dirname}/divergent-compaction.fixture.mjs`,
      300_000,
      `^${adapter}: two writers whose ${mode}-bound `,
    ),
  310_000,
);
