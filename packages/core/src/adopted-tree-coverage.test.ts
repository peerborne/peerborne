import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

for (const adapter of ['yjs', 'automerge'])
  test(
    `a ${adapter} device that adopted a pruned tree or received waiting changes serves the changes only it holds`,
    () =>
      runNodeTestFixture(
        `${__dirname}/adopted-tree-coverage.fixture.mjs`,
        60_000,
        `^${adapter}: `,
      ),
    70_000,
  );
