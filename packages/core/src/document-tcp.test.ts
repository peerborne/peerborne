import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('documents on real libp2p TCP nodes', () => {
  test('close() during open() or create() and garbage collection during continuous edits', async () => {
    const fixture = `${__dirname}/document-tcp.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--expose-gc']);
  }, 70_000);
});
