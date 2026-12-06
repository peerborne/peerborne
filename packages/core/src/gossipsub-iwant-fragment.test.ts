import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('GossipSub IWANT replies', () => {
  test('reach a gossip-only member when the wanted frames exceed one 4 MiB RPC', async () => {
    const fixture = `${__dirname}/gossipsub-iwant-fragment.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--import', 'tsx']);
  }, 70_000);
});
