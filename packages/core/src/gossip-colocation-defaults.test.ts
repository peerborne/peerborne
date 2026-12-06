import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('GossipSub IP colocation defaults', () => {
  test('keeps delivering to churned peers that share an IP with the native ESM browser and Node builders', async () => {
    const fixture = `${__dirname}/gossip-colocation-defaults.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--import', 'tsx']);
  }, 70_000);
});
