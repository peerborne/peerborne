import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('inbound connection defaults', () => {
  test('accepts a burst of relayed peers with the native ESM browser and Node builders', async () => {
    const fixture = `${__dirname}/inbound-connection-defaults.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--import', 'tsx']);
  }, 70_000);
});
