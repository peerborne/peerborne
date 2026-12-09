import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('dial policy', () => {
  test('refuses local-network dials by default with native libp2p', async () => {
    const fixture = `${__dirname}/dial-policy.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--import', 'tsx']);
  }, 70_000);
});
