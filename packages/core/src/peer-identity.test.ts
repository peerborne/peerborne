import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('libp2p peer identity', () => {
  test('one default-config instance holds the persisted PeerId and the others get their own', async () => {
    const fixture = `${__dirname}/peer-identity.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--import', 'tsx']);
  }, 70_000);
});
