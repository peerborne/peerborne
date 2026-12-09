import { describe, test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('IndexedDB store persistence', () => {
  test('current stores retain blocks and pins across reopen', async () => {
    const fixture = `${__dirname}/idb-store-reopen.fixture.mjs`;
    await runNodeTestFixture(fixture, 30_000);
  }, 35_000);
});
