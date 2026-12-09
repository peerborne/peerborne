import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test('a writer cannot add a key to another Yjs or Automerge replica through a Welcome or a load response', async () => {
  await runNodeTestFixture(`${__dirname}/keychain-forgery.fixture.mjs`, 60_000);
}, 70_000);
