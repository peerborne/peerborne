import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('Automerge actors stay bound to the signers that registered them', async () => {
  await runNodeTestFixture(`${__dirname}/actor-binding.fixture.mjs`, 60_000);
}, 70_000);
