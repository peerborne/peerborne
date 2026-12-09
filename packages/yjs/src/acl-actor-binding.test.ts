import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('Yjs ACL client IDs stay bound to the signers that registered them', async () => {
  await runNodeTestFixture(
    `${__dirname}/acl-actor-binding.fixture.mjs`,
    100_000,
  );
}, 110_000);
