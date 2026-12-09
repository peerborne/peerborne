import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('Automerge ACL changes wait outside the live ACL until their history arrives', async () => {
  await runNodeTestFixture(
    `${__dirname}/acl-dependencies.fixture.mjs`,
    100_000,
  );
}, 110_000);
