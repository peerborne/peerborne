import { test } from '@jest/globals';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('generated frame sequences applied in bursts leave the replica one-by-one application leaves', async () => {
  await runNodeTestFixture(
    `${__dirname}/batched-remote-changes-properties.fixture.mjs`,
    120_000,
  );
}, 130_000);
