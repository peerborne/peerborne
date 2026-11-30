import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'checks load-notice framing, request binding, writer authentication, replay and flood bounds',
  () =>
    runNodeTestFixture(
      `${__dirname}/load-notice-native.fixture.mjs`,
      60_000,
      undefined,
      ['--import', 'tsx'],
    ),
  70_000,
);
