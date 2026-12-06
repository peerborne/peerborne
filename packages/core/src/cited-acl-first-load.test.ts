import { test } from '@jest/globals';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

test(
  'an Automerge or Yjs first load without the quorum applies a snapshot whose writer only a cited ACL block adds',
  () =>
    runNodeTestFixture(`${__dirname}/cited-acl-first-load.fixture.mjs`, 60_000),
  70_000,
);
