import { test } from '@jest/globals';
import { fileURLToPath } from 'node:url';
import { runNodeTestFixture } from '../../core/src/__testutils__/node-test-fixture.js';

test('a retired Yjs or Loro document fails its collection, and Automerge rolls the change back', async () => {
  await runNodeTestFixture(
    fileURLToPath(new URL('./retired-document.fixture.mjs', import.meta.url)),
    60_000,
  );
}, 70_000);
