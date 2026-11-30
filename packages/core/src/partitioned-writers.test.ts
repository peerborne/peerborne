import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('Yjs and Automerge writers that each crossed the depth bound while partitioned converge and serve a newcomer every edit', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/partitioned-writers.fixture.mjs`],
    { timeout: 300_000 },
  );
}, 310_000);
