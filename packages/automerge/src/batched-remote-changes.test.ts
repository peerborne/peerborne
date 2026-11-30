import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('bursts of GossipSub frames apply in batches with the outcome of one-by-one application', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/batched-remote-changes.fixture.mjs`],
    { timeout: 60_000 },
  );
}, 70_000);
