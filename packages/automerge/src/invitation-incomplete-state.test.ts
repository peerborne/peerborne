import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('an invitation whose bootstrap and catch-up leave changes waiting for history fails retryably instead of opening an incomplete document', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/invitation-incomplete-state.fixture.mjs`],
    { timeout: 90_000 },
  );
}, 100_000);
