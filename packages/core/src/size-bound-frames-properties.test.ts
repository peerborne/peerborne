import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('generated concurrent edits under the per-change cap never retire a writer and converge', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/size-bound-frames-properties.fixture.mjs`],
    { timeout: 240_000 },
  );
}, 250_000);
