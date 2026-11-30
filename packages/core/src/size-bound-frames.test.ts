import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('concurrent large edits between real nodes never retire a writer for frame size', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/size-bound-frames.fixture.mjs`],
    { timeout: 240_000 },
  );
}, 250_000);
