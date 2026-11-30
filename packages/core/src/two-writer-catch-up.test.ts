import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('a writer that missed large edits loads them from its only other writer, never from a removed one', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/two-writer-catch-up.fixture.mjs`],
    { timeout: 540_000 },
  );
}, 550_000);
