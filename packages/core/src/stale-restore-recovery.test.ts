import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('a writer that reopens from an earlier checkpoint recovers changes and ACL changes only its collaborators hold', async () => {
  await promisify(execFile)(
    process.execPath,
    [
      '--import',
      'tsx',
      '--test',
      `${__dirname}/stale-restore-recovery.fixture.mjs`,
    ],
    { timeout: 90_000 },
  );
}, 100_000);
