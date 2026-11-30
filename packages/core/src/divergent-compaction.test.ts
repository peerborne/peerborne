import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('writers whose snapshots diverged while disconnected converge and keep editing', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/divergent-compaction.fixture.mjs`],
    { timeout: 420_000 },
  );
}, 430_000);
