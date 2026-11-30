import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('generated frame sequences applied in bursts leave the replica one-by-one application leaves', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/batched-remote-changes-properties.fixture.mjs`],
    { timeout: 120_000 },
  );
}, 130_000);
