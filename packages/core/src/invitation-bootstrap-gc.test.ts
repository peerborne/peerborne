import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('an invitation acceptance applied after the founder collected garbage still fetches every block its bootstrap cites', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/invitation-bootstrap-gc.fixture.mjs`],
    { timeout: 120_000 },
  );
}, 130_000);
