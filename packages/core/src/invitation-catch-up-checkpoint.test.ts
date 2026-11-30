import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('a founder checkpoints every change its new member receives outside a frame, and refuses tampered or replayed invitations', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/invitation-catch-up-checkpoint.fixture.mjs`],
    { timeout: 240_000 },
  );
}, 250_000);
