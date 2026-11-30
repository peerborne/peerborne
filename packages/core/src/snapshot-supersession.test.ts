import { test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('a Yjs or Automerge replica replaces its snapshot only with one that includes it', async () => {
  await promisify(execFile)(
    process.execPath,
    ['--test', `${__dirname}/snapshot-supersession.fixture.mjs`],
    { timeout: 60_000 },
  );
}, 70_000);
