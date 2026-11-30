import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { expect, test } from '@jest/globals';

test('coordinated edits that only a relay received reach returning members over real libp2p', async () => {
  const run = promisify(execFile)(
    process.execPath,
    [
      '--import',
      'tsx',
      '--test',
      `${__dirname}/coordinated-relay-network.fixture.mjs`,
    ],
    { timeout: 170_000 },
  ).catch((error: { stdout?: string; stderr?: string }) => {
    throw new Error(`${error.stdout ?? ''}${error.stderr ?? ''}`);
  });
  await expect(run).resolves.toBeDefined();
}, 180_000);
