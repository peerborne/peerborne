import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { expect, test } from '@jest/globals';

/** Run the fixture's scenarios matching `pattern`, reporting its output on failure. */
const scenario = (pattern: string) =>
  promisify(execFile)(
    process.execPath,
    [
      '--import',
      'tsx',
      '--test',
      `--test-name-pattern=${pattern}`,
      `${__dirname}/coordinated-relay-network.fixture.mjs`,
    ],
    { timeout: 110_000 },
  ).catch((error: { stdout?: string; stderr?: string }) => {
    throw new Error(`${error.stdout ?? ''}${error.stderr ?? ''}`);
  });

test('80 edits that only a relay received reach returning members over real libp2p', async () => {
  await expect(scenario('80 edits')).resolves.toBeDefined();
}, 120_000);

test('edits that only a relay received reach returning members after the writer restarts past a checkpoint', async () => {
  await expect(
    scenario('restarts past a journal checkpoint'),
  ).resolves.toBeDefined();
}, 120_000);
