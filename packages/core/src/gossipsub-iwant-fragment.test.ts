import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, expect, test } from '@jest/globals';

const execFileAsync = promisify(execFile);

describe('GossipSub IWANT replies', () => {
  test('reach a gossip-only member when the wanted frames exceed one 4 MiB RPC', async () => {
    const fixture = `${__dirname}/gossipsub-iwant-fragment.fixture.mjs`;
    await expect(
      execFileAsync(process.execPath, ['--import', 'tsx', '--test', fixture], {
        timeout: 60_000,
      }),
    ).resolves.toBeDefined();
  }, 70_000);
});
