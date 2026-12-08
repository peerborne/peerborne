import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const forwardedArgs = process.argv.slice(2);

for (const workspace of ['@peerborne/core', '@peerborne/index']) {
  const result = spawnSync(
    'yarn',
    ['workspace', workspace, 'benchmark', ...forwardedArgs],
    {
      cwd: root,
      stdio: 'inherit',
      encoding: 'utf8',
    },
  );
  if (result.error) throw result.error;
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}
