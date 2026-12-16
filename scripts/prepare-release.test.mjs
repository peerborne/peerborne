import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { assertSafeOutputDirectory, findOrphanDistFiles } from './prepare-release.mjs';

test('assertSafeOutputDirectory rejects repo root, subdirectories, ancestors, filesystem root, and symlinks into the repo', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'peerborne-prepare-release-test-'));
  try {
    const fakeRepo = join(scratch, 'workspace', 'repo');
    await mkdir(join(fakeRepo, 'sub'), { recursive: true });
    const symlinkIntoRepo = join(scratch, 'link-to-repo-sub');
    await symlink(join(fakeRepo, 'sub'), symlinkIntoRepo);

    await assert.rejects(
      () => assertSafeOutputDirectory(fakeRepo, fakeRepo),
      /within the repository tree/,
    );
    await assert.rejects(
      () => assertSafeOutputDirectory(join(fakeRepo, 'dist-out'), fakeRepo),
      /within the repository tree/,
    );
    await assert.rejects(
      () => assertSafeOutputDirectory(join(fakeRepo, 'sub', 'nested'), fakeRepo),
      /within the repository tree/,
    );
    await assert.rejects(
      () => assertSafeOutputDirectory(symlinkIntoRepo, fakeRepo),
      /within the repository tree/,
    );
    await assert.rejects(
      () => assertSafeOutputDirectory(join(scratch, 'workspace'), fakeRepo),
      /ancestor of the repository tree/,
    );
    await assert.rejects(
      () => assertSafeOutputDirectory(resolve('/'), fakeRepo),
      /filesystem root/,
    );
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('assertSafeOutputDirectory refuses to overwrite non-release directories but allows clean or prior release directories', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'peerborne-prepare-release-dir-'));
  try {
    const fakeRepo = join(scratch, 'repo');
    await mkdir(fakeRepo, { recursive: true });

    const nonEmptyUserDir = join(scratch, 'user-files');
    await mkdir(nonEmptyUserDir, { recursive: true });
    await writeFile(join(nonEmptyUserDir, 'important.txt'), 'keep me');
    await assert.rejects(
      () => assertSafeOutputDirectory(nonEmptyUserDir, fakeRepo),
      /non-release directory/,
    );

    const priorReleaseDir = join(scratch, 'prior-release');
    await mkdir(priorReleaseDir, { recursive: true });
    await writeFile(join(priorReleaseDir, 'release-manifest.json'), '{}');
    await writeFile(join(priorReleaseDir, 'peerborne-core-0.1.0.tgz'), 'tgz');
    assert.equal(await assertSafeOutputDirectory(priorReleaseDir, fakeRepo), priorReleaseDir);

    const brandNewDir = join(scratch, 'fresh-release');
    assert.equal(await assertSafeOutputDirectory(brandNewDir, fakeRepo), brandNewDir);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('findOrphanDistFiles detects compiled files that have no matching TypeScript source', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'peerborne-orphan-dist-'));
  try {
    await mkdir(join(scratch, 'src'), { recursive: true });
    await writeFile(join(scratch, 'src', 'index.ts'), 'export {};\n');
    await writeFile(join(scratch, 'src', 'widget.tsx'), 'export {};\n');

    const orphans = await findOrphanDistFiles(scratch, [
      'package.json',
      'dist/esm/src/index.js',
      'dist/esm/src/index.d.ts',
      'dist/esm/src/widget.js',
      'dist/esm/src/stale-deleted.js',
      'dist/esm/src/stale-deleted.d.ts',
    ]);
    assert.deepEqual(orphans, [
      'dist/esm/src/stale-deleted.js',
      'dist/esm/src/stale-deleted.d.ts',
    ]);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});
