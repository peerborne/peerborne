import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertProvenanceRepository, packages } from './release-packages.mjs';

const script = fileURLToPath(new URL('./prepare-npm-bootstrap.mjs', import.meta.url));

test('prepares only the eleven metadata-only bootstrap tarballs and preserves existing output', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'peerborne-bootstrap-test-'));
  try {
    const output = join(scratch, 'artifacts');
    execFileSync(process.execPath, [script, output]);
    const manifestPath = join(output, 'bootstrap-manifest.json');
    const original = await readFile(manifestPath, 'utf8');
    const manifest = JSON.parse(original);
    const packageOrder = packages.map(({ name }) => name);
    assert.equal(manifest.version, '0.0.0-bootstrap.0');
    assert.equal(manifest.distTag, 'peerborne-bootstrap');
    assert.deepEqual(manifest.packageOrder, packageOrder);
    assert.deepEqual(manifest.artifacts.map(({ name }) => name), packageOrder);
    assert.deepEqual(
      (await readdir(output)).sort(),
      ['bootstrap-manifest.json', ...manifest.artifacts.map(({ filename }) => filename)].sort(),
    );

    for (const [index, { name, version, filename, integrity }] of manifest.artifacts.entries()) {
      const archive = join(output, filename);
      const bytes = await readFile(archive);
      assert.equal(integrity, `sha512-${createHash('sha512').update(bytes).digest('base64')}`);
      assert.equal(version, manifest.version);
      const files = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8' }).trim().split('\n').sort();
      assert.deepEqual(files, ['package/LICENSE', 'package/README.md', 'package/package.json']);
      const metadata = JSON.parse(execFileSync('tar', ['-xOzf', archive, 'package/package.json'], { encoding: 'utf8' }));
      assert.deepEqual(Object.keys(metadata).sort(), ['description', 'license', 'name', 'publishConfig', 'repository', 'version']);
      assert.equal(metadata.name, name);
      assert.equal(metadata.version, manifest.version);
      assert.equal(metadata.license, 'MIT');
      assert.equal(metadata.repository.directory, packages[index].directory);
      assertProvenanceRepository(metadata);
      assert.deepEqual(metadata.publishConfig, { access: 'public', tag: manifest.distTag });
    }

    const existing = spawnSync(process.execPath, [script, output], { encoding: 'utf8' });
    assert.equal(existing.status, 1);
    assert.match(existing.stderr, /EEXIST/);
    assert.equal(await readFile(manifestPath, 'utf8'), original);

    const root = fileURLToPath(new URL('../', import.meta.url));
    const withinRepo = spawnSync(process.execPath, [script, root], { encoding: 'utf8' });
    assert.equal(withinRepo.status, 1);
    assert.match(withinRepo.stderr, /outside the repository tree/);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});
