import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertProvenanceRepository, assertStrictSemver, packages, stagingPattern, RESERVED_TAGS } from './release-packages.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('staging dist-tag rejects latest and next', () => {
  for (const tag of ['latest', 'next', 'Latest']) {
    assert.ok(!stagingPattern.test(tag) || RESERVED_TAGS.includes(tag), `${tag} should not be a valid staging tag`);
  }
  for (const tag of ['release-1', 'tmp.abc', 'peerborne-stage']) {
    assert.ok(stagingPattern.test(tag) && !RESERVED_TAGS.includes(tag), `${tag} should be an allowed staging tag`);
  }
});

test('release ordered packages list is exact', () => {
  assert.deepEqual(packages.map(({ name }) => name), [
    '@peerborne/core',
    '@peerborne/automerge',
    '@peerborne/yjs',
    '@peerborne/store',
    '@peerborne/react',
    '@peerborne/redux',
    '@peerborne/index',
    '@peerborne/vue',
    '@peerborne/svelte',
    '@peerborne/loro',
    '@peerborne/tanstack-db',
  ]);
});

test('strict SemVer rejects non-canonical versions', () => {
  assert.throws(() => assertStrictSemver(undefined));
  assert.throws(() => assertStrictSemver('v1.2.3'));
  assert.throws(() => assertStrictSemver('01.2.3'));
});

test('all release manifests have consistent provenance repository metadata and published READMEs', async () => {
  for (const entry of packages) {
    const manifest = JSON.parse(await readFile(resolve(root, entry.directory, 'package.json'), 'utf8'));
    assertProvenanceRepository(manifest);
    assert.match(manifest.bugs?.url ?? '', /^https:\/\/github\.com\//i);
    const readme = await readFile(resolve(root, entry.directory, 'README.md'), 'utf8');
    assert.doesNotMatch(readme, /not published to npm|\bunpublished\b/i, `${entry.directory}/README.md still claims package is unpublished`);
  }
});