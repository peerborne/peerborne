import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertProvenanceRepository, assertStrictSemver, packages, stagingPattern, RESERVED_TAGS } from './release-packages.mjs';
import { waitForRegistryIntegrity } from './publish-release.mjs';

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

test('waitForRegistryIntegrity retries transient 404 propagation lag and succeeds once visible', async () => {
  let calls = 0;
  const sleeps = [];
  const integrity = await waitForRegistryIntegrity('@peerborne/core', '0.1.0', 'sha512-expected', {
    lookup: () => {
      calls++;
      return calls < 3 ? undefined : 'sha512-expected';
    },
    attempts: 5,
    delayMs: 10,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
  });
  assert.equal(integrity, 'sha512-expected');
  assert.equal(calls, 3);
  assert.deepEqual(sleeps, [10, 20]);
});

test('waitForRegistryIntegrity fails immediately on integrity mismatch without retrying', async () => {
  let calls = 0;
  await assert.rejects(
    () =>
      waitForRegistryIntegrity('@peerborne/core', '0.1.0', 'sha512-expected', {
        lookup: () => {
          calls++;
          return 'sha512-wrong';
        },
        attempts: 5,
        delayMs: 10,
        sleep: async () => {
          throw new Error('should not sleep on mismatch');
        },
      }),
    /integrity mismatch/,
  );
  assert.equal(calls, 1);
});

test('release workflow uses a run_attempt-independent artifact name so rerun-failed-jobs can download it', async () => {
  const workflow = await readFile(resolve(root, '.github/workflows/release.yml'), 'utf8');
  assert.doesNotMatch(workflow, /npm-release-artifacts-\$\{\{\s*github\.run_id\s*\}\}-\$\{\{\s*github\.run_attempt\s*\}\}/);
  const matches = workflow.match(/npm-release-artifacts-\$\{\{\s*github\.run_id\s*\}\}/g) ?? [];
  assert.equal(matches.length, 2, 'expected both upload-artifact and download-artifact to reference npm-release-artifacts-${{ github.run_id }}');
});
