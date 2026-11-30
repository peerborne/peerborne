import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { constants } from 'node:fs';
import { copyFile, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertProvenanceRepository, packages } from './release-packages.mjs';

const version = '0.0.0-bootstrap.0';
const distTag = 'peerborne-bootstrap';
const expectedFiles = ['LICENSE', 'README.md', 'package.json'];
const root = await realpath(fileURLToPath(new URL('../', import.meta.url)));
const args = process.argv.slice(2);
if (args.length !== 1) throw new Error('Usage: node scripts/prepare-npm-bootstrap.mjs <new-output-directory>');

const requested = resolve(args[0]);
const output = join(await realpath(dirname(requested)), basename(requested));
const relativeOutput = relative(root, output);
if (!isAbsolute(relativeOutput) && relativeOutput.split(sep)[0] !== '..') {
  throw new Error('Bootstrap output must be outside the repository tree');
}

const scratch = await mkdtemp(join(tmpdir(), 'peerborne-npm-bootstrap-'));
try {
  const packed = join(scratch, 'archives');
  await mkdir(packed);
  const artifacts = [];

  for (const { name, directory } of packages) {
    const source = join(root, directory);
    const manifest = JSON.parse(await readFile(join(source, 'package.json'), 'utf8'));
    if (
      manifest.name !== name ||
      manifest.license !== 'MIT' ||
      manifest.repository?.directory !== directory ||
      manifest.version === version
    ) {
      throw new Error(`Unexpected source package metadata in ${directory}`);
    }
    assertProvenanceRepository(manifest);

    const slug = name.replace('@', '').replace('/', '-');
    const input = join(scratch, slug);
    await mkdir(input);
    await writeFile(join(input, 'package.json'), `${JSON.stringify({
      name,
      version,
      description: `Registry bootstrap metadata for ${name}`,
      license: manifest.license,
      repository: { type: 'git', url: manifest.repository.url, directory },
      publishConfig: { access: 'public', tag: distTag },
    }, null, 2)}\n`);
    await copyFile(join(source, 'LICENSE'), join(input, 'LICENSE'));
    await writeFile(join(input, 'README.md'), `# ${name}\n\nThis archive contains registry bootstrap metadata. Peerborne library releases start at version 0.1.0.\n`);

    const result = spawnSync('npm', [
      'pack', '--offline', '--ignore-scripts', '--json', '--pack-destination', packed,
      '--userconfig', join(scratch, 'npmrc'), '--cache', join(scratch, 'npm-cache'),
    ], {
      cwd: input,
      encoding: 'utf8',
      env: { ...process.env, NODE_AUTH_TOKEN: undefined, NPM_TOKEN: undefined },
    });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`Packing ${name} failed\n${result.stderr}`);

    const reports = JSON.parse(result.stdout);
    const filename = `${slug}-${version}.tgz`;
    const bytes = await readFile(join(packed, filename));
    const integrity = `sha512-${createHash('sha512').update(bytes).digest('base64')}`;
    const [report] = reports;
    if (
      reports.length !== 1 ||
      report.name !== name ||
      report.version !== version ||
      report.filename !== filename ||
      report.integrity !== integrity ||
      JSON.stringify(report.files.map(({ path }) => path).sort()) !== JSON.stringify(expectedFiles)
    ) {
      throw new Error(`Unexpected archive metadata for ${name}`);
    }
    artifacts.push({ name, version, filename, integrity });
  }

  await mkdir(output, { mode: 0o700 });
  for (const { filename } of artifacts) {
    await copyFile(join(packed, filename), join(output, filename), constants.COPYFILE_EXCL);
  }
  const manifest = { version, distTag, packageOrder: packages.map(({ name }) => name), artifacts };
  await writeFile(join(output, 'bootstrap-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { flag: 'wx' });
} finally {
  await rm(scratch, { recursive: true, force: true });
}
