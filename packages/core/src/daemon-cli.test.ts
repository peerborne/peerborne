import { describe, expect, test } from '@jest/globals';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import {
  formatPeerborneDaemonUsage,
  parsePeerborneDaemonArgs,
} from './daemon-cli-args.js';

const PACKAGE_META_URL = pathToFileURL(
  resolve(process.cwd(), 'packages/core/dist/esm/src/daemon-cli.js'),
).href;

describe('parsePeerborneDaemonArgs', () => {
  test('returns usage on --help and -h', () => {
    for (const flag of ['--help', '-h']) {
      const result = parsePeerborneDaemonArgs([flag], {
        binaryName: 'peerborne-test-d',
        packageMetaUrl: PACKAGE_META_URL,
        env: {},
      });
      expect(result).toEqual({
        kind: 'exit',
        exitCode: 0,
        stdout: formatPeerborneDaemonUsage('peerborne-test-d'),
      });
    }
  });

  test('reads package version on --version and -v', () => {
    for (const flag of ['--version', '-v']) {
      const result = parsePeerborneDaemonArgs([flag], {
        binaryName: 'peerborne-test-d',
        packageMetaUrl: PACKAGE_META_URL,
        env: {},
      });
      expect(result.kind).toBe('exit');
      if (result.kind === 'exit') {
        expect(result.exitCode).toBe(0);
        expect(result.stdout).toMatch(/^\d+\.\d+\.\d+/);
      }
    }
  });

  test('merges PEERBORNE_* environment variables and repeatable CLI flags', () => {
    const result = parsePeerborneDaemonArgs(
      [
        '--bootstrap',
        '/dns4/b.example/tcp/443/wss/p2p/12D3KooWSecond',
        '--listen',
        '/ip4/127.0.0.1/tcp/9002/ws',
        '--doc',
        '/docs/open-2',
        '--create-doc',
        '/docs/create-2',
        '--allow-local',
      ],
      {
        binaryName: 'peerborne-test-d',
        packageMetaUrl: PACKAGE_META_URL,
        env: {
          PEERBORNE_BOOTSTRAP:
            ' /dns4/a.example/tcp/443/wss/p2p/12D3KooWFirst , ',
          PEERBORNE_LISTEN: '/ip4/127.0.0.1/tcp/9001/ws',
          PEERBORNE_DOCS: '/docs/open-1',
          PEERBORNE_CREATE_DOCS: '/docs/create-1',
        },
      },
    );
    expect(result).toEqual({
      kind: 'run',
      options: {
        bootstrapPeers: [
          '/dns4/a.example/tcp/443/wss/p2p/12D3KooWFirst',
          '/dns4/b.example/tcp/443/wss/p2p/12D3KooWSecond',
        ],
        listenAddrs: [
          '/ip4/127.0.0.1/tcp/9001/ws',
          '/ip4/127.0.0.1/tcp/9002/ws',
        ],
        docPaths: ['/docs/open-1', '/docs/open-2'],
        createDocPaths: ['/docs/create-1', '/docs/create-2'],
        allowLocalNetworkDials: true,
      },
    });
  });

  test('enables allowLocalNetworkDials from PEERBORNE_ALLOW_LOCAL=1', () => {
    const result = parsePeerborneDaemonArgs([], {
      binaryName: 'peerborne-test-d',
      packageMetaUrl: PACKAGE_META_URL,
      env: { PEERBORNE_ALLOW_LOCAL: '1' },
    });
    expect(result).toEqual({
      kind: 'run',
      options: {
        bootstrapPeers: [],
        listenAddrs: [],
        docPaths: [],
        createDocPaths: [],
        allowLocalNetworkDials: true,
      },
    });
  });

  test('rejects missing option values and unknown options', () => {
    const missing = parsePeerborneDaemonArgs(['--doc'], {
      binaryName: 'peerborne-test-d',
      packageMetaUrl: PACKAGE_META_URL,
      env: {},
    });
    expect(missing.kind).toBe('exit');
    if (missing.kind === 'exit') {
      expect(missing.exitCode).toBe(1);
      expect(missing.stderr).toContain('Missing value for --doc');
    }

    const unknown = parsePeerborneDaemonArgs(['--bogus'], {
      binaryName: 'peerborne-test-d',
      packageMetaUrl: PACKAGE_META_URL,
      env: {},
    });
    expect(unknown.kind).toBe('exit');
    if (unknown.kind === 'exit') {
      expect(unknown.exitCode).toBe(1);
      expect(unknown.stderr).toContain('Unknown option: --bogus');
    }
  });

  test('rejects unsupported raw TCP --listen multiaddr with a /ws suggestion', () => {
    const result = parsePeerborneDaemonArgs(
      ['--listen', '/ip4/127.0.0.1/tcp/9001'],
      {
        binaryName: 'peerborne-test-d',
        packageMetaUrl: PACKAGE_META_URL,
        env: {},
      },
    );
    expect(result.kind).toBe('exit');
    if (result.kind === 'exit') {
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain('Unsupported --listen multiaddr');
      expect(result.stderr).toContain('/ip4/127.0.0.1/tcp/9001/ws');
    }
  });

  test('rejects duplicate document paths across --doc and --create-doc', () => {
    const result = parsePeerborneDaemonArgs(
      ['--doc', '/shared', '--create-doc', '/shared'],
      {
        binaryName: 'peerborne-test-d',
        packageMetaUrl: PACKAGE_META_URL,
        env: {},
      },
    );
    expect(result.kind).toBe('exit');
    if (result.kind === 'exit') {
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain('Duplicate document path "/shared"');
    }
  });
});
