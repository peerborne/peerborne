import { existsSync, readFileSync } from 'node:fs';

export interface PeerborneDaemonCliOptions {
  readonly bootstrapPeers: string[];
  readonly listenAddrs: string[];
  readonly docPaths: string[];
  readonly createDocPaths: string[];
  readonly allowLocalNetworkDials: boolean;
}

export interface ParsePeerborneDaemonArgsOptions {
  readonly binaryName: string;
  readonly packageMetaUrl: string;
  readonly env?: NodeJS.ProcessEnv;
}

export type PeerborneDaemonParseResult =
  | { readonly kind: 'run'; readonly options: PeerborneDaemonCliOptions }
  | {
      readonly kind: 'exit';
      readonly exitCode: number;
      readonly stdout?: string;
      readonly stderr?: string;
    };

const SUPPORTED_LISTEN_TRANSPORTS = new Set([
  'ws',
  'wss',
  'webtransport',
  'webrtc',
  'webrtc-direct',
  'p2p-circuit',
]);

export function formatPeerborneDaemonUsage(binaryName: string): string {
  return `Usage: ${binaryName} [options]

Options:
  --bootstrap <multiaddr>   Bootstrap peer multiaddr (repeatable; env: PEERBORNE_BOOTSTRAP)
  --listen <multiaddr>      Additional listen multiaddr using a configured transport such as /ws (repeatable; env: PEERBORNE_LISTEN)
  --doc <path>              Open an existing document path after startup (repeatable; env: PEERBORNE_DOCS)
  --create-doc <path>       Create a new document path after startup (repeatable; env: PEERBORNE_CREATE_DOCS)
  --allow-local             Allow local/private network dials and mDNS (env: PEERBORNE_ALLOW_LOCAL=1)
  -v, --version             Print package version and exit
  -h, --help                Show this help message and exit
`;
}

function hasSupportedListenTransport(multiaddr: string): boolean {
  return multiaddr
    .split('/')
    .some((segment) => SUPPORTED_LISTEN_TRANSPORTS.has(segment));
}

function readPackageVersion(packageMetaUrl: string): string {
  for (const relative of ['../../package.json', '../../../package.json']) {
    const url = new URL(relative, packageMetaUrl);
    if (existsSync(url)) {
      const pkg = JSON.parse(readFileSync(url, 'utf8')) as { version?: string };
      if (typeof pkg.version === 'string') return pkg.version;
    }
  }
  return '0.0.0';
}

function splitEnvList(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

export function parsePeerborneDaemonArgs(
  argv: readonly string[],
  options: ParsePeerborneDaemonArgsOptions,
): PeerborneDaemonParseResult {
  const usage = formatPeerborneDaemonUsage(options.binaryName);
  const env = options.env ?? process.env;
  const bootstrapPeers = splitEnvList(env.PEERBORNE_BOOTSTRAP);
  const listenAddrs = splitEnvList(env.PEERBORNE_LISTEN);
  const docPaths = splitEnvList(env.PEERBORNE_DOCS);
  const createDocPaths = splitEnvList(env.PEERBORNE_CREATE_DOCS);
  let allowLocalNetworkDials = env.PEERBORNE_ALLOW_LOCAL === '1';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') {
      return { kind: 'exit', exitCode: 0, stdout: usage };
    }
    if (arg === '--version' || arg === '-v') {
      return {
        kind: 'exit',
        exitCode: 0,
        stdout: `${readPackageVersion(options.packageMetaUrl)}\n`,
      };
    }
    if (arg === '--allow-local') {
      allowLocalNetworkDials = true;
      continue;
    }
    if (
      arg === '--bootstrap' ||
      arg === '--listen' ||
      arg === '--doc' ||
      arg === '--create-doc'
    ) {
      const value = argv[++i];
      if (!value || value.startsWith('-')) {
        return {
          kind: 'exit',
          exitCode: 1,
          stderr: `Missing value for ${arg}\n\n${usage}`,
        };
      }
      if (arg === '--bootstrap') bootstrapPeers.push(value);
      else if (arg === '--listen') listenAddrs.push(value);
      else if (arg === '--doc') docPaths.push(value);
      else createDocPaths.push(value);
      continue;
    }
    return {
      kind: 'exit',
      exitCode: 1,
      stderr: `Unknown option: ${arg}\n\n${usage}`,
    };
  }

  for (const addr of listenAddrs) {
    if (!hasSupportedListenTransport(addr)) {
      const suggestion = addr.endsWith('/ws')
        ? '/ip4/127.0.0.1/tcp/9001/ws'
        : `${addr.replace(/\/+$/, '')}/ws`;
      return {
        kind: 'exit',
        exitCode: 1,
        stderr:
          `Unsupported --listen multiaddr "${addr}": defaultNodeConfig does not include a raw TCP transport. ` +
          `Use a configured transport (/ws, /wss, /webtransport, /webrtc, /webrtc-direct, or /p2p-circuit), ` +
          `for example "${suggestion}".\n`,
      };
    }
  }

  const seenDocs = new Set<string>();
  for (const docPath of [...createDocPaths, ...docPaths]) {
    if (seenDocs.has(docPath)) {
      return {
        kind: 'exit',
        exitCode: 1,
        stderr: `Duplicate document path "${docPath}" across --doc / --create-doc options.\n`,
      };
    }
    seenDocs.add(docPath);
  }

  return {
    kind: 'run',
    options: {
      bootstrapPeers,
      listenAddrs,
      docPaths,
      createDocPaths,
      allowLocalNetworkDials,
    },
  };
}
