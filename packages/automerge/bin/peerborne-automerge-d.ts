#!/usr/bin/env node

import { existsSync, readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import {
  defaultBootstrapConfig,
  SubtleCrypto,
} from '@peerborne/core';
import {
  PeerborneNode,
  defaultNodeConfig,
} from '@peerborne/core/node';
import { AutomergeJSONSerializer, AutomergeProvider } from '../src/index.js';
import {
  AutomergeACLProvider,
  AutomergeKeychainProvider,
} from '../src/peerborne-automerge.js';

const USAGE = `Usage: peerborne-automerge-d [options]

Options:
  --bootstrap <multiaddr>   Bootstrap peer multiaddr (repeatable; env: PEERBORNE_BOOTSTRAP)
  --listen <multiaddr>      Additional listen multiaddr using a configured transport such as /ws (repeatable; env: PEERBORNE_LISTEN)
  --doc <path>              Open an existing document path after startup (repeatable; env: PEERBORNE_DOCS)
  --create-doc <path>       Create a new document path after startup (repeatable; env: PEERBORNE_CREATE_DOCS)
  --allow-local             Allow local/private network dials and mDNS (env: PEERBORNE_ALLOW_LOCAL=1)
  -v, --version             Print package version and exit
  -h, --help                Show this help message and exit
`;

const SUPPORTED_LISTEN_TRANSPORTS = new Set([
  'ws',
  'wss',
  'webtransport',
  'webrtc',
  'webrtc-direct',
  'p2p-circuit',
]);

function hasSupportedListenTransport(multiaddr: string): boolean {
  return multiaddr
    .split('/')
    .some((segment) => SUPPORTED_LISTEN_TRANSPORTS.has(segment));
}

function readPackageVersion(): string {
  for (const relative of ['../../package.json', '../../../package.json']) {
    const url = new URL(relative, import.meta.url);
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

function parseCliArgs(argv: readonly string[]): {
  bootstrapPeers: string[];
  listenAddrs: string[];
  docPaths: string[];
  createDocPaths: string[];
  allowLocalNetworkDials: boolean;
} {
  const bootstrapPeers = splitEnvList(process.env.PEERBORNE_BOOTSTRAP);
  const listenAddrs = splitEnvList(process.env.PEERBORNE_LISTEN);
  const docPaths = splitEnvList(process.env.PEERBORNE_DOCS);
  const createDocPaths = splitEnvList(process.env.PEERBORNE_CREATE_DOCS);
  let allowLocalNetworkDials = process.env.PEERBORNE_ALLOW_LOCAL === '1';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(USAGE);
      process.exit(0);
    }
    if (arg === '--version' || arg === '-v') {
      process.stdout.write(`${readPackageVersion()}\n`);
      process.exit(0);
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
        process.stderr.write(`Missing value for ${arg}\n\n${USAGE}`);
        process.exit(1);
      }
      if (arg === '--bootstrap') bootstrapPeers.push(value);
      else if (arg === '--listen') listenAddrs.push(value);
      else if (arg === '--doc') docPaths.push(value);
      else createDocPaths.push(value);
      continue;
    }
    process.stderr.write(`Unknown option: ${arg}\n\n${USAGE}`);
    process.exit(1);
  }

  for (const addr of listenAddrs) {
    if (!hasSupportedListenTransport(addr)) {
      const suggestion = addr.endsWith('/ws')
        ? '/ip4/127.0.0.1/tcp/9001/ws'
        : `${addr.replace(/\/+$/, '')}/ws`;
      process.stderr.write(
        `Unsupported --listen multiaddr "${addr}": defaultNodeConfig does not include a raw TCP transport. ` +
          `Use a configured transport (/ws, /wss, /webtransport, /webrtc, /webrtc-direct, or /p2p-circuit), ` +
          `for example "${suggestion}".\n`,
      );
      process.exit(1);
    }
  }

  const seenDocs = new Set<string>();
  for (const docPath of [...createDocPaths, ...docPaths]) {
    if (seenDocs.has(docPath)) {
      process.stderr.write(
        `Duplicate document path "${docPath}" across --doc / --create-doc options.\n`,
      );
      process.exit(1);
    }
    seenDocs.add(docPath);
  }

  return {
    bootstrapPeers,
    listenAddrs,
    docPaths,
    createDocPaths,
    allowLocalNetworkDials,
  };
}

const options = parseCliArgs(process.argv.slice(2));
const crypto = webcrypto as Crypto;

console.log('Creating a new swarm node...');
const crdt = new AutomergeProvider();
const serializer = new AutomergeJSONSerializer();
const auth = new SubtleCrypto();
const acl = new AutomergeACLProvider();
const keychain = new AutomergeKeychainProvider();
void crypto.subtle
  .generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-384',
    },
    false,
    ['sign', 'verify'],
  )
  .then(async (keypair) => {
    const config = defaultNodeConfig(
      defaultBootstrapConfig(options.bootstrapPeers),
      undefined,
      { allowLocalNetworkDials: options.allowLocalNetworkDials },
    );
    if (options.listenAddrs.length > 0) {
      const libp2p = (config.helia as { libp2p?: { addresses?: { listen?: string[] } } })
        ?.libp2p;
      if (libp2p?.addresses?.listen) {
        libp2p.addresses.listen.push(...options.listenAddrs);
      }
    }
    const peerborneNode = new PeerborneNode(
      keypair.privateKey,
      keypair.publicKey,
      crdt,
      serializer,
      serializer,
      serializer,
      auth,
      acl,
      keychain,
      config,
    );
    const shutdown = () => {
      void peerborneNode
        .stop()
        .catch(() => {})
        .finally(() => {
          process.exit(0);
        });
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
    console.log('Starting node...');
    await peerborneNode.start();
    const activeDocuments = [];
    for (const docPath of options.createDocPaths) {
      const doc = peerborneNode.swarm.doc(docPath);
      const created = await doc.create();
      if (!created) {
        throw new Error(`Failed to create document: ${docPath}`);
      }
      activeDocuments.push(doc);
      console.log(`Created document: ${docPath}`);
    }
    for (const docPath of options.docPaths) {
      const doc = peerborneNode.swarm.doc(docPath);
      const opened = await doc.open();
      if (!opened) {
        throw new Error(`Failed to open document: ${docPath}`);
      }
      activeDocuments.push(doc);
      console.log(`Opened document: ${docPath}`);
    }
    console.log(
      activeDocuments.length > 0
        ? `Node started (${activeDocuments.length} active document(s)).`
        : 'Node started.',
    );
  })
  .catch((error: unknown) => {
    console.error('Failed to start node:', error);
    process.exitCode = 1;
  });
