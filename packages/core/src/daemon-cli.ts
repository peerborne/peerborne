import { webcrypto } from 'node:crypto';
import { ACLProvider } from './acl-provider.js';
import { SubtleCrypto } from './auth-subtlecrypto.js';
import { ChangesSerializer } from './changes-serializer.js';
import { CRDTProvider } from './crdt-provider.js';
import { KeychainProvider } from './keychain-provider.js';
import { LoadMessageSerializer } from './load-request-serializer.js';
import { defaultBootstrapConfig } from './peerborne-config.js';
import { defaultNodeConfig, PeerborneNode } from './peerborne-node.js';
import { SyncMessageSerializer } from './sync-message-serializer.js';
import {
  formatPeerborneDaemonUsage,
  parsePeerborneDaemonArgs,
  type ParsePeerborneDaemonArgsOptions,
  type PeerborneDaemonCliOptions,
  type PeerborneDaemonParseResult,
} from './daemon-cli-args.js';

export {
  formatPeerborneDaemonUsage,
  parsePeerborneDaemonArgs,
  type ParsePeerborneDaemonArgsOptions,
  type PeerborneDaemonCliOptions,
  type PeerborneDaemonParseResult,
};

export interface PeerborneDaemonAdapters<DocType, ChangesType, ChangeFnType> {
  readonly crdt: CRDTProvider<DocType, ChangesType, ChangeFnType>;
  readonly serializer: ChangesSerializer<ChangesType> &
    SyncMessageSerializer<ChangesType> &
    LoadMessageSerializer;
  readonly acl: ACLProvider<ChangesType, CryptoKey>;
  readonly keychain: KeychainProvider<ChangesType, CryptoKey>;
}

export interface RunPeerborneDaemonOptions<DocType, ChangesType, ChangeFnType> {
  readonly binaryName: string;
  readonly packageMetaUrl: string;
  readonly argv?: readonly string[];
  readonly env?: NodeJS.ProcessEnv;
  readonly createAdapters: () => PeerborneDaemonAdapters<
    DocType,
    ChangesType,
    ChangeFnType
  >;
}

export async function runPeerborneDaemon<DocType, ChangesType, ChangeFnType>(
  daemon: RunPeerborneDaemonOptions<DocType, ChangesType, ChangeFnType>,
): Promise<void> {
  const parsed = parsePeerborneDaemonArgs(
    daemon.argv ?? process.argv.slice(2),
    {
      binaryName: daemon.binaryName,
      packageMetaUrl: daemon.packageMetaUrl,
      env: daemon.env,
    },
  );
  if (parsed.kind === 'exit') {
    if (parsed.stdout) process.stdout.write(parsed.stdout);
    if (parsed.stderr) process.stderr.write(parsed.stderr);
    process.exit(parsed.exitCode);
  }
  const { options } = parsed;
  const crypto = webcrypto as Crypto;

  console.log('Creating a new swarm node...');
  const { crdt, serializer, acl, keychain } = daemon.createAdapters();
  const auth = new SubtleCrypto();
  let peerborneNode:
    | PeerborneNode<
        DocType,
        ChangesType,
        ChangeFnType,
        CryptoKey,
        CryptoKey,
        CryptoKey
      >
    | undefined;
  let shutdown: (() => void) | undefined;
  try {
    const keypair = await crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-384',
      },
      false,
      ['sign', 'verify'],
    );
    const config = defaultNodeConfig(
      defaultBootstrapConfig(options.bootstrapPeers),
      undefined,
      { allowLocalNetworkDials: options.allowLocalNetworkDials },
    );
    if (options.listenAddrs.length > 0) {
      const libp2p = (
        config.helia as { libp2p?: { addresses?: { listen?: string[] } } }
      )?.libp2p;
      if (libp2p?.addresses?.listen) {
        libp2p.addresses.listen.push(...options.listenAddrs);
      }
    }
    peerborneNode = new PeerborneNode(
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
    const activeNode = peerborneNode;
    shutdown = () => {
      void activeNode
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
  } catch (error: unknown) {
    if (shutdown) {
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
    }
    if (peerborneNode) {
      await peerborneNode.stop().catch(() => {});
    }
    console.error('Failed to start node:', error);
    process.exitCode = 1;
  }
}
