import { build, preview } from 'vite';
import { chromium } from '@playwright/test';
import { readFile, writeFile, rm, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { platform, arch } from 'node:os';
import { resolve } from 'node:path';
import { runChecks } from './checks.mjs';
import { runNetworkDocumentChecks } from './network-document-tests.ts';

const root = import.meta.dirname;
const evidencePaths = [
  'packages/core/src/internal/canonical-encoding.ts',
  'packages/core/dist/esm/src/internal/canonical-encoding.js',
  'packages/core/src/initial-load-challenge.ts',
  'packages/core/dist/esm/src/initial-load-challenge.js',
  'packages/core/src/load-security-state.ts',
  'packages/core/dist/esm/src/load-security-state.js',
  'packages/core/src/load-response-manifest.ts',
  'packages/core/dist/esm/src/load-response-manifest.js',
  'packages/core/src/coordinated-document.ts',
  'packages/core/dist/esm/src/coordinated-document.js',
  'packages/core/src/coordinated-document-types.ts',
  'packages/core/dist/esm/src/coordinated-document-types.js',
  'packages/core/src/coordinated-frame-buffers.ts',
  'packages/core/dist/esm/src/coordinated-frame-buffers.js',
  'packages/core/src/coordinated-sealed-crypto.ts',
  'packages/core/dist/esm/src/coordinated-sealed-crypto.js',
  'packages/core/src/coordinated-publication-ledger.ts',
  'packages/core/dist/esm/src/coordinated-publication-ledger.js',
  'packages/core/src/coordinated-redelivery.ts',
  'packages/core/dist/esm/src/coordinated-redelivery.js',
  'packages/core/src/coordinated-catch-up.ts',
  'packages/core/dist/esm/src/coordinated-catch-up.js',
  'packages/core/src/coordinated-transport-session.ts',
  'packages/core/dist/esm/src/coordinated-transport-session.js',
  'packages/core/src/captured-document-authority.ts',
  'packages/core/dist/esm/src/captured-document-authority.js',
  'packages/core/src/policy/authority-capture.ts',
  'packages/core/dist/esm/src/policy/authority-capture.js',
  'packages/core/src/document-crdt-session.ts',
  'packages/core/dist/esm/src/document-crdt-session.js',
  'packages/core/src/document-security-wire.ts',
  'packages/core/dist/esm/src/document-security-wire.js',
  'packages/core/src/document-catch-up-wire.ts',
  'packages/core/dist/esm/src/document-catch-up-wire.js',
  'packages/core/src/policy/document-catch-up.ts',
  'packages/core/dist/esm/src/policy/document-catch-up.js',
  'packages/core/src/document-authority-log.ts',
  'packages/core/dist/esm/src/document-authority-log.js',
  'packages/core/src/document-replay-journal.ts',
  'packages/core/dist/esm/src/document-replay-journal.js',
  'packages/core/src/document-replay-journal-types.ts',
  'packages/core/dist/esm/src/document-replay-journal-types.js',
  'packages/core/src/document-replay-journal-codec.ts',
  'packages/core/dist/esm/src/document-replay-journal-codec.js',
  'packages/core/src/document-journal-store.ts',
  'packages/core/dist/esm/src/document-journal-store.js',
  'packages/core/src/document-journal-store-shared.ts',
  'packages/core/dist/esm/src/document-journal-store-shared.js',
  'packages/core/src/document-journal-store-memory.ts',
  'packages/core/dist/esm/src/document-journal-store-memory.js',
  'packages/core/src/document-journal-store-idb.ts',
  'packages/core/dist/esm/src/document-journal-store-idb.js',
  'packages/core/src/policy/journal-index.ts',
  'packages/core/dist/esm/src/policy/journal-index.js',
  'packages/core/src/policy/frame-layout.ts',
  'packages/core/dist/esm/src/policy/frame-layout.js',
  'packages/core/src/internal/document-binary.ts',
  'packages/core/dist/esm/src/internal/document-binary.js',
  'packages/core/src/policy/document-content.ts',
  'packages/core/dist/esm/src/policy/document-content.js',
  'packages/core/src/policy/document-journal.ts',
  'packages/core/dist/esm/src/policy/document-journal.js',
  'packages/core/src/document-prepared-commit.ts',
  'packages/core/dist/esm/src/document-prepared-commit.js',
  'packages/core/src/document-block-store.ts',
  'packages/core/dist/esm/src/document-block-store.js',
  'packages/core/src/document-checkpoint-session.ts',
  'packages/core/dist/esm/src/document-checkpoint-session.js',
  'packages/core/src/document-invitation-bootstrap.ts',
  'packages/core/dist/esm/src/document-invitation-bootstrap.js',
  'packages/core/src/document-beekem-session.ts',
  'packages/core/dist/esm/src/document-beekem-session.js',
  'packages/core/src/document-actor-authorship.ts',
  'packages/core/dist/esm/src/document-actor-authorship.js',
  'packages/core/src/document-membership-manager.ts',
  'packages/core/dist/esm/src/document-membership-manager.js',
  'packages/core/src/merkle-tree-transforms.ts',
  'packages/core/dist/esm/src/merkle-tree-transforms.js',
  'packages/core/src/document-compaction.ts',
  'packages/core/dist/esm/src/document-compaction.js',
  'packages/core/src/document-sync-requests.ts',
  'packages/core/dist/esm/src/document-sync-requests.js',
  'packages/core/src/document-load-responder.ts',
  'packages/core/dist/esm/src/document-load-responder.js',
  'packages/core/src/document-load-client.ts',
  'packages/core/dist/esm/src/document-load-client.js',
  'packages/core/src/document-dag-sync.ts',
  'packages/core/dist/esm/src/document-dag-sync.js',
  'packages/core/src/document-local-changes.ts',
  'packages/core/dist/esm/src/document-local-changes.js',
  'packages/core/src/peerborne-document.ts',
  'packages/core/dist/esm/src/peerborne-document.js',
  'packages/core/src/shared-protocol-router.ts',
  'packages/core/dist/esm/src/shared-protocol-router.js',
  'packages/core/src/invitation-session-manager.ts',
  'packages/core/dist/esm/src/invitation-session-manager.js',
  'packages/core/src/peerborne.ts',
  'packages/core/dist/esm/src/peerborne.js',
  'packages/automerge/src/peerborne-automerge.ts',
  'packages/automerge/dist/esm/src/peerborne-automerge.js',
  'packages/automerge/src/chunk-header.ts',
  'packages/automerge/dist/esm/src/chunk-header.js',
  'packages/automerge/src/actor-binding.ts',
  'packages/automerge/dist/esm/src/actor-binding.js',
  'packages/automerge/src/provider.ts',
  'packages/automerge/dist/esm/src/provider.js',
  'packages/automerge/src/acl.ts',
  'packages/automerge/dist/esm/src/acl.js',
  'packages/automerge/src/keychain.ts',
  'packages/automerge/dist/esm/src/keychain.js',
  'packages/automerge/src/serializer.ts',
  'packages/automerge/dist/esm/src/serializer.js',
  'packages/yjs/src/peerborne-yjs.ts',
  'packages/yjs/dist/esm/src/peerborne-yjs.js',
  'packages/yjs/src/actor-binding.ts',
  'packages/yjs/dist/esm/src/actor-binding.js',
  'packages/yjs/src/provider.ts',
  'packages/yjs/dist/esm/src/provider.js',
  'packages/yjs/src/acl.ts',
  'packages/yjs/dist/esm/src/acl.js',
  'packages/yjs/src/keychain.ts',
  'packages/yjs/dist/esm/src/keychain.js',
  'packages/yjs/src/serializer.ts',
  'packages/yjs/dist/esm/src/serializer.js',
  'packages/core/src/policy/document-authority.ts',
  'packages/core/dist/esm/src/policy/document-authority.js',
  'packages/core/src/group-security-provider.ts',
  'packages/core/dist/esm/src/group-security-provider.js',
  'packages/core/src/group-security-provider-types.ts',
  'packages/core/dist/esm/src/group-security-provider-types.js',
  'packages/core/src/group-security-provider-codec.ts',
  'packages/core/dist/esm/src/group-security-provider-codec.js',
  'packages/core/src/group-security-encrypted-envelopes.ts',
  'packages/core/dist/esm/src/group-security-encrypted-envelopes.js',
  'verification/mls-provider/provider.ts',
  'verification/mls-provider/coordinated-fixture.ts',
  'verification/mls-provider/document-tests.ts',
  'verification/mls-provider/network-document-tests.ts',
  'packages/core/src/group-security-coordinator.ts',
  'packages/core/src/group-security-coordinator-types.ts',
  'packages/core/src/group-security-snapshots.ts',
  'packages/core/src/group-security-control-binding.ts',
  'packages/core/src/group-security-provider-lifecycle.ts',
  'packages/core/src/group-security-anchored-store.ts',
  'packages/core/src/group-security-control-verifier.ts',
  'packages/core/src/group-security-outbox-flusher.ts',
  'packages/core/src/group-document-operation.ts',
  'packages/core/src/policy/document-admission.ts',
  'packages/core/src/internal/admission-work.ts',
  'packages/core/src/internal/native-promise-observation.ts',
  'packages/core/dist/esm/src/group-security-coordinator.js',
  'packages/core/dist/esm/src/group-security-coordinator-types.js',
  'packages/core/dist/esm/src/group-security-snapshots.js',
  'packages/core/dist/esm/src/group-security-control-binding.js',
  'packages/core/dist/esm/src/group-security-provider-lifecycle.js',
  'packages/core/dist/esm/src/group-security-anchored-store.js',
  'packages/core/dist/esm/src/group-security-control-verifier.js',
  'packages/core/dist/esm/src/group-security-outbox-flusher.js',
  'packages/core/dist/esm/src/group-document-operation.js',
  'packages/core/dist/esm/src/internal/admission-work.js',
  'packages/core/dist/esm/src/internal/native-promise-observation.js',
  'packages/core/dist/esm/src/policy/document-admission.js',
  'verification/mls-provider/coordinator-tests.ts',
];
const evidenceHashes = async () =>
  Object.fromEntries(
    await Promise.all(
      evidencePaths.map(async (path) => [
        path,
        createHash('sha256')
          .update(await readFile(resolve(root, '../..', path)))
          .digest('hex'),
      ]),
    ),
  );
const firstPartySources = await evidenceHashes();
await rm(resolve(root, 'report.json'), { force: true });
const node = {
  ...(await runChecks()),
  networkDocument: await runNetworkDocumentChecks(),
};
const optional = [
  '@hpke/chacha20poly1305',
  '@hpke/hybridkem-x-wing',
  '@hpke/dhkem-x448',
  '@hpke/ml-kem',
  '@noble/curves/ed448.js',
  '@noble/curves/nist.js',
  '@noble/post-quantum/ml-dsa.js',
];
await build({
  root,
  configFile: false,
  logLevel: 'warn',
  build: {
    target: 'esnext',
    sourcemap: false,
    rolldownOptions: { external: optional },
  },
});
const server = await preview({
  root,
  configFile: false,
  logLevel: 'warn',
  preview: {
    host: '127.0.0.1',
    port: 0,
    headers: {
      'Content-Security-Policy':
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'",
      'Cache-Control': 'no-store',
    },
  },
});
let browser;
let chromiumResult;
let chromiumVersion;
try {
  browser = await chromium.launch();
  chromiumVersion = browser.version();
  const page = await browser.newPage();
  const initializationFailure = new Promise((_, reject) =>
    page.on('pageerror', (error) =>
      reject(new Error('Browser module failed: ' + error.message)),
    ),
  );
  const address = server.httpServer.address();
  await page.goto(`http://127.0.0.1:${address.port}/`, { waitUntil: 'commit' });
  await Promise.race([
    initializationFailure,
    page.waitForFunction(
      () => window.mlsProviderResult !== undefined,
      undefined,
      { timeout: 60_000 },
    ),
  ]);
  chromiumResult = await page.evaluate(() => window.mlsProviderResult);
  if (chromiumResult.failed) throw new Error('Chromium provider checks failed');
} finally {
  await browser?.close();
  await new Promise((resolve) => server.httpServer.close(resolve));
}
const patchDirectory = resolve(root, '.yarn/patches');
const patchFiles = await readdir(patchDirectory);
const patches = {};
for (const path of patchFiles)
  patches[path] = createHash('sha256')
    .update(await readFile(resolve(patchDirectory, path)))
    .digest('hex');
for (const value of [node, chromiumResult.result]) {
  for (const operation of [
    'sign:Ed25519',
    'verify:Ed25519',
    'deriveBits:X25519',
    'encrypt:AES-GCM',
    'decrypt:AES-GCM',
  ]) {
    if (!value.nativeCrypto[operation])
      throw new Error('Expected native crypto operation was not observed');
  }
}
const report = {
  status: 'experimental-adapter-gates-passed',
  recordedAt: new Date().toISOString(),
  node: process.version,
  chromium: chromiumVersion,
  platform: `${platform()}-${arch()}`,
  upstream: 'ts-mls@1.6.4',
  sourcePatches: patches,
  firstPartySources,
  nodeResult: node,
  browserResult: chromiumResult.result,
  remaining: [
    'broader RFC suites and independent live interoperability',
    'obsolete checkpoint ciphertext and persistent-keystore erasure',
    'default document ACL/quorum workflows and coordinated content onboarding/anti-entropy',
    'durable browser process recovery with independent rollback anchor',
    'resource qualification and independent security review',
  ],
};
if (
  JSON.stringify(firstPartySources) !== JSON.stringify(await evidenceHashes())
)
  throw new Error(
    'Verification sources or built artifacts changed during execution',
  );
await writeFile(
  resolve(root, 'report.json'),
  JSON.stringify(report, null, 2) + '\n',
);
console.log(JSON.stringify(report, null, 2));
