import * as A from '@automerge/automerge';
import * as Y from 'yjs';
import { createHeliaLight } from 'helia';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  LOAD_SECURITY_STATE_VERSION,
  Peerborne,
  SubtleCrypto,
  createCRDTActorNonce,
  crdtActorRegistrationPayload,
  crdtChangeAuthorPayload,
  deriveCRDTActorDigest,
  documentLoadV4,
  encodeCRDTChangeAuthor,
  securityAdvertiseV1,
  snapshotLoadV4,
} from '@peerborne/core';
import {
  AutomergeProvider,
  AutomergeACLProvider,
  AutomergeKeychainProvider,
  AutomergeJSONSerializer,
} from '@peerborne/automerge';
import {
  YjsProvider,
  YjsACLProvider,
  YjsKeychainProvider,
  YjsJSONSerializer,
} from '@peerborne/yjs';
import { LoroProvider } from '@peerborne/loro';

export { A, Y };

export function actor(index) {
  return index.toString(16).padStart(32, '0');
}

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function fixturePeerId(index) {
  let id = '';
  let rest = index;
  do {
    id = BASE58[rest % 58] + id;
    rest = Math.floor(rest / 58);
  } while (rest > 0);
  return `12D3KooWFixtureNode${id}`;
}

export function seededRandom(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

export function shuffled(values, seed) {
  const result = [...values];
  const random = seededRandom(seed);
  for (let i = result.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result;
}

export function syntheticText(length, seed) {
  const random = seededRandom(seed);
  const parts = [];
  for (let offset = 0; offset < length; offset += 8192) {
    const bytes = new Uint8Array(Math.min(8192, length - offset));
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = 33 + Math.floor(random() * 90);
    }
    parts.push(String.fromCharCode(...bytes));
  }
  return parts.join('');
}

export async function signingIdentity() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['sign', 'verify'],
  );
}

export function providerFor(adapter, index = 1, options = {}) {
  const provider =
    adapter === 'automerge'
      ? new AutomergeProvider()
      : adapter === 'loro'
        ? new LoroProvider()
        : new YjsProvider();
  const newDocument = provider.newDocument.bind(provider);
  provider.newDocument = () => {
    if (adapter === 'automerge') return A.init({ actor: actor(index) });
    if (adapter === 'loro') {
      const document = newDocument();
      document.setPeerId(String(index));
      return document;
    }
    const document = new Y.Doc({ gc: options.gc ?? true });
    document.clientID = index;
    return document;
  };
  return provider;
}

// Only the transport is substituted. Document commits, codecs, Web Crypto,
// UnixFS, snapshots, pruning, and the supplied blockstore are production code.
export async function documentFixture({
  adapter = 'yjs',
  index = 1,
  identity,
  path = '/technical-verification',
  compaction = {},
  blockstore = new MemoryBlockstore(),
  datastore = new MemoryDatastore(),
  open = true,
  actorBinding = true,
} = {}) {
  identity ??= await signingIdentity();
  const provider = providerFor(adapter, index);
  if (!actorBinding) provider.actorBinding = undefined;
  // Loro has no ACL, keychain or serializer of its own and uses Yjs's.
  const serializer =
    adapter === 'automerge'
      ? new AutomergeJSONSerializer()
      : new YjsJSONSerializer();
  const acl =
    adapter === 'automerge' ? new AutomergeACLProvider() : new YjsACLProvider();
  const keychain =
    adapter === 'automerge'
      ? new AutomergeKeychainProvider()
      : new YjsKeychainProvider();
  const auth = new SubtleCrypto();
  const pubsub = new EventTarget();
  const stats = { publishedFrames: 0, publishedBytes: 0, lastFrame: undefined };
  let publish = async () => {};
  Object.assign(pubsub, {
    topicValidators: new Map(),
    subscribe() {},
    unsubscribe() {},
    async publish(topic, bytes) {
      stats.publishedFrames++;
      stats.publishedBytes += bytes.byteLength;
      stats.lastFrame = bytes.slice();
      return publish(topic, bytes);
    },
  });
  const helia = createHeliaLight({ blockstore, datastore, start: false });
  // A fixed PeerId lets requestSync() sign its requests; catch-up stays off
  // below because the substituted transport delivers no subscriptions.
  Object.assign(helia, {
    libp2p: {
      peerId: { toString: () => fixturePeerId(index) },
      getConnections: () => [],
      services: { pubsub },
    },
  });
  const swarm = new Peerborne(
    identity.privateKey,
    identity.publicKey,
    provider,
    serializer,
    serializer,
    serializer,
    auth,
    acl,
    keychain,
  );
  swarm._heliaNode = helia;
  swarm._config = {
    compaction,
    loadQuorumEnabled: false,
    antiEntropy: { enabled: false },
  };
  const document = swarm.doc(path);
  if (adapter === 'yjs') {
    for (const name of ['root', 'local', 'cursors', 'left', 'right', 'ops']) {
      document.document.getMap(name);
    }
  }
  if (open) await document.create();
  return {
    document,
    provider,
    serializer,
    auth,
    identity,
    helia,
    blockstore,
    stats,
    setPublish(callback) {
      publish = callback;
    },
    async close() {
      await document.close();
      await helia.stop();
    },
  };
}

export async function replicaOf(source, index, options = {}) {
  const target = await documentFixture({
    adapter: options.adapter ?? 'yjs',
    index,
    identity: source.identity,
    path: source.document.documentPath,
    ...options,
    open: false,
  });
  target.document._writers.merge(source.document._writers.current());
  target.document._keychain.merge(source.document._keychain.history());
  await target.document._keychain.keys();
  if (!(await target.document.sync(await publishedMessage(source)))) {
    throw new Error('Fixture replica rejected authenticated bootstrap');
  }
  await target.document.open();
  return target;
}

/** Bind the fixture's ACL of `kind` to its signer and return that actor. */
export async function aclActor(fixture, kind) {
  await fixture.document._bindACLActor(kind);
  return fixture.document._aclActors.get(kind).actor;
}

/**
 * Publish an ACL node of `kind` authored by the fixture's signer. `stage`
 * receives the bound ACL and returns the bare changes to publish.
 */
export async function publishACLChange(fixture, kind, stage) {
  const { document } = fixture;
  await document._bindACLActor(kind);
  const changes = await stage(
    kind === 'writer' ? document._writers : document._readers,
  );
  await document._makeChangeOnce(
    await document._authorACLChange(kind, changes),
    kind,
  );
}

export async function publishedMessage(fixture) {
  const bytes = fixture.stats.lastFrame;
  const raw = await fixture.document._decryptGossipFrame(bytes);
  if (raw === undefined)
    throw new Error('Fixture could not decrypt its published frame');
  return fixture.serializer.deserializeSyncMessage(raw);
}

/** A fresh actor registration for `identity` and the native actor it derives. */
export async function actorRegistration(fixture, identity = fixture.identity) {
  const registration = {
    signer: await fixture.auth.serializePublicKey(identity.publicKey),
    nonce: createCRDTActorNonce(),
  };
  const digest = await deriveCRDTActorDigest(
    fixture.document.documentPath,
    registration,
  );
  return {
    registration,
    actor: fixture.provider.actorBinding.actorFromDigest(digest),
  };
}

/** Bare changes made under `registration`'s actor, signed by `identity`. */
export async function authoredChange(
  fixture,
  registration,
  bare,
  identity = fixture.identity,
) {
  const path = fixture.document.documentPath;
  const registrationSignature = await fixture.auth.sign(
    crdtActorRegistrationPayload(path, registration),
    identity.privateKey,
  );
  const signature = await fixture.auth.sign(
    crdtChangeAuthorPayload(
      path,
      registration,
      fixture.serializer.serializeChanges(bare),
    ),
    identity.privateKey,
  );
  return fixture.provider.actorBinding.attach(
    bare,
    encodeCRDTChangeAuthor({
      ...registration,
      registrationSignature,
      signature,
    }),
  );
}

export async function signedMessage(fixture, fields) {
  const message = {
    documentId: fixture.document.documentPath,
    signatureContext: 'ordinary-sync-v1',
    ...fields,
  };
  message.signature = await fixture.document._signAsWriter(message);
  return message;
}

export function project(fixture) {
  return fixture.document.document instanceof Y.Doc
    ? fixture.document.document.toJSON()
    : JSON.parse(JSON.stringify(fixture.document.document));
}

const CHECKPOINT_MAGIC_BYTES = 'peerborne/local-document-checkpoint/6'.length;
const CHECKPOINT_SECTIONS = 10;

/** Split a checkpoint payload into its magic, parsed header and sections. */
export function checkpointLayout(payload) {
  const view = new DataView(payload.buffer, payload.byteOffset);
  let offset = CHECKPOINT_MAGIC_BYTES;
  const take = () => {
    const length = view.getUint32(offset);
    const bytes = payload.slice(offset + 4, offset + 4 + length);
    offset += 4 + length;
    return bytes;
  };
  const header = JSON.parse(new TextDecoder().decode(take()));
  const sections = Array.from({ length: CHECKPOINT_SECTIONS }, take);
  return {
    magic: payload.slice(0, CHECKPOINT_MAGIC_BYTES),
    header,
    sections,
  };
}

/** Reassemble a payload from `checkpointLayout` parts, without validating it. */
export function assembleCheckpoint({ magic, header, sections }) {
  const parts = [magic];
  for (const section of [
    new TextEncoder().encode(JSON.stringify(header)),
    ...sections,
  ]) {
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, section.length);
    parts.push(length, section);
  }
  const payload = new Uint8Array(
    parts.reduce((sum, part) => sum + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    payload.set(part, offset);
    offset += part.length;
  }
  return payload;
}

export async function receiveEncrypted(fixture, bytes) {
  const raw = await fixture.document._decryptGossipFrame(bytes);
  if (raw === undefined) return false;
  return fixture.document.sync(fixture.serializer.deserializeSyncMessage(raw));
}

const loadCommitments = () => ({
  version: LOAD_SECURITY_STATE_VERSION,
  controlHead: new Uint8Array(32).fill(1),
  groupId: 'fixture-loads',
  epoch: 0n,
  treeHash: new Uint8Array(32).fill(2),
  confirmedTranscriptHash: new Uint8Array(32).fill(3),
});

const loadHandlers = {
  [securityAdvertiseV1]: 'handleSecurityAdvertiseRequestData',
  [documentLoadV4]: 'handleLoadRequestData',
  [snapshotLoadV4]: 'handleSnapshotLoadRequestData',
};

/**
 * Connect `loader` to `responders` for authenticated loads with the default
 * quorum. Each dial reaches the responder's own request handler with the
 * bytes the loader sent, and a block the loader lacks is read from a
 * responder that stores it, as Bitswap would.
 */
export function linkLoads(loader, ...responders) {
  for (const fixture of [loader, ...responders]) {
    fixture.document.swarm._loadTrustPolicy = Object.freeze({
      resolveLoadSecurityCommitments: loadCommitments,
    });
    fixture.document.swarm._config = {
      ...fixture.document.swarm._config,
      loadQuorumEnabled: true,
    };
  }
  const peerOf = (fixture) => fixture.helia.libp2p.peerId.toString();
  const addresses = new Map(
    responders.map((responder) => [
      responder,
      { toString: () => `/memory/0/p2p/${peerOf(responder)}` },
    ]),
  );
  const blockstore = loader.document.swarm.heliaNode.blockstore;
  const get = blockstore.get.bind(blockstore);
  blockstore.get = async function* (cid, options) {
    if (!(await blockstore.has(cid)))
      for (const responder of responders)
        if (await responder.blockstore.has(cid)) {
          yield* responder.blockstore.get(cid, options);
          return;
        }
    yield* get(cid, options);
  };
  Object.assign(loader.helia.libp2p, {
    getConnections: () =>
      responders.map((responder) => ({
        status: 'open',
        direction: 'outbound',
        remotePeer: { toString: () => peerOf(responder) },
        remoteAddr: addresses.get(responder),
      })),
    async dialProtocol(address, [protocol]) {
      const responder = responders.find(
        (candidate) => addresses.get(candidate) === address,
      );
      if (responder === undefined) throw new Error('No such peer');
      const sent = [];
      let closed;
      const done = new Promise((resolve) => {
        closed = resolve;
      });
      return {
        send: (chunk) => {
          sent.push(new Uint8Array(chunk));
          return true;
        },
        onDrain: async () => {},
        close: async () => closed(),
        closeRead: async () => {},
        abort: () => closed(),
        async *[Symbol.asyncIterator]() {
          await done;
          const request =
            responder.document._loadMessageSerializer.deserializeLoadRequest(
              Buffer.concat(sent),
            );
          const response = [];
          await responder.document[loadHandlers[protocol]](request, {
            send: (chunk) => {
              response.push(new Uint8Array(chunk));
              return true;
            },
            onDrain: async () => {},
            close: async () => {},
          });
          if (response.length > 0) yield Buffer.concat(response);
        },
      };
    },
  });
}
