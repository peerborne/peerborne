import assert from 'node:assert/strict';
import test from 'node:test';
import { TopicValidatorResult } from '@libp2p/gossipsub';
import { Base64 } from 'js-base64';
import { PeerborneDocument } from './peerborne-document.ts';
import { SubtleCrypto } from './auth-subtlecrypto.ts';
import { documentPayloadAAD } from './document-payload-aad.ts';
import { JSONSerializer } from './json-serializer.ts';
import {
  decodeLoadNotice,
  encodeLoadNotice,
  isLoadNotice,
  loadNoticeSigningPayload,
  MAX_LOAD_NOTICE_BYTES,
  MAX_LOAD_NOTICE_VERSION_BYTES,
} from './load-notice.ts';
import {
  decodeSyncRequest,
  syncRequestSigningPayload,
  syncSnapshotHint,
} from './sync-request.ts';
import { AntiEntropy, AntiEntropyBudget } from './anti-entropy.ts';
import { MAX_GOSSIP_SYNC_MESSAGE_BYTES } from './gossip-frame.ts';

for (const method of ['log', 'info', 'debug', 'warn'])
  console[method] = () => {};

const auth = new SubtleCrypto();
const serializer = new JSONSerializer();
const [writer, otherWriter, collaborator, reader, ...moreReaders] =
  await Promise.all(
    Array.from({ length: 8 }, () =>
      crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, [
        'sign',
        'verify',
      ]),
    ),
  );
const encryptionKey = await crypto.subtle.generateKey(
  { name: 'AES-GCM', length: 256 },
  false,
  ['encrypt', 'decrypt'],
);
const keyId = new Uint8Array(16).fill(1);
const root = 'bafkreigh2akiscaildc5uxiaeu4we7ubxqnv6tyc3bv7heor3weuztdf5y';
const otherRoot = 'bafkqaaa';
const localPeer = '12D3KooWThisNode';
const writerPeer = '12D3KooWWriterNode';
const laptopPeer = '12D3KooWLaptopNode';
const readerPeer = '12D3KooWReaderNode';
const ownRequestId = '12'.repeat(16);
const snapshotId = 'cd'.repeat(32);
const version = new Uint8Array([7, 7, 7]);

const serialized = async (identity) =>
  auth.serializePublicKey(identity.publicKey);

const quietClock = {
  now: () => Date.now(),
  setTimeout: () => ({}),
  clearTimeout() {},
  random: () => 0.5,
};

function harness(
  identity = writer,
  writers = [writer],
  readers = [reader, ...moreReaders],
) {
  const published = [];
  const work = { signatures: 0, verifications: 0 };
  const provider = Object.create(auth);
  provider.sign = (...args) => {
    work.signatures++;
    return auth.sign(...args);
  };
  provider.verify = (...args) => {
    work.verifications++;
    return auth.verify(...args);
  };
  const held = { version: false };
  const antiEntropy = new AntiEntropy(
    {
      enabled: true,
      intervalMs: 45_000,
      minRequestIntervalMs: 5_000,
      peerCooldownMs: 30_000,
      loadAfterMs: 15_000,
      loadIntervalMs: 60_000,
    },
    {
      request: async () => 'sent',
      hasPendingChanges: () => false,
      isKnown: () => false,
      canLoad: () => true,
      isConnected: () => true,
      canLoadFromSoleWriter: () => true,
      load: async () => true,
    },
    new AntiEntropyBudget(),
    () => {},
    quietClock,
  );
  const document = Object.assign(Object.create(PeerborneDocument.prototype), {
    documentPath: '/resume',
    _userKey: identity.privateKey,
    _userPublicKey: identity.publicKey,
    _authProvider: provider,
    _syncMessageSerializer: serializer,
    _runStateMutation: async (operation) => operation(),
    _subscribed: true,
    _lastSyncMessage: {
      documentId: '/resume',
      signatureContext: 'ordinary-sync-v1',
      changeId: root,
      changes: { kind: 'document', change: { body: 'synthetic fixture' } },
    },
    _hashes: new Set([root]),
    _referencedAncestors: new Set(),
    _recentTips: [],
    _topic: 'fixture',
    _lastSyncRequestAt: 0,
    _knownSyncSnapshots: new Set(),
    _sentSyncRequests: new Map([[ownRequestId, Date.now()]]),
    _loadNoticesSeen: new Map(),
    _coveredLoadNotices: new Set(),
    _loadNoticesSent: new Map(),
    _lastSyncResponseAt: 0,
    _syncRequestsSeen: new Map(),
    _syncRequestClock: 0,
    _writerKeysVersion: 1,
    _writerMutationsInFlight: 0,
    _antiEntropy: antiEntropy,
    _document: {},
    _crdtProvider: {
      encodeVersion: () => version,
      coversVersion: (_document, bytes) =>
        held.version &&
        Base64.fromUint8Array(bytes) === Base64.fromUint8Array(version),
    },
    _isSnapshotServable: async () => true,
    _writers: {
      users: async () => writers.map(({ publicKey }) => publicKey),
      check: async (key) => writers.some(({ publicKey }) => publicKey === key),
    },
    _readers: {
      users: async () => readers.map(({ publicKey }) => publicKey),
      check: async (key) => readers.some(({ publicKey }) => publicKey === key),
    },
    _keychain: { current: async () => [keyId, encryptionKey] },
    swarm: {
      config: { enableSigning: true },
      heliaNode: {
        libp2p: {
          peerId: { toString: () => localPeer },
          services: {
            pubsub: {
              publish: async (_topic, bytes) => {
                published.push(bytes);
              },
            },
          },
        },
      },
    },
  });
  return { document, published, work, antiEntropy, held };
}

// A writer replica beside one other writer, `writer`, unless `writers` says otherwise.
const requester = (writers = [writer, collaborator]) =>
  harness(collaborator, writers);

async function plaintext(bytes) {
  return auth.decrypt(
    bytes.subarray(keyId.length + auth.nonceBytes),
    encryptionKey,
    bytes.subarray(keyId.length, keyId.length + auth.nonceBytes),
    documentPayloadAAD('/resume', keyId, 'frame'),
  );
}

async function request(identity = reader, overrides = {}) {
  const unsigned = {
    documentId: '/resume',
    requester: await serialized(identity),
    requesterPeer: readerPeer,
    requestId: '34'.repeat(16),
    issuedAtMs: Date.now(),
    knownTips: [otherRoot],
    knownSnapshots: [],
    ...overrides,
  };
  return {
    ...unsigned,
    signature: Base64.fromUint8Array(
      await auth.sign(syncRequestSigningPayload(unsigned), identity.privateKey),
    ),
  };
}

async function notice(signer = writer, overrides = {}) {
  const unsigned = {
    documentId: '/resume',
    responder: await serialized(signer),
    responderPeer:
      signer === reader
        ? readerPeer
        : signer === collaborator
          ? laptopPeer
          : writerPeer,
    requester: await serialized(collaborator),
    requesterPeer: localPeer,
    requestId: ownRequestId,
    issuedAtMs: Date.now(),
    snapshotHint: 'ab'.repeat(32),
    snapshotId,
    version: Base64.fromUint8Array(version),
    ...overrides,
  };
  return {
    ...unsigned,
    signature: Base64.fromUint8Array(
      await auth.sign(loadNoticeSigningPayload(unsigned), signer.privateKey),
    ),
  };
}

const deliver = (document, candidate, sender = candidate.responderPeer) =>
  document._handleLoadNotice(candidate, undefined, sender);

const ask = (document, asked) =>
  document._handleSyncRequest(asked, undefined, asked.requesterPeer);

const snapshotSignature = new Uint8Array([6]);

// A writer whose catch-up reply needs a snapshot too large for a frame.
function oversizedResponder() {
  const responder = harness();
  responder.document._latestSnapshot = {
    state: { body: 's'.repeat(MAX_GOSSIP_SYNC_MESSAGE_BYTES) },
    signature: snapshotSignature,
    lastChangeNodeCID: root,
    compactedCount: 1,
    timestamp: 1,
  };
  responder.document._snapshotId = async () => snapshotId;
  return responder;
}

async function notices(published) {
  const decoded = [];
  for (const bytes of published) {
    const raw = await plaintext(bytes);
    if (isLoadNotice(raw)) decoded.push(decodeLoadNotice(raw));
  }
  return decoded;
}

test('a writer answers a request its reply cannot carry with one signed load notice', async () => {
  const { document, published, work } = oversizedResponder();
  const asked = await request();
  await ask(document, asked);
  assert.equal(published.length, 1);
  const raw = await plaintext(published[0]);
  assert.equal(isLoadNotice(raw), true);
  const decoded = decodeLoadNotice(raw);
  assert.deepEqual(
    { ...decoded, signature: undefined },
    {
      documentId: '/resume',
      responder: await serialized(writer),
      responderPeer: localPeer,
      requester: asked.requester,
      requesterPeer: readerPeer,
      requestId: asked.requestId,
      issuedAtMs: decoded.issuedAtMs,
      snapshotHint: await syncSnapshotHint(snapshotSignature),
      snapshotId,
      version: Base64.fromUint8Array(version),
      signature: undefined,
    },
  );
  assert.equal(
    await auth.verify(
      loadNoticeSigningPayload(decoded),
      writer.publicKey,
      Base64.toUint8Array(decoded.signature),
    ),
    true,
  );
  assert.equal(work.signatures, 1);
  assert.equal(document._lastSyncResponseAt, 0);

  // The same request is never answered twice.
  document._loadNoticesSent.clear();
  await ask(document, asked);
  assert.equal(published.length, 1);
});

test('one requester cannot starve others of notices, and all requesters share a cap', async () => {
  const { document, published } = oversizedResponder();
  await ask(document, await request());
  await ask(document, await request(reader, { requestId: '35'.repeat(16) }));
  assert.equal(published.length, 1);
  const peers = ['A', 'B', 'C', 'D'].map((name) => `12D3KooWReader${name}`);
  for (const [index, peer] of peers.entries())
    await ask(
      document,
      await request(moreReaders[index], {
        requesterPeer: peer,
        requestId: (40 + index).toString(16).repeat(16),
      }),
    );
  const answered = await notices(published);
  assert.deepEqual(
    answered.map(({ requesterPeer }) => requesterPeer),
    [readerPeer, ...peers.slice(0, 3)],
  );
  for (const at of document._loadNoticesSent.keys())
    document._loadNoticesSent.set(at, Date.now() - 2_000);
  await ask(
    document,
    await request(moreReaders[3], {
      requesterPeer: peers[3],
      requestId: '4a'.repeat(16),
    }),
  );
  assert.equal((await notices(published)).at(-1).requesterPeer, peers[3]);
});

test('no notice answers a requester that knows the snapshot, or a version too large to send', async () => {
  const { document, published } = oversizedResponder();
  await ask(
    document,
    await request(reader, {
      knownSnapshots: [await syncSnapshotHint(snapshotSignature)],
    }),
  );
  assert.equal(published.length, 1);
  assert.equal(isLoadNotice(await plaintext(published[0])), false);

  const large = oversizedResponder();
  large.document._crdtProvider.encodeVersion = () =>
    new Uint8Array(MAX_LOAD_NOTICE_VERSION_BYTES + 1);
  await ask(large.document, await request());
  assert.equal((await notices(large.published))[0].version, '');
});

test('a notice whose keys and signature leave no room for the version is sent without it', async () => {
  const { document, published, work } = oversizedResponder();
  const provider = document._authProvider;
  provider.serializePublicKey = async (key) =>
    key === writer.publicKey ? 'w'.repeat(4_000) : auth.serializePublicKey(key);
  provider.sign = async () => {
    work.signatures++;
    return new Uint8Array(6_000).fill(1);
  };
  document._crdtProvider.encodeVersion = () =>
    new Uint8Array(MAX_LOAD_NOTICE_VERSION_BYTES).fill(2);
  await ask(document, await request());
  const [sent] = await notices(published);
  assert.equal(sent.version, '');
  assert.equal(sent.responder, 'w'.repeat(4_000));
  assert.equal(work.signatures, 2);

  // A notice that cannot be signed is not sent, and its request stays open.
  const unsigned = oversizedResponder();
  unsigned.document._authProvider.sign = async () => {
    throw new Error('signer unavailable');
  };
  await ask(unsigned.document, await request());
  assert.equal(unsigned.published.length, 0);
  assert.equal(unsigned.document._syncRequestsSeen.size, 0);
  assert.equal(unsigned.document._loadNoticesSent.size, 0);
});

test("a current writer's notice for this replica's request opens a sole-writer gap", async () => {
  const { document, antiEntropy } = requester();
  await deliver(document, await notice());
  assert.equal(antiEntropy.status().gap, true);
  const recorded = antiEntropy.noticed.get(await serialized(writer));
  assert.equal(recorded.peer, writerPeer);
  assert.equal(recorded.soleWriter.member, await serialized(writer));
  assert.equal(recorded.soleWriter.writerVersion, 1);
  assert.equal(recorded.soleWriter.ownKey, undefined);
  assert.equal(recorded.own, false);
  assert.equal(recorded.held(), false);
});

test("a notice signed by this replica's own key on another device is a witness beside any other writers", async () => {
  const writers = [writer, collaborator, otherWriter];
  const { document, antiEntropy } = requester(writers);
  await deliver(document, await notice(collaborator));
  const own = await serialized(collaborator);
  const recorded = antiEntropy.noticed.get(own);
  assert.equal(recorded.own, true);
  assert.deepEqual(recorded.soleWriter, {
    member: own,
    peer: laptopPeer,
    writerVersion: 1,
    issuedAtMs: recorded.soleWriter.issuedAtMs,
    ownKey: true,
  });

  // An unresolved own-key notice closes without a penalty.
  assert.equal(antiEntropy.penalizeUnresolved(Date.now(), laptopPeer), true);
  assert.equal(antiEntropy.noticed.has(own), false);
  assert.equal(antiEntropy.penalties.has(own), false);

  const authorities = await Promise.all(writers.map(serialized));
  const attempt = async (witness) => {
    const probed = [];
    const address = { toString: () => `/p2p/${witness.peer}` };
    Object.assign(document, {
      _shuffledPeers: async (onlyPeer) => {
        assert.equal(onlyPeer, witness.peer);
        return [address];
      },
      _captureLoadSession: async () => ({
        authorities: authorities.map((authorityId) => ({ authorityId })),
        bootstrap: false,
      }),
      _addressLoadSession: (_session, responder) => {
        probed.push(responder);
        throw new Error('probe reached');
      },
    });
    const result = await document
      ._loadAuthenticated(witness.peer, undefined, witness, true)
      .then(
        (loaded) => loaded,
        (error) => error.name,
      );
    return { result, probed };
  };
  const witness = {
    member: own,
    peer: laptopPeer,
    writerVersion: 1,
    issuedAtMs: Date.now(),
    ownKey: true,
  };
  assert.deepEqual(await attempt(witness), {
    result: 'LoadQuorumFailedError',
    probed: [laptopPeer],
  });
  for (const refused of [
    { ...witness, ownKey: undefined },
    { ...witness, member: await serialized(writer), peer: writerPeer },
    { ...witness, writerVersion: 2 },
  ])
    assert.deepEqual(await attempt(refused), { result: false, probed: [] });
});

test("a covered notice changes no requested snapshot, even when another writer's snapshot is named", async () => {
  const { document, antiEntropy, held, work, published } = harness(reader, [
    writer,
    otherWriter,
  ]);
  held.version = true;
  const theirs = await syncSnapshotHint(snapshotSignature);
  const forged = await notice(otherWriter, {
    requester: await serialized(reader),
    snapshotHint: theirs,
  });
  await deliver(document, forged);
  assert.equal(antiEntropy.status().gap, false);
  assert.deepEqual([...document._knownSyncSnapshots], []);
  await document.requestSync();
  assert.deepEqual(
    decodeSyncRequest(await plaintext(published.at(-1))).knownSnapshots,
    [],
  );

  // The same writer's next notice for the same state needs no verification.
  const verified = work.verifications;
  document._sentSyncRequests.set('59'.repeat(16), Date.now());
  await deliver(
    document,
    await notice(otherWriter, {
      requester: await serialized(reader),
      requestId: '59'.repeat(16),
      snapshotHint: theirs,
    }),
  );
  assert.equal(work.verifications, verified);

  const identity = requester();
  identity.document._includedSnapshots = [snapshotId];
  await deliver(identity.document, await notice(writer, { version: '' }));
  assert.equal(identity.antiEntropy.status().gap, false);
  assert.deepEqual([...identity.document._knownSyncSnapshots], []);
});

test('forged, misdirected, stale and non-writer notices open no gap', async () => {
  const valid = await notice();
  const cases = [
    [
      'forged signature',
      { ...valid, signature: (await notice(otherWriter)).signature },
    ],
    ['reader signer', await notice(reader)],
    ['removed writer', await notice(otherWriter)],
    ['another document', await notice(writer, { documentId: '/other' })],
    [
      'another requester',
      await notice(writer, { requester: await serialized(reader) }),
    ],
    [
      'another requester peer',
      await notice(writer, { requesterPeer: readerPeer }),
    ],
    ['unknown request', await notice(writer, { requestId: '56'.repeat(16) })],
    ['stale', await notice(writer, { issuedAtMs: Date.now() - 61_000 })],
    ['future', await notice(writer, { issuedAtMs: Date.now() + 31_000 })],
  ];
  for (const [label, candidate] of cases) {
    const { document, antiEntropy } = requester();
    await deliver(document, candidate);
    assert.equal(antiEntropy.status().gap, false, label);
  }
  const relayed = requester();
  await deliver(relayed.document, valid, readerPeer);
  assert.equal(relayed.antiEntropy.status().gap, false);
  assert.equal(relayed.work.verifications, 0);

  const expired = requester();
  expired.document._sentSyncRequests.set(ownRequestId, Date.now() - 61_000);
  await deliver(expired.document, valid);
  assert.equal(expired.antiEntropy.status().gap, false);
  assert.equal(expired.work.verifications, 0);
});

test('a notice from one of two writers is not a sole-writer notice, and two writers corroborate', async () => {
  const { document, antiEntropy } = harness(reader, [writer, otherWriter]);
  await deliver(
    document,
    await notice(writer, { requester: await serialized(reader) }),
  );
  const first = antiEntropy.noticed.get(await serialized(writer));
  assert.equal(first.soleWriter, undefined);
  assert.equal(antiEntropy.corroboratingMembers(), undefined);
  document._sentSyncRequests.set('57'.repeat(16), Date.now());
  await deliver(
    document,
    await notice(otherWriter, {
      requester: await serialized(reader),
      requestId: '57'.repeat(16),
    }),
  );
  assert.deepEqual(
    antiEntropy.corroboratingMembers()?.sort(),
    [await serialized(writer), await serialized(otherWriter)].sort(),
  );
});

test('the replay ledger counts a notice once even after its writer cooldown ends', async () => {
  const { document, antiEntropy, work } = requester();
  const valid = await notice();
  await deliver(document, valid);
  assert.equal(work.verifications, 1);
  assert.equal(antiEntropy.noticed.size, 1);
  antiEntropy.noticed.clear();
  antiEntropy.peerSignals.clear();
  antiEntropy.advertisementTokens = 4;
  await deliver(document, valid);
  assert.equal(antiEntropy.noticed.size, 0);
  assert.equal(work.verifications, 1);
});

test('a notice flood is bounded before verification', async () => {
  // Notices that claim the writer but carry another key's signature each
  // spend one verification from a budget of four, refilled every 2 s.
  const flood = requester();
  const ids = Array.from({ length: 40 }, (_, index) =>
    index.toString(16).padStart(32, '0'),
  );
  for (const id of ids) flood.document._sentSyncRequests.set(id, Date.now());
  const started = Date.now();
  for (const id of ids)
    await deliver(flood.document, {
      ...(await notice(writer, { requestId: id })),
      signature: (await notice(otherWriter, { requestId: id })).signature,
    });
  for (const id of ids)
    await deliver(flood.document, await notice(reader, { requestId: id }));
  assert.ok(
    flood.work.verifications <= 4 + Math.ceil((Date.now() - started) / 2000),
  );
  assert.equal(flood.antiEntropy.noticed.size, 0);
  assert.equal(flood.antiEntropy.status().gap, false);
});

test('a notice gap is not retracted by a held head, and only a load from its writer that leaves it open penalizes that writer', async () => {
  const { document, antiEntropy } = requester();
  await deliver(document, await notice());
  const member = await serialized(writer);
  antiEntropy.advertised.set(member, {
    peer: writerPeer,
    head: otherRoot,
    writer: true,
    at: Date.now(),
  });
  antiEntropy.retractAdvertisement(member);
  assert.equal(antiEntropy.noticed.has(member), true);
  assert.equal(antiEntropy.status().gap, true);
  assert.equal(antiEntropy.penalizeUnresolved(Date.now(), readerPeer), false);
  assert.equal(antiEntropy.noticed.has(member), true);
  assert.equal(antiEntropy.penalizeUnresolved(Date.now(), writerPeer), true);
  assert.equal(antiEntropy.noticed.has(member), false);
  assert.equal(antiEntropy.penalties.has(member), true);
  document._sentSyncRequests.set('58'.repeat(16), Date.now());
  await deliver(document, await notice(writer, { requestId: '58'.repeat(16) }));
  assert.equal(antiEntropy.noticed.has(member), false);
});

test('the topic validator accepts a current writer notice and rejects forged, relayed and flooded ones', async () => {
  const { document, work } = harness();
  const pubsub = document.swarm.heliaNode.libp2p.services.pubsub;
  const validators = new Map();
  Object.assign(pubsub, {
    addEventListener() {},
    subscribe() {},
    topicValidators: validators,
  });
  Object.assign(document, {
    _subscribed: false,
    _localCheckpointReady: true,
    _computeTopic: () => 'fixture',
    _keychainProvider: { keyIDLength: keyId.length },
    _antiEntropy: undefined,
  });
  document._keychain.getKey = (id) =>
    id.length === keyId.length &&
    id.every((byte, index) => byte === keyId[index])
      ? encryptionKey
      : undefined;
  document.swarm.registerDocument = () => {};
  document.swarm.config.enableTopicValidators = true;
  document.swarm.config.antiEntropy = { enabled: false };
  await document.open();
  const validate = validators.get('fixture');
  let sequence = 0;
  const frame = async (candidate) => {
    const nonce = new Uint8Array(auth.nonceBytes);
    new DataView(nonce.buffer).setUint32(nonce.length - 4, ++sequence);
    const data = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: documentPayloadAAD('/resume', keyId, 'frame'),
        },
        encryptionKey,
        encodeLoadNotice(candidate),
      ),
    );
    return Uint8Array.from([...keyId, ...nonce, ...data]);
  };
  const message = async (candidate, peer = candidate.responderPeer) => ({
    type: 'signed',
    from: { toString: () => peer },
    data: await frame(candidate),
  });
  const valid = await notice();
  assert.equal(
    await validate(undefined, await message(valid)),
    TopicValidatorResult.Accept,
  );
  assert.equal(
    await validate(undefined, await message(valid, readerPeer)),
    TopicValidatorResult.Reject,
  );
  assert.equal(
    await validate(
      undefined,
      await message(await notice(writer, { issuedAtMs: Date.now() - 61_000 })),
    ),
    TopicValidatorResult.Ignore,
  );

  // A notice that names no current writer costs no verification; one that
  // names a writer but fails its signature costs one, and is rejected so
  // GossipSub penalizes the peer that sent it.
  const before = work.verifications;
  for (let index = 0; index < 20; index++)
    assert.equal(
      await validate(
        undefined,
        await message(
          await notice(reader, {
            requestId: index.toString(16).padStart(32, '0'),
          }),
        ),
      ),
      TopicValidatorResult.Reject,
    );
  assert.equal(work.verifications, before);
  for (let index = 0; index < 5; index++)
    assert.equal(
      await validate(undefined, {
        ...(await message(valid)),
        data: await frame({
          ...valid,
          signature: (await notice(otherWriter)).signature,
        }),
      }),
      TopicValidatorResult.Reject,
    );
  assert.equal(work.verifications, before + 5);
});

test('the codec rejects malformed notices and binds every field to its own domain', async () => {
  const valid = await notice();
  const wire = encodeLoadNotice(valid);
  assert.deepEqual(decodeLoadNotice(wire), valid);
  assert.equal(Object.isFrozen(decodeLoadNotice(wire)), true);
  assert.equal(isLoadNotice(new TextEncoder().encode('{}')), false);
  assert.equal(decodeLoadNotice(wire.subarray(0, wire.length - 1)), undefined);
  const oversized = new Uint8Array(MAX_LOAD_NOTICE_BYTES + 1);
  oversized.set(wire);
  assert.equal(decodeLoadNotice(oversized), undefined);
  const prefix = wire.subarray(0, wire.indexOf(0x5b));
  const encode = (fields) =>
    Uint8Array.from([
      ...prefix,
      ...new TextEncoder().encode(JSON.stringify(fields)),
    ]);
  const fields = JSON.parse(
    new TextDecoder().decode(wire.subarray(prefix.length)),
  );
  assert.deepEqual(decodeLoadNotice(encode(fields)), valid);
  assert.equal(decodeLoadNotice(encode(fields.slice(0, 10))), undefined);
  assert.equal(decodeLoadNotice(encode([...fields, 'extra'])), undefined);
  for (const change of [
    { documentId: '' },
    { responder: '' },
    { responderPeer: '' },
    { responderPeer: '12D3KooW0OIl' },
    { responderPeer: 'a'.repeat(129) },
    { requesterPeer: writerPeer },
    { requesterPeer: 12 },
    { requestId: 'bad' },
    { issuedAtMs: NaN },
    { issuedAtMs: -1 },
    { snapshotHint: 'AB'.repeat(32) },
    { snapshotId: 'ab' },
    { version: 'not base64!' },
    { version: 'AA' },
    {
      version: Base64.fromUint8Array(
        new Uint8Array(MAX_LOAD_NOTICE_VERSION_BYTES + 1),
      ),
    },
    { signature: '' },
    { signature: 'not base64!' },
  ])
    assert.throws(() => encodeLoadNotice({ ...valid, ...change }));
  assert.equal(
    decodeLoadNotice(encodeLoadNotice({ ...valid, version: '' }))?.version,
    '',
  );
  for (const change of [
    { documentId: '/other' },
    { responder: 'other' },
    { responderPeer: readerPeer },
    { requester: 'other' },
    { requesterPeer: readerPeer },
    { requestId: 'ab'.repeat(16) },
    { issuedAtMs: valid.issuedAtMs + 1 },
    { snapshotHint: 'ef'.repeat(32) },
    { snapshotId: 'ef'.repeat(32) },
    { version: '' },
  ])
    assert.equal(
      await auth.verify(
        loadNoticeSigningPayload({ ...valid, ...change }),
        writer.publicKey,
        Base64.toUint8Array(valid.signature),
      ),
      false,
    );
  assert.equal(
    new TextDecoder().decode(
      loadNoticeSigningPayload(valid).subarray(0, prefix.length),
    ),
    '\u0000peerborne/load-notice/1\u0000',
  );
  assert.notEqual(
    new TextDecoder().decode(
      syncRequestSigningPayload(await request()).subarray(0, prefix.length),
    ),
    '\u0000peerborne/load-notice/1\u0000',
  );
});
