import assert from 'node:assert/strict';
import test from 'node:test';
import fc from 'fast-check';
import { TopicValidatorResult } from '@libp2p/gossipsub';
import { Base64 } from 'js-base64';
import { PeerborneDocument } from './peerborne-document.ts';
import { SubtleCrypto } from './auth-subtlecrypto.ts';
import { documentPayloadAAD } from './document-payload-aad.ts';
import { JSONSerializer } from './json-serializer.ts';
import {
  decodeSyncRequest,
  encodeSyncRequest,
  isSyncRequest,
  isSyncRequestFresh,
  syncRequestSigningPayload,
  syncSnapshotHint,
  MAX_SYNC_REQUEST_BYTES,
} from './sync-request.ts';
import {
  AntiEntropy,
  AntiEntropyBudget,
  resolveAntiEntropyConfig,
} from './anti-entropy.ts';

const auth = new SubtleCrypto();
const serializer = new JSONSerializer();
const [writer, reader, stranger, collaborator] = await Promise.all(
  Array.from({ length: 4 }, () =>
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
const readerPeer = '12D3KooWReaderNode';
const writerPeer = '12D3KooWWriterNode';
const base58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function harness(identity = writer, writers = [writer]) {
  const published = [];
  const work = { signatures: 0, verifications: 0, encryptions: 0 };
  const provider = Object.create(auth);
  provider.sign = (...args) => {
    work.signatures++;
    return auth.sign(...args);
  };
  provider.verify = (...args) => {
    work.verifications++;
    return auth.verify(...args);
  };
  provider.encrypt = (...args) => {
    work.encryptions++;
    return auth.encrypt(...args);
  };
  const message = {
    documentId: '/resume',
    signatureContext: 'ordinary-sync-v1',
    changeId: root,
    changes: { kind: 'document', change: { body: 'synthetic fixture' } },
  };
  const document = Object.assign(Object.create(PeerborneDocument.prototype), {
    documentPath: '/resume',
    _userKey: identity.privateKey,
    _userPublicKey: identity.publicKey,
    _authProvider: provider,
    _syncMessageSerializer: serializer,
    _runStateMutation: async (operation) => operation(),
    _subscribed: true,
    _lastSyncMessage: message,
    _hashes: new Set([root]),
    _referencedAncestors: new Set(),
    _recentTips: [],
    _topic: 'fixture',
    _lastSyncRequestAt: 0,
    _sentSyncRequests: new Map(),
    _knownSyncSnapshots: new Set(),
    _lastSyncResponseAt: 0,
    _syncRequestsSeen: new Map(),
    _syncRequestClock: 0,
    _writerKeysVersion: 1,
    _writerMutationsInFlight: 0,
    _isSnapshotServable: async () => true,
    _writers: {
      users: async () => writers.map(({ publicKey }) => publicKey),
      check: async (key) => writers.some(({ publicKey }) => publicKey === key),
    },
    _readers: {
      users: async () => [reader.publicKey],
      check: async (key) => key === reader.publicKey,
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
  return { document, published, message, work };
}

// Delivers a request as GossipSub would, published by `sender`.
function handle(document, request, sender = request.requesterPeer) {
  return document._handleSyncRequest(request, undefined, sender);
}

// A StrictSign GossipSub message published by `peer`.
function gossipMessage(data, peer = readerPeer) {
  return { type: 'signed', from: { toString: () => peer }, data };
}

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
    requester: await auth.serializePublicKey(identity.publicKey),
    requesterPeer: identity === writer ? writerPeer : readerPeer,
    requestId: '12'.repeat(16),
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

async function registeredValidator(document) {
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
    _hashes: new Set([root]),
    _computeTopic: () => 'fixture',
    _keychainProvider: { keyIDLength: keyId.length },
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
  assert.equal(typeof validate, 'function');
  return validate;
}

let requestFrameSequence = 0;
async function encryptedRequest(
  signed,
  additionalData = documentPayloadAAD('/resume', keyId, 'frame'),
) {
  const nonce = new Uint8Array(auth.nonceBytes);
  new DataView(nonce.buffer).setUint32(
    nonce.length - 4,
    ++requestFrameSequence,
  );
  const data = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData },
      encryptionKey,
      encodeSyncRequest(signed),
    ),
  );
  return Uint8Array.from([...keyId, ...nonce, ...data]);
}

test('a current reader requests updates using a signed, encrypted, detached frame', async () => {
  const { document, published } = harness(reader);
  await document.requestSync();
  assert.equal(published.length, 1);
  const decoded = decodeSyncRequest(await plaintext(published[0]));
  assert.equal(
    decoded.requester,
    await auth.serializePublicKey(reader.publicKey),
  );
  assert.deepEqual(decoded.knownTips, [root]);
  assert.equal(decoded.requesterPeer, localPeer);
  assert.equal(Object.isFrozen(decoded), true);
  assert.equal(Object.isFrozen(decoded.knownTips), true);
  assert.equal(
    await auth.verify(
      syncRequestSigningPayload(decoded),
      reader.publicKey,
      Base64.toUint8Array(decoded.signature),
    ),
    true,
  );
  await document.requestSync();
  assert.equal(published.length, 1);
});

test('a writer answers with the existing ordinary signed update without creating a change', async () => {
  const { document, published, message } = harness();
  await handle(document, await request());
  assert.equal(published.length, 1);
  assert.equal(document._lastSyncMessage, message);
  const decoded = serializer.deserializeSyncMessage(
    await plaintext(published[0]),
  );
  assert.equal(decoded.signatureContext, 'ordinary-sync-v1');
  assert.equal(decoded.changeId, root);
  const { signature, ...unsigned } = decoded;
  assert.equal(
    await auth.verify(
      serializer.serializeSyncMessage(unsigned),
      writer.publicKey,
      Base64.toUint8Array(signature),
    ),
    true,
  );
});

test('replays, requests for a known root, and bursts do not amplify responses', async () => {
  const { document, published } = harness();
  const first = await request();
  await handle(document, first);
  document._lastSyncResponseAt = Date.now() - 3000;
  await handle(document, first);
  assert.equal(published.length, 1);
  await handle(
    document,
    await request(reader, { requestId: '13'.repeat(16), knownTips: [root] }),
  );
  assert.equal(published.length, 1);
  document._lastSyncResponseAt = Date.now();
  await handle(document, await request(reader, { requestId: '14'.repeat(16) }));
  assert.equal(published.length, 1);
});

test('a known root does not suppress a missing snapshot, while known snapshots are omitted', async () => {
  const { document, published } = harness();
  document._latestSnapshot = {
    state: new Uint8Array([5]),
    signature: new Uint8Array([6]),
    lastChangeNodeCID: root,
    compactedCount: 1,
    timestamp: 1,
  };
  await handle(document, await request(reader, { knownTips: [root] }));
  assert.equal(published.length, 1);
  const first = serializer.deserializeSyncMessage(
    await plaintext(published[0]),
  );
  assert.ok(first.snapshot);
  const hint = await syncSnapshotHint(document._latestSnapshot.signature);
  document._lastSyncResponseAt = 0;
  await handle(
    document,
    await request(reader, {
      requestId: '31'.repeat(16),
      knownTips: [root],
      knownSnapshots: [hint],
    }),
  );
  assert.equal(published.length, 1);
  await handle(
    document,
    await request(reader, {
      requestId: '32'.repeat(16),
      knownSnapshots: [hint],
    }),
  );
  assert.equal(published.length, 2);
  assert.equal(
    serializer.deserializeSyncMessage(await plaintext(published[1])).snapshot,
    undefined,
  );
});

test('unknown members, forged signatures, cross-document requests and stale requests are rejected', async () => {
  const { document, published } = harness();
  const valid = await request();
  for (const candidate of [
    await request(stranger),
    { ...valid, knownTips: [root] },
    await request(reader, { documentId: '/other' }),
    await request(reader, { issuedAtMs: Date.now() - 61_000 }),
    await request(reader, { issuedAtMs: Date.now() + 31_000 }),
  ])
    await handle(document, candidate);
  assert.equal(published.length, 0);
  assert.equal(document._syncRequestsSeen.size, 0);
});

test('reader-only replicas never issue writer responses, and closed or unsigned replicas do not request', async () => {
  const readOnly = harness(reader);
  await handle(readOnly.document, await request(writer));
  assert.equal(readOnly.published.length, 0);
  for (const mutate of [
    (document) => {
      document._subscribed = false;
    },
    (document) => {
      document.swarm.config.enableSigning = false;
    },
    (document) => {
      document._readers.check = async () => false;
    },
  ]) {
    const { document, published } = harness(reader);
    mutate(document);
    await assert.rejects(document.requestSync());
    assert.equal(published.length, 0);
  }
});

test('the codec rejects malformed framing and binds every request field to its own domain', async () => {
  const valid = await request();
  const wire = encodeSyncRequest(valid);
  assert.deepEqual(decodeSyncRequest(wire), valid);
  assert.equal(isSyncRequest(new TextEncoder().encode('{}')), false);
  assert.equal(decodeSyncRequest(wire.subarray(0, wire.length - 1)), undefined);
  const oversized = new Uint8Array(MAX_SYNC_REQUEST_BYTES + 1);
  oversized.set(wire);
  assert.equal(decodeSyncRequest(oversized), undefined);
  for (const change of [
    { knownTips: [root, root] },
    { knownTips: ['invalid'] },
    { requestId: 'bad' },
    { issuedAtMs: NaN },
    { issuedAtMs: -1 },
    { signature: 'not base64!' },
    { knownSnapshots: ['invalid'] },
    { knownSnapshots: ['ab'.repeat(32), 'ab'.repeat(32)] },
    { requesterPeer: '' },
    { requesterPeer: '12D3KooW Peer' },
    { requesterPeer: '12D3KooW0OIl' },
    { requesterPeer: 'a'.repeat(129) },
    { requesterPeer: 12 },
    { requesterPeer: undefined },
  ])
    assert.throws(() => encodeSyncRequest({ ...valid, ...change }));
  assert.deepEqual(
    decodeSyncRequest(
      encodeSyncRequest({ ...valid, requesterPeer: 'a'.repeat(128) }),
    )?.requesterPeer,
    'a'.repeat(128),
  );
  for (const change of [
    { documentId: '/other' },
    { requester: 'other' },
    { requesterPeer: writerPeer },
    { requestId: 'ab'.repeat(16) },
    { issuedAtMs: valid.issuedAtMs + 1 },
    { knownTips: [root] },
    { knownSnapshots: ['ab'.repeat(32)] },
  ])
    assert.equal(
      await auth.verify(
        syncRequestSigningPayload({ ...valid, ...change }),
        reader.publicKey,
        Base64.toUint8Array(valid.signature),
      ),
      false,
    );
  assert.equal(isSyncRequestFresh(valid, valid.issuedAtMs + 60_000), true);
  assert.equal(isSyncRequestFresh(valid, valid.issuedAtMs + 60_001), false);
  assert.equal(isSyncRequestFresh(valid, valid.issuedAtMs - 30_000), true);
  assert.equal(isSyncRequestFresh(valid, valid.issuedAtMs - 30_001), false);
});

async function withClock(operation) {
  let now = 1_700_000_000_000;
  const original = Date.now;
  Date.now = () => now;
  try {
    await operation({
      get now() {
        return now;
      },
      set(value) {
        now = value;
      },
      advance(delta) {
        now += delta;
      },
    });
  } finally {
    Date.now = original;
  }
}

function pauseMethod(target, method) {
  const original = target[method];
  let entered, release;
  const started = new Promise((resolve) => {
    entered = resolve;
  });
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  target[method] = async function (...args) {
    entered();
    await gate;
    return original.apply(this, args);
  };
  return {
    started,
    release,
    restore() {
      target[method] = original;
    },
  };
}

test('generated response delays expire at verification, signing and ciphertext dispatch boundaries', async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.constantFrom('verify', 'sign', 'encrypt'),
      fc.integer({ min: 0, max: 60001 }),
      async (stage, delay) => {
        await withClock(async (clock) => {
          const { document, published, work } = harness();
          const signed = await request();
          const paused = pauseMethod(document._authProvider, stage);
          const response = handle(document, signed);
          await Promise.race([
            paused.started,
            response.then(() => {
              throw new Error('Expected cryptographic stage was not reached');
            }),
          ]);
          try {
            clock.advance(delay);
            paused.release();
            await response;
          } finally {
            paused.release();
            paused.restore();
          }
          assert.equal(published.length, delay <= 60000 ? 1 : 0);
          if (stage === 'verify' && delay > 60000)
            assert.equal(work.signatures, 0);
          assert.ok(document._syncRequestsSeen.size <= 128);
        });
      },
    ),
    {
      seed: 2011223,
      numRuns: 24,
      examples: [
        ['verify', 60001],
        ['sign', 60001],
        ['encrypt', 60001],
        ['encrypt', 60000],
      ],
    },
  );
});

test('authenticated no-op floods cannot displace a live replay record or spend response work', async () => {
  await fc.assert(
    fc.asyncProperty(fc.integer({ min: 129, max: 150 }), async (count) => {
      await withClock(async (clock) => {
        const { document, published, work } = harness();
        const first = await request();
        await handle(document, first);
        const firstWork = { ...work };
        clock.advance(2000);
        for (let index = 0; index < count; index++) {
          const noop = await request(reader, {
            requestId: index.toString(16).padStart(32, '0'),
            knownTips: [root],
          });
          await handle(document, noop);
        }
        assert.equal(document._syncRequestsSeen.size, 1);
        assert.deepEqual(work, firstWork);
        clock.advance(2000);
        await handle(document, first);
        assert.equal(published.length, 1);
        assert.deepEqual(work, firstWork);
      });
    }),
    { seed: 2011224, numRuns: 3 },
  );
});

test('replay expiry remains terminal across wall-clock rollback and cache capacity fails closed', async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.integer({ min: 60001, max: 90000 }),
      fc.constantFrom(NaN, Infinity, -1, 'invalid'),
      async (jump, invalidClock) => {
        await withClock(async (clock) => {
          const { document, published, work } = harness();
          const validate = await registeredValidator(document);
          const start = clock.now;
          const first = await request();
          clock.set(invalidClock);
          await handle(document, first);
          assert.equal(published.length, 0);
          assert.equal(work.verifications, 0);
          clock.set(start);
          await handle(document, first);
          clock.advance(jump);
          const probe = await request(reader, {
            requestId: 'ff'.repeat(16),
            knownTips: [root],
          });
          assert.equal(
            await validate({}, gossipMessage(await encryptedRequest(probe))),
            TopicValidatorResult.Accept,
          );
          await handle(document, probe);
          assert.equal(published.length, 1);
          clock.set(start + 2000);
          await handle(document, first);
          assert.equal(published.length, 1);
          assert.equal(document._syncRequestClock, start + jump);
          clock.set(start + jump + 2000);
          const issued = clock.now;
          document._syncRequestsSeen = new Map(
            Array.from({ length: 128 }, (_, index) => [
              `seed-${index}`,
              issued,
            ]),
          );
          const before = [...document._syncRequestsSeen],
            spent = { ...work };
          await handle(
            document,
            await request(reader, { requestId: 'fe'.repeat(16) }),
          );
          assert.deepEqual([...document._syncRequestsSeen], before);
          assert.deepEqual(work, spent);
          assert.equal(published.length, 1);
        });
      },
    ),
    { seed: 2011225, numRuns: 6 },
  );
});

test('settled response preparation delays and failures reserve the cooldown', async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.constantFrom('success', 'sign', 'encrypt', 'publish'),
      fc.integer({ min: 2001, max: 10000 }),
      async (stage, delay) => {
        await withClock(async (clock) => {
          const { document, published, work } = harness();
          const pubsub = document.swarm.heliaNode.libp2p.services.pubsub;
          const target =
            stage === 'sign' || stage === 'encrypt'
              ? document._authProvider
              : pubsub;
          const method = stage === 'success' ? 'publish' : stage;
          const original = target[method];
          target[method] = async function (...args) {
            clock.advance(delay);
            if (stage !== 'success')
              throw new Error('Injected preparation failure');
            return original.apply(this, args);
          };
          const first = handle(document, await request());
          try {
            if (stage === 'success') await first;
            else await assert.rejects(first, /Injected preparation failure/);
          } finally {
            target[method] = original;
          }
          const settled = clock.now,
            spent = { ...work };
          await handle(
            document,
            await request(reader, { requestId: 'cc'.repeat(16) }),
          );
          assert.deepEqual(work, spent);
          assert.equal(document._lastSyncResponseAt, settled);
          clock.advance(2000);
          await handle(
            document,
            await request(reader, { requestId: 'dd'.repeat(16) }),
          );
          assert.equal(published.length, stage === 'success' ? 2 : 1);
        });
      },
    ),
    {
      seed: 2011226,
      numRuns: 12,
      examples: [
        ['sign', 2001],
        ['encrypt', 2001],
        ['publish', 2001],
        ['success', 2001],
      ],
    },
  );
});

test('dense future-dated signed response histories retain at most 46 live attempts', async () => {
  await fc.assert(
    fc.asyncProperty(fc.integer({ min: 46, max: 64 }), async (count) => {
      await withClock(async (clock) => {
        const { document, published, work } = harness();
        for (let index = 0; index < count; index++) {
          const signed = await request(reader, {
            requestId: index.toString(16).padStart(32, '0'),
            issuedAtMs: clock.now + 30000,
          });
          await handle(document, signed);
          assert.equal(
            document._syncRequestsSeen.size,
            Math.min(index + 1, 46),
          );
          clock.advance(2000);
        }
        assert.equal(published.length, count);
        assert.equal(work.signatures, count);
        assert.equal(work.verifications, count);
      });
    }),
    { seed: 2011227, numRuns: 2, examples: [[46], [64]] },
  );
});

test('sync admission rejects nonboolean membership authorization results', async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.constantFrom(
        false,
        0,
        undefined,
        'true',
        'false',
        {},
        new Boolean(false),
        new Boolean(true),
      ),
      async (authorization) => {
        await withClock(async () => {
          const { document, published, work } = harness();
          document._writers.check = async () => authorization;
          await handle(document, await request());
          assert.equal(published.length, 0);
          assert.equal(document._syncRequestsSeen.size, 0);
          assert.equal(work.signatures, 0);
          const requester = harness(reader);
          requester.document._writers.check = async () => authorization;
          requester.document._readers.check = async () => authorization;
          await assert.rejects(requester.document.requestSync());
          assert.equal(requester.published.length, 0);
          assert.equal(requester.work.signatures, 0);
        });
      },
    ),
    { seed: 2011228, numRuns: 30 },
  );
});

test('registered GossipSub validation accepts authenticated re-encryptions independently of local response history', async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.constantFrom('fresh', 'replay', 'capacity', 'cooldown'),
      fc.integer({ min: -60001, max: 30001 }),
      fc.constantFrom('valid', 'forged', 'stranger', 'other-document'),
      async (history, offset, authentication) => {
        await withClock(async (clock) => {
          const { document, published } = harness();
          const validate = await registeredValidator(document);
          let signed = await request(
            authentication === 'stranger' ? stranger : reader,
            {
              issuedAtMs: clock.now + offset,
              ...(authentication === 'other-document'
                ? { documentId: '/other' }
                : {}),
            },
          );
          if (authentication === 'forged')
            signed = {
              ...signed,
              signature: Base64.fromUint8Array(new Uint8Array(96)),
            };
          const id = JSON.stringify([signed.requester, signed.requestId]);
          if (history === 'replay')
            document._syncRequestsSeen.set(id, clock.now);
          if (history === 'capacity')
            document._syncRequestsSeen = new Map(
              Array.from({ length: 128 }, (_, index) => [
                `seed-${index}`,
                clock.now,
              ]),
            );
          if (history === 'cooldown') document._lastSyncResponseAt = clock.now;
          const retained = [...document._syncRequestsSeen];
          const first = await encryptedRequest(signed);
          const second = await encryptedRequest(signed);
          assert.notDeepEqual(first, second);
          const fresh = offset >= -60000 && offset <= 30000;
          const expected = !fresh
            ? TopicValidatorResult.Ignore
            : authentication === 'valid'
              ? TopicValidatorResult.Accept
              : TopicValidatorResult.Reject;
          assert.equal(await validate({}, gossipMessage(first)), expected);
          assert.equal(await validate({}, gossipMessage(second)), expected);
          assert.deepEqual([...document._syncRequestsSeen], retained);
          await handle(document, signed);
          const responds =
            fresh && authentication === 'valid' && history === 'fresh';
          assert.equal(published.length, responds ? 1 : 0);
          assert.equal(await validate({}, gossipMessage(second)), expected);
          const after = [...document._syncRequestsSeen];
          const start = clock.now;
          clock.advance(90002);
          assert.equal(
            await validate({}, gossipMessage(first)),
            TopicValidatorResult.Ignore,
          );
          clock.set(start);
          assert.equal(
            await validate({}, gossipMessage(second)),
            TopicValidatorResult.Ignore,
          );
          assert.deepEqual([...document._syncRequestsSeen], after);
          if (history === 'fresh' && authentication === 'valid' && fresh) {
            clock.set(start + 90002);
            const delayed = await encryptedRequest(await request());
            const paused = pauseMethod(document._authProvider, 'verify');
            const validation = validate({}, gossipMessage(delayed));
            await Promise.race([
              paused.started,
              validation.then(() => {
                throw new Error('Expected request authentication');
              }),
            ]);
            try {
              clock.advance(60001);
              paused.release();
              assert.equal(await validation, TopicValidatorResult.Ignore);
            } finally {
              paused.release();
              paused.restore();
            }
            assert.deepEqual([...document._syncRequestsSeen], after);
          }
        });
      },
    ),
    {
      seed: 2011229,
      numRuns: 40,
      examples: [
        ['replay', 0, 'valid'],
        ['capacity', 0, 'valid'],
        ['cooldown', 0, 'valid'],
        ['fresh', -60001, 'valid'],
        ['fresh', 30001, 'valid'],
        ['fresh', -60000, 'valid'],
        ['fresh', 30000, 'valid'],
        ['replay', 0, 'forged'],
        ['capacity', 0, 'stranger'],
        ['cooldown', 0, 'other-document'],
      ],
    },
  );
});

test('the codec rejects other domains, missing or extra fields and a non-string requester peer', async () => {
  const valid = await request();
  const fields = (domain, values) =>
    new TextEncoder().encode(`\u0000${domain}\u0000${JSON.stringify(values)}`);
  const encoded = [
    valid.documentId,
    valid.requester,
    valid.requesterPeer,
    valid.requestId,
    valid.issuedAtMs,
    valid.knownTips,
    valid.knownSnapshots,
    valid.signature,
  ];
  assert.deepEqual(
    decodeSyncRequest(fields('peerborne/sync-request/3', encoded)),
    valid,
  );
  const foreign = fields('peerborne/sync-response/3', encoded);
  assert.equal(isSyncRequest(foreign), false);
  assert.equal(decodeSyncRequest(foreign), undefined);
  for (const values of [
    encoded.filter((_, index) => index !== 2),
    [...encoded, 'extra'],
    encoded.map((value, index) => (index === 2 ? [value] : value)),
    encoded.map((value, index) => (index === 2 ? null : value)),
  ])
    assert.equal(
      decodeSyncRequest(fields('peerborne/sync-request/3', values)),
      undefined,
    );
});

function observedHarness(identity = writer, writers) {
  const fixture = harness(identity, writers);
  const calls = { admitted: 0, advertisements: [], equivalent: 0 };
  const antiEntropy = new AntiEntropy(
    resolveAntiEntropyConfig(),
    {
      request: async () => 'sent',
      hasPendingChanges: () => false,
      isKnown: (cid) => cid === root,
      canLoad: () => false,
      isConnected: () => true,
      load: async () => false,
    },
    new AntiEntropyBudget(),
    () => {},
    {
      now: () => Date.now(),
      setTimeout: () => undefined,
      clearTimeout: () => {},
      random: () => 0.5,
    },
  );
  const admit = antiEntropy.admitAdvertisement.bind(antiEntropy);
  antiEntropy.admitAdvertisement = (member, head) => {
    const admitted = admit(member, head);
    if (admitted) calls.admitted++;
    return admitted;
  };
  const advertise = antiEntropy.advertisement.bind(antiEntropy);
  antiEntropy.advertisement = (...args) => {
    calls.advertisements.push(args);
    advertise(...args);
  };
  const equivalent = antiEntropy.equivalentRequest.bind(antiEntropy);
  antiEntropy.equivalentRequest = () => {
    calls.equivalent++;
    equivalent();
  };
  fixture.document._antiEntropy = antiEntropy;
  return { ...fixture, calls, antiEntropy };
}

test('a verified member request with an unknown head records the member and the PeerId that published it', async () => {
  const writerKey = await auth.serializePublicKey(writer.publicKey);
  const readerKey = await auth.serializePublicKey(reader.publicKey);
  const { document, published, work, calls, antiEntropy } = observedHarness();
  const signed = await request(writer, { knownTips: [otherRoot, root] });
  await handle(document, signed);
  assert.deepEqual(calls.advertisements, [
    [writerKey, writerPeer, otherRoot, true, {
      writerVersion: 1,
      issuedAtMs: signed.issuedAtMs,
    }, true],
  ]);
  const witness = {
    ...calls.advertisements[0][4],
    member: writerKey,
    peer: writerPeer,
  };
  assert.equal(document._canLoadFromSoleWriter(witness), true);
  document._writerKeysVersion++;
  assert.equal(document._canLoadFromSoleWriter(witness), false);
  assert.equal(antiEntropy.status().gap, true);
  assert.equal(published.length, 0);
  assert.equal(work.verifications, 1);
  // A requester that lacks the responder's head is still answered, and the
  // observation and the response share one verification.
  const responder = observedHarness();
  await handle(responder.document, await request(reader));
  assert.deepEqual(responder.calls.advertisements, [
    [readerKey, readerPeer, otherRoot, false, undefined, false],
  ]);
  assert.equal(responder.published.length, 1);
  assert.equal(responder.work.verifications, 1);
});

test('the only other writer of a writer replica is its sole writer, unless a third writer, a reader replica or its own key', async () => {
  await withClock(async (clock) => {
    const writerKey = await auth.serializePublicKey(writer.publicKey);
    const collaboratorKey = await auth.serializePublicKey(
      collaborator.publicKey,
    );
    const pair = [writer, collaborator];
    const observe = async (local, writers, signed) => {
      const fixture = observedHarness(local, writers);
      await handle(fixture.document, signed);
      return fixture.calls.advertisements;
    };
    const signed = await request(writer);
    const editor = observedHarness(collaborator, pair);
    await handle(editor.document, signed);
    assert.deepEqual(editor.calls.advertisements, [
      [writerKey, writerPeer, otherRoot, true, {
        writerVersion: 1,
        issuedAtMs: signed.issuedAtMs,
      }, false],
    ]);
    const witness = {
      ...editor.calls.advertisements[0][4],
      member: writerKey,
      peer: writerPeer,
    };
    assert.equal(editor.document._canLoadFromSoleWriter(witness), true);
    const laptop = '12D3KooWCollaboratorLaptop';
    const own = await request(collaborator, { requesterPeer: laptop });
    assert.deepEqual(await observe(writer, pair, own), [
      [collaboratorKey, laptop, otherRoot, true, {
        writerVersion: 1,
        issuedAtMs: own.issuedAtMs,
      }, false],
    ]);
    assert.deepEqual(await observe(collaborator, pair, own), [
      [collaboratorKey, laptop, otherRoot, true, undefined, true],
    ]);
    assert.deepEqual(
      await observe(collaborator, [writer, collaborator, stranger], signed),
      [[writerKey, writerPeer, otherRoot, true, undefined, false]],
    );
    assert.deepEqual(await observe(reader, pair, signed), [
      [writerKey, writerPeer, otherRoot, true, undefined, false],
    ]);
    for (const forged of [
      { ...signed, signature: Base64.fromUint8Array(new Uint8Array(96)) },
      {
        ...(await request(stranger, { requesterPeer: writerPeer })),
        requester: writerKey,
      },
      await request(writer, { issuedAtMs: Date.now() - 61_000 }),
    ])
      assert.deepEqual(await observe(collaborator, pair, forged), []);
    clock.advance(60_001);
    assert.equal(editor.document._canLoadFromSoleWriter(witness), false);
  });
});

test('removing a writer changes which advertisement is a sole-writer witness', async () => {
  await withClock(async (clock) => {
    const writerKey = await auth.serializePublicKey(writer.publicKey);
    const roster = [writer, collaborator, stranger];
    const { document, calls } = observedHarness(collaborator, roster);
    const advertise = async (index) => {
      clock.advance(30_000);
      const signed = await request(writer, {
        requestId: String(index).repeat(32),
        knownTips: [`bafkqaa${'abc'[index]}`],
      });
      await handle(document, signed);
      return signed;
    };
    await advertise(0);
    assert.equal(calls.advertisements.length, 1);
    assert.equal(calls.advertisements[0][4], undefined);
    roster.pop();
    document._writerKeysVersion++;
    const current = await advertise(1);
    assert.deepEqual(calls.advertisements[1][4], {
      writerVersion: 2,
      issuedAtMs: current.issuedAtMs,
    });
    const witness = {
      ...calls.advertisements[1][4],
      member: writerKey,
      peer: writerPeer,
    };
    assert.equal(document._canLoadFromSoleWriter(witness), true);
    document._writerMutationsInFlight++;
    assert.equal(document._canLoadFromSoleWriter(witness), false);
    document._writerMutationsInFlight--;
    roster.shift();
    document._writerKeysVersion++;
    assert.equal(document._canLoadFromSoleWriter(witness), false);
    await advertise(2);
    assert.equal(calls.advertisements.length, 2);
  });
});

test('a sole-writer load probes only beside the replica\'s own key, never beside a third writer, for a reader replica or on a first load', async () => {
  const [writerKey, collaboratorKey, strangerKey] = await Promise.all(
    [writer, collaborator, stranger].map(({ publicKey }) =>
      auth.serializePublicKey(publicKey),
    ),
  );
  const attempt = async (local, authorities, bootstrap = false) => {
    const { document } = harness(local, [writer, collaborator]);
    const probed = [];
    const address = { toString: () => `/p2p/${writerPeer}` };
    Object.assign(document, {
      _shuffledPeers: async (onlyPeer) => {
        assert.equal(onlyPeer, writerPeer);
        return [address];
      },
      _captureLoadSession: async () => ({
        authorities: authorities.map((authorityId) => ({ authorityId })),
        bootstrap,
      }),
      _addressLoadSession: (_session, responder) => {
        probed.push(responder);
        throw new Error('probe reached');
      },
    });
    const loaded = document
      ._loadAuthenticated(writerPeer, undefined, {
        member: writerKey,
        peer: writerPeer,
        writerVersion: 1,
        issuedAtMs: Date.now(),
      })
      .then(
        (result) => result,
        (error) => error.name,
      );
    return { result: await loaded, probed };
  };
  for (const [local, authorities] of [
    [collaborator, [writerKey, collaboratorKey]],
    [collaborator, [collaboratorKey, writerKey]],
    [reader, [writerKey]],
  ])
    assert.deepEqual(await attempt(local, authorities), {
      result: 'LoadQuorumFailedError',
      probed: [writerPeer],
    });
  for (const [local, authorities, bootstrap] of [
    [collaborator, [writerKey, collaboratorKey, strangerKey]],
    [reader, [writerKey, collaboratorKey]],
    [collaborator, [collaboratorKey]],
    [collaborator, [collaboratorKey, strangerKey]],
    [collaborator, [writerKey, collaboratorKey], true],
  ])
    assert.deepEqual(await attempt(local, authorities, bootstrap), {
      result: false,
      probed: [],
    });
});

test('a request is ignored unless the PeerId it signs published it', async () => {
  const { document, published, work, calls } = observedHarness();
  const signed = await request(reader);
  await handle(document, signed, writerPeer);
  await handle(document, signed, '');
  await document._handleSyncRequest(signed);
  assert.equal(published.length, 0);
  assert.equal(work.verifications, 0);
  assert.equal(calls.admitted, 0);
  assert.equal(document._syncRequestsSeen.size, 0);
  await handle(document, signed);
  assert.equal(published.length, 1);

  const validated = harness();
  const validate = await registeredValidator(validated.document);
  const frame = await encryptedRequest(signed);
  assert.equal(
    await validate({}, gossipMessage(frame, writerPeer)),
    TopicValidatorResult.Reject,
  );
  assert.equal(
    await validate({}, { data: frame }),
    TopicValidatorResult.Reject,
  );
  assert.equal(validated.work.verifications, 0);
  assert.equal(
    await validate({}, gossipMessage(frame)),
    TopicValidatorResult.Accept,
  );
});

test('a frame sealed as another payload kind, document or key ID is ignored before verification', async () => {
  const signed = await request(reader);
  const validated = harness();
  const validate = await registeredValidator(validated.document);
  const otherKeyId = new Uint8Array(keyId.length).fill(2);
  for (const additionalData of [
    documentPayloadAAD('/resume', keyId, 'block'),
    documentPayloadAAD('/resume', keyId, 'response'),
    documentPayloadAAD('/resume', keyId, 'invitation-bootstrap'),
    documentPayloadAAD('/other', keyId, 'frame'),
    documentPayloadAAD('/resume', otherKeyId, 'frame'),
    new Uint8Array(),
  ])
    assert.equal(
      await validate(
        {},
        gossipMessage(await encryptedRequest(signed, additionalData)),
      ),
      TopicValidatorResult.Ignore,
    );
  assert.equal(validated.work.verifications, 0);
  assert.equal(
    await validate({}, gossipMessage(await encryptedRequest(signed))),
    TopicValidatorResult.Accept,
  );
  assert.equal(validated.work.verifications, 1);
});

test('requests matching the local head postpone the periodic request without verification', async () => {
  const { document, published, work, calls } = observedHarness();
  await handle(document, await request(reader, { knownTips: [root] }));
  assert.equal(calls.equivalent, 1);
  assert.equal(calls.admitted, 0);
  assert.equal(work.verifications, 0);
  assert.equal(published.length, 0);
});

test('forged, relabelled, foreign, stale, cross-document, self and misdelivered requests never record an advertisement', async () => {
  const { document, published, calls, antiEntropy } = observedHarness(reader);
  const valid = await request(writer);
  for (const candidate of [
    { ...valid, signature: Base64.fromUint8Array(new Uint8Array(96)) },
    { ...valid, requesterPeer: '12D3KooWRenamed' },
    await request(stranger, { requesterPeer: '12D3KooWStranger' }),
    await request(writer, {
      requesterPeer: '12D3KooWExpired',
      issuedAtMs: Date.now() - 61_000,
    }),
    await request(writer, {
      requesterPeer: '12D3KooWFuture',
      issuedAtMs: Date.now() + 31_000,
    }),
    await request(writer, {
      requesterPeer: '12D3KooWAnother',
      documentId: '/other',
    }),
    await request(writer, { requesterPeer: localPeer }),
  ])
    await handle(document, candidate);
  await handle(document, valid, '12D3KooWSomeoneElse');
  assert.deepEqual(calls.advertisements, []);
  assert.equal(calls.admitted, 3);
  assert.equal(antiEntropy.status().gap, false);
  assert.equal(published.length, 0);
});

test('one member flooding from many PeerIds is verified once per cooldown, and replays once', async () => {
  await withClock(async (clock) => {
    const { document, published, work, calls, antiEntropy } = observedHarness();
    const signed = await request(writer);
    await handle(document, signed);
    await handle(document, signed);
    await handle(document, { ...signed });
    assert.equal(calls.advertisements.length, 1);
    assert.equal(work.verifications, 1);
    assert.equal(published.length, 1);
    const before = work.verifications;
    for (let index = 0; index < 64; index++)
      await handle(
        document,
        await request(writer, {
          requesterPeer: `12D3KooWFake${base58[index % 58]}${base58[Math.floor(index / 58)]}`,
          requestId: index.toString(16).padStart(32, '0'),
          knownTips: [`bafkqab${base58[index % 58]}`],
        }),
      );
    assert.equal(work.verifications, before);
    assert.equal(calls.advertisements.length, 1);
    assert.ok(antiEntropy.status().suppressed >= 64);
    await handle(
      document,
      await request(reader, {
        requestId: 'dd'.repeat(16),
        knownTips: ['bafkqaab'],
      }),
    );
    assert.equal(calls.advertisements.length, 2);
    clock.advance(30_000);
    await handle(
      document,
      await request(writer, {
        requesterPeer: '12D3KooWAfterWait',
        requestId: 'ee'.repeat(16),
        knownTips: ['bafkqaac'],
      }),
    );
    assert.equal(calls.advertisements.length, 3);
    assert.equal(calls.advertisements.at(-1)[1], '12D3KooWAfterWait');
    antiEntropy.close();
  });
});

test("a verified request with a held head retracts that member's advertisement; a forged one does not", async () => {
  const { document, work, antiEntropy } = observedHarness(reader);
  await handle(document, await request(writer));
  assert.equal(antiEntropy.status().gap, true);
  const retraction = await request(writer, {
    requestId: 'ab'.repeat(16),
    knownTips: [root],
  });
  await handle(document, {
    ...retraction,
    signature: Base64.fromUint8Array(new Uint8Array(96)),
  });
  assert.equal(antiEntropy.status().gap, true);
  await handle(document, retraction);
  assert.equal(antiEntropy.status().gap, false);
  assert.equal(work.verifications, 3);
});

test('a manual request restarts the automatic cycle and readiness failures do not publish', async () => {
  const { document, published, antiEntropy } = observedHarness(reader);
  let manual = 0;
  antiEntropy.manualRequest = () => manual++;
  await document.requestSync();
  await document.requestSync();
  assert.equal(published.length, 1);
  assert.equal(manual, 1);
  assert.equal(await document._publishSyncRequest(false), 'rate-limited');
  document._lastSyncRequestAt = 0;
  document._subscribed = false;
  assert.equal(await document._publishSyncRequest(false), 'not-ready');
  document._subscribed = true;
  document.swarm.heliaNode.libp2p.peerId = undefined;
  assert.equal(await document._publishSyncRequest(false), 'not-ready');
  await assert.rejects(document.requestSync(), /open authenticated document/);
  assert.equal(published.length, 1);
});
