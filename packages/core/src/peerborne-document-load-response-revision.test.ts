import { describe, expect, jest, test } from '@jest/globals';
import {
  fixtureLoadChallenge,
  fixtureLoadCommitments,
  fixtureLoadResponder,
  fixtureLoadResponderSwarm,
} from './__testutils__/load-session.js';
import { PeerborneDocument } from './peerborne-document.js';
import { AdvertisedLoadResponses } from './advertised-load-responses.js';
import { InvitationMembershipQueue } from './invitation-membership.js';
import { bytesToHex } from './internal/hex.js';

jest.mock('it-pipe', () => ({ pipe: jest.fn() }), { virtual: true });
jest.mock(
  'multiformats',
  () => ({
    CID: class {
      static parse(value: string) {
        return { toString: () => value };
      }
    },
  }),
  { virtual: true },
);
jest.mock('@helia/unixfs', () => ({ unixfs: jest.fn() }), { virtual: true });
jest.mock(
  '@libp2p/gossipsub',
  () => ({
    TopicValidatorResult: {
      Accept: 'accept',
      Reject: 'reject',
      Ignore: 'ignore',
    },
  }),
  { virtual: true },
);
jest.mock('@multiformats/multiaddr', () => ({ multiaddr: jest.fn() }), {
  virtual: true,
});
jest.mock('./peerborne.js', () => ({
  MAX_DOCUMENT_PATH_LENGTH: 4096,
  Peerborne: class {},
}));

function fakeDocument(fields: Record<string, unknown> = {}): any {
  return Object.assign(Object.create(PeerborneDocument.prototype), {
    documentPath: '/load-response-revision',
    swarm: fixtureLoadResponderSwarm({
      config: {},
      resolveLoadSecurityCommitments: fixtureLoadCommitments,
    }),
    _bootstrapLoadApplicationState: 'complete',
    _bootstrapLoadApplicationRevision: 2,
    _writerKeysVersion: 0,
    _writerMutationsInFlight: 0,
    _writerPublicationsInFlight: 0,
    _readerACLVersion: 0,
    _readerMutationsInFlight: 0,
    _readerPublicationsInFlight: 0,
    _loadResponseKeysVersion: 0,
    _mutationQueue: new InvitationMembershipQueue(),
    _pendingWelcomes: new Map(),
    ...fields,
  });
}

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

const request = {
  documentId: '/load-response-revision',
  loadChallenge: fixtureLoadChallenge(),
  responder: fixtureLoadResponder,
  signature: 'AAAA',
};

function advertise(document: any) {
  const responses = new AdvertisedLoadResponses();
  const preparation = responses.prepare('requester')!;
  preparation.capture(['HEAD'], 8);
  preparation.retain(bytesToHex(fixtureLoadChallenge()), 'AAAA', {
    plaintext: new Uint8Array(8),
    hasSnapshot: false,
    revision: document._loadResponseRevision(),
    securityState: fixtureLoadCommitments(),
  });
  document._advertisedLoadResponseCache = responses;
  return responses;
}

describe('load response revision', () => {
  test.each([
    '_writerMutationsInFlight',
    '_writerPublicationsInFlight',
    '_readerMutationsInFlight',
    '_readerPublicationsInFlight',
  ])('is unknown while %s is nonzero', (counter) => {
    expect(fakeDocument()._loadResponseRevision()).toBeDefined();
    expect(fakeDocument({ [counter]: 1 })._loadResponseRevision()).toBeUndefined();
  });

  test('is unknown while state application is blocked', () => {
    expect(
      fakeDocument({
        _beekemForkGuard: { acceptsWork: false },
      })._loadResponseRevision(),
    ).toBeUndefined();
    expect(
      fakeDocument({
        _bootstrapLoadApplicationState: 'pending',
      })._loadResponseRevision(),
    ).toBeUndefined();
  });

  test.each([
    '_writerKeysVersion',
    '_readerACLVersion',
    '_loadResponseKeysVersion',
    '_bootstrapLoadApplicationRevision',
  ])('moves when %s does', (counter) => {
    const document = fakeDocument();
    const before = document._loadResponseRevision();
    document[counter]++;
    expect(document._loadResponseRevision()).not.toBe(before);
  });

  test('moves when history visibility changes', () => {
    const document = fakeDocument({ _historyVisibility: 'current_only' });
    const before = document._loadResponseRevision();
    document.historyVisibility = 'full_history';
    expect(document._loadResponseRevision()).not.toBe(before);
  });

  test.each([
    ['a changing', true],
    ['a no-op', false],
  ])(
    'a reader merge is in flight until it settles, and %s merge moves it after',
    async (_name, changed) => {
      const settle = deferred();
      const document = fakeDocument({
        _readers: {
          merge: async () => {
            await settle.promise;
            return changed;
          },
        },
      });
      const before = document._loadResponseRevision();

      const merging = document._mergeReaders({});
      await Promise.resolve();
      expect(document._readerMutationsInFlight).toBe(1);
      expect(document._loadResponseRevision()).toBeUndefined();
      settle.resolve();
      await expect(merging).resolves.toBe(changed);

      expect(document._readerMutationsInFlight).toBe(0);
      expect(document._loadResponseRevision() !== before).toBe(changed);
    },
  );

  test('a local reader publication moves it', async () => {
    let inFlight: unknown;
    const document = fakeDocument({
      _authorACLChange: async (_kind: unknown, changes: unknown) => changes,
      _makeChange: async () => {
        inFlight = document._loadResponseRevision();
      },
    });
    const before = document._loadResponseRevision();

    await document._publishPreparedReaderChange({ changes: {} }, 'removeReader', () => {});

    expect(inFlight).toBeUndefined();
    expect(document._loadResponseRevision()).not.toBe(before);
  });
});

describe('advertised load response lookup', () => {
  test('waits for a transition holding an ACL change and keeps the entry when it changed nothing', async () => {
    const document = fakeDocument();
    const responses = advertise(document);
    const release = deferred();
    const holding = document._mutationQueue.run(async () => {
      document._writerMutationsInFlight = 1;
      await release.promise;
      document._writerMutationsInFlight = 0;
    });
    await Promise.resolve();

    let found: unknown = 'pending';
    const lookup = document
      ._advertisedLoadResponse(request)
      .then((value: unknown) => (found = value));
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(found).toBe('pending');
    release.resolve();
    await holding;
    await lookup;

    expect(found).toBeDefined();
    expect(responses.size).toBe(1);
  });

  test('drops the entry once the ACL change it waited for lands', async () => {
    const document = fakeDocument();
    const responses = advertise(document);
    const release = deferred();
    const holding = document._mutationQueue.run(async () => {
      document._readerMutationsInFlight = 1;
      await release.promise;
      document._readerMutationsInFlight = 0;
      document._readerACLVersion++;
    });
    await Promise.resolve();

    const lookup = document._advertisedLoadResponse(request);
    release.resolve();
    await holding;

    await expect(lookup).resolves.toBeUndefined();
    expect(responses.size).toBe(0);
  });

  test('drops the entry when the application security commitments changed', async () => {
    const document = fakeDocument();
    const responses = advertise(document);
    document.swarm.resolveLoadSecurityCommitments = () => ({
      ...fixtureLoadCommitments(),
      epoch: 2n,
    });

    await expect(document._advertisedLoadResponse(request)).resolves.toBeUndefined();
    expect(responses.size).toBe(0);
  });
});

describe('catch-up advertisements', () => {
  test.each([
    ['own-key', true],
    ['other-key', false],
  ])('marks a request signed by %s as own: %s', async (requester, own) => {
    const advertisement = jest.fn();
    const document = fakeDocument({
      _antiEntropy: {
        admitAdvertisement: () => true,
        advertisement,
      },
      _localSigner: Promise.resolve('own-key'),
      _localPeerId: () => 'local-peer',
      _holdsChange: () => false,
      _noteMemberPeer: () => undefined,
    });
    const now = Date.now();

    await document._observeSyncRequest(
      {
        documentId: '/load-response-revision',
        requester,
        requesterPeer: 'other-device',
        issuedAtMs: now,
        knownTips: ['unknown-head'],
      },
      now,
      async () => 'writer',
      () => true,
    );

    expect(advertisement).toHaveBeenCalledWith(
      requester,
      'other-device',
      'unknown-head',
      true,
      undefined,
      own,
    );
  });
});
