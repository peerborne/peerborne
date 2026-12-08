import { currentLoadResponse, fixtureSerializeChanges, fixedLoadSession, fixtureLoadChallenge, fixtureLoadCommitments, fixtureLoadResponder, fixtureLoadResponderSwarm, loadSessionFixture, fixtureLoadDigest } from './__testutils__/load-session.js';
import { snapshotInvitationBootstrapBundle } from './internal/invitation-bootstrap.js';
import { describe, expect, jest, test } from '@jest/globals';

import {
  MAX_DOCUMENT_LOAD_RESPONSE_SIZE,
  MAX_WAITING_REMOTE_CHANGES,
  PeerborneDocument,
} from './peerborne-document.js';
import { ACLMergeRejectedError, ACLOperationInProgressError } from './acl.js';
import {
  crdtDocumentChangeNode,
  crdtReaderChangeNode,
  crdtWriterChangeNode,
} from './crdt-change-node.js';
import {
  syncInvitationMessageCompletely,
  withIssuerPinnedInvitationStream,
} from './invitation-catch-up.js';
import { INVITATION_STREAM_TIMEOUT_MS } from './invitation-policy.js';
import { InvitationMembershipQueue } from './invitation-membership.js';
import { eciesSeal, generateEciesKeyPair } from './ecies.js';
import { PendingWelcomeBuffer } from './pending-welcome-buffer.js';
import { encodeWelcomeSealedPayloadV2 } from './welcome-sealed-payload.js';
import { BeeKEM } from './beekem/beekem.js';
import { MAX_DOCUMENT_BLOCK_BYTES } from './document-block-reader.js';
import { documentPayloadAAD } from './document-payload-aad.js';
import { loadPeerTransferBudgetMs } from './internal/transfer-deadline.js';
import { documentLoadV4, snapshotLoadV4 } from './wire-protocols.js';

jest.mock(
  'it-pipe',
  () => ({
    pipe: async (...stages: unknown[]) => {
      let value = stages[0];
      for (const stage of stages.slice(1)) {
        value = await (stage as (input: unknown) => unknown)(value);
      }
      return value;
    },
  }),
  { virtual: true },
);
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

function fakeDocument(fields: Record<string, unknown>): any {
  const document = Object.assign(Object.create(PeerborneDocument.prototype), {
    swarm: { config: {} },
    _keychain: { keys: async () => [] },
    _hashes: new Set(),
    _writerKeysVersion: 0,
    _writerMutationsInFlight: 0,
    _crdtProvider: {},
    ...fields,
  });
  if ((document._writers || Object.hasOwn(document, '_getWriterKeys')) && !document._writers?.check) {
    document._writers ??= {};
    document._writers.check = async (key: unknown) => {
      const keys = document._writers.users
        ? await document._writers.users()
        : await document._getWriterKeys();
      return keys.includes(key);
    };
  }
  return document;
}

async function waitFor(predicate: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 100 && !predicate(); attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  expect(predicate()).toBe(true);
}

test.each(['single', 'batch'])(
  'retires the handle before a rejected oversized %s edit can reach history',
  async (mode) => {
    const acceptedHead = { changeId: 'previously-accepted' };
    const history = new Set([acceptedHead.changeId]);
    const addBytes = jest.fn();
    const publish = jest.fn();
    const unregisterDocument = jest.fn();
    const edited: number[] = [];
    const document = fakeDocument({
      documentPath: '/bounded-edit',
      swarm: {
        heliaNode: { libp2p: { services: { pubsub: { publish } } } },
        unregisterDocument,
      },
      heliaFs: { addBytes },
      _mutationQueue: new InvitationMembershipQueue(),
      _bootstrapLoadApplicationState: 'complete',
      _bootstrapLoadApplicationRevision: 9,
      _document: edited,
      _hashes: history,
      _referencedAncestors: new Set(),
      _recentTips: [],
      _lastSyncMessage: acceptedHead,
      _ensureCurrentUserCanWrite: async () => {},
      _crdtProvider: {
        localChange(value: number[], _message: unknown, fn: (value: number[]) => void) {
          fn(value);
          return [value, new Uint8Array([1])];
        },
      },
      _changesSerializer: { serializeChanges: (value: Uint8Array) => value },
      _syncMessageSerializer: { serializeSyncMessage: () => new Uint8Array(1) },
      _keychain: { current: async () => [new Uint8Array(32), {}] },
      _authProvider: {
        encrypt: async () => ({
          data: new Uint8Array(MAX_DOCUMENT_BLOCK_BYTES - 32 - 12 + 1),
          nonce: new Uint8Array(12),
        }),
      },
    });
    const closeAdmission = jest.fn(() => {
      expect(() => document.document).toThrow('retired after an oversized edit');
      expect(() => document.assertBeeKEMForkAdmission()).toThrow('retired after an oversized edit');
    });
    document._gossipReceiveAdmission = { close: closeAdmission };
    const edit = (value: number[]) => { value.push(1); };
    let write: Promise<void>;
    if (mode === 'single') {
      write = document.change(edit);
    } else {
      document.startChange();
      document.addChange(edit);
      document.addChange(edit);
      write = document.endChange();
    }
    const descendant = jest.fn();
    const queued = document.change(descendant);
    await Promise.all([
      expect(write).rejects.toThrow('Encrypted document block exceeds the byte limit'),
      expect(queued).rejects.toThrow('retired after an oversized edit'),
    ]);

    expect(edited).toEqual(mode === 'single' ? [1] : [1, 1]);
    expect(descendant).not.toHaveBeenCalled();
    expect(() => document.document).toThrow('retired after an oversized edit');
    expect(() => document.startChange()).toThrow('retired after an oversized edit');
    await expect(document.exportPlaintextCheckpoint()).rejects.toThrow('retired after an oversized edit');
    expect(document._bootstrapLoadApplicationRevision).toBe(10);
    expect(document._lastSyncMessage).toBe(acceptedHead);
    expect([...history]).toEqual([acceptedHead.changeId]);
    expect(addBytes).not.toHaveBeenCalled();
    expect(publish).not.toHaveBeenCalled();
    await document.close();
    expect(closeAdmission).toHaveBeenCalledTimes(1);
    expect(unregisterDocument).toHaveBeenCalledTimes(1);
  },
);

function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((resolvePromise) => {
    resolve = resolvePromise;
  });
  return { promise, resolve };
}

const welcomeSerializer = {
  serializeSyncMessage(message: unknown) {
    return new TextEncoder().encode(
      JSON.stringify(message, (_key, value) =>
        value instanceof Uint8Array
          ? { __testBytes: Array.from(value) }
          : value,
      ),
    );
  },
  deserializeSyncMessage(data: Uint8Array) {
    return JSON.parse(new TextDecoder().decode(data), (_key, value) =>
      value && typeof value === 'object' && Array.isArray(value.__testBytes)
        ? new Uint8Array(value.__testBytes)
        : value,
    );
  },
};

/**
 * Let the pre-application snapshot check decode the served writer blocks into
 * an isolated ACL. Each decoded writer block names the writers it adds.
 */
function servedWriterACL(
  document: any,
  writersByCid: Record<string, readonly string[]>,
) {
  const scratchACLs: Array<{ users: () => Promise<string[]> }> = [];
  document._decodeBlock = jest.fn(async (cid: { toString(): string }) => ({
    writers: writersByCid[cid.toString()] ?? [],
  }));
  document._aclProvider = {
    initialize: () => {
      const users = new Set<string>();
      const acl = {
        merge: (change: { writers: readonly string[] }) => {
          for (const writer of change.writers) users.add(writer);
        },
        users: async () => [...users],
      };
      scratchACLs.push(acl);
      return acl;
    },
  };
  document._authProvider.serializePublicKey = async (key: string) =>
    key === 'bootstrap-writer' ? 'fixture-writer-0' : `serialized:${key}`;
  const staged = { commit: jest.fn(), claimCommit: jest.fn() };
  document._keychain.prepareMerge = jest.fn(() => ({
    ...staged,
    hydrateKeys: async () => [],
    getKey: () => undefined,
  }));
  return { scratchACLs, staged };
}

function signedLoadHarness(
  getWriterKeys: () => Promise<string[]>,
  verify: (...args: unknown[]) => Promise<boolean>,
  message: any = {
    documentId: '/load-race',
    signatureContext: 'load-response-v4',
    signature: 'AAAA',
    tips: [],
  },
  serializeSyncMessage: (message: any) => Uint8Array = () =>
    new Uint8Array([8]),
) {
  const contextMessage = currentLoadResponse(message);
  const document = fakeDocument({
    documentPath: message.documentId,
    _fixtureLoadResponse: contextMessage,
    _encoder: new TextEncoder(),
    _changesSerializer: { serializeChanges: fixtureSerializeChanges },
    swarm: {
      config: { enableSigning: true, loadQuorumTimeoutMs: 1000 },
      heliaNode: {
        blockstore: {
          get: jest.fn(async function* () {
            yield new Uint8Array([1]);
          }),
        },
      },
    },
    _keychainProvider: { keyIDLength: 1 },
    _keychain: { getKey: jest.fn(() => ({})) },
    _authProvider: {
      nonceBytes: 1,
      decrypt: jest.fn(async () => new Uint8Array([9])),
      verify: jest.fn(verify),
    },
    _syncMessageSerializer: {
      deserializeSyncMessage: jest.fn(() => contextMessage),
      serializeSyncMessage: jest.fn(serializeSyncMessage),
    },
    _getWriterKeys: jest.fn(getWriterKeys),
    _writers: { check: async (key: string) => (await getWriterKeys()).includes(key) },
    _mutationQueue: {
      run: (operation: () => Promise<unknown>) => operation(),
    },
    _hashes: new Set<string>(),
    _pendingWelcomes: new Map(),
    _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
    _remoteHandlers: {},
    _localHandlers: {},
    _bootstrapLoadApplicationState: 'pristine',
    _bootstrapLoadApplicationRevision: 0,
  });
  const stream = {
    send: jest.fn(() => true),
    onDrain: async () => undefined,
    close: jest.fn(async () => undefined),
    [Symbol.asyncIterator]: async function* () {
      yield new Uint8Array([1, 2, 3]);
    },
    abort: jest.fn(),
  };
  return { document, stream };
}

describe('document load response boundaries', () => {
  test('rejects a cross-context load response before sync', async () => {
    const syncValidatedProtocolMessage = jest.fn();
    const document = fakeDocument({
      documentPath: '/doc',
      swarm: { config: { loadQuorumTimeoutMs: 1000 } },
      _keychainProvider: { keyIDLength: 1 },
      _authProvider: {
        nonceBytes: 1,
        decrypt: jest.fn(async () => new Uint8Array([9])),
      },
      _keychain: { getKey: jest.fn(() => ({})) },
      _syncMessageSerializer: {
        deserializeSyncMessage: jest.fn(() => ({
          documentId: '/doc',
          signatureContext: 'invitation-bootstrap-v1',
        })),
      },
      _syncValidatedProtocolMessage: syncValidatedProtocolMessage,
    });
    const stream = {
      send: jest.fn(() => true),
      onDrain: async () => undefined,
      close: jest.fn(async () => undefined),
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
      abort: jest.fn(),
    };

    await expect(
      document._sendLoadRequestAndSync(
        await loadSessionFixture(document, undefined),
        stream,
        new Uint8Array([1]),
      ),
    ).resolves.toBe(false);
    expect(syncValidatedProtocolMessage).not.toHaveBeenCalled();
  });

  test('rejects keychain-only state at the queued invitation pristine check', async () => {
    const apply = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/invitation-keychain-only',
      _bootstrapLoadApplicationState: 'pristine',
      _hashes: new Set(),
      _subscribed: false,
      _keychain: { keys: async () => [[new Uint8Array([1]), {}]] },
      _mutationQueue: new InvitationMembershipQueue(),
    });
    await expect(
      document._runInvitationBootstrapStateApplication(apply),
    ).rejects.toThrow(/pristine.*keychain/);
    expect(apply).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test('does not apply a late missing block after another worker exceeds the budget', async () => {
    const lateStarted = deferred<void>();
    const internalAbort = deferred<void>();
    const releaseLate = deferred<void>();
    const lateFinished = deferred<void>();
    const remoteChange = jest.fn((state: unknown) => state);
    const document = fakeDocument({
      documentPath: '/internal-fetch-abort',
      _bootstrapLoadApplicationState: 'pending',
      _document: {},
      _hashes: new Set(),
      _referencedAncestors: new Set(),
      _mergeSyncTree: async () => [
        ['LIMIT', crdtDocumentChangeNode, undefined],
        ['LATE', crdtDocumentChangeNode, undefined],
      ],
      _getBlock: async (cid: { toString(): string }, options: any) => {
        if (cid.toString() === 'LIMIT') {
          await lateStarted.promise;
          options.consumeBytes(2);
          throw new Error('unreachable');
        }
        options.signal.addEventListener('abort', () => internalAbort.resolve());
        lateStarted.resolve();
        await releaseLate.promise;
        lateFinished.resolve();
        return { late: true };
      },
      _crdtProvider: { remoteChange },
      _recentTips: [],
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
    });
    const syncing = document._syncDocumentChanges(
      'HEAD', { kind: crdtDocumentChangeNode },
      { maxBlockBytes: 1, maxAggregateBlockBytes: 1 },
    );
    const rejected = expect(syncing).rejects.toThrow(/fetch limits exceeded/);
    await internalAbort.promise;
    releaseLate.resolve();
    await lateFinished.promise;
    await rejected;
    expect(remoteChange).not.toHaveBeenCalled();
    expect(document._hashes).toEqual(new Set());
  });

  test.each(['Readers', 'Writers'])(
    'cancels a hung %s ACL conflict without another provider call',
    async (kind) => {
      const controller = new AbortController();
      const settlement = deferred<void>();
      const started = deferred<void>();
      const merge = jest.fn(() => {
        started.resolve();
        throw new ACLOperationInProgressError('merge', settlement.promise);
      });
      const document = fakeDocument({
        _readers: { merge }, _writers: { merge },
        _bootstrapLoadApplicationState: 'pending',
        _writerKeysVersion: 0, _writerMutationsInFlight: 0,
      });
      const assertActive = () => {
        if (controller.signal.aborted) throw controller.signal.reason;
      };
      const work = document[`_merge${kind}`]({}, assertActive, controller.signal);
      const outcome = work.then(() => 'resolved', (error: Error) => error.message);
      try {
        await started.promise;
        controller.abort(new Error('cancelled ACL wait'));
        const result = await Promise.race([
          outcome,
          new Promise<string>((resolve) => setTimeout(() => resolve('still waiting'), 25)),
        ]);
        expect(result).toBe('cancelled ACL wait');
        expect(merge).toHaveBeenCalledTimes(1);
      } finally {
        settlement.resolve();
        await outcome;
      }
    },
  );

  test('does not impose bootstrap fetch limits on an established writer load', async () => {
    const { document, stream } = signedLoadHarness(
      async () => ['writer'], async () => true,
    );
    document._bootstrapLoadApplicationState = 'complete';
    document._syncUnlocked = jest.fn(async (...args: any[]) => {
      const options = args[5];
      expect(options.maxBlockBytes).toBeUndefined();
      expect(options.maxAggregateBlockBytes).toBeUndefined();
      expect(options.aggregateBudget).toBeUndefined();
      return true;
    });
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(true);
  });

  test('cancels post-EOF decryption and releases its enclosing queue', async () => {
    const controller = new AbortController();
    const started = deferred<void>();
    const release = deferred<void>();
    const { document, stream } = signedLoadHarness(
      async () => ['writer'], async () => true,
    );
    document._authProvider.decrypt = async () => {
      started.resolve();
      await release.promise;
      return new Uint8Array([1]);
    };
    const sync = jest.fn(async () => true);
    document._syncUnlocked = sync;
    const queue = new InvitationMembershipQueue();
    const loading = queue.run(async () => document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), stream, new Uint8Array([1]), null, undefined, true, undefined, undefined, controller.signal));
    const outcome = loading.then(() => 'resolved', (error: Error) => error.message);
    try {
      await started.promise;
      controller.abort(new Error('cancelled decryption'));
      expect(await Promise.race([
        outcome,
        new Promise<string>((resolve) => setTimeout(() => resolve('still waiting'), 25)),
      ])).toBe('cancelled decryption');
      await expect(queue.run(async () => 'released')).resolves.toBe('released');
      expect(sync).not.toHaveBeenCalled();
    } finally {
      release.resolve();
      await outcome;
    }
    expect(sync).not.toHaveBeenCalled();
  });

  test('serializes reader checks while preparing a remote-update audience', async () => {
    const readers = jest.fn(async () => ['reader']);
    const writers = jest.fn(async () => [
      'writer-a',
      'writer-b',
      'writer-c',
    ]);
    let checksInFlight = 0;
    let maximumChecksInFlight = 0;
    const readerCheck = jest.fn(async () => {
      checksInFlight++;
      maximumChecksInFlight = Math.max(
        maximumChecksInFlight,
        checksInFlight,
      );
      await Promise.resolve();
      checksInFlight--;
      return false;
    });
    const handler = jest.fn();
    const document = fakeDocument({
      _document: { ready: true },
      _readers: { users: readers, check: readerCheck },
      _writers: { users: writers },
    });

    await expect(
      document._prepareRemoteUpdateNotification(['HEAD'], [handler]),
    ).resolves.toEqual({
      handlers: [handler],
      document: { ready: true },
      readers: ['reader', 'writer-a', 'writer-b', 'writer-c'],
      writers: ['writer-a', 'writer-b', 'writer-c'],
      hashes: ['HEAD'],
    });
    expect(readers).toHaveBeenCalledTimes(1);
    expect(writers).toHaveBeenCalledTimes(1);
    expect(readerCheck).toHaveBeenCalledTimes(3);
    expect(maximumChecksInFlight).toBe(1);
  });

  test('does not wait on an ACL conflict while preparing a remote-update audience', async () => {
    const settlement = Promise.reject<void>(
      new Error('audience conflict settlement must not be awaited'),
    );
    void settlement.catch(() => undefined);
    const conflict = new ACLOperationInProgressError(
      'reader listing',
      settlement,
    );
    const readers = jest.fn<() => Promise<string[]>>().mockRejectedValue(
      conflict,
    );
    const document = fakeDocument({
      _document: {},
      _readers: { users: readers },
      _writers: { users: jest.fn(async () => []) },
    });

    await expect(
      document._prepareRemoteUpdateNotification(['HEAD'], [jest.fn()]),
    ).rejects.toBe(conflict);
    expect(readers).toHaveBeenCalledTimes(1);
  });

  test.each([
    'reader listing',
    'writer listing',
    'reader membership check',
  ] as const)(
    'retries a %s conflict without retaining the document mutation queue',
    async (conflictPoint) => {
      const settlement = deferred<void>();
      const conflict = new ACLOperationInProgressError(
        conflictPoint,
        settlement.promise,
      );
      let conflictRaised = false;
      const raiseOnce = () => {
        if (conflictRaised) return;
        conflictRaised = true;
        throw conflict;
      };
      const readers = jest.fn(async () => {
        if (conflictPoint === 'reader listing') raiseOnce();
        return ['reader'];
      });
      const writers = jest.fn(async () => {
        if (conflictPoint === 'writer listing') raiseOnce();
        return ['writer'];
      });
      const readerCheck = jest.fn(async () => {
        if (conflictPoint === 'reader membership check') raiseOnce();
        return false;
      });
      const handler = jest.fn();
      const mutationQueue = new InvitationMembershipQueue();
      const refresh = jest.fn();
      const document = fakeDocument({
        documentPath: '/conflicted-notification',
        _bootstrapLoadApplicationState: 'complete',
        _bootstrapLoadApplicationRevision: 2,
        _document: {},
        _hashes: new Set<string>(),
        _referencedAncestors: new Set<string>(),
        _lastSyncMessage: undefined,
        _mergeSyncTree: jest.fn(async () => [
          ['HEAD', crdtDocumentChangeNode, { value: 'remote' }],
        ]),
        _crdtProvider: {
          remoteChange: jest.fn(() => ({ value: 'remote' })),
        },
        _readers: { users: readers, check: readerCheck },
        _writers: { users: writers },
        _documentChangeCount: 0,
        _changesSinceSnapshot: 0,
        _recentTips: [],
        _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
        _remoteHandlers: { subscriber: handler },
        _mutationQueue: mutationQueue,
        _refreshLastSyncMessageFromSync: refresh,
        _bootstrapCompactionDeferred: false,
        _maybeCompact: jest.fn(async () => undefined),
      });

      await expect(
        mutationQueue.run(() =>
          document._syncDocumentChanges('HEAD', {
            kind: crdtDocumentChangeNode,
          }),
        ),
      ).resolves.toBeUndefined();

      expect(refresh).toHaveBeenCalledTimes(1);
      expect(handler).not.toHaveBeenCalled();
      const notificationTail = document._remoteUpdateNotificationTail;
      expect(notificationTail).toBeDefined();
      await expect(
        mutationQueue.run(async () => 'queue released'),
      ).resolves.toBe('queue released');

      settlement.resolve();
      await notificationTail;

      expect(handler).toHaveBeenCalledTimes(1);
      expect(handler).toHaveBeenCalledWith(
        { value: 'remote' },
        ['reader', 'writer'],
        ['writer'],
        ['HEAD'],
      );
      expect(document._remoteUpdateNotificationTail).toBeUndefined();
    },
  );

  test('preserves remote-notification order and batch boundaries across an ACL conflict', async () => {
    const settlement = deferred<void>();
    const readers = jest
      .fn<() => Promise<string[]>>()
      .mockRejectedValueOnce(
        new ACLOperationInProgressError(
          'reader listing',
          settlement.promise,
        ),
      )
      .mockResolvedValue(['reader']);
    const handler = jest.fn();
    const document = fakeDocument({
      documentPath: '/ordered-notifications',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _readers: { users: readers, check: jest.fn(async () => true) },
      _writers: { users: jest.fn(async () => []) },
      _remoteHandlers: { subscriber: handler },
      _mutationQueue: new InvitationMembershipQueue(),
    });

    await document._fireOrDeferRemoteUpdateHandlers(['FIRST']);
    await document._fireOrDeferRemoteUpdateHandlers(['SECOND', 'THIRD']);
    expect(readers).toHaveBeenCalledTimes(1);
    expect(handler).not.toHaveBeenCalled();
    const notificationTail = document._remoteUpdateNotificationTail;

    settlement.resolve();
    await notificationTail;

    expect(handler.mock.calls.map((call: unknown[]) => call[3])).toEqual([
      ['FIRST'],
      ['SECOND', 'THIRD'],
    ]);
    expect(readers).toHaveBeenCalledTimes(3);
  });

  test('continues queued notifications after an audience preparation fails', async () => {
    const handler = jest.fn();
    const document = fakeDocument({
      documentPath: '/notification-recovery',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _readers: {
        users: jest.fn<() => Promise<unknown[]>>()
          .mockRejectedValueOnce(new Error('audience unavailable'))
          .mockResolvedValue([]),
        check: jest.fn(async () => true),
      },
      _writers: { users: jest.fn(async () => []) },
      _mutationQueue: new InvitationMembershipQueue(),
    });
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      document._enqueueRemoteUpdateNotification(['FIRST'], [handler]);
      document._enqueueRemoteUpdateNotification(['SECOND'], [handler]);
      await document._remoteUpdateNotificationTail;
      expect(handler).toHaveBeenCalledTimes(1);
      expect(handler.mock.calls[0][3]).toEqual(['SECOND']);
      expect(consoleError).toHaveBeenCalledTimes(1);
    } finally {
      consoleError.mockRestore();
    }
  });

  test('redacts a terminal audience failure without suppressing frontier refresh', async () => {
    const secret = 'private-audience-provider-error';
    const handler = jest.fn();
    const refresh = jest.fn();
    const document = fakeDocument({
      documentPath: '/failed-notification-audience',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['HEAD', crdtDocumentChangeNode, { value: 'remote' }],
      ]),
      _crdtProvider: {
        remoteChange: jest.fn(() => ({ value: 'remote' })),
      },
      _readers: {
        users: jest.fn(async () => {
          throw new Error(secret);
        }),
      },
      _writers: { users: jest.fn(async () => []) },
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _recentTips: [],
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: { subscriber: handler },
      _refreshLastSyncMessageFromSync: refresh,
      _bootstrapCompactionDeferred: false,
      _maybeCompact: jest.fn(async () => undefined),
    });
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);

    try {
      await expect(
        document._syncDocumentChanges('HEAD', {
          kind: crdtDocumentChangeNode,
        }),
      ).resolves.toBeUndefined();
      expect(consoleError.mock.calls).toEqual([
        [
          'Failed to prepare remote update notification for /failed-notification-audience',
        ],
      ]);
      expect(JSON.stringify(consoleError.mock.calls)).not.toContain(secret);
    } finally {
      consoleError.mockRestore();
    }

    expect(document._hashes).toEqual(new Set(['HEAD']));
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(handler).not.toHaveBeenCalled();
    expect(document._remoteUpdateNotificationTail).toBeUndefined();
  });

  test('propagates a certified ACL rejection from a missing block without poisoning', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed deferred writer update'),
    );
    const refresh = jest.fn();
    const trackTip = jest.fn();
    const document = fakeDocument({
      documentPath: '/deferred-acl-rejection',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(['KNOWN']),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['ACL', crdtWriterChangeNode, undefined],
      ]),
      _getBlock: jest.fn(async () => ({ remote: true })),
      _mergeWriters: jest.fn(async () => {
        throw rejection;
      }),
      _trackTip: trackTip,
      _refreshLastSyncMessageFromSync: refresh,
    });
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);

    try {
      await expect(
        document._syncDocumentChanges('ACL', {
          kind: crdtWriterChangeNode,
          children: {
            PARENT: { kind: crdtDocumentChangeNode },
            KNOWN: { kind: crdtDocumentChangeNode },
          },
        }),
      ).rejects.toBe(rejection);
      expect(consoleError).not.toHaveBeenCalled();
    } finally {
      consoleError.mockRestore();
    }

    expect(document._mergeWriters).toHaveBeenCalledTimes(1);
    expect(document._hashes).toEqual(new Set());
    expect(document._referencedAncestors).toEqual(new Set(['KNOWN']));
    expect(trackTip).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('complete');
  });

  test('lets an in-flight sibling ACL merge settle after a certified rejection', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed deferred writer update'),
    );
    let releaseBad!: () => void;
    const badFetched = new Promise<void>((resolve) => {
      releaseBad = resolve;
    });
    let finishGood!: () => void;
    const goodMerged = new Promise<void>((resolve) => {
      finishGood = resolve;
    });
    const merge = jest.fn((changes: { id: string }) => {
      if (changes.id === 'BAD') throw rejection;
      releaseBad();
      return goodMerged;
    });
    const document = fakeDocument({
      documentPath: '/deferred-sibling-acl',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['BAD', crdtWriterChangeNode, undefined],
        ['GOOD', crdtWriterChangeNode, undefined],
      ]),
      _getBlock: jest.fn(async (cid: { toString(): string }) => {
        const id = cid.toString();
        if (id === 'BAD') await badFetched;
        return { id };
      }),
      _writers: { merge },
      _writerMutationsInFlight: 0,
      _writerPublicationsInFlight: 0,
      _invalidateWriterKeyCache: jest.fn(),
      _trackTip: jest.fn(),
      _fireOrDeferRemoteUpdateHandlers: jest.fn(async () => undefined),
      _refreshLastSyncMessageFromSync: jest.fn(),
    });

    const syncing = document._syncDocumentChanges('BAD', {
      kind: crdtWriterChangeNode,
    });
    let settled = false;
    void syncing.then(
      () => (settled = true),
      () => (settled = true),
    );
    for (let i = 0; i < 20 && merge.mock.calls.length < 2; i++) {
      await Promise.resolve();
    }
    expect(merge).toHaveBeenCalledTimes(2);
    expect(settled).toBe(false);
    finishGood();

    await expect(syncing).rejects.toBe(rejection);
    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(document._hashes).toEqual(new Set(['GOOD']));
    expect(document._fireOrDeferRemoteUpdateHandlers.mock.calls).toEqual([
      [['GOOD']],
    ]);
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();
  });

  test('notifies missing blocks a sibling committed before a certified rejection', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed deferred writer update'),
    );
    let releaseBad!: () => void;
    const siblingCommitted = new Promise<void>((resolve) => {
      releaseBad = resolve;
    });
    const handler = jest.fn();
    const document = fakeDocument({
      documentPath: '/deferred-sibling-document',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['DOC', crdtDocumentChangeNode, undefined],
        ['BAD', crdtWriterChangeNode, undefined],
      ]),
      _getBlock: jest.fn(async (cid: { toString(): string }) => {
        const id = cid.toString();
        if (id === 'BAD') await siblingCommitted;
        return { id };
      }),
      _crdtProvider: {
        remoteChange: jest.fn((_state: unknown, changes: unknown) => {
          releaseBad();
          return changes;
        }),
      },
      _mergeWriters: jest.fn(async () => {
        throw rejection;
      }),
      _readers: {
        users: jest.fn(async () => ['reader']),
        check: jest.fn(async () => false),
      },
      _writers: { users: jest.fn(async () => ['writer']) },
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _recentTips: [],
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: { subscriber: handler },
      _refreshLastSyncMessageFromSync: jest.fn(),
    });

    await expect(
      document._syncDocumentChanges('BAD', {
        kind: crdtWriterChangeNode,
        children: { DOC: { kind: crdtDocumentChangeNode } },
      }),
    ).rejects.toBe(rejection);

    expect(document._document).toEqual({ id: 'DOC' });
    expect(document._hashes).toEqual(new Set(['DOC']));
    expect(document._documentChangeCount).toBe(1);
    expect(handler.mock.calls).toEqual([
      [{ id: 'DOC' }, ['reader', 'writer'], ['writer'], ['DOC']],
    ]);
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('complete');
  });

  test('keeps ancestors referenced by applied nodes after a deferred ACL rejection', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed deferred writer update'),
    );
    const document = fakeDocument({
      documentPath: '/deferred-acl-ancestors',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(['KNOWN', 'OTHER']),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['ROOT', crdtDocumentChangeNode, { id: 'ROOT' }],
        ['GOOD', crdtWriterChangeNode, undefined],
        ['BAD', crdtWriterChangeNode, undefined],
      ]),
      _getBlock: jest.fn(async (cid: { toString(): string }) => ({
        id: cid.toString(),
      })),
      _crdtProvider: { remoteChange: jest.fn((state: unknown) => state) },
      _mergeWriters: jest.fn(async (changes: { id: string }) => {
        if (changes.id === 'BAD') throw rejection;
      }),
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _trackTip: jest.fn(),
      _fireOrDeferRemoteUpdateHandlers: jest.fn(async () => undefined),
      _refreshLastSyncMessageFromSync: jest.fn(),
    });

    await expect(
      document._syncDocumentChanges('ROOT', {
        kind: crdtDocumentChangeNode,
        change: { id: 'ROOT' },
        children: {
          GOOD: {
            kind: crdtWriterChangeNode,
            children: { KNOWN: { kind: crdtDocumentChangeNode } },
          },
          BAD: {
            kind: crdtWriterChangeNode,
            children: { OTHER: { kind: crdtDocumentChangeNode } },
          },
        },
      }),
    ).rejects.toBe(rejection);

    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'OTHER', 'ROOT', 'GOOD']),
    );
    expect(document._referencedAncestors).toEqual(
      new Set(['GOOD', 'BAD', 'KNOWN']),
    );
    expect(document._currentFrontier().sort()).toEqual(['OTHER', 'ROOT']);
    expect(document._fireOrDeferRemoteUpdateHandlers.mock.calls).toEqual([
      [['ROOT']],
      [['GOOD']],
    ]);
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();
  });

  test('records direct ACL entries applied before a rejection when their ancestry is known', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed direct writer update'),
    );
    const document = fakeDocument({
      documentPath: '/direct-acl-rejection-bookkeeping',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(['KNOWN', 'OTHER']),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['ROOT', crdtDocumentChangeNode, { id: 'ROOT' }],
        ['TOP', crdtWriterChangeNode, { id: 'TOP' }],
        ['GOOD', crdtWriterChangeNode, { id: 'GOOD' }],
        ['STALE', crdtWriterChangeNode, { id: 'STALE' }],
        ['DOC', crdtDocumentChangeNode, { id: 'DOC' }],
        ['BAD', crdtWriterChangeNode, { id: 'BAD' }],
      ]),
      _crdtProvider: { remoteChange: jest.fn((state: unknown) => state) },
      _mergeWriters: jest.fn(async (changes: { id: string }) => {
        if (changes.id === 'BAD') throw rejection;
      }),
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _trackTip: jest.fn(),
      _fireOrDeferRemoteUpdateHandlers: jest.fn(async () => undefined),
      _refreshLastSyncMessageFromSync: jest.fn(),
    });

    await expect(
      document._syncDocumentChanges('ROOT', {
        kind: crdtDocumentChangeNode,
        change: { id: 'ROOT' },
        children: {
          TOP: {
            kind: crdtWriterChangeNode,
            change: { id: 'TOP' },
            children: {
              GOOD: {
                kind: crdtWriterChangeNode,
                change: { id: 'GOOD' },
                children: { KNOWN: { kind: crdtDocumentChangeNode } },
              },
            },
          },
          STALE: {
            kind: crdtWriterChangeNode,
            change: { id: 'STALE' },
            children: {
              DOC: { kind: crdtDocumentChangeNode, change: { id: 'DOC' } },
            },
          },
          BAD: {
            kind: crdtWriterChangeNode,
            change: { id: 'BAD' },
            children: { OTHER: { kind: crdtDocumentChangeNode } },
          },
        },
      }),
    ).rejects.toBe(rejection);

    expect(document._mergeWriters).toHaveBeenCalledTimes(4);
    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'OTHER', 'TOP', 'GOOD']),
    );
    expect(document._referencedAncestors).toEqual(new Set(['GOOD', 'KNOWN']));
    expect(document._currentFrontier().sort()).toEqual(['OTHER', 'TOP']);
    expect(document._trackTip.mock.calls).toEqual([
      ['GOOD', crdtWriterChangeNode],
      ['TOP', crdtWriterChangeNode],
    ]);
    expect(document._fireOrDeferRemoteUpdateHandlers.mock.calls).toEqual([
      [['TOP', 'GOOD']],
    ]);
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();
  });

  test('counts direct document changes only when their sync commits', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed direct writer update'),
    );
    let rejectWriterMerge = true;
    const document = fakeDocument({
      documentPath: '/direct-acl-rejection-counters',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['ROOT', crdtDocumentChangeNode, { id: 'ROOT' }],
        ['ACL', crdtWriterChangeNode, { id: 'ACL' }],
      ]),
      _crdtProvider: {
        remoteChange: jest.fn((_state: unknown, changes: unknown) => changes),
      },
      _mergeWriters: jest.fn(async () => {
        if (rejectWriterMerge) throw rejection;
      }),
      _documentChangeCount: 5,
      _changesSinceSnapshot: 2,
      _trackTip: jest.fn(),
      _fireOrDeferRemoteUpdateHandlers: jest.fn(async () => undefined),
      _refreshLastSyncMessageFromSync: jest.fn(),
      _maybeCompact: jest.fn(async () => undefined),
    });
    const tree = {
      kind: crdtDocumentChangeNode,
      change: { id: 'ROOT' },
      children: {
        ACL: { kind: crdtWriterChangeNode, change: { id: 'ACL' } },
      },
    };

    await expect(document._syncDocumentChanges('ROOT', tree)).rejects.toBe(
      rejection,
    );
    expect(document._document).toEqual({});
    expect(document._hashes).toEqual(new Set());
    expect(document._documentChangeCount).toBe(5);
    expect(document._changesSinceSnapshot).toBe(2);

    rejectWriterMerge = false;
    await expect(
      document._syncDocumentChanges('ROOT', tree),
    ).resolves.toBeUndefined();
    expect(document._document).toEqual({ id: 'ROOT' });
    expect(document._hashes).toEqual(new Set(['ROOT', 'ACL']));
    expect(document._documentChangeCount).toBe(6);
    expect(document._changesSinceSnapshot).toBe(3);
  });

  type BufferedChange = { id: string; deps: string[] };
  const KNOWN_CHILD = { KNOWN: { kind: crdtDocumentChangeNode } };
  const bufferedNode = (
    id: string,
    deps: string[] = [],
    children: Record<string, unknown> | undefined = KNOWN_CHILD,
  ) => ({ kind: crdtDocumentChangeNode, change: { id, deps }, children });

  function bufferingDocument(fields: Record<string, unknown> = {}) {
    const hasIntegrated = jest.fn(
      (state: Set<string>, change: BufferedChange) =>
        change.deps.every((dependency) => state.has(dependency)),
    );
    const document = fakeDocument({
      documentPath: '/buffered-document-change',
      _bootstrapLoadApplicationState: 'complete',
      _document: new Set<string>(['known']),
      _hashes: new Set<string>(['KNOWN']),
      _referencedAncestors: new Set<string>(),
      _recentTips: [],
      _lastSyncMessage: undefined,
      _crdtProvider: {
        remoteChange: jest.fn(
          (state: Set<string>, change: BufferedChange) =>
            new Set([...state, change.id]),
        ),
        hasIntegrated,
      },
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _fireOrDeferRemoteUpdateHandlers: jest.fn(async () => undefined),
      _refreshLastSyncMessageFromSync: jest.fn(),
      _maybeCompact: jest.fn(async () => undefined),
      _syncMessageSerializer: {
        serializeSyncMessage: () => new Uint8Array(1),
      },
      ...fields,
    });
    return { document, hasIntegrated };
  }

  test('records a waiting change when a message that does not carry it supplies the dependency', async () => {
    const { document, hasIntegrated } = bufferingDocument();
    const dependent = bufferedNode('dependent', ['dependency']);

    await document._syncDocumentChanges('DEPENDENT', dependent);

    expect(document._hashes).toEqual(new Set(['KNOWN']));
    expect(document._isDelivered('DEPENDENT')).toBe(true);
    expect(document._currentFrontier()).toEqual(['KNOWN']);
    expect(document._recentTips).toEqual([]);
    expect(document._documentChangeCount).toBe(0);
    expect(document._fireOrDeferRemoteUpdateHandlers).not.toHaveBeenCalled();
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();

    const dependency = bufferedNode('dependency');
    await document._syncDocumentChanges('DEPENDENCY', dependency);

    expect(hasIntegrated).toHaveBeenCalledTimes(3);
    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'DEPENDENCY', 'DEPENDENT']),
    );
    expect(document._isWaiting('DEPENDENT')).toBe(false);
    expect(document._recentTips).toEqual([
      { cid: 'DEPENDENCY', kind: crdtDocumentChangeNode },
      { cid: 'DEPENDENT', kind: crdtDocumentChangeNode },
    ]);
    expect(document._documentChangeCount).toBe(2);
    expect(document._changesSinceSnapshot).toBe(2);
    expect(document._fireOrDeferRemoteUpdateHandlers.mock.calls).toEqual([
      [['DEPENDENCY']],
      [['DEPENDENT']],
    ]);
    expect(document._refreshLastSyncMessageFromSync.mock.calls).toEqual([
      ['DEPENDENCY', dependency],
    ]);

    await document._syncDocumentChanges('DEPENDENT', dependent);
    expect(document._crdtProvider.remoteChange).toHaveBeenCalledTimes(2);
  });

  test('stops waiting for a change the CRDT discards and passes a redelivery to the CRDT again', async () => {
    const discarded = new Set<string>();
    const provider = {
      remoteChange: jest.fn(
        (state: Set<string>, change: BufferedChange) =>
          new Set([...state, change.id]),
      ),
      hasIntegrated: jest.fn(
        (state: Set<string>, change: BufferedChange) =>
          !discarded.has(change.id) &&
          change.deps.every((dependency) => state.has(dependency)),
      ),
      hasDiscarded: jest.fn((_state: Set<string>, change: BufferedChange) =>
        discarded.has(change.id),
      ),
    };
    const { document } = bufferingDocument({ _crdtProvider: provider });
    const crafted = bufferedNode('crafted', ['dependency']);

    await document._syncDocumentChanges('CRAFTED', crafted);
    expect(document._isWaiting('CRAFTED')).toBe(true);
    expect(provider.hasDiscarded).not.toHaveBeenCalled();

    discarded.add('crafted');
    await document._syncDocumentChanges(
      'DEPENDENCY',
      bufferedNode('dependency'),
    );

    expect(document._hashes).toEqual(new Set(['KNOWN', 'DEPENDENCY']));
    expect(document._isDelivered('CRAFTED')).toBe(false);
    expect(document._fireOrDeferRemoteUpdateHandlers.mock.calls).toEqual([
      [['DEPENDENCY']],
    ]);

    await document._syncDocumentChanges('CRAFTED', crafted);
    expect(provider.remoteChange).toHaveBeenCalledTimes(3);
    expect(document._isWaiting('CRAFTED')).toBe(true);

    discarded.clear();
    const late = bufferedNode('late', ['missing']);
    await document._syncDocumentChanges('LATE', late);
    await document._syncDocumentChanges('LATE', late);
    expect(provider.remoteChange).toHaveBeenCalledTimes(4);
    discarded.add('late');
    await document._syncDocumentChanges('LATE', late);
    expect(provider.remoteChange).toHaveBeenCalledTimes(5);
  });

  test('checks a waiting change once per delivery and once after another change integrates', async () => {
    const { document, hasIntegrated } = bufferingDocument({
      _mergeWriters: jest.fn(async () => undefined),
    });
    const waiting = 2047;
    const tree = bufferedNode(
      'root',
      ['missing'],
      Object.fromEntries(
        Array.from({ length: waiting }, (_, index) => [
          `WAITING-${index}`,
          bufferedNode(`waiting-${index}`, ['missing'], undefined),
        ]),
      ),
    );

    await document._syncDocumentChanges('ROOT', tree);

    expect(hasIntegrated).toHaveBeenCalledTimes(waiting + 1);
    expect(document._hashes).toEqual(new Set(['KNOWN']));
    expect(document._referencedAncestors).toEqual(new Set());
    expect(document._waiting.entries.size).toBe(waiting + 1);
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();

    hasIntegrated.mockClear();
    await document._syncDocumentChanges('ROOT', tree);

    expect(document._crdtProvider.remoteChange).toHaveBeenCalledTimes(
      waiting + 1,
    );
    expect(hasIntegrated).toHaveBeenCalledTimes(waiting + 1);

    hasIntegrated.mockClear();
    await document._syncDocumentChanges('WRITER', {
      kind: crdtWriterChangeNode,
      change: { id: 'writer', deps: [] },
      children: KNOWN_CHILD,
    });
    expect(hasIntegrated).not.toHaveBeenCalled();

    await document._syncDocumentChanges('OTHER', bufferedNode('other'));

    expect(hasIntegrated).toHaveBeenCalledTimes(waiting + 2);
    expect(document._hashes).toEqual(new Set(['KNOWN', 'WRITER', 'OTHER']));
  });

  test('evicts the oldest waiting change past the cap without rescanning', async () => {
    const { document } = bufferingDocument();
    const noted = 4 * MAX_WAITING_REMOTE_CHANGES + 3;
    for (let index = 0; index < noted; index++) {
      document._noteWaiting(`WAITING-${index}`, crdtDocumentChangeNode, {
        id: `waiting-${index}`,
        deps: ['missing'],
      });
      expect(
        document._waiting.order.length - document._waiting.start,
      ).toBeLessThanOrEqual(2 * MAX_WAITING_REMOTE_CHANGES);
    }
    const oldestKept = noted - MAX_WAITING_REMOTE_CHANGES;

    expect(document._waiting.entries.size).toBe(MAX_WAITING_REMOTE_CHANGES);
    expect(document._isDelivered('WAITING-0')).toBe(false);
    expect(document._isDelivered(`WAITING-${oldestKept - 1}`)).toBe(false);
    expect(document._isDelivered(`WAITING-${oldestKept}`)).toBe(true);
    expect(document._isDelivered(`WAITING-${noted - 1}`)).toBe(true);

    await document._syncDocumentChanges(
      'WAITING-0',
      bufferedNode('waiting-0', ['missing'], undefined),
    );
    expect(document._crdtProvider.remoteChange).toHaveBeenCalledTimes(1);
    expect(document._isDelivered('WAITING-0')).toBe(true);
    expect(document._isDelivered(`WAITING-${oldestKept}`)).toBe(false);
  });

  test('records a change whose dependency a fetched block in the same tree supplies', async () => {
    const { document, hasIntegrated } = bufferingDocument({
      _getBlock: jest.fn(async () => ({ id: 'dependency', deps: [] })),
    });
    const tree = bufferedNode('dependent', ['dependency'], {
      DEPENDENCY: { kind: crdtDocumentChangeNode },
    });

    await document._syncDocumentChanges('DEPENDENT', tree);

    expect(hasIntegrated).toHaveBeenCalledTimes(3);
    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'DEPENDENCY', 'DEPENDENT']),
    );
    expect(document._currentFrontier().sort()).toEqual(['DEPENDENT', 'KNOWN']);
    expect(document._fireOrDeferRemoteUpdateHandlers.mock.calls).toEqual([
      [['DEPENDENCY']],
      [['DEPENDENT']],
    ]);
    expect(document._refreshLastSyncMessageFromSync.mock.calls).toEqual([
      ['DEPENDENT', tree],
    ]);
  });

  test('serves the part of a delivered tree below a change that waits for a dependency', async () => {
    const { document } = bufferingDocument();
    const parent = bufferedNode('parent');
    const tree = bufferedNode('dependent', ['dependency'], {
      PARENT: parent,
      ...KNOWN_CHILD,
    });

    await document._syncDocumentChanges('DEPENDENT', tree);

    expect(document._hashes).toEqual(new Set(['KNOWN', 'PARENT']));
    expect(document._currentFrontier()).toEqual(['PARENT']);
    expect(document._refreshLastSyncMessageFromSync.mock.calls).toEqual([
      ['PARENT', parent],
    ]);
  });

  test('holds back a node that references a waiting change until that change is recorded', async () => {
    const { document } = bufferingDocument();
    const waiting = bufferedNode('waiting', ['dependency'], undefined);
    const tree = bufferedNode('root', [], { WAITING: waiting, ...KNOWN_CHILD });

    await document._syncDocumentChanges('ROOT', tree);

    expect(document._hashes).toEqual(new Set(['KNOWN']));
    expect(document._isDelivered('ROOT')).toBe(true);
    expect(document._fireOrDeferRemoteUpdateHandlers).not.toHaveBeenCalled();
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();

    const dependency = bufferedNode('dependency');
    await document._syncDocumentChanges('DEPENDENCY', dependency);
    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'DEPENDENCY', 'WAITING']),
    );

    await document._syncDocumentChanges('ROOT', tree);
    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'DEPENDENCY', 'WAITING', 'ROOT']),
    );
    expect(document._waiting.entries.size).toBe(0);
    expect(document._refreshLastSyncMessageFromSync.mock.calls).toEqual([
      ['DEPENDENCY', dependency],
      ['ROOT', tree],
    ]);
  });

  test('walks a later tree through an ACL node above a waiting change', async () => {
    const mergeWriters = jest.fn(async () => undefined);
    const { document } = bufferingDocument({ _mergeWriters: mergeWriters });
    const waiting = bufferedNode('waiting', ['dependency']);
    const membership = {
      kind: crdtWriterChangeNode,
      change: { id: 'membership', deps: [] },
      children: { WAITING: waiting },
    };

    await document._syncDocumentChanges('MEMBERSHIP', membership);

    expect(mergeWriters).toHaveBeenCalledTimes(1);
    expect(document._hashes).toEqual(new Set(['KNOWN']));
    expect(document._isDelivered('MEMBERSHIP')).toBe(true);
    expect(document._isDelivered('WAITING')).toBe(true);

    const later = bufferedNode('later', ['waiting'], {
      MEMBERSHIP: membership,
    });
    const restarted = bufferingDocument({ _mergeWriters: mergeWriters });
    await restarted.document._syncDocumentChanges('LATER', later);
    expect(
      restarted.document._crdtProvider.remoteChange.mock.calls.map(
        ([, change]: [unknown, BufferedChange]) => change.id,
      ),
    ).toEqual(['later', 'waiting']);

    await document._syncDocumentChanges(
      'DEPENDENCY',
      bufferedNode('dependency'),
    );
    await document._syncDocumentChanges('LATER', later);

    expect(document._hashes).toEqual(
      new Set(['KNOWN', 'DEPENDENCY', 'WAITING', 'MEMBERSHIP', 'LATER']),
    );
    expect(mergeWriters).toHaveBeenCalledTimes(3);
    expect(document._waiting.entries.size).toBe(0);
  });

  test('counts a delivered change that waits for a dependency as installed', async () => {
    const { document } = bufferingDocument();
    const tree = bufferedNode('dependent', ['dependency']);

    await expect(
      syncInvitationMessageCompletely(
        {
          documentId: '/buffered-document-change',
          signatureContext: 'invitation-bootstrap-v1',
          changeId: 'DEPENDENT',
          changes: tree,
        } as any,
        { has: (cid) => document._isDelivered(cid) },
        async () => {
          await document._syncDocumentChanges('DEPENDENT', tree);
          return true;
        },
        'bootstrap',
      ),
    ).resolves.toBe(true);
    expect(document._hashes.has('DEPENDENT')).toBe(false);
  });

  test('withdraws ancestors recorded by a directly rejected ACL change', async () => {
    const rejection = new ACLMergeRejectedError(
      new Error('malformed sent reader update'),
    );
    const document = fakeDocument({
      documentPath: '/sent-acl-rejection',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(['KNOWN']),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['ACL', crdtReaderChangeNode, { remote: true }],
      ]),
      _mergeReaders: jest.fn(async () => {
        throw rejection;
      }),
      _refreshLastSyncMessageFromSync: jest.fn(),
    });

    await expect(
      document._syncDocumentChanges('ACL', {
        kind: crdtReaderChangeNode,
        children: {
          PARENT: { kind: crdtDocumentChangeNode },
          KNOWN: { kind: crdtDocumentChangeNode },
        },
      }),
    ).rejects.toBe(rejection);

    expect(document._referencedAncestors).toEqual(new Set(['KNOWN']));
    expect(document._hashes).toEqual(new Set());
    expect(document._refreshLastSyncMessageFromSync).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('complete');
  });

  test('keeps bootstrap pending when its deferred audience conflicts', async () => {
    const conflict = new ACLOperationInProgressError(
      'reader listing',
      new Promise<void>(() => undefined),
    );
    const handler = jest.fn();
    const document = fakeDocument({
      documentPath: '/bootstrap-audience-conflict',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapLoadApplicationRevision: 1,
      _document: {},
      _pendingWelcomes: new Map(),
      _pendingBootstrapRemoteUpdateHashes: new Set(['HEAD']),
      _bootstrapCompactionDeferred: false,
      _readers: {
        users: jest.fn(async () => {
          throw conflict;
        }),
      },
      _writers: { users: jest.fn(async () => []) },
      _remoteHandlers: { subscriber: handler },
    });

    await expect(
      document._completeBootstrapStateApplicationUnlocked(),
    ).rejects.toBe(conflict);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(
      new Set(['HEAD']),
    );
    expect(handler).not.toHaveBeenCalled();
    expect(document._remoteUpdateNotificationTail).toBeUndefined();
  });

  test('batches applied missing hashes into one remote-update audience', async () => {
    let readerMerged = false;
    let writerMerged = false;
    const notifications: Array<{
      readerMerged: boolean;
      writerMerged: boolean;
      hashes: string[];
    }> = [];
    const handler = jest.fn(
      (
        _state: unknown,
        _readers: string[],
        _writers: string[],
        hashes: string[],
      ) => {
        notifications.push({
          readerMerged,
          writerMerged,
          hashes: [...hashes],
        });
      },
    );
    const readerUsers = jest.fn(async () => ['reader']);
    const writerUsers = jest.fn(async () => ['writer']);
    const readerCheck = jest.fn(async () => false);
    const document = fakeDocument({
      documentPath: '/batched-missing-notifications',
      _bootstrapLoadApplicationState: 'complete',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['DOC', crdtDocumentChangeNode, undefined],
        ['FAILED', crdtDocumentChangeNode, undefined],
        ['READER', crdtReaderChangeNode, undefined],
        ['WRITER', crdtWriterChangeNode, undefined],
      ]),
      _getBlock: jest.fn(async (cid: { toString(): string }) => {
        if (cid.toString() === 'FAILED') throw new Error('missing');
        return { cid: cid.toString() };
      }),
      _crdtProvider: {
        remoteChange: jest.fn((state: unknown) => state),
      },
      _mergeReaders: jest.fn(async () => {
        await Promise.resolve();
        readerMerged = true;
      }),
      _mergeWriters: jest.fn(async () => {
        await Promise.resolve();
        writerMerged = true;
      }),
      _readers: { users: readerUsers, check: readerCheck },
      _writers: { users: writerUsers },
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _recentTips: [],
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: { subscriber: handler },
      _refreshLastSyncMessageFromSync: jest.fn(),
      _bootstrapCompactionDeferred: false,
      _maybeCompact: jest.fn(async () => undefined),
    });
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);

    try {
      await expect(
        document._syncDocumentChanges('HEAD', {
          kind: crdtDocumentChangeNode,
        }),
      ).resolves.toBeUndefined();
      expect(consoleError.mock.calls).toEqual([
        ['Failed to fetch missing change from blockstore:', 'FAILED'],
      ]);
    } finally {
      consoleError.mockRestore();
    }

    expect(handler).toHaveBeenCalledTimes(1);
    expect(notifications).toEqual([
      {
        readerMerged: true,
        writerMerged: true,
        hashes: ['DOC', 'READER', 'WRITER'],
      },
    ]);
    expect(readerUsers).toHaveBeenCalledTimes(1);
    expect(writerUsers).toHaveBeenCalledTimes(1);
    expect(readerCheck).toHaveBeenCalledTimes(1);
    expect(document._hashes).toEqual(new Set(['DOC', 'READER', 'WRITER']));
  });

  test('releases the queue when abort races a poisoned missing ACL merge', async () => {
    const secret = 'partially-applied-writer-merge-secret';
    const writers = new Set(['owner']);
    const refresh = jest.fn();
    const mergeMutated = deferred<void>();
    const finishMerge = deferred<void>();
    const stalledFetchStarted = deferred<void>();
    const stalledFetchAborted = deferred<void>();
    const loadController = new AbortController();
    const mutationQueue = new InvitationMembershipQueue();
    const document = fakeDocument({
      documentPath: '/missing-writer-poison',
      _bootstrapLoadApplicationState: 'complete',
      _bootstrapLoadApplicationRevision: 2,
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['WRITER', crdtWriterChangeNode, undefined],
        ['STALLED', crdtDocumentChangeNode, undefined],
      ]),
      _getBlock: jest.fn(
        async (
          cid: { toString(): string },
          options: { signal: AbortSignal },
        ) => {
          if (cid.toString() === 'WRITER') {
            return { add: 'injected-writer' };
          }
          stalledFetchStarted.resolve();
          options.signal.addEventListener(
            'abort',
            () => stalledFetchAborted.resolve(),
            { once: true },
          );
          return new Promise<never>(() => undefined);
        },
      ),
      _writers: {
        merge: jest.fn(async () => {
          writers.add('injected-writer');
          mergeMutated.resolve();
          await finishMerge.promise;
          throw new Error(secret);
        }),
        users: jest.fn(async () => [...writers]),
      },
      _writerPublicationsInFlight: 0,
      _writerMutationsInFlight: 0,
      _writerKeysVersion: 0,
      _cachedWriterKeys: null,
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _recentTips: [],
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: {},
      _mutationQueue: mutationQueue,
      _refreshLastSyncMessageFromSync: refresh,
      _bootstrapCompactionDeferred: false,
      _maybeCompact: jest.fn(async () => undefined),
    });
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);

    try {
      const syncing = mutationQueue.run(() =>
        document._syncDocumentChanges(
          'HEAD',
          { kind: crdtDocumentChangeNode },
          { signal: loadController.signal },
        ),
      );
      await Promise.all([stalledFetchStarted.promise, mergeMutated.promise]);
      loadController.abort();
      finishMerge.resolve();

      await expect(syncing).rejects.toThrow(
        /indeterminate authorization state/,
      );
      await expect(stalledFetchAborted.promise).resolves.toBeUndefined();
      await expect(
        mutationQueue.run(async () => 'queue released'),
      ).resolves.toBe('queue released');
      expect(JSON.stringify(consoleError.mock.calls)).not.toContain(secret);
    } finally {
      consoleError.mockRestore();
    }

    expect(writers).toContain('injected-writer');
    expect(document._bootstrapLoadApplicationState).toBe('poisoned');
    expect(document._hashes).not.toContain('WRITER');
    expect(refresh).not.toHaveBeenCalled();
    await expect(document.getWriters()).rejects.toThrow(
      /discard this document instance/,
    );
  });

  test('retries ACL conflicts while authorizing a load requester', async () => {
    const readers = jest
      .fn<() => Promise<string[]>>()
      .mockRejectedValueOnce(
        new ACLOperationInProgressError('reader listing', Promise.resolve()),
      )
      .mockResolvedValue([]);
    const writers = jest
      .fn<() => Promise<string[]>>()
      .mockRejectedValueOnce(
        new ACLOperationInProgressError('writer listing', Promise.resolve()),
      )
      .mockResolvedValue(['writer']);
    const verify = jest.fn(async () => true);
    const document = fakeDocument({
      swarm: fixtureLoadResponderSwarm({ config: { enableSigning: true } }),
      _deserializeSignature: jest.fn(() => new Uint8Array([1])),
      _encoder: new TextEncoder(),
      _readers: { users: readers },
      _writers: { users: writers },
      _authProvider: { verify },
    });

    await expect(
      document._isLoadRequesterAuthorized({ loadChallenge: fixtureLoadChallenge(),
        documentId: '/retry-load-requester',
        signature: 'AAAA',
        responder: fixtureLoadResponder,
      }),
    ).resolves.toBe(true);
    expect(readers).toHaveBeenCalledTimes(2);
    expect(writers).toHaveBeenCalledTimes(2);
    expect(verify).toHaveBeenCalledTimes(1);
  });

  test('verifies the selected writer with isolated payload and signature bytes', async () => {
    let active = 0;
    let peak = 0;
    const payloads: number[][] = [];
    const signatures: number[][] = [];
    const { document, stream } = signedLoadHarness(
      async () => ['rejecting-writer', 'accepting-writer'],
      async (raw, writer, signature) => {
        active++;
        peak = Math.max(peak, active);
        payloads.push([...raw as Uint8Array]);
        signatures.push([...signature as Uint8Array]);
        (raw as Uint8Array).fill(99);
        (signature as Uint8Array).fill(99);
        await Promise.resolve();
        active--;
        return writer === 'accepting-writer';
      },
    );
    document._fixtureLoadResponse.signerAuthority = 'fixture-writer-1';
    document._bootstrapLoadApplicationState = 'complete';
    document._syncUnlocked = jest.fn(async () => true);
    await expect(document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])))
      .resolves.toBe(true);
    expect(peak).toBe(1);
    expect(payloads).toEqual([[8], [8]]);
    expect(signatures).toEqual(Array.from({ length: 2 }, () => [0, 0, 0]));
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
  });

  test('reports a writer conflict after an admitted signer is removed', async () => {
    const verificationStarted = deferred<void>();
    const releaseVerification = deferred<boolean>();
    let currentWriters = ['removed-writer'];
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('prototype writer lookup must be used');
      },
      async () => {
        verificationStarted.resolve();
        return releaseVerification.promise;
      },
    );
    delete document._getWriterKeys;
    document._writers = {
      users: jest.fn(async () => [...currentWriters]),
    };
    document._writerMutationsInFlight = 0;
    document._writerKeysVersion = 1;
    document._cachedWriterKeys = null;
    document._syncUnlocked = jest.fn(async () => true);

    const load = document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]));
    await verificationStarted.promise;
    currentWriters = [];
    document._writerMutationsInFlight = 0;
    document._invalidateWriterKeyCache();
    releaseVerification.resolve(true);

    await expect(load).rejects.toThrow(/Writer authorization changed/);
    expect(document._writers.users).toHaveBeenCalledTimes(1);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
    expect(document._syncUnlocked).not.toHaveBeenCalled();
  });

  test('reports a writer conflict before a queued bootstrap load applies state', async () => {
    const { document, stream } = signedLoadHarness(
      async () => [],
      async (_raw, key) => key === 'bootstrap-writer',
    );
    document._syncUnlocked = jest.fn(async () => true);
    const session = await loadSessionFixture(document, undefined);
    document._mutationQueue = {
      run: async (operation: () => Promise<unknown>) => {
        document._writerKeysVersion += 1;
        return operation();
      },
    };

    await expect(
      document._sendLoadRequestAndSync(session, stream, new Uint8Array([1])),
    ).rejects.toThrow(/Writer authorization changed/);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test('ends bootstrap trust if a writer exists at queued application', async () => {
    let writerRead = 0;
    const { document, stream } = signedLoadHarness(
      async () => (++writerRead === 1 ? [] : ['current-writer']),
      async (_raw, key) => key === 'bootstrap-writer',
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(false);

    expect(document._getWriterKeys).toHaveBeenCalledTimes(2);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
  });

  test('rechecks original signed bytes after quorum strips inline changes', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: {
        kind: 'document',
        change: { value: 'signed-inline-change' },
      },
    };
    const verifiedRaw: number[][] = [];
    const serialize = jest.fn((unsigned: any) =>
      new Uint8Array([unsigned.changes?.change === undefined ? 0 : 1]),
    );
    const { document, stream } = signedLoadHarness(
      async () => ['current-writer'],
      async (raw) => {
        verifiedRaw.push([...raw as Uint8Array]);
        return (raw as Uint8Array)[0] === 1;
      },
      message,
      serialize,
    );
    document._writers = {
      users: jest.fn(async () => ['current-writer']),
    };
    document.swarm.heliaNode = {
      blockstore: {
        get: jest.fn(async function* () {
          yield new Uint8Array([1]);
        }),
      },
    };
    document._changesSerializer = {
      serializeChanges: fixtureSerializeChanges,
      deserializeChanges: jest.fn(() => ({ prefetched: true })),
    };
    document._syncUnlocked = jest.fn(
      async (appliedMessage: any, verifySignature: boolean) => {
        expect(verifySignature).toBe(false);
        expect(appliedMessage.changes.change).toBeUndefined();
        document._hashes.add('HEAD');
        return true;
      },
    );
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash),
    ).resolves.toBe(true);

    expect(verifiedRaw).toEqual([[1], [1]]);
    expect(serialize).toHaveBeenCalled();
    for (const [unsigned] of serialize.mock.calls) {
      expect(unsigned.changes.change).toEqual({
        value: 'signed-inline-change',
      });
    }
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
  });

  test.each([
    ['applied', true],
    ['unapplied', false],
  ])(
    'requires the agreed snapshot on a quorum-bound first load when it is %s',
    async (_label, snapshotApplied) => {
      const message = {
        documentId: '/load-race',
        signatureContext: 'load-response-v4',
        signature: 'AAAA',
        changeId: 'HEAD',
        changes: {
          kind: crdtDocumentChangeNode,
          change: { inline: 'head' },
          children: {
            BOUNDARY: {
              kind: crdtDocumentChangeNode,
              change: { inline: 'boundary' },
              children: {
                WRITER: {
                  kind: crdtWriterChangeNode,
                  change: { inline: 'writer' },
                },
              },
            },
          },
        },
        snapshot: {
          state: { compacted: 'pruned-history' },
          lastChangeNodeCID: 'BOUNDARY',
          compactedCount: 120,
          signature: new Uint8Array([4]),
          timestamp: 1,
        },
      };
      const { document, stream } = signedLoadHarness(
        async () => [],
        async () => true,
        message,
      );
      document._writers = {
        users: jest.fn(async () => []),
        check: async () => false,
      };
      servedWriterACL(document, { WRITER: ['bootstrap-writer'] });
      const applied: Array<{ snapshot: unknown; afterChanges: unknown }> = [];
      document._syncUnlocked = jest.fn(
        async (
          appliedMessage: any,
          _verifySignature: boolean,
          _context: string,
          onStateApplicationStart?: () => void,
          _continuePending?: boolean,
          options?: { applySnapshotAfterChanges?: boolean },
        ) => {
          onStateApplicationStart?.();
          applied.push({
            snapshot: appliedMessage.snapshot,
            afterChanges: options?.applySnapshotAfterChanges,
          });
          for (const cid of ['HEAD', 'BOUNDARY', 'WRITER']) {
            document._hashes.add(cid);
          }
          if (snapshotApplied) {
            document._latestSnapshot = appliedMessage.snapshot;
            document._appliedSnapshotSource = appliedMessage.snapshot;
          }
          return true;
        },
      );
      const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

      const load = document._sendLoadRequestAndSync(
        await loadSessionFixture(document, undefined),
        stream,
        new Uint8Array([1]),
        expectedTipsHash,
      );
      if (snapshotApplied) {
        await expect(load).resolves.toBe(true);
      } else {
        await expect(load).rejects.toMatchObject({
          name: '_QuorumBindCheckFailedError',
          message: expect.stringMatching(/did not apply its agreed snapshot/),
        });
      }
      expect(applied).toEqual([
        {
          snapshot: expect.objectContaining({ lastChangeNodeCID: 'BOUNDARY' }),
          afterChanges: true,
        },
      ]);
    },
  );

  describe('quorum-bound snapshot substitution', () => {
    const agreed = () => ({
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { inline: 'head' },
        children: {
          BOUNDARY: {
            kind: crdtDocumentChangeNode,
            change: { inline: 'boundary' },
            children: {
              WRITER: {
                kind: crdtWriterChangeNode,
                change: { inline: 'writer' },
              },
            },
          },
        },
      },
      snapshot: {
        state: { compacted: 'pruned-history' },
        lastChangeNodeCID: 'BOUNDARY',
        compactedCount: 120,
        signature: new Uint8Array([4]),
        timestamp: 1,
      },
      keychainChanges: { keys: ['agreed'] },
    });
    const capturedWriterSignature = 4;
    const untrustedSignature = 5;
    const aclOnlyWriterSignature = 7;
    const signerOf: Record<number, string> = {
      [capturedWriterSignature]: 'bootstrap-writer',
      [aclOnlyWriterSignature]: 'acl-only-writer',
    };

    async function serveSubstitute(
      substitute: (message: ReturnType<typeof agreed>) => unknown,
      options: {
        authenticationAttempts?: number;
        servedWriters?: readonly string[];
      } = {},
    ) {
      const message = agreed();
      const { document, stream } = signedLoadHarness(
        async () => [],
        async (_payload, key, signature) => {
          const bytes = signature as Uint8Array;
          return bytes.length === 3 || signerOf[bytes[0]] === key;
        },
        message,
      );
      document._writers = {
        users: jest.fn(async () => []),
        check: async () => false,
      };
      const served = servedWriterACL(document, {
        WRITER: options.servedWriters ?? [
          'bootstrap-writer',
          'acl-only-writer',
        ],
      });
      document._syncUnlocked = jest.fn(
        async (
          appliedMessage: any,
          _verifySignature: boolean,
          _context: string,
          onStateApplicationStart?: () => void,
        ) => {
          onStateApplicationStart?.();
          for (const cid of ['HEAD', 'BOUNDARY', 'WRITER']) {
            document._hashes.add(cid);
          }
          document._latestSnapshot = appliedMessage.snapshot;
          document._appliedSnapshotSource = appliedMessage.snapshot;
          return true;
        },
      );
      const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);
      document._syncMessageSerializer.deserializeSyncMessage.mockReturnValue(
        currentLoadResponse(substitute(message)),
      );
      const session = await loadSessionFixture(document, undefined);
      expect(session.authorities.map(({ publicKey }) => publicKey)).toEqual([
        'bootstrap-writer',
      ]);
      const reserve = jest.fn(
        session.authenticationBudget.reserve.bind(session.authenticationBudget),
      );
      if (options.authenticationAttempts !== undefined) {
        let remaining = options.authenticationAttempts;
        reserve.mockImplementation(() => remaining-- > 0);
      }
      session.authenticationBudget.reserve = reserve;
      const load = document._sendLoadRequestAndSync(
        session,
        stream,
        new Uint8Array([1]),
        expectedTipsHash,
      );
      return { document, load, reserve, ...served };
    }

    const resigned =
      (signature: number, extra: Record<string, unknown> = {}) =>
      (message: ReturnType<typeof agreed>) => ({
        ...message,
        snapshot: {
          ...message.snapshot,
          signature: new Uint8Array([signature]),
          ...extra,
        },
      });

    test.each([
      [
        'a re-signature no writer made',
        resigned(untrustedSignature),
        '(untrusted-snapshot-signature)',
      ],
      [
        'different state bytes under the agreed digest',
        (message: ReturnType<typeof agreed>) => ({
          ...message,
          snapshot: { ...message.snapshot, state: { compacted: 'forged' } },
        }),
        undefined,
      ],
      [
        'a different boundary under the agreed digest',
        (message: ReturnType<typeof agreed>) => ({
          ...message,
          snapshot: { ...message.snapshot, lastChangeNodeCID: 'HEAD' },
        }),
        undefined,
      ],
    ])(
      'rejects %s before state application',
      async (_label, substitute, advertisedHex) => {
        const { document, load } = await serveSubstitute(substitute);

        await expect(load).rejects.toMatchObject({
          name: '_QuorumBindCheckFailedError',
          ...(advertisedHex === undefined ? {} : { advertisedHex }),
        });
        expect(document._syncUnlocked).not.toHaveBeenCalled();
        expect(document._bootstrapLoadApplicationState).toBe('pristine');
      },
    );

    test('accepts a trusted writer that signed its own snapshot of the agreed state', async () => {
      const { document, load } = await serveSubstitute(
        resigned(capturedWriterSignature, {
          timestamp: 2,
          compactedCount: 119,
        }),
      );

      await expect(load).resolves.toBe(true);
      expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
      expect(document._latestSnapshot).toMatchObject({
        signature: new Uint8Array([capturedWriterSignature]),
        timestamp: 2,
      });
    });

    test('accepts a snapshot signed by a writer the served ACL establishes outside the captured set', async () => {
      const { document, load, scratchACLs, staged } = await serveSubstitute(
        resigned(aclOnlyWriterSignature),
      );

      await expect(load).resolves.toBe(true);
      expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
      expect(document._decodeBlock).toHaveBeenCalledWith(
        expect.objectContaining({ toString: expect.any(Function) }),
        expect.any(Uint8Array),
        undefined,
        expect.any(Function),
      );
      expect(scratchACLs).toHaveLength(1);
      expect(document._keychain.prepareMerge).toHaveBeenCalledWith({
        keys: ['agreed'],
      });
      expect(staged.commit).not.toHaveBeenCalled();
      expect(staged.claimCommit).not.toHaveBeenCalled();
      expect(scratchACLs[0]).not.toBe(document._writers);
    });

    test('rejects a captured writer that the served ACL does not establish, as the apply-time check would', async () => {
      const { document, load } = await serveSubstitute(
        resigned(capturedWriterSignature),
        { servedWriters: ['acl-only-writer'] },
      );

      await expect(load).rejects.toMatchObject({
        name: '_QuorumBindCheckFailedError',
        advertisedHex: '(untrusted-snapshot-signature)',
      });
      expect(document._syncUnlocked).not.toHaveBeenCalled();
      expect(document._bootstrapLoadApplicationState).toBe('pristine');
    });

    test('charges the snapshot to the shared session budget once, however many writers it tries', async () => {
      const servedWriters = [
        ...Array.from({ length: 40 }, (_, index) => `writer-${index}`),
        'acl-only-writer',
      ];
      const accepted = await serveSubstitute(resigned(aclOnlyWriterSignature), {
        authenticationAttempts: 2,
        servedWriters,
      });
      await expect(accepted.load).resolves.toBe(true);
      expect(accepted.reserve).toHaveBeenCalledTimes(2);

      const exhausted = await serveSubstitute(
        resigned(aclOnlyWriterSignature),
        { authenticationAttempts: 1, servedWriters },
      );
      await expect(exhausted.load).rejects.toMatchObject({
        name: '_QuorumBindCheckFailedError',
        advertisedHex: '(untrusted-snapshot-signature)',
      });
      expect(exhausted.document._syncUnlocked).not.toHaveBeenCalled();
    });
  });

  test('clamps an adopted compacted count so local snapshot creation keeps working', async () => {
    const signatures: Uint8Array[] = [];
    const document = fakeDocument({
      documentPath: '/load-race',
      swarm: { config: { enableSigning: true } },
      _encoder: new TextEncoder(),
      _documentChangeCount: 0xffffffff + 3,
      _bootstrapLoadApplicationState: 'complete',
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _recentTips: [],
      _ensureCurrentUserCanWrite: async () => undefined,
      _crdtProvider: { getSnapshot: () => ({ state: 'current' }) },
      _changesSerializer: { serializeChanges: fixtureSerializeChanges },
      _authProvider: {
        sign: async (payload: Uint8Array) => {
          signatures.push(payload);
          return new Uint8Array([1]);
        },
      },
      _compactionConfig: { pruneAfterSnapshot: false },
    });

    const snapshot = await document._snapshotUnlocked();

    expect(snapshot.compactedCount).toBe(0xffffffff);
    expect(signatures).toHaveLength(1);
    expect(document._latestSnapshot).toBe(snapshot);
  });

  test('rejects a snapshot-only quorum-bound first load before state application', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      snapshot: {
        state: { compacted: 'unverifiable' },
        lastChangeNodeCID: 'BOUNDARY',
        compactedCount: 120,
        signature: new Uint8Array([4]),
        timestamp: 1,
      },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    document._writers = {
      users: jest.fn(async () => []),
      check: async () => false,
    };
    document._syncUnlocked = jest.fn(async () => true);
    const expectedTipsHash = await fixtureLoadDigest(document, ['BOUNDARY']);

    await expect(
      document._sendLoadRequestAndSync(
        await loadSessionFixture(document, undefined),
        stream,
        new Uint8Array([1]),
        expectedTipsHash,
      ),
    ).rejects.toMatchObject({ name: '_QuorumBindCheckFailedError' });
    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test('reuses a validated prefetched block under one aggregate byte budget', async () => {
    const message = {
      documentId: '/prefetch-cache',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: { kind: crdtDocumentChangeNode, change: { inline: true } },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    const get = jest.fn(async function* () {
      yield new Uint8Array([1, 2, 3]);
    });
    const decodedChanges = { value: 'decoded-once' };
    const remoteChange = jest.fn((state: unknown) => state);
    document.swarm.heliaNode = { blockstore: { get } };
    document._writers = { users: jest.fn(async () => []) };
    document._changesSerializer = {
      serializeChanges: fixtureSerializeChanges,
      deserializeChanges: jest.fn(() => decodedChanges),
    };
    document._document = {};
    document._referencedAncestors = new Set<string>();
    document._mergeSyncTree = jest.fn(async () => [
      ['HEAD', crdtDocumentChangeNode, undefined],
    ]);
    document._crdtProvider = { remoteChange };
    document._documentChangeCount = 0;
    document._changesSinceSnapshot = 0;
    document._recentTips = [];
    document._fireOrDeferRemoteUpdateHandlers = jest.fn(async () => undefined);
    document._refreshLastSyncMessageFromSync = jest.fn();
    document._bootstrapCompactionDeferred = false;
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart: (() => void) | undefined,
        _continuePending: boolean,
        fetchOptions: any,
      ) => {
        onStateApplicationStart?.();
        await (PeerborneDocument.prototype as any)._syncDocumentChanges.call(
          document,
          'HEAD',
          { kind: crdtDocumentChangeNode },
          fetchOptions,
        );
        return true;
      },
    );
    document._completeBootstrapStateApplicationUnlocked = jest.fn(
      async () => document._markBootstrapStateApplicationComplete(),
    );
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash, 3),
    ).resolves.toBe(true);

    expect(get).toHaveBeenCalledTimes(1);
    expect(document._changesSerializer.deserializeChanges).toHaveBeenCalledTimes(1);
    expect(remoteChange).toHaveBeenCalledWith(document._document, decodedChanges);
  });

  test.each(['blockstore', 'prefetched'] as const)(
    'decrypts an invitation change block through only the staged key view: %s',
    async (source) => {
      const stagedKey = { staged: true };
      const stagedGetKey = jest.fn(() => stagedKey);
      const liveGetKey = jest.fn(() => {
        throw new Error('live keychain must remain untouched');
      });
      const block = new Uint8Array([7, 8, 9]);
      const get = jest.fn(async function* () {
        yield block;
      });
      const decodedChanges = { value: 'staged-decryption' };
      const decrypt = jest.fn(async () => new Uint8Array([10]));
      const remoteChange = jest.fn(() => decodedChanges);
      const document = fakeDocument({
        documentPath: '/staged-block-decryption',
        _bootstrapLoadApplicationState: 'pending',
        _document: {},
        _hashes: new Set<string>(),
        _referencedAncestors: new Set<string>(),
        _lastSyncMessage: undefined,
        _latestSnapshot: undefined,
        _mergeSyncTree: jest.fn(async () => [
          ['HEAD', crdtDocumentChangeNode, undefined],
        ]),
        _keychainProvider: { keyIDLength: 1 },
        _keychain: { getKey: liveGetKey },
        _authProvider: { nonceBytes: 1, decrypt },
        _changesSerializer: {
          deserializeChanges: jest.fn(() => decodedChanges),
        },
        _crdtProvider: { remoteChange },
        _documentChangeCount: 0,
        _changesSinceSnapshot: 0,
        _recentTips: [],
        _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
        _remoteHandlers: {},
        _refreshLastSyncMessageFromSync: jest.fn(),
        _bootstrapCompactionDeferred: false,
        _maybeCompact: jest.fn(async () => undefined),
        swarm: { heliaNode: { blockstore: { get } } },
      });

      await expect(
        document._syncDocumentChanges(
          'HEAD',
          { kind: crdtDocumentChangeNode },
          {
            getKey: stagedGetKey,
            ...(source === 'prefetched'
              ? { prefetchedBlocks: new Map([['HEAD', block]]) }
              : {}),
          },
        ),
      ).resolves.toBeUndefined();

      expect(stagedGetKey).toHaveBeenCalledWith(new Uint8Array([7]));
      expect(liveGetKey).not.toHaveBeenCalled();
      expect(get).toHaveBeenCalledTimes(source === 'blockstore' ? 1 : 0);
      expect(decrypt).toHaveBeenCalledWith(
        new Uint8Array([9]),
        stagedKey,
        new Uint8Array([8]),
        documentPayloadAAD(
          '/staged-block-decryption',
          new Uint8Array([7]),
          'block',
        ),
      );
      expect(remoteChange).toHaveBeenCalledTimes(1);
      expect(document._hashes).toContain('HEAD');
    },
  );

  test.each(['gc-missing', 'over-budget'] as const)(
    'does not prefetch or budget known compacted history on an established load: %s',
    async (knownBlockMode) => {
      const message = {
        documentId: '/established-prefetch',
        signatureContext: 'load-response-v4',
        signature: 'AAAA',
        changeId: 'HEAD',
        tips: ['HEAD'],
        changes: {
          kind: crdtDocumentChangeNode,
          change: { inline: 'head' },
          children: {
            KNOWN: {
              kind: crdtDocumentChangeNode,
              change: { inline: 'compacted-history' },
            },
          },
        },
      };
      const { document, stream } = signedLoadHarness(
        async () => ['current-writer'],
        async () => true,
        message,
      );
      document._bootstrapLoadApplicationState = 'complete';
      document._bootstrapLoadApplicationRevision = 2;
      document._hashes.add('KNOWN');
      document._writers = { users: jest.fn(async () => ['current-writer']) };
      const get = jest.fn((cid: { toString(): string }) =>
        (async function* () {
          if (cid.toString() === 'KNOWN' && knownBlockMode === 'gc-missing') {
            throw new Error('compacted block was garbage-collected');
          }
          yield new Uint8Array([1, 2, 3]);
        })(),
      );
      document.swarm.heliaNode = { blockstore: { get } };
      document._syncUnlocked = jest.fn(
        async (
          appliedMessage: any,
          _verifySignature: boolean,
          _context: string,
          _onStateApplicationStart: (() => void) | undefined,
          _continuePending: boolean,
          fetchOptions: any,
        ) => {
          expect(appliedMessage.changes.change).toBeUndefined();
          expect(appliedMessage.changes.children.KNOWN.change).toBeUndefined();
          expect(fetchOptions.prefetchedBlocks.has('HEAD')).toBe(true);
          expect(fetchOptions.prefetchedBlocks.has('KNOWN')).toBe(false);
          document._hashes.add('HEAD');
          return true;
        },
      );
      const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

      await expect(
        document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash, 3),
      ).resolves.toBe(true);

      expect(get.mock.calls.map(([cid]) => cid.toString())).toEqual(['HEAD']);
      expect(document._hashes).toEqual(new Set(['KNOWN', 'HEAD']));
    },
  );

  test('does not prefetch or require forgotten history beneath a known CID on an established load', async () => {
    const message = {
      documentId: '/established-forgotten',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: {
        kind: crdtDocumentChangeNode,
        change: { inline: 'head' },
        children: {
          KNOWN: {
            kind: crdtDocumentChangeNode,
            change: { inline: 'retained' },
            children: {
              FORGOTTEN: {
                kind: crdtDocumentChangeNode,
                change: { inline: 'forgotten' },
              },
            },
          },
        },
      },
    };
    const { document, stream } = signedLoadHarness(
      async () => ['current-writer'],
      async () => true,
      message,
    );
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('KNOWN');
    document._writers = { users: jest.fn(async () => ['current-writer']) };
    const get = jest.fn((cid: { toString(): string }) =>
      (async function* () {
        if (cid.toString() !== 'HEAD') {
          throw new Error('forgotten block was garbage-collected');
        }
        yield new Uint8Array([1, 2, 3]);
      })(),
    );
    document.swarm.heliaNode = { blockstore: { get } };
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        _onStateApplicationStart: (() => void) | undefined,
        _continuePending: boolean,
        fetchOptions: any,
      ) => {
        expect([...fetchOptions.prefetchedBlocks.keys()]).toEqual(['HEAD']);
        document._hashes.add('HEAD');
        return true;
      },
    );
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash, 3),
    ).resolves.toBe(true);

    expect(get.mock.calls.map(([cid]) => cid.toString())).toEqual(['HEAD']);
    expect(document._hashes).toEqual(new Set(['KNOWN', 'HEAD']));
  });

  test('established pinned catch-up does not prefetch or require forgotten history beneath a known CID', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { inline: 'head' },
        children: {
          KNOWN: {
            kind: crdtDocumentChangeNode,
            children: { FORGOTTEN: { kind: crdtDocumentChangeNode } },
          },
        },
      },
    };
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('pinned admission must not read the writer ACL');
      },
      async (_raw, key) => key === 'pinned-writer',
      message,
    );
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('KNOWN');
    const get = jest.fn(async function* () {
      throw new Error('forgotten block was garbage-collected');
    });
    document.swarm.heliaNode.blockstore.get = get;
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        document._hashes.add('HEAD');
        return true;
      },
    );
    document._completeBootstrapStateApplicationUnlocked = jest.fn(
      async () => document._markBootstrapStateApplicationComplete(),
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'pinned-writer'), stream, new Uint8Array([1]), null, undefined, true),
    ).resolves.toBe(true);

    expect(get).not.toHaveBeenCalled();
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
    expect(document._hashes).toEqual(new Set(['KNOWN', 'HEAD']));
    expect(document._bootstrapLoadApplicationState).toBe('complete');
  });

  test('does not skip prefetch for a transient hash that a queued mutation rolls back', async () => {
    const message = {
      documentId: '/transient-prefetch-hash',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: {
        kind: crdtDocumentChangeNode,
        change: { inline: 'head' },
      },
    };
    const { document, stream } = signedLoadHarness(
      async () => ['issuer'],
      async () => true,
      message,
    );
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._writers = { users: jest.fn(async () => ['issuer']) };
    const queue = new InvitationMembershipQueue();
    const transientHashInstalled = deferred<void>();
    const releaseTransientMutation = deferred<void>();
    let queueAdmissions = 0;
    document._mutationQueue = {
      run: <T>(operation: () => Promise<T>): Promise<T> => {
        queueAdmissions++;
        if (queueAdmissions === 2) releaseTransientMutation.resolve();
        return queue.run(operation);
      },
    };
    const transientMutation = document._mutationQueue.run(async () => {
      document._hashes.add('HEAD');
      transientHashInstalled.resolve();
      await releaseTransientMutation.promise;
      document._hashes.delete('HEAD');
    });
    await transientHashInstalled.promise;

    const get = jest.fn(async function* () {
      yield new Uint8Array([1]);
    });
    document.swarm.heliaNode = { blockstore: { get } };
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart: (() => void) | undefined,
        _continuePending: boolean,
        fetchOptions: any,
      ) => {
        expect(fetchOptions.prefetchedBlocks.has('HEAD')).toBe(true);
        onStateApplicationStart?.();
        document._hashes.add('HEAD');
        return true;
      },
    );
    document._completeBootstrapStateApplicationUnlocked = jest.fn(
      async () => document._markBootstrapStateApplicationComplete(),
    );
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document), stream, new Uint8Array([1]), expectedTipsHash),
    ).resolves.toBe(true);
    await expect(transientMutation).resolves.toBeUndefined();

    expect(get).toHaveBeenCalledTimes(1);
    expect(document._hashes).toContain('HEAD');
    expect(document._bootstrapLoadApplicationState).toBe('complete');
  });

  test('does not require GC history below an already-applied snapshot boundary', async () => {
    const message = {
      documentId: '/snapshot-prefetch',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: {
        kind: crdtDocumentChangeNode,
        change: { inline: 'head' },
        children: {
          SNAPSHOT: {
            kind: crdtDocumentChangeNode,
            children: {
              'GC-ANCESTOR': { kind: crdtDocumentChangeNode },
            },
          },
        },
      },
    };
    const { document, stream } = signedLoadHarness(
      async () => ['current-writer'],
      async () => true,
      message,
    );
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('SNAPSHOT');
    document._latestSnapshot = { lastChangeNodeCID: 'SNAPSHOT' };
    document._writers = { users: jest.fn(async () => ['current-writer']) };
    const get = jest.fn((cid: { toString(): string }) =>
      (async function* () {
        if (cid.toString() !== 'HEAD') {
          throw new Error('snapshot-covered block was garbage-collected');
        }
        yield new Uint8Array([1]);
      })(),
    );
    document.swarm.heliaNode = { blockstore: { get } };
    document._syncUnlocked = jest.fn(async () => {
      document._hashes.add('HEAD');
      return true;
    });
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash),
    ).resolves.toBe(true);

    expect(get.mock.calls.map(([cid]) => cid.toString())).toEqual(['HEAD']);
    expect(document._hashes.has('GC-ANCESTOR')).toBe(false);
  });

  test('does not classify a prefetch provider RangeError as a byte limit', async () => {
    const secret = 'prefetch-provider-private-sentinel';
    const message = {
      documentId: '/prefetch-provider-range-error',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: { kind: crdtDocumentChangeNode, change: { inline: true } },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    document._writers = { users: jest.fn(async () => []) };
    document.swarm.heliaNode = {
      blockstore: {
        get: jest.fn(() => {
          throw new RangeError(secret);
        }),
      },
    };
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);
    const consoleWarn = jest
      .spyOn(console, 'warn')
      .mockImplementation(() => undefined);
    let rejection: unknown;

    try {
      await document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash);
    } catch (error) {
      rejection = error;
    } finally {
      consoleWarn.mockRestore();
    }

    expect(rejection).toBeInstanceOf(Error);
    expect((rejection as Error).message).toMatch(/could not retrieve/);
    expect((rejection as Error).message).not.toMatch(/limits exceeded/);
    expect(document._hashes).toEqual(new Set());
    expect(JSON.stringify(consoleWarn.mock.calls)).not.toContain(secret);
  });

  test('accepts an independently authenticated bootstrap only for a pristine empty-writer document', async () => {
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
    );
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        document._hashes.add('bootstrap-head');
        return true;
      },
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(true);

    document._hashes.add('existing-change');
    const nextStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), nextStream, new Uint8Array([1])),
    ).resolves.toBe(false);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(2);
  });

  test('does not restore bootstrap trust after a failed load partially applies ACL state', async () => {
    const firstMessage = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'document-head',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { document: 'attacker-controlled' },
        children: {
          'reader-acl': {
            kind: crdtReaderChangeNode,
            change: { reader: 'partially-applied' },
          },
        },
      },
    };
    const secondMessage = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'attacker-head',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { document: 'replacement-bootstrap' },
      },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      firstMessage,
    );
    const mergeReaders = jest.fn();
    document._mergeReaders = mergeReaders;
    document._mergeWriters = jest.fn();
    document._syncDocumentChanges = jest.fn(async () => {
      throw new Error('CRDT provider failed after ACL pre-pass');
    });

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).rejects.toThrow(/provider failed/);
    expect(mergeReaders).toHaveBeenCalledTimes(1);
    expect(document._hashes).toEqual(new Set());
    expect(document._lastSyncMessage).toBeUndefined();
    expect(document._latestSnapshot).toBeUndefined();

    document._syncMessageSerializer.deserializeSyncMessage.mockReturnValue(
      secondMessage,
    );
    const attackerStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), attackerStream, new Uint8Array([1])),
    ).resolves.toBe(false);
    expect(mergeReaders).toHaveBeenCalledTimes(1);
    expect(document._syncDocumentChanges).toHaveBeenCalledTimes(1);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
    await expect(document.load()).rejects.toThrow(
      /failed after state application began/,
    );
  });

  test('does not trust a writer left by a failed bootstrap ACL pre-pass', async () => {
    let currentWriters: string[] = [];
    const firstMessage = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'document-head',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { document: 'fails-after-acl' },
        children: {
          'writer-acl': {
            kind: crdtWriterChangeNode,
            change: { writer: 'attacker' },
          },
        },
      },
    };
    const secondMessage = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'attacker-head',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { document: 'attacker-retry' },
      },
    };
    const verify = jest.fn(async (_raw, key) => key === 'bootstrap-writer');
    const { document, stream } = signedLoadHarness(
      async () => [...currentWriters],
      verify,
      firstMessage,
    );
    document._mergeReaders = jest.fn();
    document._mergeWriters = jest.fn(() => {
      currentWriters = ['attacker'];
    });
    document._syncDocumentChanges = jest.fn(async () => {
      throw new Error('CRDT provider failed after writer ACL pre-pass');
    });

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).rejects.toThrow(/provider failed/);
    expect(currentWriters).toEqual(['attacker']);

    document._syncMessageSerializer.deserializeSyncMessage.mockReturnValue(
      secondMessage,
    );
    const attackerStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), attackerStream, new Uint8Array([1])),
    ).resolves.toBe(false);
    expect(verify).toHaveBeenCalledTimes(1);
    expect(document._syncDocumentChanges).toHaveBeenCalledTimes(1);
  });

  test('skips a non-quorum bootstrap peer whose hash-only blocks are unavailable before state application', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'hash-only-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    document.swarm.heliaNode.blockstore.get = jest.fn(async function* () {
      throw new Error('block unavailable');
    });
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        document._hashes.add('hash-only-head');
        return true;
      },
    );
    const consoleWarn = jest
      .spyOn(console, 'warn')
      .mockImplementation(() => undefined);

    try {
      await expect(
        document._sendLoadRequestAndSync(
          await loadSessionFixture(document, undefined),
          stream,
          new Uint8Array([1]),
        ),
      ).resolves.toBe(false);
    } finally {
      consoleWarn.mockRestore();
    }
    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
    expect(() => document._assertNoIncompleteBootstrapLoad()).not.toThrow();

    document.swarm.heliaNode.blockstore.get = jest.fn(async function* () {
      yield new Uint8Array([1]);
    });
    const retryStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(
        await loadSessionFixture(document, undefined),
        retryStream,
        new Uint8Array([1]),
      ),
    ).resolves.toBe(true);
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
    expect(document._bootstrapLoadApplicationState).toBe('complete');
  });

  test('keeps bootstrap retryable when a response is rejected before state application', async () => {
    const validMessage = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      tips: ['valid-head'],
      signature: 'AAAA',
      changeId: 'valid-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      validMessage,
    );
    document._syncMessageSerializer.deserializeSyncMessage
      .mockReturnValueOnce(currentLoadResponse({ ...validMessage, documentId: '/wrong-document' }))
      .mockReturnValueOnce(currentLoadResponse(validMessage));
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        document._hashes.add('valid-head');
        return true;
      },
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(false);

    const retryStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), retryStream, new Uint8Array([1])),
    ).resolves.toBe(true);
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
  });

  test('keeps bootstrap retryable when sync rejects before mutating state', async () => {
    const unsignedMessage = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      tips: ['valid-head'],
      changeId: 'unsigned-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const validMessage = {
      ...unsignedMessage,
      signature: 'AAAA',
      changeId: 'valid-head',
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      unsignedMessage,
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(false);
    expect(document._bootstrapLoadApplicationState).toBe('pristine');

    document._syncMessageSerializer.deserializeSyncMessage.mockReturnValue(currentLoadResponse({
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changes: { kind: crdtDocumentChangeNode },
    }));
    const malformedStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), malformedStream, new Uint8Array([1])),
    ).rejects.toThrow(/missing its root CID/);
    expect(document._bootstrapLoadApplicationState).toBe('pristine');

    document._syncMessageSerializer.deserializeSyncMessage.mockReturnValue(currentLoadResponse(validMessage));
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        document._hashes.add('valid-head');
        return true;
      },
    );
    const retryStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), retryStream, new Uint8Array([1])),
    ).resolves.toBe(true);
  });

  test('allows current-writer loads after bootstrap application completes', async () => {
    let currentWriters: string[] = [];
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'valid-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const verify = jest.fn(async (_raw, key) => key === 'writer' || key === 'bootstrap-writer');
    const { document, stream } = signedLoadHarness(
      async () => [...currentWriters],
      verify,
      message,
    );
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        currentWriters = ['writer'];
        document._hashes.add('valid-head');
        return true;
      },
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(true);
    expect(document._bootstrapLoadApplicationState).toBe('complete');

    const writerStream = {
      ...stream,
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), writerStream, new Uint8Array([1])),
    ).resolves.toBe(true);
    expect(verify).toHaveBeenCalledTimes(3);
    expect(document._syncUnlocked).toHaveBeenCalledTimes(2);
  });

  test('rejects an explicitly pinned load after bootstrap application is incomplete', async () => {
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('pinned admission must not read the writer ACL');
      },
      async (_raw, key) => key === 'pinned-writer',
    );
    document._bootstrapLoadApplicationState = 'pending';

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'pinned-writer'), stream, new Uint8Array([1]), null),
    ).resolves.toBe(false);

    expect(stream.send).not.toHaveBeenCalled();
    expect(stream.abort).toHaveBeenCalledWith(
      expect.objectContaining({
        message: 'Document load rejected on poisoned instance',
      }),
    );
    expect(document._getWriterKeys).not.toHaveBeenCalled();
    expect(document._authProvider.verify).not.toHaveBeenCalled();
  });

  test('accepts an explicitly pinned load on a pristine invitation document', async () => {
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('pinned admission must not read the writer ACL');
      },
      async (_raw, key) => key === 'pinned-writer',
    );
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        document._hashes.add('pinned-head');
        return true;
      },
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'pinned-writer'), stream, new Uint8Array([1]), null),
    ).resolves.toBe(true);

    expect(document._getWriterKeys).not.toHaveBeenCalled();
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
  });

  test('validates an established pinned no-op atomically without a bootstrap transition', async () => {
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('pinned admission must not read the writer ACL');
      },
      async (_raw, key) => key === 'pinned-writer',
      {
        documentId: '/load-race',
        signatureContext: 'load-response-v4',
        signature: 'AAAA',
        keychainChanges: [],
      },
    );
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('existing-head');
    const commit = jest.fn();
    const hydrateKeys = jest.fn(async () => []);
    document._keychain = {
      getKey: jest.fn(() => ({})),
      stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
      prepareMerge: jest.fn(() => ({
        keyIds: [],
        currentKeyId: undefined,
        hydrateKeys,
        getKey: jest.fn(),
        stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
        commit,
      })),
      merge: jest.fn(),
    };
    let queueDepth = 0;
    const run = jest.fn(async (operation: () => Promise<unknown>) => {
      queueDepth += 1;
      try {
        return await operation();
      } finally {
        queueDepth -= 1;
      }
    });
    document._mutationQueue = { run };
    const assertMembership = jest.fn(async () => {
      expect(queueDepth).toBe(1);
      expect(document._bootstrapLoadApplicationState).toBe('complete');
      expect(document._bootstrapLoadApplicationRevision).toBe(2);
    });

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'pinned-writer'), stream, new Uint8Array([1]), null, undefined, true, undefined, assertMembership),
    ).resolves.toBe(true);

    expect(run).toHaveBeenCalledTimes(1);
    expect(assertMembership).toHaveBeenCalledTimes(1);
    expect(hydrateKeys).not.toHaveBeenCalled();
    expect(commit).toHaveBeenCalledTimes(1);
    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(document._bootstrapLoadApplicationRevision).toBe(2);
  });

  test('rejects established pinned catch-up before mutation while an older notification waits', async () => {
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('pinned admission must not read the writer ACL');
      },
      async (_raw, key) => key === 'pinned-writer',
      {
        documentId: '/load-race',
        signatureContext: 'load-response-v4',
        signature: 'AAAA',
        changeId: 'new-head',
        changes: {
          kind: crdtDocumentChangeNode,
          change: { value: 'must-not-apply' },
        },
      },
    );
    const mutationQueue = new InvitationMembershipQueue();
    const conflict = new ACLOperationInProgressError(
      'reader listing',
      new Promise<void>(() => undefined),
    );
    const handler = jest.fn();
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('existing-head');
    document._mutationQueue = mutationQueue;
    document._readers = {
      users: jest.fn(async () => {
        throw conflict;
      }),
    };
    document._writers = { users: jest.fn(async () => []) };
    document._remoteHandlers.preCatchUp = handler;
    document._syncUnlocked = jest.fn(async () => {
      document._document = { value: 'mutated' };
      document._hashes.add('new-head');
      document._markBootstrapStateApplicationPending();
      return true;
    });

    await document._fireOrDeferRemoteUpdateHandlers(['older-head']);
    const notificationTail = document._remoteUpdateNotificationTail;
    expect(notificationTail).toBeDefined();

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'pinned-writer'), stream, new Uint8Array([1]), null),
    ).resolves.toBe(false);

    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(document._bootstrapLoadApplicationRevision).toBe(2);
    expect(document._hashes).toEqual(new Set(['existing-head']));
    expect(handler).not.toHaveBeenCalled();
    expect(document._remoteUpdateNotificationTail).toBe(notificationTail);
    await expect(
      mutationQueue.run(async () => 'queue released'),
    ).resolves.toBe('queue released');
  });

  test('leaves an incomplete bootstrap pending without notifying subscribers', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'bootstrap-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    const handler = jest.fn();
    document._remoteHandlers.preBootstrap = handler;
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        await document._fireOrDeferRemoteUpdateHandlers(['bootstrap-head']);
        return true;
      },
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).rejects.toThrow(/bootstrap state is incomplete/);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(handler).not.toHaveBeenCalled();
  });

  test('verifies initial loads when ordinary signing is disabled', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'signed-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const verify = jest.fn(async (_raw, key) => key === 'writer');
    const { document, stream } = signedLoadHarness(
      async () => ['writer'],
      verify,
      message,
    );
    document.swarm.config.enableSigning = false;
    document._bootstrapLoadApplicationState = 'complete';
    document._syncUnlocked = jest.fn(async () => {
      document._hashes.add('signed-head');
      return true;
    });

    await expect(
      document._sendLoadRequestAndSync(
        await loadSessionFixture(document, undefined),
        stream,
        new Uint8Array([1]),
      ),
    ).resolves.toBe(true);
    expect(verify).toHaveBeenCalled();
    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
  });

  test.each([
    ['an unsigned', undefined],
    ['a forged', 'AAAA'],
  ])(
    'rejects %s initial load response when ordinary signing is disabled',
    async (_label, signature) => {
      const message: Record<string, unknown> = {
        documentId: '/load-race',
        signatureContext: 'load-response-v4',
        changeId: 'forged-head',
        changes: { kind: crdtDocumentChangeNode },
      };
      if (signature !== undefined) message.signature = signature;
      const verify = jest.fn(async () => false);
      const { document, stream } = signedLoadHarness(
        async () => ['writer'],
        verify,
        message,
      );
      document.swarm.config.enableSigning = false;
      document._bootstrapLoadApplicationState = 'complete';
      document._syncUnlocked = jest.fn(async () => true);

      await expect(
        document._sendLoadRequestAndSync(
          await loadSessionFixture(document, undefined),
          stream,
          new Uint8Array([1]),
        ),
      ).resolves.toBe(false);
      expect(document._syncUnlocked).not.toHaveBeenCalled();
    },
  );

  test('rejects initial loading without a trusted signing authority', async () => {
    const { document, stream } = signedLoadHarness(async () => ['writer'], async () => true);
    document._syncUnlocked = jest.fn();
    await expect(
      document._sendLoadRequestAndSync(
        { ...fixedLoadSession(document), authorities: [] },
        stream,
        new Uint8Array([1]),
      ),
    ).rejects.toThrow(/require a trusted signing authority/);
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
    expect(document._authProvider.verify).not.toHaveBeenCalled();
    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(stream.send).not.toHaveBeenCalled();
    expect(stream.abort).toHaveBeenCalledTimes(1);
  });

  test.each([true, false])(
    'authorizes load requesters by signature when enableSigning is %p',
    async (enableSigning) => {
      const verify = jest.fn(async (_raw, key) => key === 'reader');
      const document = fakeDocument({
        swarm: fixtureLoadResponderSwarm({ config: { enableSigning } }),
        _deserializeSignature: jest.fn(() => new Uint8Array([1])),
        _readers: { users: async () => ['reader'] },
        _writers: { users: async () => [] },
        _authProvider: { verify },
      });
      const request = {
        documentId: '/signed-load-requester',
        loadChallenge: fixtureLoadChallenge(),
        signature: 'AAAA',
        responder: fixtureLoadResponder,
      };

      await expect(document._isLoadRequesterAuthorized(request)).resolves.toBe(
        true,
      );
      await expect(
        document._isLoadRequesterAuthorized({ ...request, signature: undefined }),
      ).resolves.toBe(false);
      await expect(
        document._isLoadRequesterAuthorized({ ...request, responder: 'other-peer' }),
      ).resolves.toBe(false);
      expect(verify).toHaveBeenCalledTimes(1);
    },
  );

  test('tracks and defers an incomplete signer-pinned catch-up', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'pinned-head',
      changes: { kind: crdtDocumentChangeNode },
    };
    const { document, stream } = signedLoadHarness(
      async () => {
        throw new Error('pinned admission must not read the writer ACL');
      },
      async (_raw, key) => key === 'pinned-writer',
      message,
    );
    const handler = jest.fn();
    document._remoteHandlers.preBootstrap = handler;
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        await document._fireOrDeferRemoteUpdateHandlers(['pinned-head']);
        return true;
      },
    );

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'pinned-writer'), stream, new Uint8Array([1]), null, undefined, true),
    ).rejects.toThrow(/catch-up state is incomplete/);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(handler).not.toHaveBeenCalled();
  });

  test('blocks reads and queued public mutations after incomplete bootstrap application', async () => {
    const syncUnlocked = jest.fn(async () => true);
    const changeUnlocked = jest.fn(async () => undefined);
    const addWriterUnlocked = jest.fn(async () => undefined);
    const otherMutation = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/poisoned',
      _authProvider: {
        serializePublicKey: async (key: string) => key,
        deserializePublicKey: async (serialized: string) => serialized,
      },
      _bootstrapLoadApplicationState: 'pending',
      _document: { value: 'partial' },
      _hashes: new Set(['partial']),
      _latestSnapshot: { state: 'partial' },
      _invitationEpoch: new Uint8Array([1]),
      _mutationQueue: {
        run: (operation: () => Promise<unknown>) => operation(),
      },
      _syncUnlocked: syncUnlocked,
      _changeUnlocked: changeUnlocked,
      _addWriterUnlocked: addWriterUnlocked,
      _removeWriterUnlocked: otherMutation,
      _addReaderUnlocked: otherMutation,
      _removeReaderUnlocked: otherMutation,
      _endChangeUnlocked: otherMutation,
      _snapshotUnlocked: otherMutation,
      _setKemKeyPairUnlocked: otherMutation,
      _buildInvitationBootstrapUnlocked: otherMutation,
      _handleBeeKEMWelcomeRequestDataUnlocked: otherMutation,
      _handleBeeKEMPathUpdateRequestDataUnlocked: otherMutation,
    });

    expect(() => document.document).toThrow(/discard this document instance/);
    expect(() => document.historySize()).toThrow(/discard this document instance/);
    expect(() => document.latestSnapshot).toThrow(/discard this document instance/);
    expect(() => document.hasChange('partial')).toThrow(
      /discard this document instance/,
    );
    expect(() => document.invitationEpoch).toThrow(
      /discard this document instance/,
    );
    await expect(document.loadChangeBlock('partial')).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(document.getReaders()).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(document.getWriters()).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(document.sync({
        documentId: '/poisoned',
        signatureContext: 'ordinary-sync-v1',
      })).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(document.change(jest.fn())).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(document.addWriter('writer')).rejects.toThrow(
      /discard this document instance/,
    );
    const otherMutations = [
      () => document.removeWriter('writer'),
      () => document.addReader('reader', new Uint8Array(65).fill(4)),
      () => document.removeReader('reader'),
      () => document.endChange(),
      () => document.snapshot(),
      () => document.setKemKeyPair(undefined),
      () =>
        document.buildInvitationBootstrap(
          'reader',
          new Uint8Array([1]),
          'reader',
        ),
      () => document.handleBeeKEMWelcomeRequestData(new Uint8Array([1])),
      () => document.handleBeeKEMPathUpdateRequestData(new Uint8Array([1])),
    ];
    for (const mutate of otherMutations) {
      await expect(mutate()).rejects.toThrow(/discard this document instance/);
    }
    expect(() => document.startChange()).toThrow(
      /discard this document instance/,
    );
    expect(() => document.addChange(jest.fn())).toThrow(
      /discard this document instance/,
    );
    expect(() => document.subscribe('handler', jest.fn())).toThrow(
      /discard this document instance/,
    );

    expect(syncUnlocked).not.toHaveBeenCalled();
    expect(changeUnlocked).not.toHaveBeenCalled();
    expect(addWriterUnlocked).not.toHaveBeenCalled();
    expect(otherMutation).not.toHaveBeenCalled();
  });

  test('rechecks bootstrap integrity when an already-queued mutation executes', async () => {
    const queued = deferred<void>();
    const release = deferred<void>();
    const syncUnlocked = jest.fn(async () => true);
    const document = fakeDocument({
      documentPath: '/queued-before-poison',
      _bootstrapLoadApplicationState: 'pristine',
      _mutationQueue: {
        run: async (operation: () => Promise<unknown>) => {
          queued.resolve();
          await release.promise;
          return operation();
        },
      },
      _syncUnlocked: syncUnlocked,
    });

    const sync = document.sync({
      documentId: '/queued-before-poison',
      signatureContext: 'ordinary-sync-v1',
    });
    await queued.promise;
    document._bootstrapLoadApplicationState = 'pending';
    release.resolve();

    await expect(sync).rejects.toThrow(/discard this document instance/);
    expect(syncUnlocked).not.toHaveBeenCalled();
  });

  test('rejects an already-queued bootstrap response before rereading a poisoned ACL', async () => {
    const queued = deferred<void>();
    const release = deferred<void>();
    const getWriterKeys = jest.fn(async () => [] as string[]);
    const { document, stream } = signedLoadHarness(
      getWriterKeys,
      async () => true,
    );
    document._mutationQueue = {
      run: async (operation: () => Promise<unknown>) => {
        queued.resolve();
        await release.promise;
        return operation();
      },
    };
    document._syncUnlocked = jest.fn(async () => true);

    const load = document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]));
    await queued.promise;
    document._bootstrapLoadApplicationState = 'pending';
    release.resolve();

    await expect(load).resolves.toBe(false);
    expect(getWriterKeys).toHaveBeenCalledTimes(1);
    expect(document._syncUnlocked).not.toHaveBeenCalled();
  });

  test('rejects a tracked bootstrap response that applies no state', async () => {
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
    );
    document._syncUnlocked = jest.fn(async () => true);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(false);

    expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test.each([
    ['empty array', []],
    ['zero-length bytes', new Uint8Array()],
  ])(
    'rejects a keychain without staging for %s changes',
    async (_name, changes) => {
      const message = {
        documentId: '/load-race',
        signatureContext: 'load-response-v4',
        signature: 'AAAA',
        keychainChanges: changes,
      };
      const { document, stream } = signedLoadHarness(
        async () => [],
        async () => true,
        message,
      );
      const merge = jest.fn();
      document._keychain.merge = merge;

      await expect(
        document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
      ).rejects.toThrow(/prepareMerge/);

      expect(merge).not.toHaveBeenCalled();
      expect(document._hashes).toEqual(new Set());
      expect(document._bootstrapLoadApplicationState).toBe('pristine');
    },
  );

  test.each([false, true])('handles a provider-semantic no-op with commit failure %p', async (commitFails) => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      keychainChanges: { providerEncoding: 'empty' },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    const commit = jest.fn(() => {
      if (commitFails) throw new Error('indeterminate no-op commit');
    });
    const merge = jest.fn();
    const hydrateKeys = jest.fn(async () => []);
    document._keychain = {
      getKey: jest.fn(() => ({})),
      stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
      prepareMerge: jest.fn(() => ({
        keyIds: [],
        currentKeyId: undefined,
        hydrateKeys,
        getKey: jest.fn(),
        stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
        commit,
      })),
      merge,
    };

    const result = document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]));
    if (commitFails) {
      await expect(result).rejects.toThrow('indeterminate no-op commit');
    } else {
      await expect(result).resolves.toBe(false);
    }

    expect(document._keychain.prepareMerge).toHaveBeenCalledWith(
      message.keychainChanges,
    );
    expect(commit).toHaveBeenCalledTimes(1);
    expect(hydrateKeys).not.toHaveBeenCalled();
    expect(merge).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe(commitFails ? 'pending' : 'pristine');
  });

  test('refuses a load response that would add keys before reservation', async () => {
    const hydrateKeys = jest.fn(async () => []);
    const commit = jest.fn();
    const beginStateApplication = jest.fn();
    const mergeWriters = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/keychain-addition',
      swarm: { config: { enableSigning: false } },
      _bootstrapLoadApplicationState: 'pristine',
      _mergeWriters: mergeWriters,
      _keychain: {
        stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
        prepareMerge: jest.fn(() => ({
          keyIds: [new Uint8Array([7])],
          currentKeyId: new Uint8Array([7]),
          hydrateKeys,
          getKey: jest.fn(),
          stateCommitment: jest.fn(async () => new Uint8Array(32).fill(2)),
          commit,
        })),
      },
    });
    const consoleWarn = jest
      .spyOn(console, 'warn')
      .mockImplementation(() => undefined);

    try {
      await expect(
        document._syncUnlocked(
          {
            documentId: '/keychain-addition',
            signatureContext: 'load-response-v4',
            changeId: 'root',
            changes: { kind: crdtWriterChangeNode, change: { writer: true } },
            keychainChanges: { providerEncoding: 'one-key' },
          },
          false,
          'load-response-v4',
          beginStateApplication,
        ),
      ).resolves.toBe(false);
      expect(consoleWarn).toHaveBeenCalledWith(
        'Rejected keychain changes that would add keys to /keychain-addition',
      );
    } finally {
      consoleWarn.mockRestore();
    }
    expect(hydrateKeys).not.toHaveBeenCalled();
    expect(mergeWriters).not.toHaveBeenCalled();
    expect(beginStateApplication).not.toHaveBeenCalled();
    expect(commit).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test('reserves bootstrap state before awaiting the ACL pre-pass', async () => {
    const mergeStarted = deferred<void>();
    const releaseMerge = deferred<void>();
    let reserved = false;
    const beginStateApplication = jest.fn(() => {
      reserved = true;
    });
    const mergeReaders = jest.fn(async () => {
      expect(reserved).toBe(true);
      mergeStarted.resolve();
      await releaseMerge.promise;
    });
    const syncDocumentChanges = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/acl-prepass-reservation',
      swarm: { config: { enableSigning: false } },
      _bootstrapLoadApplicationState: 'pristine',
      _keychain: {},
      _latestSnapshot: undefined,
      _mergeReaders: mergeReaders,
      _mergeWriters: jest.fn(async () => undefined),
      _syncDocumentChanges: syncDocumentChanges,
    });

    const sync = document._syncUnlocked(
      {
        documentId: '/acl-prepass-reservation',
        signatureContext: 'load-response-v4',
        changeId: 'READER',
        changes: {
          kind: crdtReaderChangeNode,
          change: { reader: 'partial' },
        },
      },
      false,
      'load-response-v4',
      beginStateApplication,
    );
    await mergeStarted.promise;

    expect(beginStateApplication).toHaveBeenCalledTimes(1);
    expect(syncDocumentChanges).not.toHaveBeenCalled();
    releaseMerge.resolve();
    await expect(sync).resolves.toBe(true);
    expect(mergeReaders).toHaveBeenCalledTimes(1);
    expect(syncDocumentChanges).toHaveBeenCalledTimes(1);
  });

  test('redacts snapshot serialization failures', async () => {
    const sentinel = new Error('SECRET_SNAPSHOT_SENTINEL');
    const document = fakeDocument({
      documentPath: '/snapshot-redaction',
      swarm: { config: { enableSigning: true } },
      _bootstrapLoadApplicationState: 'pristine',
      _keychain: {},
      _latestSnapshot: undefined,
      _changesSerializer: {
        serializeChanges: jest.fn(() => {
          throw sentinel;
        }),
      },
    });
    const consoleWarn = jest
      .spyOn(console, 'warn')
      .mockImplementation(() => undefined);

    try {
      await expect(
        document._syncUnlocked(
          {
            documentId: '/snapshot-redaction',
            signatureContext: 'load-response-v4',
            signature: 'AAAA',
            snapshot: {
              state: {},
              timestamp: 1,
              compactedCount: 1,
              signature: 'AAAA',
            },
          },
          false,
          'load-response-v4',
        ),
      ).resolves.toBe(true);

      expect(consoleWarn.mock.calls.flat()).not.toContain(sentinel);
      expect(consoleWarn.mock.calls.flat().map(String).join(' ')).not.toContain(
        'SECRET_SNAPSHOT_SENTINEL',
      );
    } finally {
      consoleWarn.mockRestore();
    }
  });

  test('redacts errors propagated by failed load transports', async () => {
    const sentinel = new Error('SECRET_LOAD_SENTINEL');
    const peer = { toString: () => '/ip4/127.0.0.1/tcp/4001/p2p/peer-a' };
    const document = fakeDocument({
      documentPath: '/load-redaction',
      swarm: {
        config: { enableSigning: true, loadQuorumEnabled: false },
        heliaNode: {
          libp2p: {
            dialProtocol: jest.fn(async () => {
              throw sentinel;
            }),
          },
        },
      },
      _captureLoadSession: async () => fixedLoadSession(document),
      _authProvider: { sign: async () => new Uint8Array([1]) },
      _bootstrapLoadApplicationState: 'pristine',
      _hashes: new Set<string>(),
      _compactionConfig: { enabled: false },
      _shuffledPeers: jest.fn(async () => [peer]),
      _loadMessageSerializer: {
        serializeLoadRequest: jest.fn(() => new Uint8Array([1])),
      },
    });
    const consoleWarn = jest
      .spyOn(console, 'warn')
      .mockImplementation(() => undefined);

    try {
      await expect(document.load()).resolves.toBe(false);
      expect(consoleWarn.mock.calls.flat()).not.toContain(sentinel);
      expect(consoleWarn.mock.calls.flat().map(String).join(' ')).not.toContain(
        'SECRET_LOAD_SENTINEL',
      );
    } finally {
      consoleWarn.mockRestore();
    }
  });

  test.each([
    ['pinned', 'pinned-writer'],
    ['bootstrap', undefined],
  ] as const)(
    'refuses a %s load response that only adds keys',
    async (_label, session) => {
      const message = {
        documentId: '/load-race',
        signatureContext: 'load-response-v4',
        signature: 'AAAA',
        keychainChanges: { providerEncoding: 'one-key' },
      };
      const { document, stream } = signedLoadHarness(
        async () => {
          if (session !== undefined) {
            throw new Error('pinned admission must not read the writer ACL');
          }
          return [];
        },
        async () => true,
        message,
      );
      const hydrateKeys = jest.fn(async () => []);
      const commit = jest.fn();
      document._keychain = {
        getKey: jest.fn(() => ({})),
        stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
        prepareMerge: jest.fn(() => ({
          keyIds: [new Uint8Array([7])],
          currentKeyId: new Uint8Array([7]),
          hydrateKeys,
          getKey: jest.fn(),
          stateCommitment: jest.fn(async () => new Uint8Array(32).fill(2)),
          commit,
        })),
        merge: jest.fn(),
      };

      await expect(
        document._sendLoadRequestAndSync(
          await loadSessionFixture(document, session),
          stream,
          new Uint8Array([1]),
          null,
        ),
      ).resolves.toBe(false);

      expect(hydrateKeys).not.toHaveBeenCalled();
      expect(commit).not.toHaveBeenCalled();
      expect(document._keychain.merge).not.toHaveBeenCalled();
      expect(document._bootstrapLoadApplicationState).toBe('pristine');
    },
  );

  test('does not admit bootstrap state on an already-subscribed instance', async () => {
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
    );
    document._subscribed = true;
    document._syncUnlocked = jest.fn(async () => true);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).resolves.toBe(false);

    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test.each([undefined, Symbol('forged-continuation')])(
    'does not let an ordinary pinned load continue a pending bootstrap: %p',
    async (forgedContinuation) => {
      const { document, stream } = signedLoadHarness(
        async () => ['issuer'],
        async () => true,
      );
      document._bootstrapLoadApplicationState = 'pending';
      document._syncUnlocked = jest.fn(async () => true);

      await expect(
        document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), stream, new Uint8Array([1]), null, undefined, true, undefined, undefined, undefined, forgedContinuation),
      ).resolves.toBe(false);

      expect(stream.abort).toHaveBeenCalledTimes(1);
      expect(document._syncUnlocked).not.toHaveBeenCalled();
    },
  );

  test('does not resume a deferred load after its invitation continuation is revoked', async () => {
    const continuation = {};
    const sourceStarted = deferred<void>();
    const releaseSource = deferred<void>();
    const { document, stream } = signedLoadHarness(
      async () => ['issuer'],
      async () => true,
    );
    stream[Symbol.asyncIterator] = async function* () {
      sourceStarted.resolve();
      await releaseSource.promise;
      yield new Uint8Array([1, 2, 3]);
    };
    document._bootstrapLoadApplicationState = 'pending';
    document._activeInvitationBootstrapContinuation = continuation;
    document._syncUnlocked = jest.fn(async () => {
      document._hashes.add('STALE');
      return true;
    });

    const staleLoad = document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), stream, new Uint8Array([1]), null, undefined, true, undefined, undefined, undefined, continuation);
    await sourceStarted.promise;

    // Model the outer deadline path revoking its per-acceptance capability
    // while an underlying Promise.race loser remains alive.
    document._activeInvitationBootstrapContinuation = undefined;
    releaseSource.resolve();

    await expect(staleLoad).resolves.toBe(false);
    expect(document._syncUnlocked).not.toHaveBeenCalled();
    expect(document._hashes).toEqual(new Set());
    expect(document._bootstrapLoadApplicationState).toBe('pending');
  });

  test('stops a multi-entry ACL prepass after a deferred merge loses its continuation', async () => {
    const continuation = {};
    const firstMergeStarted = deferred<void>();
    const releaseFirstMerge = deferred<void>();
    const mergeReader = jest.fn(async () => {
      firstMergeStarted.resolve();
      await releaseFirstMerge.promise;
    });
    const mergeWriter = jest.fn(async () => undefined);
    const syncDocumentChanges = jest.fn(async () => undefined);
    const applySnapshot = jest.fn(() => ({ snapshot: true }));
    const document = fakeDocument({
      documentPath: '/revoked-acl-prepass',
      swarm: { config: { enableSigning: false } },
      _bootstrapLoadApplicationState: 'pending',
      _activeInvitationBootstrapContinuation: continuation,
      _document: {},
      _hashes: new Set<string>(),
      _readers: { merge: mergeReader },
      _writers: { merge: mergeWriter },
      _pendingWelcomes: new Map(),
      _writerMutationsInFlight: 0,
      _cachedWriterKeys: null,
      _writerKeysVersion: 0,
      _collectACLFromTree: jest.fn(() => ({
        aclEntries: [
          { kind: crdtReaderChangeNode, change: { reader: true } },
          { kind: crdtWriterChangeNode, change: { writer: true } },
        ],
        changes: { kind: crdtDocumentChangeNode },
      })),
      _syncDocumentChanges: syncDocumentChanges,
      _latestSnapshot: undefined,
      _crdtProvider: { applySnapshot },
    });
    const assertStillActive = () => {
      if (document._activeInvitationBootstrapContinuation !== continuation) {
        throw new Error('invitation continuation revoked');
      }
    };

    const syncing = document._syncUnlocked(
      {
        documentId: '/revoked-acl-prepass',
        signatureContext: 'load-response-v4',
        changeId: 'HEAD',
        changes: { kind: crdtDocumentChangeNode },
        snapshot: {
          state: { snapshot: true },
          lastChangeNodeCID: 'SNAPSHOT',
          compactedCount: 1,
          signature: 'AAAA',
          timestamp: 1,
        },
      },
      false,
      'load-response-v4',
      undefined,
      true,
      { assertStillActive },
    );
    await firstMergeStarted.promise;

    document._activeInvitationBootstrapContinuation = undefined;
    releaseFirstMerge.resolve();

    await expect(syncing).rejects.toThrow(/continuation revoked/);
    expect(mergeReader).toHaveBeenCalledTimes(1);
    expect(mergeWriter).not.toHaveBeenCalled();
    expect(applySnapshot).not.toHaveBeenCalled();
    expect(syncDocumentChanges).not.toHaveBeenCalled();
    expect(document._hashes).toEqual(new Set());
    expect(document._bootstrapLoadApplicationState).toBe('poisoned');
  });

  test('rechecks invitation pristine state at its queued application boundary', async () => {
    const queued = deferred<void>();
    const release = deferred<void>();
    const apply = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/invitation-overlap',
      _bootstrapLoadApplicationState: 'pristine',
      _hashes: new Set<string>(),
      _lastSyncMessage: undefined,
      _latestSnapshot: undefined,
      _subscribed: false,
      _mutationQueue: {
        run: async (operation: () => Promise<unknown>) => {
          queued.resolve();
          await release.promise;
          return operation();
        },
      },
    });

    const bootstrap = document._runInvitationBootstrapStateApplication(apply);
    await queued.promise;
    document._bootstrapLoadApplicationState = 'pending';
    release.resolve();

    await expect(bootstrap).rejects.toThrow(/requires a pristine document/);
    expect(apply).not.toHaveBeenCalled();
  });

  test('marks invitation application pending before its first live write', async () => {
    const document = fakeDocument({
      documentPath: '/invitation-reservation',
      _bootstrapLoadApplicationState: 'pristine',
      _hashes: new Set<string>(),
      _lastSyncMessage: undefined,
      _latestSnapshot: undefined,
      _subscribed: false,
      _mutationQueue: {
        run: (operation: () => Promise<unknown>) => operation(),
      },
    });

    await expect(
      document._runInvitationBootstrapStateApplication(async (begin: () => void) => {
        expect(document._bootstrapLoadApplicationState).toBe('pristine');
        begin();
        expect(document._bootstrapLoadApplicationState).toBe('pending');
        throw new Error('live write failed');
      }),
    ).rejects.toThrow(/live write failed/);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
  });

  test('bounds an invitation application that ignores its deadline signal', async () => {
    jest.useFakeTimers();
    try {
      const applyStarted = deferred<void>();
      const activate = jest.fn(async () => undefined);
      const mutationQueue = new InvitationMembershipQueue();
      let lateBegin!: () => void;
      let applySignal: AbortSignal | undefined;
      const document = fakeDocument({
        documentPath: '/invitation-hung-apply',
        _bootstrapLoadApplicationState: 'pristine',
        _hashes: new Set<string>(),
        _lastSyncMessage: undefined,
        _latestSnapshot: undefined,
        _subscribed: false,
        _mutationQueue: mutationQueue,
      });

      const bootstrap = document._runInvitationBootstrapStateApplication(
        (begin: () => void, signal: AbortSignal) => {
          lateBegin = begin;
          applySignal = signal;
          applyStarted.resolve();
          return new Promise<never>(() => {});
        },
        undefined,
        activate,
      );
      const rejection = expect(bootstrap).rejects.toThrow(
        /^Invitation bootstrap deadline exceeded$/,
      );
      await applyStarted.promise;
      let queuedMutationRan = false;
      const queuedMutation = mutationQueue.run(async () => {
        queuedMutationRan = true;
      });

      await jest.advanceTimersByTimeAsync(INVITATION_STREAM_TIMEOUT_MS);
      await rejection;
      await expect(queuedMutation).resolves.toBeUndefined();

      expect(queuedMutationRan).toBe(true);
      expect(applySignal?.aborted).toBe(true);
      expect(activate).not.toHaveBeenCalled();
      expect(
        document._activeInvitationBootstrapContinuation,
      ).toBeUndefined();
      expect(() => lateBegin()).toThrow(/deadline exceeded/);
      expect(document._bootstrapLoadApplicationState).toBe('pristine');
      expect(jest.getTimerCount()).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  test('rechecks the invitation KEM key at the queued application boundary', async () => {
    const queued = deferred<void>();
    const release = deferred<void>();
    const originalKemKeyPair = {
      privateKey: {},
      publicKey: {},
    };
    const apply = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/invitation-kem-overlap',
      _bootstrapLoadApplicationState: 'pristine',
      _hashes: new Set<string>(),
      _lastSyncMessage: undefined,
      _latestSnapshot: undefined,
      _subscribed: false,
      _kemKeyPair: originalKemKeyPair,
      _mutationQueue: {
        run: async (operation: () => Promise<unknown>) => {
          queued.resolve();
          await release.promise;
          return operation();
        },
      },
    });

    const bootstrap = document._runInvitationBootstrapStateApplication(
      apply,
      () => {
        if (document._kemKeyPair !== originalKemKeyPair) {
          throw new Error('KEM key pair changed');
        }
      },
    );
    await queued.promise;
    document._kemKeyPair = { privateKey: {}, publicKey: {} };
    release.resolve();

    await expect(bootstrap).rejects.toThrow(/KEM key pair changed/);
    expect(apply).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pristine');
  });

  test('does not return from load after an overlapping bootstrap becomes incomplete', async () => {
    const peersStarted = deferred<void>();
    const releasePeers = deferred<unknown[]>();
    const document = fakeDocument({
      documentPath: '/load-overlap',
      _bootstrapLoadApplicationState: 'pristine',
      _shuffledPeers: jest.fn(async () => {
        peersStarted.resolve();
        return releasePeers.promise;
      }),
    });

    const load = document.load();
    await peersStarted.promise;
    document._bootstrapLoadApplicationState = 'pending';
    releasePeers.resolve([]);

    await expect(load).rejects.toThrow(/discard this document instance/);
  });

  test('does not return an ACL read that overlaps incomplete bootstrap application', async () => {
    const usersStarted = deferred<void>();
    const releaseUsers = deferred<void>();
    const document = fakeDocument({
      documentPath: '/read-overlap',
      _bootstrapLoadApplicationState: 'pristine',
      _writers: {
        users: jest.fn(async () => {
          usersStarted.resolve();
          await releaseUsers.promise;
          return ['partially-applied-writer'];
        }),
      },
    });

    const read = document.getWriters();
    await usersStarted.promise;
    document._bootstrapLoadApplicationState = 'pending';
    releaseUsers.resolve();

    await expect(read).rejects.toThrow(/discard this document instance/);
  });

  test('defers automatic compaction until bootstrap finalization', async () => {
    const maybeCompact = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/deferred-compaction',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapCompactionDeferred: false,
      _pendingWelcomes: new Map(),
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => []),
      _refreshLastSyncMessageFromSync: jest.fn(),
      _maybeCompact: maybeCompact,
    });

    await document._syncDocumentChanges(undefined, {
      kind: crdtDocumentChangeNode,
    });
    expect(maybeCompact).not.toHaveBeenCalled();
    expect(document._bootstrapCompactionDeferred).toBe(true);

    await document._completeBootstrapStateApplicationUnlocked();
    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(maybeCompact).toHaveBeenCalledTimes(1);
  });

  test('keeps public state closed while bootstrap finalization is awaiting internal work', async () => {
    const drainStarted = deferred<void>();
    const releaseDrain = deferred<void>();
    const document = fakeDocument({
      documentPath: '/deferred-finalization',
      _bootstrapLoadApplicationState: 'pending',
      _document: { value: 'verified-but-not-finalized' },
      _pendingWelcomes: new Map([['buffered', {}]]),
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _bootstrapCompactionDeferred: false,
      _remoteHandlers: {},
      _drainPendingWelcomesUnlocked: jest.fn(async () => {
        drainStarted.resolve();
        await releaseDrain.promise;
      }),
    });

    const completion = document._completeBootstrapStateApplicationUnlocked();
    await drainStarted.promise;

    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(() => document.document).toThrow(/discard this document instance/);

    releaseDrain.resolve();
    await expect(completion).resolves.toBeUndefined();
    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(document.document).toEqual({ value: 'verified-but-not-finalized' });
  });

  test('isolates deferred observer failures without awaiting or logging their errors', async () => {
    const releaseAsyncHandler = deferred<void>();
    const asyncFailureLogged = deferred<void>();
    let asyncHandlerReleased = false;
    const laterHandler = jest.fn();
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => {
        if (asyncHandlerReleased) asyncFailureLogged.resolve();
      });
    const document = fakeDocument({
      documentPath: '/observer-isolation',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapLoadApplicationRevision: 1,
      _document: { value: 'complete' },
      _pendingWelcomes: new Map(),
      _pendingBootstrapRemoteUpdateHashes: new Set(['HEAD']),
      _bootstrapCompactionDeferred: false,
      _readers: {
        users: jest.fn(async () => ['reader']),
        check: jest.fn(async () => true),
      },
      _writers: { users: jest.fn(async () => ['writer']) },
      _remoteHandlers: {
        synchronousFailure: () => {
          throw new Error('synchronous document secret');
        },
        asynchronousFailure: async () => {
          await releaseAsyncHandler.promise;
          throw new Error('asynchronous document secret');
        },
        later: laterHandler,
      },
    });

    try {
      await expect(
        document._completeBootstrapStateApplicationUnlocked(),
      ).resolves.toBeUndefined();
      expect(consoleError).toHaveBeenCalledTimes(1);

      asyncHandlerReleased = true;
      releaseAsyncHandler.resolve();
      await asyncFailureLogged.promise;
      expect(consoleError).toHaveBeenCalledTimes(2);
      expect(consoleError.mock.calls).toEqual([
        ['Remote update handler failed for /observer-isolation'],
        ['Remote update handler failed for /observer-isolation'],
      ]);
    } finally {
      consoleError.mockRestore();
    }

    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(laterHandler).toHaveBeenCalledTimes(1);
    expect(laterHandler).toHaveBeenCalledWith(
      document._document,
      ['reader'],
      ['writer'],
      ['HEAD'],
    );
    expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(new Set());
  });

  test('keeps bootstrap pending when buffered Welcome finalization partially fails', async () => {
    const liveKeychain = { partiallyMerged: false };
    const drainPendingWelcomes = jest.fn(async () => {
      liveKeychain.partiallyMerged = true;
      throw new Error('Welcome commit failed after merge');
    });
    const document = fakeDocument({
      documentPath: '/failed-welcome-finalization',
      _bootstrapLoadApplicationState: 'pending',
      _document: { value: 'bootstrap' },
      _pendingWelcomes: new Map([['buffered', {}]]),
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _bootstrapCompactionDeferred: false,
      _remoteHandlers: {},
      _drainPendingWelcomesUnlocked: drainPendingWelcomes,
    });

    await expect(
      document._completeBootstrapStateApplicationUnlocked(),
    ).rejects.toThrow(/Welcome commit failed after merge/);

    expect(drainPendingWelcomes).toHaveBeenCalledWith(true, undefined);
    expect(liveKeychain.partiallyMerged).toBe(true);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(() => document.document).toThrow(/discard this document instance/);
  });

  test.each([
    ['Welcome drain', 'drain'],
    ['deferred compaction', 'compact'],
    ['notification preparation', 'prepare'],
  ] as const)(
    'releases the load deadline when %s never settles during finalization',
    async (_label, stage) => {
      const started = deferred<void>();
      const hung = (): Promise<never> => {
        started.resolve();
        return new Promise<never>(() => {});
      };
      const dispatch = jest.fn();
      const document = fakeDocument({
        documentPath: '/hung-finalization',
        _bootstrapLoadApplicationState: 'pending',
        _document: { value: 'bootstrap' },
        _pendingWelcomes: new Map(stage === 'drain' ? [['buffered', {}]] : []),
        _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
        _bootstrapCompactionDeferred: stage === 'compact',
        _remoteHandlers: {},
        _drainPendingWelcomesUnlocked: jest.fn(hung),
        _maybeCompact: jest.fn(hung),
        _prepareDeferredBootstrapRemoteUpdateNotification: jest.fn(
          stage === 'prepare' ? hung : async () => undefined,
        ),
        _dispatchRemoteUpdateHandlers: dispatch,
      });
      const controller = new AbortController();

      const completion = document._completeBootstrapStateApplicationUnlocked(
        undefined,
        controller.signal,
      );
      await started.promise;
      controller.abort(new Error('Invitation stream deadline exceeded'));

      await expect(completion).rejects.toThrow(/deadline exceeded/);
      expect(document._bootstrapLoadApplicationState).toBe('pending');
      expect(() => document.document).toThrow(/discard this document instance/);
      expect(dispatch).not.toHaveBeenCalled();
    },
  );

  test.each([
    ['compaction writer check', 0],
    ['snapshot writer check', 1],
    ['snapshot signature', 2],
  ] as const)(
    'drops deferred compaction when the %s settles after the deadline',
    async (_label, lateCall) => {
      const started = deferred<void>();
      const release = deferred<void>();
      let providerCalls = 0;
      const provider =
        <T>(value: T) =>
        async (): Promise<T> => {
          if (providerCalls++ === lateCall) {
            started.resolve();
            await release.promise;
          }
          return value;
        };
      const check = jest.fn(provider(true));
      const sign = jest.fn(provider(new Uint8Array([7])));
      const pruneChanges = jest.fn(() => new Set(['pruned']));
      const gcPrunedBlocks = jest.fn(async () => undefined);
      const dispatch = jest.fn();
      const previousSnapshot = {
        state: 'previous',
        lastChangeNodeCID: 'PREVIOUS',
        compactedCount: 1,
        signature: new Uint8Array([1]),
        timestamp: 1,
      };
      const lastSyncMessage = {
        changeId: 'HEAD',
        changes: { kind: crdtDocumentChangeNode },
      };
      const document = fakeDocument({
        documentPath: '/late-compaction',
        swarm: { config: { enableSigning: true } },
        _bootstrapLoadApplicationState: 'pending',
        _document: { value: 'bootstrap' },
        _pendingWelcomes: new Map(),
        _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
        _bootstrapCompactionDeferred: true,
        _remoteHandlers: {},
        _compactionConfig: {
          enabled: true,
          minChangesBeforeSnapshot: 1,
          snapshotInterval: 1,
          pruneAfterSnapshot: true,
          keepRecentNodes: 1,
          gcAfterPrune: true,
        },
        _snapshotUnsupported: false,
        _compactionInProgress: false,
        _documentChangeCount: 3,
        _changesSinceSnapshot: 3,
        _userPublicKey: 'writer',
        _userKey: 'writer-key',
        _writers: { check },
        _authProvider: { sign },
        _crdtProvider: { getSnapshot: () => ({ value: 'compacted' }) },
        _changesSerializer: { serializeChanges: () => new Uint8Array([1]) },
        _encoder: new TextEncoder(),
        _latestSnapshot: previousSnapshot,
        _appliedSnapshotSource: 'peer',
        _lastSyncMessage: lastSyncMessage,
        _pruneChanges: pruneChanges,
        _gcPrunedBlocks: gcPrunedBlocks,
        _prepareDeferredBootstrapRemoteUpdateNotification: jest.fn(
          async () => undefined,
        ),
        _dispatchRemoteUpdateHandlers: dispatch,
      });
      const maybeCompact = jest.spyOn(document, '_maybeCompact');
      const controller = new AbortController();

      const completion = document._completeBootstrapStateApplicationUnlocked(
        undefined,
        controller.signal,
      );
      await started.promise;
      controller.abort(new Error('Invitation stream deadline exceeded'));
      await expect(completion).rejects.toThrow(/deadline exceeded/);

      release.resolve();
      await expect(maybeCompact.mock.results[0]!.value).rejects.toThrow(
        /deadline exceeded/,
      );

      expect(maybeCompact).toHaveBeenCalledWith(controller.signal);
      expect(check).toHaveBeenCalledTimes(lateCall === 0 ? 1 : 2);
      expect(sign).toHaveBeenCalledTimes(lateCall === 2 ? 1 : 0);
      expect(document._latestSnapshot).toBe(previousSnapshot);
      expect(document._appliedSnapshotSource).toBe('peer');
      expect(document._changesSinceSnapshot).toBe(3);
      expect(document._lastSyncMessage).toBe(lastSyncMessage);
      expect(document._compactionInProgress).toBe(false);
      expect(pruneChanges).not.toHaveBeenCalled();
      expect(gcPrunedBlocks).not.toHaveBeenCalled();
      expect(document._bootstrapLoadApplicationState).toBe('pending');
      expect(() => document.document).toThrow(/discard this document instance/);
      expect(dispatch).not.toHaveBeenCalled();
    },
  );

  async function lateBufferedWelcomeFinalization(options: {
    verify: (...args: unknown[]) => Promise<boolean>;
    hydrateKeys?: (keyIds: Uint8Array[]) => Promise<unknown[]>;
    sealedPlaintext?: Uint8Array;
    started: Promise<void>;
    release: () => void;
  }) {
    const kemKeyPair = await generateEciesKeyPair();
    const kemPublicKeyRaw = new Uint8Array(
      await crypto.subtle.exportKey('raw', kemKeyPair.publicKey),
    );
    const founderKeyPair = await generateEciesKeyPair();
    const founder = new BeeKEM();
    await founder.initialize(
      founderKeyPair.privateKey,
      founderKeyPair.publicKey,
    );
    const { welcome } = await founder.addMember(kemKeyPair.publicKey);
    const eciesSealed = await eciesSeal(
      options.sealedPlaintext ??
        encodeWelcomeSealedPayloadV2({
          keychainChanges: new Uint8Array([1]),
          beekemWelcome: welcome,
        }),
      kemKeyPair.publicKey,
    );
    const welcomeEpochId = new Uint8Array(32).fill(1);
    const pendingWelcomes = new PendingWelcomeBuffer();
    for (const [key, fill] of [
      ['first', 1],
      ['second', 2],
    ] as const) {
      pendingWelcomes.store(
        key,
        welcomeSerializer.serializeSyncMessage({
          documentId: '/late-welcome',
          signatureContext: 'beekem-welcome-v2',
          welcomeEpochId: new Uint8Array(32).fill(fill),
          welcomeRecipient: 'local-user',
          welcomeRecipientKemPublicKey: kemPublicKeyRaw,
          eciesSealed,
          signature: 'AQ==',
        }),
        0,
        true,
      );
    }
    const keyIds = [new Uint8Array(welcomeEpochId)];
    const epochKey = { algorithm: { name: 'AES-GCM' } };
    const merge = jest.fn();
    const claimCommit = jest.fn((changes: unknown) => ({
      finalize: () => {
        merge(changes);
      },
    }));
    const hydrateKeys = jest.fn(
      options.hydrateKeys ??
        (async (ids: Uint8Array[]) =>
          ids.map((id) => [new Uint8Array(id), epochKey])),
    );
    const prepareMerge = jest.fn((changes: unknown) => ({
      currentKeyId: new Uint8Array(welcomeEpochId),
      keyIds: keyIds.map((id) => new Uint8Array(id)),
      hydrateKeys: () =>
        hydrateKeys(keyIds.map((id) => new Uint8Array(id))),
      getKey: () => epochKey,
      claimCommit: () => claimCommit(changes),
    }));
    const dispatch = jest.fn();
    const document = fakeDocument({
      documentPath: '/late-welcome',
      _bootstrapLoadApplicationState: 'pending',
      _document: { value: 'bootstrap' },
      _pendingWelcomes: pendingWelcomes,
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _bootstrapCompactionDeferred: false,
      _remoteHandlers: {},
      _now: () => 0,
      _authProvider: { serializePublicKey: async () => 'local-user' },
      _userPublicKey: { id: 'local-user' },
      _readers: { check: async () => true },
      _verifyMembershipWriterSignature: options.verify,
      _syncMessageSerializer: welcomeSerializer,
      _changesSerializer: { deserializeChanges: () => ({ delta: 1 }) },
      _kemKeyPair: kemKeyPair,
      _kemPublicKeyRaw: kemPublicKeyRaw,
      _keychain: { prepareMerge, keys: async () => [] },
      _beekem: null,
      _beekemInitialized: false,
      _invitationEpoch: undefined,
      _prepareDeferredBootstrapRemoteUpdateNotification: jest.fn(
        async () => undefined,
      ),
      _dispatchRemoteUpdateHandlers: dispatch,
    });
    const drain = jest.spyOn(document, '_drainPendingWelcomesUnlocked');
    const consoleSpies = (['log', 'warn', 'error'] as const).map((method) =>
      jest.spyOn(console, method).mockImplementation(() => undefined),
    );
    const controller = new AbortController();

    try {
      const completion = document._completeBootstrapStateApplicationUnlocked(
        undefined,
        controller.signal,
      );
      await options.started;
      controller.abort(new Error('Invitation stream deadline exceeded'));
      await expect(completion).rejects.toThrow(/deadline exceeded/);

      options.release();
      await expect(drain.mock.results[0]!.value).rejects.toThrow(
        /deadline exceeded/,
      );
    } finally {
      for (const spy of consoleSpies) spy.mockRestore();
    }

    expect(drain).toHaveBeenCalledWith(true, controller.signal);
    expect(pendingWelcomes.keysSnapshot()).toEqual(['first', 'second']);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(() => document.document).toThrow(/discard this document instance/);
    expect(dispatch).not.toHaveBeenCalled();
    expect(claimCommit).not.toHaveBeenCalled();
    expect(merge).not.toHaveBeenCalled();
    return { document, hydrateKeys, prepareMerge };
  }

  test.each([
    ['accepts', true],
    ['rejects', false],
  ] as const)(
    'drops the finalization Welcome drain when buffered verification %s after the deadline',
    async (_label, verified) => {
      const started = deferred<void>();
      const release = deferred<void>();
      const verify = jest.fn(async () => {
        started.resolve();
        await release.promise;
        return verified;
      });

      const { document, prepareMerge } = await lateBufferedWelcomeFinalization(
        {
          verify,
          started: started.promise,
          release: () => release.resolve(),
        },
      );

      expect(verify).toHaveBeenCalledTimes(1);
      expect(prepareMerge).toHaveBeenCalledTimes(verified ? 1 : 0);
      expect(document._invitationEpoch).toBeUndefined();
    },
  );

  test('keeps buffered Welcomes when a late verification yields a terminal Welcome after the deadline', async () => {
    const started = deferred<void>();
    const release = deferred<void>();
    const verify = jest.fn(async () => {
      started.resolve();
      await release.promise;
      return true;
    });

    const { document, prepareMerge } = await lateBufferedWelcomeFinalization({
      verify,
      sealedPlaintext: new Uint8Array([0xff]),
      started: started.promise,
      release: () => release.resolve(),
    });

    expect(verify).toHaveBeenCalledTimes(1);
    expect(prepareMerge).not.toHaveBeenCalled();
    expect(document._invitationEpoch).toBeUndefined();
  });

  test('drops the finalization Welcome when keychain hydration settles after the deadline', async () => {
    const started = deferred<void>();
    const release = deferred<void>();

    const { document, hydrateKeys } = await lateBufferedWelcomeFinalization({
      verify: async () => true,
      hydrateKeys: async (ids) => {
        started.resolve();
        await release.promise;
        return ids.map((id) => [
          new Uint8Array(id),
          { algorithm: { name: 'AES-GCM' } },
        ]);
      },
      started: started.promise,
      release: () => release.resolve(),
    });

    expect(hydrateKeys).toHaveBeenCalledTimes(1);
    expect(document._invitationEpoch).toBeUndefined();
  });

  test('a failed open never authorizes founding a new document', async () => {
    const load = jest.fn(async () => false);
    const registerDocument = jest.fn();
    const founder = jest.fn();
    const document = fakeDocument({
      documentPath: '/existing', _hashes: new Set(),
      _bootstrapLoadApplicationState: 'pristine',
      _computeTopic: () => '/topic', load,
      _prepareWriterAdd: founder, swarm: { config: {}, registerDocument },
    });
    await expect(document.open()).rejects.toThrow(/use create/);
    expect(founder).not.toHaveBeenCalled();
    expect(registerDocument).not.toHaveBeenCalled();
    expect(document._createdLocally).toBeUndefined();
  });

  test('an in-flight open excludes creation and a second open', async () => {
    const response = deferred<boolean>();
    const document = fakeDocument({
      documentPath: '/existing', _hashes: new Set(),
      _bootstrapLoadApplicationState: 'pristine',
      _computeTopic: () => '/topic', load: () => response.promise,
      swarm: { config: {} },
    });
    const first = document.open();
    await expect(document.create()).rejects.toThrow(/Cannot create/);
    await expect(document.open()).rejects.toThrow(/activation is in progress/);
    response.resolve(false);
    await expect(first).rejects.toThrow(/use create/);
    expect(document._activationInProgress).toBe(false);
  });

  test('explicit creation validates its path without querying peers', async () => {
    const load = jest.fn();
    const validateDocumentPath = jest.fn(async () => false);
    const document = fakeDocument({
      documentPath: '/new', _hashes: new Set(), _userPublicKey: 'owner',
      _bootstrapLoadApplicationState: 'pristine', _computeTopic: () => '/topic',
      load, swarm: { config: {}, validateDocumentPath },
    });
    await expect(document.create()).rejects.toThrow(/not allowed/);
    expect(validateDocumentPath).toHaveBeenCalledWith('/new', 'owner');
    expect(load).not.toHaveBeenCalled();
  });

  test('create rechecks pending state after asynchronous path validation', async () => {
    const validationStarted = deferred<void>();
    const releaseValidation = deferred<void>();
    const registerDocument = jest.fn();
    const document = fakeDocument({
      documentPath: '/open-overlap',
      _bootstrapLoadApplicationState: 'pristine',
      _invitationBootstrapReady: false,
      _hashes: new Set<string>(),
      _computeTopic: jest.fn(() => '/topic'),
      _userPublicKey: 'user',
      load: jest.fn(async () => false),
      swarm: {
        config: {
          validateDocumentPath: jest.fn(async () => {
            validationStarted.resolve();
            await releaseValidation.promise;
            return true;
          }),
        },
        registerDocument,
      },
    });

    document.swarm.validateDocumentPath = document.swarm.config.validateDocumentPath;
    const open = document.create();
    await validationStarted.promise;
    document._bootstrapLoadApplicationState = 'pending';
    releaseValidation.resolve();

    await expect(open).rejects.toThrow(/discard this document instance/);
    expect(registerDocument).not.toHaveBeenCalled();
  });

  test('topic validation ignores messages while bootstrap state is incomplete', async () => {
    const topicValidators = new Map<string, (...args: any[]) => Promise<unknown>>();
    const order: string[] = [];
    const decrypt = jest.fn(async () => {
      order.push('decrypt');
      return new Uint8Array([1]);
    });
    const deserializeSyncMessage = jest.fn(() => {
      order.push('deserialize');
      return {
        documentId: '/validator-bootstrap',
        signatureContext: 'ordinary-sync-v1',
        signature: 'AAAA',
      };
    });
    const serializeSyncMessage = jest.fn(() => {
      order.push('serialize');
      return new Uint8Array([2]);
    });
    const verifyWriterSignature = jest.fn(async () => {
      order.push('verify');
      return true;
    });
    const document = fakeDocument({
      documentPath: '/validator-bootstrap',
      _bootstrapLoadApplicationState: 'complete',
      _bootstrapLoadApplicationRevision: 2,
      _invitationBootstrapReady: false,
      _hashes: new Set(['HEAD']),
      _computeTopic: jest.fn(() => '/topic'),
      load: jest.fn(async () => true),
      _mutationQueue: {
        run: (operation: () => Promise<unknown>) => {
          order.push('queue');
          return operation();
        },
      },
      _keychain: { getKey: jest.fn(() => ({})) },
      _authProvider: { nonceBytes: 1, decrypt },
      _keychainProvider: { keyIDLength: 1 },
      _syncMessageSerializer: {
        deserializeSyncMessage,
        serializeSyncMessage,
      },
      _verifyWriterSignature: verifyWriterSignature,
      swarm: {
        config: { enableSigning: true, enableTopicValidators: true },
        registerDocument: jest.fn(),
        heliaNode: {
          libp2p: {
            services: {
              pubsub: {
                addEventListener: jest.fn(),
                subscribe: jest.fn(),
                topicValidators,
              },
            },
          },
        },
      },
    });

    await expect(document.open()).resolves.toBe(true);
    const validator = topicValidators.get('/topic');
    expect(validator).toBeDefined();

    document._bootstrapLoadApplicationState = 'pending';
    const consoleWarn = jest
      .spyOn(console, 'warn')
      .mockImplementation(() => undefined);
    try {
      await expect(
        validator!({}, { data: new Uint8Array([1, 2, 3]) }),
      ).resolves.toBe('ignore');
    } finally {
      consoleWarn.mockRestore();
    }
    expect(order).toEqual(['decrypt', 'deserialize', 'serialize', 'queue']);
    expect(verifyWriterSignature).not.toHaveBeenCalled();
  });

  test('serializes the topic validator current-writer authorization gate', async () => {
    const topicValidators = new Map<string, (...args: any[]) => Promise<unknown>>();
    const order: string[] = [];
    const document = fakeDocument({
      documentPath: '/validator-authorization',
      _bootstrapLoadApplicationState: 'complete',
      _bootstrapLoadApplicationRevision: 2,
      _invitationBootstrapReady: false,
      _hashes: new Set(['HEAD']),
      _computeTopic: jest.fn(() => '/topic'),
      load: jest.fn(async () => true),
      _mutationQueue: {
        run: async (operation: () => Promise<unknown>) => {
          order.push('queue');
          return operation();
        },
      },
      _keychain: { getKey: jest.fn(() => ({})) },
      _authProvider: {
        nonceBytes: 1,
        decrypt: jest.fn(async () => {
          order.push('decrypt');
          return new Uint8Array([1]);
        }),
      },
      _keychainProvider: { keyIDLength: 1 },
      _syncMessageSerializer: {
        deserializeSyncMessage: jest.fn(() => {
          order.push('deserialize');
          return {
            documentId: '/validator-authorization',
            signatureContext: 'ordinary-sync-v1',
            signature: 'AAAA',
          };
        }),
        serializeSyncMessage: jest.fn(() => {
          order.push('serialize');
          return new Uint8Array([2]);
        }),
      },
      _verifyWriterSignature: jest.fn(async () => {
        order.push('verify');
        return true;
      }),
      swarm: {
        config: { enableSigning: true, enableTopicValidators: true },
        registerDocument: jest.fn(),
        heliaNode: {
          libp2p: {
            services: {
              pubsub: {
                addEventListener: jest.fn(),
                subscribe: jest.fn(),
                topicValidators,
              },
            },
          },
        },
      },
    });

    await expect(document.open()).resolves.toBe(true);
    const validator = topicValidators.get('/topic');
    expect(validator).toBeDefined();

    await expect(
      validator!({}, { data: new Uint8Array([1, 2, 3]) }),
    ).resolves.toBe('accept');

    expect(order).toEqual([
      'decrypt',
      'deserialize',
      'serialize',
      'queue',
      'verify',
      'serialize',
    ]);
  });

  test('does not send a response assembled across a bootstrap ABA transition', async () => {
    const signingStarted = deferred<void>();
    const releaseSigning = deferred<string>();
    const responseSend = jest.fn(() => true);
    const responseClose = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/response-aba',
      _bootstrapLoadApplicationState: 'complete',
      _bootstrapLoadApplicationRevision: 2,
      swarm: fixtureLoadResponderSwarm({ config: { enableSigning: true } }),
      _loadRequester: async () => 'requester',
      _createLoadResponsePlan: async (request: any) => currentLoadResponse({ documentId: '/response-aba', loadChallenge: request.loadChallenge }),
      _servedFrontier: jest.fn(() => []),
      _signAsWriterUnconditional: jest.fn(async () => {
        signingStarted.resolve();
        return releaseSigning.promise;
      }),
      _syncMessageSerializer: {
        serializeSyncMessage: jest.fn(() => new Uint8Array([7])),
      },
      _keychainProvider: { keyIDLength: 1 },
      _keychain: {
        current: jest.fn(async () => [new Uint8Array([1]), {}]),
      },
      _authProvider: {
        nonceBytes: 1,
        serializePublicKey: async (key: string) => key,
        encrypt: jest.fn(async () => ({
          nonce: new Uint8Array([2]),
          data: new Uint8Array([3]),
        })),
      },
    });

    const response = document.handleSecurityAdvertiseRequestData(
      { loadChallenge: fixtureLoadChallenge(), signature: 'AQ==', documentId: '/response-aba', responder: fixtureLoadResponder },
      { send: responseSend, close: responseClose, onDrain: async () => {} },
    );
    await signingStarted.promise;
    document._markBootstrapStateApplicationPending();
    document._markBootstrapStateApplicationComplete();
    releaseSigning.resolve('');

    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);
    try {
      await expect(response).resolves.toBeUndefined();
    } finally {
      consoleError.mockRestore();
    }
    expect(responseClose).toHaveBeenCalledTimes(1);
    expect(responseSend).not.toHaveBeenCalled();
    expect(responseClose).toHaveBeenCalled();
  });

  test.each([
    'handleLoadRequestData',
    'handleSnapshotLoadRequestData',
    'handleSecurityAdvertiseRequestData',
  ] as const)(
    '%s rechecks the requester against the queued current ACL before send',
    async (methodName) => {
      const responseConstructionPaused = deferred<void>();
      const releaseResponseConstruction = deferred<void>();
      const mutationQueue = new InvitationMembershipQueue();
      let authorized = true;
      const responseSend = jest.fn(() => true);
      const responseClose = jest.fn(async () => undefined);
      const document = fakeDocument({
        documentPath: '/response-revocation',
        _bootstrapLoadApplicationState: 'complete',
        _bootstrapLoadApplicationRevision: 2,
        _encoder: new TextEncoder(),
        _mutationQueue: mutationQueue,
        swarm: fixtureLoadResponderSwarm({ config: { enableSigning: true }, resolveLoadSecurityCommitments: fixtureLoadCommitments }),
        _readers: {
          users: jest.fn(async () =>
            authorized ? ['revoked-reader'] : [],
          ),
        },
        _writers: { users: jest.fn(async () => []) },
        _createSyncMessage: jest.fn((context: string) => ({
          signatureContext: context,
          documentId: '/response-revocation',
        })),
        _keychainChangesForVisibility: jest.fn(async () => ({ keys: [] })),
        _changesSerializer: { serializeChanges: fixtureSerializeChanges },
        _latestSnapshot: { state: {}, lastChangeNodeCID: 'SNAPSHOT', compactedCount: 1, timestamp: 1, signature: new Uint8Array([1]) },
        _isSnapshotServable: jest.fn(async () => true),
        _servedFrontier: jest.fn(() => []),
        _signAsWriterUnconditional: jest.fn(async () => {
          responseConstructionPaused.resolve();
          await releaseResponseConstruction.promise;
          return 'response-signature';
        }),
        _syncMessageSerializer: {
          serializeSyncMessage: jest.fn(() => new Uint8Array([7])),
        },
        _keychainProvider: { keyIDLength: 1 },
        _keychain: {
          current: jest.fn(async () => [new Uint8Array([1]), {}]),
        },
        _authProvider: {
          nonceBytes: 1,
          serializePublicKey: async () => 'fixture-writer-0',
          verify: jest.fn(async () => true),
          encrypt: jest.fn(async () => ({
            nonce: new Uint8Array([2]),
            data: new Uint8Array([3]),
          })),
        },
      });

      const response = document[methodName](
        { loadChallenge: fixtureLoadChallenge(), documentId: '/response-revocation', signature: 'AAAA', responder: fixtureLoadResponder },
        { send: responseSend, close: responseClose, onDrain: async () => {} },
      );
      await responseConstructionPaused.promise;
      await mutationQueue.run(async () => {
        authorized = false;
      });
      releaseResponseConstruction.resolve();
      await expect(response).resolves.toBeUndefined();

      expect(document._readers.users).toHaveBeenCalledTimes(2);
      expect(responseClose).toHaveBeenCalledTimes(1);
      expect(responseSend).not.toHaveBeenCalled();
      expect(responseClose).toHaveBeenCalled();
    },
  );

  function queuedAuthorizationConflictHarness(
    conflictingACL: 'readers' | 'writers',
    settlement: Promise<void>,
  ) {
    const mutationQueue = new InvitationMembershipQueue();
    let conflictingReads = 0;
    const conflictingUsers = jest.fn(async () => {
      if (++conflictingReads === 2) {
        throw new ACLOperationInProgressError(
          'queued authorization conflict',
          settlement,
        );
      }
      return ['requester'];
    });
    const otherUsers = jest.fn(async () => [] as string[]);
    const send = jest.fn((_chunk: Uint8Array) => true);
    const close = jest.fn(async () => undefined);
    const responseStream = { send, close, onDrain: async () => undefined };
    const document = fakeDocument({
      documentPath: '/queued-authorization-conflict',
      _bootstrapLoadApplicationState: 'complete',
      _bootstrapLoadApplicationRevision: 2,
      _encoder: new TextEncoder(),
      _mutationQueue: mutationQueue,
      swarm: fixtureLoadResponderSwarm({ config: { enableSigning: true } }),
      _readers: {
        users: conflictingACL === 'readers' ? conflictingUsers : otherUsers,
      },
      _writers: {
        users: conflictingACL === 'writers' ? conflictingUsers : otherUsers,
      },
      _createLoadResponsePlan: async (request: any) =>
        currentLoadResponse({
          documentId: '/queued-authorization-conflict',
          loadChallenge: request.loadChallenge,
        }),
      _servedFrontier: jest.fn(() => []),
      _signAsWriterUnconditional: jest.fn(async () => 'response-signature'),
      _syncMessageSerializer: {
        serializeSyncMessage: jest.fn(() => new Uint8Array([7])),
      },
      _keychainProvider: { keyIDLength: 1 },
      _keychain: {
        current: jest.fn(async () => [new Uint8Array([1]), {}]),
      },
      _authProvider: {
        nonceBytes: 1,
        verify: jest.fn(async () => true),
        serializePublicKey: async (key: string) => key,
        encrypt: jest.fn(async () => ({
          nonce: new Uint8Array([2]),
          data: new Uint8Array([3]),
        })),
      },
    });
    return {
      mutationQueue,
      conflictingUsers,
      otherUsers,
      send,
      close,
      responseStream,
      document,
    };
  }

  test.each(['readers', 'writers'] as const)(
    'retries a queued %s conflict after settlement without retaining the mutation FIFO',
    async (conflictingACL) => {
      const settled = deferred<void>();
      const {
        mutationQueue,
        conflictingUsers,
        otherUsers,
        send,
        close,
        responseStream,
        document,
      } =
        queuedAuthorizationConflictHarness(conflictingACL, settled.promise);

      const handling = document.handleSecurityAdvertiseRequestData(
        {
          documentId: '/queued-authorization-conflict',
          loadChallenge: fixtureLoadChallenge(),
          signature: 'AAAA',
          responder: fixtureLoadResponder,
        },
        responseStream,
      );
      await waitFor(() => conflictingUsers.mock.calls.length === 2);
      await expect(
        mutationQueue.run(async () => 'released'),
      ).resolves.toBe('released');
      expect(close).not.toHaveBeenCalled();

      settled.resolve();
      await expect(handling).resolves.toBeUndefined();

      expect(conflictingUsers).toHaveBeenCalledTimes(3);
      expect(otherUsers).toHaveBeenCalledTimes(3);
      expect(close).toHaveBeenCalledTimes(1);
      expect(send).toHaveBeenCalled();
    },
  );

  test('does not respond after a queued authorization conflict outlives the handler', async () => {
    const settled = deferred<void>();
    const { mutationQueue, conflictingUsers, send, close, responseStream, document } =
      queuedAuthorizationConflictHarness('readers', settled.promise);
    let active = true;
    const admission = {
      isActive: () => active,
      runMutation: jest.fn(),
    };

    const handling = document.handleSecurityAdvertiseRequestData(
      {
        documentId: '/queued-authorization-conflict',
        loadChallenge: fixtureLoadChallenge(),
        signature: 'AAAA',
        responder: fixtureLoadResponder,
      },
      responseStream,
      admission,
    );
    await waitFor(() => conflictingUsers.mock.calls.length === 2);
    active = false;
    settled.resolve();
    await expect(handling).resolves.toBeUndefined();

    expect(conflictingUsers).toHaveBeenCalledTimes(2);
    expect(send).not.toHaveBeenCalled();
    expect(close).not.toHaveBeenCalled();
    await expect(
      mutationQueue.run(async () => 'released'),
    ).resolves.toBe('released');
  });

  test('poisons an accepted invitation when activation catch-up fails', async () => {
    const close = jest.fn(async () => undefined);
    const continuation = {};
    const document = fakeDocument({
      documentPath: '/failed-invitation-activation',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapLoadApplicationRevision: 1,
      _invitationBootstrapReady: true,
      _activeInvitationBootstrapContinuation: continuation,
      _open: jest.fn(async () => true),
      _loadInvitationCatchUp: jest.fn(async () => false),
      _assertAcceptedInvitationMembership: jest.fn(async () => undefined),
      close,
    });

    await expect(
      document._activateAcceptedInvitationBootstrap(
        '/founder',
        'issuer',
        'reader',
        continuation,
      ),
    ).rejects.toThrow(/catch-up load failed/);

    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(document._bootstrapLoadApplicationRevision).toBe(1);
    expect(close).toHaveBeenCalledTimes(1);
    // The enclosing invitation transaction clears its one-shot capability in
    // `finally`; this direct activation unit test mirrors that handoff before
    // checking the durable post-failure gate.
    document._activeInvitationBootstrapContinuation = undefined;
    expect(() => document._assertNoIncompleteBootstrapLoad()).toThrow(
      /discard this document instance/,
    );
  });

  test('does not publish invitation completion when final membership fails', async () => {
    const close = jest.fn(async () => undefined);
    const continuation = {};
    const complete = jest.fn(async () => undefined);
    const document = fakeDocument({
      documentPath: '/failed-invitation-membership',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapLoadApplicationRevision: 1,
      _invitationBootstrapReady: true,
      _activeInvitationBootstrapContinuation: continuation,
      _open: jest.fn(async () => true),
      _loadInvitationCatchUp: jest.fn(async () => true),
      _assertAcceptedInvitationMembership: jest.fn(async () => {
        throw new Error('final membership rejected');
      }),
      _completeBootstrapStateApplicationUnlocked: complete,
      close,
    });

    await expect(
      document._activateAcceptedInvitationBootstrap(
        '/founder',
        'issuer',
        'reader',
        continuation,
      ),
    ).rejects.toThrow(/final membership rejected/);

    expect(complete).not.toHaveBeenCalled();
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(document._bootstrapLoadApplicationRevision).toBe(1);
    expect(close).toHaveBeenCalledTimes(1);
  });

  test.each(['membership', 'finalization'] as const)(
    'bounds a hung post-catch-up invitation %s with a deadline',
    async (stage) => {
      jest.useFakeTimers();
      try {
        const close = jest.fn(async () => undefined);
        const continuation = {};
        const started = deferred<void>();
        const hung = (): Promise<never> => {
          started.resolve();
          return new Promise<never>(() => {});
        };
        const dispatch = jest.fn();
        const document = fakeDocument({
          documentPath: '/hung-invitation-finalization',
          _bootstrapLoadApplicationState: 'pending',
          _bootstrapLoadApplicationRevision: 1,
          _invitationBootstrapReady: true,
          _activeInvitationBootstrapContinuation: continuation,
          _open: jest.fn(async () => true),
          _loadInvitationCatchUp: jest.fn(async () => true),
          _authProvider: {
            serializePublicKey: jest.fn(async (key: string) => key),
          },
          _userPublicKey: 'recipient',
          _readers: {
            users: jest.fn(
              stage === 'membership'
                ? hung
                : async () => ['recipient'],
            ),
          },
          _writers: { users: jest.fn(async () => ['issuer']) },
          _pendingWelcomes: new Map(),
          _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
          _bootstrapCompactionDeferred: false,
          _prepareDeferredBootstrapRemoteUpdateNotification: jest.fn(hung),
          _dispatchRemoteUpdateHandlers: dispatch,
          close,
        });

        const activation = document._activateAcceptedInvitationBootstrap(
          '/founder',
          'issuer',
          'reader',
          continuation,
        );
        const rejection = expect(activation).rejects.toThrow(
          /finalization deadline exceeded/,
        );
        await started.promise;
        await jest.advanceTimersByTimeAsync(INVITATION_STREAM_TIMEOUT_MS);
        await rejection;

        expect(dispatch).not.toHaveBeenCalled();
        expect(document._bootstrapLoadApplicationState).toBe('pending');
        expect(close).toHaveBeenCalledTimes(1);
      } finally {
        jest.useRealTimers();
      }
    },
  );

  test('publishes invitation completion only after open, catch-up, and final membership', async () => {
    const order: string[] = [];
    const close = jest.fn(async () => undefined);
    const continuationCapability = {};
    const document = fakeDocument({
      documentPath: '/successful-invitation-activation',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapLoadApplicationRevision: 1,
      _invitationBootstrapReady: true,
      _activeInvitationBootstrapContinuation: continuationCapability,
      _hashes: new Set(['HEAD']),
      _computeTopic: jest.fn(() => '/invitation-topic'),
      _keychainProvider: { keyIDLength: 1 },
      _authProvider: { nonceBytes: 1 },
      _syncMessageSerializer: { deserializeSyncMessage: jest.fn() },
      swarm: {
        config: { enableSigning: false },
        registerDocument: jest.fn(() => {
          expect(document._bootstrapLoadApplicationState).toBe('pending');
          order.push('open');
        }),
        heliaNode: {
          libp2p: {
            services: {
              pubsub: {
                addEventListener: jest.fn(),
                subscribe: jest.fn(() => {
                  expect(document._bootstrapLoadApplicationState).toBe(
                    'pending',
                  );
                }),
              },
            },
          },
        },
      },
      _loadInvitationCatchUp: jest.fn(
        async (
          _founder: string,
          _issuer: string,
          _role: string,
          continuation: unknown,
        ) => {
          expect(continuation).toBe(continuationCapability);
          expect(document._bootstrapLoadApplicationState).toBe('pending');
          order.push('catch-up');
          return true;
        },
      ),
      _assertAcceptedInvitationMembership: jest.fn(async () => {
        expect(document._bootstrapLoadApplicationState).toBe('pending');
        order.push('membership');
      }),
      _completeBootstrapStateApplicationUnlocked: jest.fn(async () => {
        expect(document._bootstrapLoadApplicationState).toBe('pending');
        expect(
          document._activeInvitationBootstrapContinuation,
        ).toBeUndefined();
        order.push('complete');
        document._markBootstrapStateApplicationComplete();
      }),
      close,
    });

    await expect(
      document._activateAcceptedInvitationBootstrap(
        '/founder',
        'issuer',
        'reader',
        continuationCapability,
      ),
    ).resolves.toBeUndefined();

    expect(order).toEqual(['open', 'catch-up', 'membership', 'complete']);
    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(document._bootstrapLoadApplicationRevision).toBe(2);
    expect(close).not.toHaveBeenCalled();
  });

  test('retires invitation continuation before deferred handlers observe completion', async () => {
    const continuation = {};
    const stateSeenByHandler: string[] = [];
    let reentrantDocument: unknown;
    let reentrantError: unknown;
    const handler = jest.fn(() => {
      stateSeenByHandler.push(document._bootstrapLoadApplicationState);
      try {
        reentrantDocument = document.document;
      } catch (error) {
        reentrantError = error;
      }
    });
    const currentDocument = { ready: true };
    const document = fakeDocument({
      documentPath: '/invitation-handler-completion',
      _bootstrapLoadApplicationState: 'pending',
      _bootstrapLoadApplicationRevision: 1,
      _invitationBootstrapReady: true,
      _activeInvitationBootstrapContinuation: continuation,
      _open: jest.fn(async () => true),
      _loadInvitationCatchUp: jest.fn(async () => true),
      _assertAcceptedInvitationMembership: jest.fn(async () => undefined),
      _pendingWelcomes: new Map(),
      _bootstrapCompactionDeferred: false,
      _pendingBootstrapRemoteUpdateHashes: new Set(['HEAD']),
      _remoteHandlers: { subscriber: handler },
      _document: currentDocument,
      _readers: {
        users: jest.fn(async () => ['reader']),
        check: jest.fn(async () => false),
      },
      _writers: { users: jest.fn(async () => ['writer']) },
      close: jest.fn(async () => undefined),
    });

    await expect(
      document._activateAcceptedInvitationBootstrap(
        '/founder',
        'issuer',
        'reader',
        continuation,
      ),
    ).resolves.toBeUndefined();

    expect(handler).toHaveBeenCalledTimes(1);
    expect(stateSeenByHandler).toEqual(['complete']);
    expect(reentrantDocument).toBe(currentDocument);
    expect(reentrantError).toBeUndefined();
    expect(document._activeInvitationBootstrapContinuation).toBeUndefined();
    expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(new Set());
  });

  test('bounds invitation catch-up request signing with the stream deadline', async () => {
    jest.useFakeTimers();
    try {
      const continuation = {};
      const signingStarted = deferred<void>();
      const rawStream = {
        abort: jest.fn(),
        close: jest.fn(async () => undefined),
      };
      const sendLoadRequest = jest.fn(async () => true);
      const document = fakeDocument({
        documentPath: '/hung-invitation-signing',
        _bootstrapLoadApplicationState: 'pending',
        _activeInvitationBootstrapContinuation: continuation,
        _encoder: new TextEncoder(),
        swarm: {
          heliaNode: {
            libp2p: {
              dial: jest.fn(async () => ({
                remotePeer: { toString: () => 'founder-peer' },
                newStream: jest.fn(async () => rawStream),
              })),
            },
          },
        },
        _authProvider: {
          sign: jest.fn(() => {
            signingStarted.resolve();
            return new Promise<never>(() => {});
          }),
        },
        _isSigningEnabled: () => true,
        _sendLoadRequestAndSync: sendLoadRequest,
      });
      document._captureLoadSession = async () =>
        fixedLoadSession(document, 'issuer');

      const catchUp = document._loadInvitationCatchUp(
        '/founder',
        'issuer',
        'reader',
        continuation,
      );
      const rejection = expect(catchUp).rejects.toThrow(
        /Invitation stream deadline exceeded/,
      );
      await signingStarted.promise;
      await jest.advanceTimersByTimeAsync(INVITATION_STREAM_TIMEOUT_MS);
      await rejection;

      expect(rawStream.abort).toHaveBeenCalled();
      expect(sendLoadRequest).not.toHaveBeenCalled();
    } finally {
      jest.useRealTimers();
    }
  });

  test('blocks invitation activation and acceptance on a poisoned instance', async () => {
    const computeTopic = jest.fn(() => '/topic');
    const load = jest.fn(async () => true);
    const document = fakeDocument({
      documentPath: '/poisoned-invitation',
      _bootstrapLoadApplicationState: 'pending',
      _invitationBootstrapReady: true,
      _computeTopic: computeTopic,
      load,
    });

    await expect(document.open()).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(
      document.acceptInvitationBootstrap({}, 'issuer', 'reader', '/founder'),
    ).rejects.toThrow(/requires a pristine document instance/);
    await expect(
      document._loadInvitationCatchUp('/founder', 'issuer'),
    ).rejects.toThrow(/discard this document instance/);
    await expect(document.createInvitation({})).rejects.toThrow(
      /discard this document instance/,
    );
    await expect(document.assertCanCreateInitialInvitation()).rejects.toThrow(
      /discard this document instance/,
    );
    expect(computeTopic).not.toHaveBeenCalled();
    expect(load).not.toHaveBeenCalled();
    expect(document._invitationBootstrapReady).toBe(true);
  });

  test('does not notify a pre-bootstrap subscriber when completeness later fails', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: {
        kind: crdtDocumentChangeNode,
        change: { value: 'partial' },
      },
    };
    const handler = jest.fn();
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    document._remoteHandlers.preBootstrap = handler;
    document._writers = { users: jest.fn(async () => []) };
    document._readers = {
      users: jest.fn(async () => []),
      check: jest.fn(async () => false),
    };
    document._pendingWelcomes.set('buffered', {});
    document._drainPendingWelcomesUnlocked = jest.fn(async () => undefined);
    document.swarm.heliaNode = {
      blockstore: {
        get: jest.fn(async function* () {
          yield new Uint8Array([1]);
        }),
      },
    };
    document._changesSerializer = {
      serializeChanges: fixtureSerializeChanges,
      deserializeChanges: jest.fn(() => ({ prefetched: true })),
    };
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        await document._fireOrDeferRemoteUpdateHandlers(['HEAD']);
        return true;
      },
    );
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash),
    ).rejects.toThrow(/completed sync.*not retrievable/);

    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(
      new Set(['HEAD']),
    );
    expect(handler).not.toHaveBeenCalled();
    expect(document._readers.users).not.toHaveBeenCalled();
    expect(document._drainPendingWelcomesUnlocked).not.toHaveBeenCalled();
  });

  test('validates pinned catch-up membership before completion and notification', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      keychainChanges: {},
    };
    const handler = jest.fn();
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    document._document = { value: 'policy-invalid' };
    document._writers = { users: jest.fn(async () => ['unexpected-writer']) };
    document._readers = { users: jest.fn(async () => ['recipient']) };
    document._remoteHandlers.preBootstrap = handler;
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        await document._fireOrDeferRemoteUpdateHandlers(['ACL']);
        document._hashes.add('ACL');
        return true;
      },
    );
    const assertMembership = jest.fn(async () => {
      expect(document._bootstrapLoadApplicationState).toBe('pending');
      throw new Error('invitation membership topology is invalid');
    });

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), stream, new Uint8Array([1]), null, undefined, true, undefined, assertMembership),
    ).rejects.toThrow(/membership topology is invalid/);

    expect(assertMembership).toHaveBeenCalledTimes(1);
    expect(document._bootstrapLoadApplicationState).toBe('pending');
    expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(
      new Set(['ACL']),
    );
    expect(handler).not.toHaveBeenCalled();
  });

  test('cancels a post-EOF invitation catch-up before state application', async () => {
    jest.useFakeTimers();
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      keychainChanges: { providerEncoding: 'one-key' },
    };
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    const commitmentStarted = deferred<void>();
    const releaseCommitment = deferred<void>();
    const backgroundFinished = deferred<void>();
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('EXISTING');
    const commit = jest.fn();
    document._keychain = {
      getKey: jest.fn(() => ({})),
      stateCommitment: jest.fn(async () => new Uint8Array(32).fill(1)),
      prepareMerge: jest.fn(() => ({
        stateCommitment: jest.fn(async () => {
          commitmentStarted.resolve();
          await releaseCommitment.promise;
          return new Uint8Array(32).fill(1);
        }),
        commit,
      })),
      merge: jest.fn(),
    };
    const rawStream = {
      ...stream,
      close: jest.fn(async () => undefined),
      closeRead: jest.fn(async () => undefined),
    };
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);

    try {
      const load = withIssuerPinnedInvitationStream(
        '/ip4/127.0.0.1/tcp/4001',
        async () => rawStream,
        async (openedStream, signal) => {
          try {
            return await document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), openedStream, new Uint8Array([1]), null, undefined, true, 1000, undefined, signal);
          } finally {
            backgroundFinished.resolve();
          }
        },
        25,
      );

      await commitmentStarted.promise;
      jest.advanceTimersByTime(25);
      await expect(load).rejects.toThrow(/deadline exceeded/);
      await backgroundFinished.promise;
      await expect(
        document._mutationQueue.run(async () => 'released'),
      ).resolves.toBe('released');
      releaseCommitment.resolve();

      expect(commit).not.toHaveBeenCalled();
      expect(document._bootstrapLoadApplicationState).toBe('complete');
    } finally {
      consoleError.mockRestore();
      jest.useRealTimers();
    }
  });

  test('keeps a timed-out post-EOF catch-up pending without late notification', async () => {
    jest.useFakeTimers();
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'APPLIED',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { document: 'caught-up' },
      },
    };
    const handler = jest.fn();
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    const topologyStarted = deferred<void>();
    const releaseTopology = deferred<void>();
    const backgroundFinished = deferred<void>();
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('EXISTING');
    document._remoteHandlers.preBootstrap = handler;
    const merge = jest.fn(async () => {
      document._hashes.add('APPLIED');
      document._pendingBootstrapRemoteUpdateHashes.add('APPLIED');
    });
    document._syncDocumentChanges = merge;
    const rawStream = {
      ...stream,
      close: jest.fn(async () => undefined),
      closeRead: jest.fn(async () => undefined),
    };

    try {
      const load = withIssuerPinnedInvitationStream(
        '/ip4/127.0.0.1/tcp/4001',
        async () => rawStream,
        async (openedStream, signal) => {
          try {
            return await document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), openedStream, new Uint8Array([1]), null, undefined, true, 1000, async () => {
                topologyStarted.resolve();
                await releaseTopology.promise;
              }, signal);
          } finally {
            backgroundFinished.resolve();
          }
        },
        25,
      );

      await topologyStarted.promise;
      jest.advanceTimersByTime(25);
      await expect(load).rejects.toThrow(/deadline exceeded/);
      releaseTopology.resolve();
      await backgroundFinished.promise;

      expect(merge).toHaveBeenCalledTimes(1);
      expect(document._bootstrapLoadApplicationState).toBe('pending');
      expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(
        new Set(['APPLIED']),
      );
      expect(handler).not.toHaveBeenCalled();
    } finally {
      jest.useRealTimers();
    }
  });

  test('does not publish completion when the deadline expires while preparing a deferred notification', async () => {
    jest.useFakeTimers();
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'APPLIED',
      changes: {
        kind: crdtDocumentChangeNode,
        change: { document: 'caught-up' },
      },
    };
    const handler = jest.fn();
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    const aclReadStarted = deferred<void>();
    const releaseAclRead = deferred<void>();
    const backgroundFinished = deferred<void>();
    document._bootstrapLoadApplicationState = 'complete';
    document._bootstrapLoadApplicationRevision = 2;
    document._hashes.add('EXISTING');
    document._document = { value: 'partially-applied' };
    document._remoteHandlers.preBootstrap = handler;
    document._readers = {
      users: jest.fn(async () => {
        aclReadStarted.resolve();
        await releaseAclRead.promise;
        return ['reader'];
      }),
      check: jest.fn(async () => false),
    };
    document._writers = { users: jest.fn(async () => ['writer']) };
    document._syncDocumentChanges = jest.fn(async () => {
      document._hashes.add('APPLIED');
      document._pendingBootstrapRemoteUpdateHashes.add('APPLIED');
    });
    const rawStream = {
      ...stream,
      close: jest.fn(async () => undefined),
      closeRead: jest.fn(async () => undefined),
    };

    try {
      const load = withIssuerPinnedInvitationStream(
        '/ip4/127.0.0.1/tcp/4001',
        async () => rawStream,
        async (openedStream, signal) => {
          try {
            return await document._sendLoadRequestAndSync(await loadSessionFixture(document, 'issuer'), openedStream, new Uint8Array([1]), null, undefined, true, 1000, async () => undefined, signal);
          } finally {
            backgroundFinished.resolve();
          }
        },
        25,
      );

      await aclReadStarted.promise;
      jest.advanceTimersByTime(25);
      await expect(load).rejects.toThrow(/deadline exceeded/);
      releaseAclRead.resolve();
      await backgroundFinished.promise;

      expect(document._bootstrapLoadApplicationState).toBe('pending');
      expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(
        new Set(['APPLIED']),
      );
      expect(handler).not.toHaveBeenCalled();
    } finally {
      jest.useRealTimers();
    }
  });

  test('defers buffered Welcome drain while bootstrap state is pending', async () => {
    const scheduleDrain = jest.fn();
    const document = fakeDocument({
      _bootstrapLoadApplicationState: 'pending',
      _readers: { merge: jest.fn() },
      _schedulePendingWelcomeDrain: scheduleDrain,
    });

    await document._mergeReaders({ reader: 'partial' });

    expect(document._readers.merge).toHaveBeenCalledTimes(1);
    expect(scheduleDrain).not.toHaveBeenCalled();
  });

  test('notifies a pre-bootstrap subscriber once and only after completion', async () => {
    const message = {
      documentId: '/load-race',
      signatureContext: 'load-response-v4',
      signature: 'AAAA',
      changeId: 'HEAD',
      tips: ['HEAD'],
      changes: {
        kind: crdtDocumentChangeNode,
        change: { value: 'complete' },
      },
    };
    const completionOrder: string[] = [];
    const receivedHashes: string[][] = [];
    const { document, stream } = signedLoadHarness(
      async () => [],
      async () => true,
      message,
    );
    document._document = { value: 'complete' };
    document._writers = { users: jest.fn(async () => ['writer']) };
    document._readers = {
      users: jest.fn(async () => ['reader']),
      check: jest.fn(async () => false),
    };
    document._remoteHandlers.preBootstrap = jest.fn(
      (_state, _readers, _writers, hashes) => {
        expect(document._bootstrapLoadApplicationState).toBe('complete');
        completionOrder.push('notify');
        receivedHashes.push([...hashes]);
      },
    );
    document._pendingWelcomes.set('buffered', {});
    document._drainPendingWelcomesUnlocked = jest.fn(async () => {
      expect(document._bootstrapLoadApplicationState).toBe('pending');
      completionOrder.push('drain');
      document._pendingWelcomes.clear();
    });
    document.swarm.heliaNode = {
      blockstore: {
        get: jest.fn(async function* () {
          yield new Uint8Array([1]);
        }),
      },
    };
    document._changesSerializer = {
      serializeChanges: fixtureSerializeChanges,
      deserializeChanges: jest.fn(() => ({ prefetched: true })),
    };
    document._syncUnlocked = jest.fn(
      async (
        _message: unknown,
        _verifySignature: boolean,
        _context: string,
        onStateApplicationStart?: () => void,
      ) => {
        onStateApplicationStart?.();
        await document._fireOrDeferRemoteUpdateHandlers(['HEAD']);
        await document._fireOrDeferRemoteUpdateHandlers(['ACL', 'HEAD']);
        document._hashes.add('HEAD');
        return true;
      },
    );
    const expectedTipsHash = await fixtureLoadDigest(document, ['HEAD']);

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), expectedTipsHash),
    ).resolves.toBe(true);

    expect(document._bootstrapLoadApplicationState).toBe('complete');
    expect(completionOrder).toEqual(['drain', 'notify']);
    expect(receivedHashes).toEqual([['HEAD', 'ACL']]);
    expect(document._remoteHandlers.preBootstrap).toHaveBeenCalledTimes(1);
    expect(document._pendingBootstrapRemoteUpdateHashes).toEqual(new Set());
  });

  test('cancels and settles the bounded missing-CID worker pool at the invitation deadline', async () => {
    jest.useFakeTimers();
    const fetchesStarted = deferred<void>();
    const backgroundFinished = deferred<void>();
    let activeFetches = 0;
    let maximumActiveFetches = 0;
    let settledFetches = 0;
    const missingEntries = Array.from({ length: 20 }, (_, index) => [
      `CID-${index}`,
      crdtDocumentChangeNode,
      undefined,
    ]);
    const get = jest.fn((_cid: unknown, options?: { signal?: AbortSignal }) =>
      (async function* () {
        const signal = options?.signal;
        activeFetches += 1;
        maximumActiveFetches = Math.max(
          maximumActiveFetches,
          activeFetches,
        );
        if (activeFetches === 8) fetchesStarted.resolve();
        try {
          await new Promise<void>((_resolve, reject) => {
            if (!signal) throw new Error('missing block fetch signal');
            if (signal.aborted) {
              reject(signal.reason);
              return;
            }
            signal.addEventListener(
              'abort',
              () => reject(signal.reason),
              { once: true },
            );
          });
          yield new Uint8Array([1, 2, 3]);
        } finally {
          activeFetches -= 1;
          settledFetches += 1;
        }
      })(),
    );
    const remoteChange = jest.fn();
    const document = fakeDocument({
      documentPath: '/cancel-missing-cids',
      swarm: { heliaNode: { blockstore: { get } } },
      _bootstrapLoadApplicationState: 'pending',
      _document: {},
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => missingEntries),
      _keychainProvider: { keyIDLength: 1 },
      _keychain: { getKey: jest.fn(() => ({})) },
      _authProvider: {
        nonceBytes: 1,
        decrypt: jest.fn(async () => new Uint8Array([1])),
      },
      _changesSerializer: {
        deserializeChanges: jest.fn(() => ({ value: 'late' })),
      },
      _crdtProvider: { remoteChange },
      _documentChangeCount: 0,
      _changesSinceSnapshot: 0,
      _recentTips: [],
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: {},
    });
    const stream = {
    close: jest.fn(async () => undefined),
      closeRead: jest.fn(async () => undefined),
      abort: jest.fn(),
    };

    try {
      const load = withIssuerPinnedInvitationStream(
        '/ip4/127.0.0.1/tcp/4001',
        async () => stream,
        async (_openedStream, signal) => {
          try {
            await document._syncDocumentChanges(
              'HEAD',
              { kind: crdtDocumentChangeNode },
              {
                signal,
                maxBlockBytes: 64,
                maxAggregateBlockBytes: 64,
              },
            );
          } finally {
            backgroundFinished.resolve();
          }
        },
        25,
      );

      await fetchesStarted.promise;
      jest.advanceTimersByTime(25);
      await expect(load).rejects.toThrow(/deadline exceeded/);
      await backgroundFinished.promise;

      expect(maximumActiveFetches).toBe(8);
      expect(get).toHaveBeenCalledTimes(8);
      expect(settledFetches).toBe(8);
      expect(activeFetches).toBe(0);
      expect(remoteChange).not.toHaveBeenCalled();
      expect(document._hashes).toEqual(new Set());
      expect(document._bootstrapLoadApplicationState).toBe('pending');
      for (const [, options] of get.mock.calls) {
        expect(options?.signal.aborted).toBe(true);
      }
    } finally {
      jest.useRealTimers();
    }
  });

  test('bounds each missing block and the aggregate fetched bytes', async () => {
    const createMissingBlockDocument = (
      entries: Array<[string, string, undefined]>,
      blocks: Record<string, Uint8Array>,
    ) => {
      const remoteChange = jest.fn((state: unknown) => state);
      return fakeDocument({
        documentPath: '/bounded-missing-cids',
        swarm: {
          heliaNode: {
            blockstore: {
              get: jest.fn((cid: { toString(): string }) =>
                (async function* () {
                  yield blocks[cid.toString()]!;
                })(),
              ),
            },
          },
        },
        _bootstrapLoadApplicationState: 'pending',
        _document: {},
        _hashes: new Set<string>(),
        _referencedAncestors: new Set<string>(),
        _lastSyncMessage: undefined,
        _mergeSyncTree: jest.fn(async () => entries),
        _keychainProvider: { keyIDLength: 1 },
        _keychain: { getKey: jest.fn(() => ({})) },
        _authProvider: {
          nonceBytes: 1,
          decrypt: jest.fn(async () => new Uint8Array([7])),
        },
        _changesSerializer: {
          deserializeChanges: jest.fn(() => ({ value: 'bounded' })),
        },
        _crdtProvider: { remoteChange },
        _documentChangeCount: 0,
        _changesSinceSnapshot: 0,
        _recentTips: [],
        _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
        _remoteHandlers: {},
      });
    };

    const oversized = createMissingBlockDocument(
      [['OVERSIZED', crdtDocumentChangeNode, undefined]],
      { OVERSIZED: new Uint8Array(5) },
    );
    await expect(
      oversized._syncDocumentChanges(
        'HEAD',
        { kind: crdtDocumentChangeNode },
        { maxBlockBytes: 4, maxAggregateBlockBytes: 8 },
      ),
    ).rejects.toThrow(/fetch limits exceeded/);
    expect(oversized._crdtProvider.remoteChange).not.toHaveBeenCalled();
    expect(oversized._bootstrapLoadApplicationState).toBe('pending');

    await expect(
      oversized._syncDocumentChanges(
        'HEAD',
        { kind: crdtDocumentChangeNode },
        { maxBlockBytes: 0, maxAggregateBlockBytes: 8 },
      ),
    ).rejects.toThrow(/positive safe integer/);

    const aggregate = createMissingBlockDocument(
      [
        ['FIRST', crdtDocumentChangeNode, undefined],
        ['SECOND', crdtDocumentChangeNode, undefined],
      ],
      {
        FIRST: new Uint8Array(3),
        SECOND: new Uint8Array(3),
      },
    );
    await expect(
      aggregate._syncDocumentChanges(
        'HEAD',
        { kind: crdtDocumentChangeNode },
        { maxBlockBytes: 3, maxAggregateBlockBytes: 5 },
      ),
    ).rejects.toThrow(/fetch limits exceeded/);
    expect(aggregate._hashes.size).toBeLessThanOrEqual(1);
    expect(aggregate._bootstrapLoadApplicationState).toBe('pending');
  });

  test('redacts arbitrary missing-block provider and serializer failures', async () => {
    const secret = 'decrypted-document-secret-sentinel';
    const consoleError = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);
    const document = fakeDocument({
      documentPath: '/redacted-missing-cid',
      _bootstrapLoadApplicationState: 'pending',
      _hashes: new Set<string>(),
      _referencedAncestors: new Set<string>(),
      _lastSyncMessage: undefined,
      _mergeSyncTree: jest.fn(async () => [
        ['SECRET-CID', crdtDocumentChangeNode, undefined],
      ]),
      _getBlock: jest.fn(async () => {
        // A provider may use RangeError for malformed decrypted data. It must
        // remain an ordinary redacted block miss even when load limits are
        // active, rather than being confused with the internal limit sentinel.
        throw new RangeError(secret);
      }),
      _pendingBootstrapRemoteUpdateHashes: new Set<string>(),
      _remoteHandlers: {},
      _refreshLastSyncMessageFromSync: jest.fn(),
      _bootstrapCompactionDeferred: false,
    });

    try {
      await expect(
        document._syncDocumentChanges(
          'HEAD',
          { kind: crdtDocumentChangeNode },
          { maxBlockBytes: 64, maxAggregateBlockBytes: 64 },
        ),
      ).resolves.toBeUndefined();
      expect(consoleError.mock.calls).toEqual([
        [
          'Failed to fetch missing change from blockstore:',
          'SECRET-CID',
        ],
      ]);
      expect(JSON.stringify(consoleError.mock.calls)).not.toContain(secret);
    } finally {
      consoleError.mockRestore();
    }
  });

  test('snapshots all invitation bundle bytes once and rejects shared or forged views', () => {
    const welcomeEpochId = new Uint8Array([1]);
    const sealedWelcome = new Uint8Array([2]);
    const encryptedBootstrap = new Uint8Array([1, 3, 4]);
    let propertyReads = 0;
    const input = {
      welcomeEpochId,
      sealedWelcome,
      encryptedBootstrap,
    };
    const snapshot = snapshotInvitationBootstrapBundle(
      new Proxy(input, {
        get() {
          propertyReads += 1;
          throw new Error('invitation bundle property read must not run');
        },
      }),
      1,
      1,
    );
    welcomeEpochId.fill(9);
    sealedWelcome.fill(9);
    encryptedBootstrap.fill(9);

    expect(propertyReads).toBe(0);
    expect([...snapshot.welcomeEpochId]).toEqual([1]);
    expect([...snapshot.sealedWelcome]).toEqual([2]);
    expect([...snapshot.encryptedBootstrap]).toEqual([1, 3, 4]);

    let getterCalls = 0;
    const accessorBundle = {
      sealedWelcome: new Uint8Array([2]),
      encryptedBootstrap: new Uint8Array([1, 3, 4]),
    } as Record<string, unknown>;
    Object.defineProperty(accessorBundle, 'welcomeEpochId', {
      enumerable: true,
      get() {
        getterCalls += 1;
        return new Uint8Array([1]);
      },
    });
    expect(() =>
      snapshotInvitationBootstrapBundle(
        accessorBundle as unknown as Parameters<
          typeof snapshotInvitationBootstrapBundle
        >[0],
        1,
        1,
      ),
    ).toThrow(/enumerable data properties/);
    expect(getterCalls).toBe(0);

    expect(() =>
      snapshotInvitationBootstrapBundle(
        { ...input, extra: new Uint8Array([5]) } as Parameters<
          typeof snapshotInvitationBootstrapBundle
        >[0],
        1,
        1,
      ),
    ).toThrow(/exactly its three byte fields/);
    expect(() =>
      snapshotInvitationBootstrapBundle(
        new Proxy(input, {
          ownKeys() {
            throw new Error('unstable invitation bundle');
          },
        }),
        1,
        1,
      ),
    ).toThrow(/stable own data properties/);
    expect(() =>
      snapshotInvitationBootstrapBundle(input, 0, 1),
    ).toThrow(/positive safe integer/);

    const validBundle = (): Record<string, unknown> => ({
      welcomeEpochId: new Uint8Array([1]),
      sealedWelcome: new Uint8Array([2]),
      encryptedBootstrap: new Uint8Array([1, 3, 4]),
    });
    for (const [field, length] of [
      ['welcomeEpochId', 1],
      ['sealedWelcome', 1],
      ['encryptedBootstrap', 3],
    ] as const) {
      const sharedBundle = validBundle();
      sharedBundle[field] = new Uint8Array(new SharedArrayBuffer(length));
      expect(() =>
        snapshotInvitationBootstrapBundle(
          sharedBundle as unknown as Parameters<
            typeof snapshotInvitationBootstrapBundle
          >[0],
          1,
          1,
        ),
      ).toThrow(/invalid length or backing buffer/);

      const lookalikeBundle = validBundle();
      lookalikeBundle[field] = {
        byteLength: length,
        buffer: new ArrayBuffer(length),
        0: 1,
      };
      expect(() =>
        snapshotInvitationBootstrapBundle(
          lookalikeBundle as unknown as Parameters<
            typeof snapshotInvitationBootstrapBundle
          >[0],
          1,
          1,
        ),
      ).toThrow(/genuine Uint8Array/);
    }
  });

  test('bounds ordinary document responses before deserialization', async () => {
    const abort = jest.fn();
    const document = fakeDocument({
      swarm: { config: { loadQuorumTimeoutMs: 1000 } },
    });
    const stream = {
      send: jest.fn(() => true),
      onDrain: async () => undefined,
      close: jest.fn(async () => undefined),
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array(MAX_DOCUMENT_LOAD_RESPONSE_SIZE + 1);
      },
      abort,
    };

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
    ).rejects.toThrow(/maximum allowed size/);
    expect(abort).toHaveBeenCalledWith(
      expect.objectContaining({ message: 'Document load response rejected' }),
    );
  });

  test('rejects invalid load byte limits before protocol I/O', async () => {
    const stream = {
      send: jest.fn(() => true),
      onDrain: async () => undefined,
      close: jest.fn(async () => undefined),
      [Symbol.asyncIterator]: async function* () {
        yield new Uint8Array([1]);
      },
      abort: jest.fn(),
    };
    const document = fakeDocument({
      swarm: { config: { loadQuorumTimeoutMs: 1000 } },
    });

    await expect(
      document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1]), null, 0),
    ).rejects.toThrow(/positive safe integer/);
    expect(stream.send).not.toHaveBeenCalled();
  });

  test('aborts a normal load whose peer withholds response EOF', async () => {
    jest.useFakeTimers();
    const abort = jest.fn();
    const document = fakeDocument({
      swarm: { config: { loadQuorumTimeoutMs: 25 } },
    });
    const stream = {
      send: jest.fn(() => true),
      onDrain: async () => undefined,
      close: jest.fn(async () => undefined),
      ...{
        [Symbol.asyncIterator]: () => ({
          next: () => new Promise<IteratorResult<Uint8Array>>(() => {}),
        }),
      },
      abort,
    };

    try {
      const result = expect(
        document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), stream, new Uint8Array([1])),
      ).rejects.toThrow(/response deadline exceeded/);
      await jest.advanceTimersByTimeAsync(25);
      await result;
      expect(abort).toHaveBeenCalledTimes(1);
      expect(abort).toHaveBeenCalledWith(
        expect.objectContaining({
          message: 'Document load response deadline exceeded',
        }),
      );
      expect(jest.getTimerCount()).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  test('completes a load whose large response takes longer than the response timeout to arrive', async () => {
    jest.useFakeTimers();
    try {
      const { document, stream } = signedLoadHarness(
        async () => ['writer'], async () => true,
      );
      document._bootstrapLoadApplicationState = 'complete';
      document._syncUnlocked = jest.fn(async () => true);
      const chunk = new Uint8Array(64 * 1024);
      stream[Symbol.asyncIterator] = async function* () {
        yield new Uint8Array([1, 2]);
        for (let sent = 0; sent < 128; sent++) {
          await new Promise((resolve) => setTimeout(resolve, 60));
          yield chunk;
        }
      };

      const load = document._sendLoadRequestAndSync(
        await loadSessionFixture(document, undefined), stream, new Uint8Array([1]),
      );
      await jest.advanceTimersByTimeAsync(128 * 60);
      await expect(load).resolves.toBe(true);
      expect(document._authProvider.decrypt).toHaveBeenCalledWith(
        expect.objectContaining({ byteLength: 128 * chunk.byteLength }),
        expect.anything(),
        new Uint8Array([2]),
        expect.anything(),
      );
      expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
      expect(stream.abort).not.toHaveBeenCalled();
      expect(jest.getTimerCount()).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  test.each([
    ['trickles its response below the minimum transfer rate', 900, Infinity, 2_000],
    ['stalls partway through its response', 10, 64, 1_000 + 64 * 10],
  ] as const)(
    'stops reading a responder that %s and serves the next load',
    async (_case, gapMs, chunks, boundMs) => {
      jest.useFakeTimers();
      try {
        const { document, stream } = signedLoadHarness(
          async () => ['writer'], async () => true,
        );
        document._bootstrapLoadApplicationState = 'complete';
        document._syncUnlocked = jest.fn(async () => true);
        let aborted = false;
        stream.abort = jest.fn(() => {
          aborted = true;
        });
        const chunk = new Uint8Array(4 * 1024);
        stream[Symbol.asyncIterator] = async function* () {
          yield new Uint8Array([1, 2]);
          for (let sent = 0; sent < chunks && !aborted; sent++) {
            await new Promise((resolve) => setTimeout(resolve, gapMs));
            if (!aborted) yield chunk;
          }
          await new Promise<never>(() => {});
        };

        const load = document._sendLoadRequestAndSync(
          await loadSessionFixture(document, undefined), stream, new Uint8Array([1]),
        );
        const rejected = expect(load).rejects.toThrow(/response deadline exceeded/);
        await jest.advanceTimersByTimeAsync(boundMs);
        await rejected;
        expect(stream.abort).toHaveBeenCalledTimes(1);
        expect(stream.abort).toHaveBeenCalledWith(
          expect.objectContaining({
            message: 'Document load response deadline exceeded',
          }),
        );
        expect(document._syncUnlocked).not.toHaveBeenCalled();

        const next = signedLoadHarness(async () => ['writer'], async () => true);
        await expect(
          document._sendLoadRequestAndSync(
            await loadSessionFixture(document, undefined), next.stream, new Uint8Array([1]),
          ),
        ).resolves.toBe(true);
        expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
      } finally {
        jest.useRealTimers();
      }
    },
  );

  test('bounds a peer that trickles its snapshot-load and doc-load by one budget and tries the next peer', async () => {
    jest.useFakeTimers({ now: 0 });
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const { document, stream: honest } = signedLoadHarness(
        async () => ['writer'], async () => true,
      );
      const [slow, next] = ['peer-a', 'peer-b'].map((id) => ({
        toString: () => `/ip4/127.0.0.1/tcp/4001/p2p/${id}`,
      }));
      const chunk = new Uint8Array(64 * 1024);
      const dials: Array<{ peer: unknown; protocol: string; at: number }> = [];
      const trickles: Array<{ abort: jest.Mock }> = [];
      document.swarm.config.loadQuorumEnabled = false;
      document.swarm.heliaNode.libp2p = {
        dialProtocol: jest.fn(async (peer: unknown, [protocol]: string[]) => {
          dials.push({ peer, protocol, at: Date.now() });
          if (peer === next) return honest;
          let aborted = false;
          const stream = {
            send: jest.fn(() => true),
            onDrain: async () => undefined,
            close: jest.fn(async () => undefined),
            abort: jest.fn(() => {
              aborted = true;
            }),
            [Symbol.asyncIterator]: async function* () {
              while (!aborted) {
                await new Promise((resolve) => setTimeout(resolve, 500));
                if (!aborted) yield chunk;
              }
            },
          };
          trickles.push(stream);
          return stream;
        }),
      };
      Object.assign(document, {
        _bootstrapLoadApplicationState: 'complete',
        _syncUnlocked: jest.fn(async () => true),
        _compactionConfig: { enabled: true },
        _shuffledPeers: jest.fn(async () => [slow, next]),
        _captureLoadSession: () => loadSessionFixture(document, undefined),
        _addressLoadSession: (session: unknown) => session,
        _serializeInitialLoadRequest: async () => new Uint8Array([1]),
      });
      const budgetMs = loadPeerTransferBudgetMs(
        1_000,
        MAX_DOCUMENT_LOAD_RESPONSE_SIZE,
      );

      const load = document.load();
      await jest.advanceTimersByTimeAsync(budgetMs);
      expect(dials.map(({ peer, protocol }) => [peer, protocol])).toEqual([
        [slow, snapshotLoadV4],
        [slow, documentLoadV4],
        [next, snapshotLoadV4],
      ]);
      expect(dials[2].at - dials[0].at).toBeLessThanOrEqual(budgetMs);
      await expect(load).resolves.toBe(true);
      expect(trickles).toHaveLength(2);
      for (const stream of trickles) {
        expect(stream.abort).toHaveBeenCalledTimes(1);
      }
      expect(document._syncUnlocked).toHaveBeenCalledTimes(1);
    } finally {
      log.mockRestore();
      warn.mockRestore();
      jest.useRealTimers();
    }
  });

  test.each([
    ['before the request is sent', 'entry'],
    ['while the request is written', 'write'],
    ['while the response is read', 'read'],
  ] as const)(
    'aborts the load stream at once when its signal aborts %s',
    async (_case, stage) => {
      jest.useFakeTimers();
      try {
        const { document, stream } = signedLoadHarness(
          async () => ['writer'], async () => true,
        );
        document._bootstrapLoadApplicationState = 'complete';
        document._syncUnlocked = jest.fn(async () => true);
        const controller = new AbortController();
        const reason = new Error('Catch-up load deadline exceeded');
        const reached = deferred<void>();
        if (stage === 'write') {
          stream.send = jest.fn(() => false);
          stream.onDrain = () => {
            reached.resolve();
            return new Promise<never>(() => {});
          };
        }
        stream[Symbol.asyncIterator] = async function* () {
          yield new Uint8Array([1, 2]);
          reached.resolve();
          await new Promise<never>(() => {});
        };
        if (stage === 'entry') controller.abort(reason);

        const load = document._sendLoadRequestAndSync(
          await loadSessionFixture(document, undefined),
          stream,
          new Uint8Array([1]),
          null,
          undefined,
          false,
          undefined,
          undefined,
          controller.signal,
        );
        const rejected = expect(load).rejects.toBe(reason);
        if (stage !== 'entry') {
          await reached.promise;
          controller.abort(reason);
        }
        await jest.advanceTimersByTimeAsync(0);
        expect(stream.abort).toHaveBeenCalledTimes(1);
        expect(stream.abort).toHaveBeenCalledWith(reason);
        await rejected;
        expect(stream.send).toHaveBeenCalledTimes(stage === 'entry' ? 0 : 1);
        expect(document._syncUnlocked).not.toHaveBeenCalled();
        expect(jest.getTimerCount()).toBe(0);
      } finally {
        jest.useRealTimers();
      }
    },
  );

  test('fully aborts a completed probe even when the peer response ends early', async () => {
    const rawStream = {
      send: jest.fn(() => true),
      onDrain: jest.fn(async () => undefined),
      close: jest.fn(async () => undefined),
      closeRead: jest.fn(async () => undefined),
      abort: jest.fn(),
      async *[Symbol.asyncIterator]() {
        yield new Uint8Array([0xff]);
      },
    };
    const document = fakeDocument({
      swarm: {
        heliaNode: {
          libp2p: { dialProtocol: jest.fn(async () => rawStream) },
        },
      },
    });

    await expect(
      document._probeSecurityAdvertise(await loadSessionFixture(document, undefined), {}, new Uint8Array([1])),
    ).resolves.toBeNull();
    expect(rawStream.close).toHaveBeenCalledTimes(1);
    expect(rawStream.abort).toHaveBeenCalledTimes(1);
    expect(rawStream.abort).toHaveBeenCalledWith(
      expect.objectContaining({ message: 'security-advertise probe completed' }),
    );
    expect(rawStream.closeRead).not.toHaveBeenCalled();
  });

  test('treats a security advertisement signed for another context as a non-vote', async () => {
    const verify = jest.fn();
    const rawStream = {
      send: jest.fn(() => true),
      onDrain: jest.fn(async () => undefined),
      close: jest.fn(async () => undefined),
      closeRead: jest.fn(async () => undefined),
      abort: jest.fn(),
      async *[Symbol.asyncIterator]() {
        yield new Uint8Array([1, 2, 3]);
      },
    };
    const document = fakeDocument({
      documentPath: '/doc',
      swarm: {
        heliaNode: {
          libp2p: { dialProtocol: jest.fn(async () => rawStream) },
        },
      },
      _keychainProvider: { keyIDLength: 1 },
      _authProvider: {
        nonceBytes: 1,
        decrypt: jest.fn(async () => new Uint8Array([9])),
        verify,
      },
      _keychain: { getKey: jest.fn(() => ({})) },
      _syncMessageSerializer: {
        deserializeSyncMessage: jest.fn(() => ({
          documentId: '/doc',
          signatureContext: 'load-response-v4',
        })),
      },
    });

    await expect(
      document._probeSecurityAdvertise(await loadSessionFixture(document, undefined), {}, new Uint8Array([1])),
    ).resolves.toBeNull();
    expect(verify).not.toHaveBeenCalled();
  });
});

test.each([0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1])(
  'rejects invalid configured response limit %p before stream work',
  async (limit) => {
    const document = fakeDocument({});
    const responseSend = jest.fn();
    const responseClose = jest.fn(async () => undefined);
    await expect(document._sendLoadRequestAndSync(await loadSessionFixture(document, undefined), { send: responseSend, close: responseClose, onDrain: async () => {} }, new Uint8Array([1]), null, limit)).rejects.toThrow(RangeError);
    expect(responseSend).not.toHaveBeenCalled();
    expect(responseClose).not.toHaveBeenCalled();
  },
);

describe('poisoned state and cancellation boundaries', () => {

test('discards deferred and incoming notifications once document state is poisoned', async () => {
  const pending = new Set(['deferred']);
  const notify = jest.fn();
  const document = fakeDocument({
    _bootstrapLoadApplicationState: 'poisoned',
    _pendingBootstrapRemoteUpdateHashes: pending,
    _fireRemoteUpdateHandlers: notify,
  });
  await document._fireOrDeferRemoteUpdateHandlers(['incoming']);
  await document._fireOrDeferRemoteUpdateHandlers(['later']);
  expect(pending.size).toBe(0);
  expect(notify).not.toHaveBeenCalled();
});

test.each([
  ['Readers', 'before invocation'], ['Readers', 'during the merge'],
  ['Readers', 'after the merge settles'], ['Readers', 'at the post-merge check'],
  ['Writers', 'before invocation'], ['Writers', 'during the merge'],
  ['Writers', 'after the merge settles'], ['Writers', 'at the post-merge check'],
] as const)('cancellation of %s %s preserves the mutation boundary', async (kind, phase) => {
  const beforeInvocation = phase === 'before invocation';
  let release!: () => void;
  let entered!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const started = new Promise<void>((resolve) => { entered = resolve; });
  let mutated = false;
  const merge = jest.fn(async () => {
    entered();
    await gate;
    mutated = true;
  });
  const document = fakeDocument({
    documentPath: '/abort-boundary',
    _bootstrapLoadApplicationState: 'pristine',
    _bootstrapLoadApplicationRevision: 0,
    _writerKeysVersion: 0,
    _writerMutationsInFlight: 0,
    _writerPublicationsInFlight: 0,
    _readers: { merge },
    _writers: { merge },
  });
  const controller = new AbortController();
  const cancel = (): void => controller.abort(new Error('cancelled load'));
  if (phase === 'after the merge settles') {
    const awaitACLMerge = document._awaitACLMerge;
    document._awaitACLMerge = async (...args: unknown[]) => {
      const merged = await awaitACLMerge.apply(document, args);
      cancel();
      return merged;
    };
  }
  const assertStillActive =
    phase === 'at the post-merge check'
      ? (): void => {
          if (mutated) cancel();
          if (controller.signal.aborted) throw controller.signal.reason;
        }
      : undefined;
  if (beforeInvocation) cancel();
  if (phase !== 'during the merge') release();
  const result = document[`_merge${kind}`]({}, assertStillActive, controller.signal);
  if (phase === 'during the merge') {
    await started;
    cancel();
  }
  try {
    await expect(result).rejects.toThrow('cancelled load');
    expect(document._bootstrapLoadApplicationState).toBe(beforeInvocation ? 'pristine' : 'poisoned');
    expect(merge).toHaveBeenCalledTimes(beforeInvocation ? 0 : 1);
  } finally {
    release();
  }
  if (!beforeInvocation) {
    await merge.mock.results[0].value;
    expect(mutated).toBe(true);
    expect(() => document._assertDocumentStateNotPoisoned()).toThrow(/discard this document instance/);
  }
});

});


describe('load-response indexed signer work', () => {
  test('does not apply when the selected writer check races an authorization change', async () => {
    const { document, stream } = signedLoadHarness(async () => ['writer'], async () => true);
    document._writers.check = async () => {
      document._writerKeysVersion++;
      return true;
    };
    document._syncUnlocked = jest.fn(async () => true);
    await expect(document._sendLoadRequestAndSync(
      await loadSessionFixture(document), stream, new Uint8Array([1]),
    )).rejects.toThrow(/Writer authorization changed/);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
    expect(document._syncUnlocked).not.toHaveBeenCalled();
  });

  test.each([undefined, 'untrusted-authority'])(
    'rejects a missing or unknown signer authority before crypto (%p)', async (claim) => {
      const { document, stream } = signedLoadHarness(async () => ['writer'], async () => true);
      document._fixtureLoadResponse.signerAuthority = claim;
      document._syncUnlocked = jest.fn(async () => true);
      await expect(document._sendLoadRequestAndSync(
        await loadSessionFixture(document), stream, new Uint8Array([1]),
      )).resolves.toBe(false);
      expect(document._authProvider.verify).not.toHaveBeenCalled();
      expect(document._syncUnlocked).not.toHaveBeenCalled();
    },
  );

  test('a forged response costs one check for a 4096-writer document', async () => {
    const writers = Array.from({ length: 4096 }, (_, i) => `writer-${i}`);
    const { document, stream } = signedLoadHarness(async () => writers, async () => false);
    document._fixtureLoadResponse.signerAuthority = 'fixture-writer-4095';
    document._syncUnlocked = jest.fn(async () => true);
    await expect(document._sendLoadRequestAndSync(
      await loadSessionFixture(document), stream, new Uint8Array([1]),
    )).resolves.toBe(false);
    expect(document._authProvider.verify).toHaveBeenCalledTimes(1);
    expect(document._authProvider.verify.mock.calls[0][1]).toBe('writer-4095');
    expect(document._syncUnlocked).not.toHaveBeenCalled();
  });

  test('an exhausted session does not verify or apply another response', async () => {
    const { document, stream } = signedLoadHarness(async () => ['writer'], async () => true);
    const session = await loadSessionFixture(document);
    while (session.authenticationBudget.reserve(0)) { /* consume this round's attempts */ }
    document._syncUnlocked = jest.fn(async () => true);
    await expect(document._sendLoadRequestAndSync(
      session, stream, new Uint8Array([1]),
    )).resolves.toBe(false);
    expect(document._authProvider.verify).not.toHaveBeenCalled();
    expect(document._syncUnlocked).not.toHaveBeenCalled();
  });
});
