import { from } from '@automerge/automerge';
import type { ConnectionProgress, InvitationOfferV1 } from '@peerborne/core';
import { PeerborneNoteSession } from './peerborne-note.js';

const RELAY_PEER_ID = '12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRcw3UERE';
const LOCAL_PEER_ID = '12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp';
const RELAY_MULTIADDR = `/dns4/relay.peerborne.io/tcp/443/wss/p2p/${RELAY_PEER_ID}`;
const CIRCUIT_ADDR = `${RELAY_MULTIADDR}/p2p-circuit/p2p/${LOCAL_PEER_ID}`;

interface FakePeerborneState {
  connectCalls: number;
  connectRetryDelays: Array<number | undefined>;
  acceptCalls: number;
  connected: boolean;
  connectGate?: {
    promise: Promise<void>;
    resolve: () => void;
    reject: (error: unknown) => void;
  };
  onProgressCallbacks: Array<
    ((event: ConnectionProgress) => void | Promise<void>) | undefined
  >;
}

const peerborneState: FakePeerborneState = {
  connectCalls: 0,
  connectRetryDelays: [],
  acceptCalls: 0,
  connected: false,
  onProgressCallbacks: [],
};

jest.mock('@peerborne/automerge', () => ({
  AutomergeACLProvider: class {},
  AutomergeJSONSerializer: class {},
  AutomergeKeychainProvider: class {},
  AutomergeProvider: class {},
}));

jest.mock('@peerborne/core', () => ({
  MAX_DOCUMENT_CHECKPOINT_BYTES: 64 * 1024 * 1024,
  defaultBootstrapConfig: () => ({}),
  defaultConfig: () => ({}),
  encodeInvitationOffer: () => new Uint8Array([1, 2, 3]),
  decodeInvitationOffer: () => ({
    role: 'editor',
    rendezvous: [CIRCUIT_ADDR],
  }),
  SubtleCrypto: class {
    async serializePublicKey(key: unknown): Promise<string> {
      return String(key);
    }
  },
  Peerborne: class {
    peerId = { toString: () => LOCAL_PEER_ID };
    get peerIds(): string[] {
      return peerborneState.connected ? [RELAY_PEER_ID] : [];
    }
    libp2p = {
      getConnections: () =>
        peerborneState.connected
          ? [
              {
                remotePeer: { toString: () => RELAY_PEER_ID },
                status: 'open',
              },
            ]
          : [],
      getMultiaddrs: () =>
        peerborneState.connected ? [{ toString: () => CIRCUIT_ADDR }] : [],
    };
    async initialize(): Promise<void> {}
    subscribeToPeerConnect(): void {}
    subscribeToPeerDisconnect(): void {}
    unsubscribeFromPeerConnect(): void {}
    unsubscribeFromPeerDisconnect(): void {}
    async stop(): Promise<void> {}
    async connect(
      _addresses: string[],
      options?: {
        retryDelayMs?: number;
        onProgress?: (event: ConnectionProgress) => void | Promise<void>;
      },
    ): Promise<void> {
      peerborneState.connectCalls += 1;
      peerborneState.connectRetryDelays.push(options?.retryDelayMs);
      peerborneState.onProgressCallbacks.push(options?.onProgress);
      if (peerborneState.connectGate) {
        await peerborneState.connectGate.promise;
      }
      peerborneState.connected = true;
    }
    async acceptInvitation(): Promise<unknown> {
      peerborneState.acceptCalls += 1;
      return {
        documentPath: '/notes/accepted',
        document: from({ body: 'accepted' }),
        deliveryFailure: undefined,
        subscribe: jest.fn(),
        subscribeDeliveryState: jest.fn(),
        unsubscribe: jest.fn(),
        unsubscribeDeliveryState: jest.fn(),
        close: jest.fn(async () => undefined),
      };
    }
  },
}));

function deferred() {
  let resolve!: () => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createSessionHarness() {
  const identity = {
    signing: { privateKey: 'founder-priv', publicKey: 'founder' },
    kem: { privateKey: 'kem-priv', publicKey: 'kem-pub' },
    storageKey: 'storage-key',
  };
  const session = new (
    PeerborneNoteSession as unknown as new (
      identity: unknown,
      owner: string,
      relayMultiaddr?: string,
    ) => PeerborneNoteSession
  )(identity, 'founder', RELAY_MULTIADDR);

  const internal = session as unknown as {
    document: Record<string, unknown>;
    membership: {
      founder: boolean;
      canShare: boolean;
      collaborator?: { fingerprint: string; role: 'editor' | 'reader' };
    };
    sharingActive: boolean;
    sharingTimer?: ReturnType<typeof setTimeout>;
    startSharing: () => void;
    persistDocument: (removalPending?: boolean) => Promise<void>;
    refreshMembership: () => Promise<void>;
  };

  let collaborators = ['collab-1'];
  const doc = {
    documentPath: '/notes/test',
    document: { body: 'hello' },
    invitationEpoch: undefined,
    setKemKeyPair: jest.fn(async () => undefined),
    createInvitation: jest.fn(
      async (): Promise<InvitationOfferV1> =>
        ({
          version: 1,
          role: 'editor',
          rendezvous: [CIRCUIT_ADDR],
        }) as unknown as InvitationOfferV1,
    ),
    getWriters: jest.fn(async () => ['founder', ...collaborators]),
    getReaders: jest.fn(async () => ['founder', ...collaborators]),
    removeWriter: jest.fn(async (key: string) => {
      collaborators = collaborators.filter((c) => c !== key);
    }),
    removeReader: jest.fn(async (key: string) => {
      collaborators = collaborators.filter((c) => c !== key);
    }),
    unsubscribe: jest.fn(),
    unsubscribeDeliveryState: jest.fn(),
    close: jest.fn(async () => undefined),
  };

  internal.document = doc;
  internal.membership = { founder: true, canShare: true };
  internal.persistDocument = jest.fn(async () => undefined);
  internal.refreshMembership = jest.fn(async () => undefined);

  return { session, internal, doc };
}

beforeEach(() => {
  peerborneState.connectCalls = 0;
  peerborneState.connectRetryDelays = [];
  peerborneState.acceptCalls = 0;
  peerborneState.connected = false;
  peerborneState.connectGate = undefined;
  peerborneState.onProgressCallbacks = [];
});

test('concurrent startSharing and createInvitation share a single relay connect attempt', async () => {
  peerborneState.connectGate = deferred();
  const { session, internal } = createSessionHarness();

  internal.startSharing();
  const invitePromise = session.createInvitation(
    'editor',
    'https://try.peerborne.io/',
  );

  await new Promise((resolve) => setTimeout(resolve, 10));
  expect(peerborneState.connectCalls).toBe(1);

  peerborneState.connectGate.resolve();
  const result = await invitePromise;
  expect(result.href).toContain('https://try.peerborne.io/');
  expect(peerborneState.connectCalls).toBe(1);
  expect(peerborneState.connectRetryDelays).toEqual([10_000]);

  await session.close();
});

test('createInvitation skips peerborne.connect when the relay is already connected', async () => {
  peerborneState.connected = true;
  const { session } = createSessionHarness();

  const result = await session.createInvitation(
    'editor',
    'https://try.peerborne.io/',
  );
  expect(result.href).toContain('https://try.peerborne.io/');
  expect(peerborneState.connectCalls).toBe(0);

  await session.close();
});

test('removeCollaborator stops periodic sharing when zero collaborators remain without closing relay', async () => {
  peerborneState.connected = true;
  const { session, internal } = createSessionHarness();

  internal.startSharing();
  expect(internal.sharingActive).toBe(true);

  await session.removeCollaborator();
  expect(internal.sharingActive).toBe(false);
  expect(internal.sharingTimer).toBeUndefined();
  expect(peerborneState.connected).toBe(true);

  await session.close();
});

test('acceptInvitation pre-connects to the relay with 10s retry backoff and skips when already connected', async () => {
  const { session, internal } = createSessionHarness();
  internal.document = undefined as unknown as Record<string, unknown>;

  await session.acceptInvitation(new Uint8Array([1, 2, 3]));
  expect(peerborneState.connectCalls).toBe(1);
  expect(peerborneState.connectRetryDelays).toEqual([10_000]);
  expect(peerborneState.acceptCalls).toBe(1);
  await session.close();

  peerborneState.connectCalls = 0;
  peerborneState.acceptCalls = 0;
  peerborneState.connected = true;
  const second = createSessionHarness();
  second.internal.document = undefined as unknown as Record<string, unknown>;
  await second.session.acceptInvitation(new Uint8Array([1, 2, 3]));
  expect(peerborneState.connectCalls).toBe(0);
  expect(peerborneState.acceptCalls).toBe(1);
  await second.session.close();
});
