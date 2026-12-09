import { afterEach, describe, expect, jest, test } from '@jest/globals';

jest.mock('it-pipe', () => ({ pipe: jest.fn() }), { virtual: true });
jest.mock('libp2p', () => ({}), { virtual: true });
jest.mock('@libp2p/peer-id', () => ({ peerIdFromString: jest.fn() }), {
  virtual: true,
});
jest.mock(
  '@multiformats/multiaddr',
  () => ({ multiaddr: jest.fn((value: string) => value) }),
  { virtual: true },
);
jest.mock('./peerborne-config.js', () => ({
  defaultBootstrapConfig: jest.fn(),
  defaultConfig: jest.fn(),
}));
jest.mock('./peerborne-document.js', () => ({
  PeerborneDocument: class {},
}));
jest.mock('./helia-node.js', () => ({
  createAndStartHeliaNode: jest.fn(),
}));

import { Peerborne } from './peerborne.js';
import { createAndStartHeliaNode } from './helia-node.js';
import type { PeerborneConfig } from './peerborne-config.js';

type Swarm = Peerborne<unknown, unknown, unknown, unknown, unknown, unknown>;

const config: PeerborneConfig = {
  helia: {},
  pubsubDocumentPrefix: '/peerborne',
};

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((fulfill) => {
    resolve = fulfill;
  });
  return { promise, resolve };
}

function startedNode(events: string[], nodeStopped?: Promise<void>) {
  return {
    heliaNode: {
      libp2p: {
        addEventListener: jest.fn(),
        handle: jest.fn(async () => {}),
        peerId: 'peer',
      },
      stop: jest.fn(async () => {
        await nodeStopped;
        events.push('node stop');
      }),
    },
    openedStores: [
      {
        open: async () => {},
        close: async () => {
          events.push('store close');
        },
      },
    ],
  };
}

async function initialized(
  node: ReturnType<typeof startedNode>,
): Promise<Swarm> {
  const peerborne: Swarm = new Peerborne(
    { id: 'private' },
    { id: 'public' },
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
  );
  jest.mocked(createAndStartHeliaNode).mockResolvedValueOnce(node as never);
  await peerborne.initialize(config);
  return peerborne;
}

function openDocument(
  peerborne: Swarm,
  path: string,
  events: string[],
  failure?: Error,
): void {
  const document = {
    close: jest.fn(async () => {
      events.push(`close ${path}`);
      if (failure) throw failure;
      peerborne.unregisterDocument(path, document as never);
    }),
  };
  peerborne.registerDocument(path, document as never);
}

describe('Peerborne.stop()', () => {
  jest.spyOn(console, 'log').mockImplementation(() => {});
  afterEach(() => {
    jest.mocked(createAndStartHeliaNode).mockReset();
  });

  test('closes open documents before stopping the node and its stores', async () => {
    const events: string[] = [];
    const peerborne = await initialized(startedNode(events));
    openDocument(peerborne, '/a', events);
    openDocument(peerborne, '/b', events);

    await peerborne.stop();

    expect(events).toEqual(['close /a', 'close /b', 'node stop', 'store close']);
    expect(() => peerborne.heliaNode).toThrow(/not initialized/);
    expect(peerborne.peerIds).toEqual([]);
    expect(peerborne.hasLocalDocument('/a')).toBe(false);
  });

  test('does nothing before initialize() or after a completed stop', async () => {
    const events: string[] = [];
    const node = startedNode(events);
    const peerborne = await initialized(node);
    const unstarted: Swarm = new Peerborne(
      { id: 'private' },
      { id: 'public' },
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    await expect(unstarted.stop()).resolves.toBeUndefined();
    await peerborne.stop();
    await peerborne.stop();

    expect(node.heliaNode.stop).toHaveBeenCalledTimes(1);
    expect(events).toEqual(['node stop', 'store close']);
  });

  test('shares one shutdown between concurrent calls', async () => {
    const events: string[] = [];
    const nodeStopped = deferred();
    const node = startedNode(events, nodeStopped.promise);
    const peerborne = await initialized(node);

    const first = peerborne.stop();
    const second = peerborne.stop();
    nodeStopped.resolve();
    await Promise.all([first, second]);

    expect(node.heliaNode.stop).toHaveBeenCalledTimes(1);
    expect(events).toEqual(['node stop', 'store close']);
  });

  test('stops the node when a document fails to close and reports the failure', async () => {
    const events: string[] = [];
    const peerborne = await initialized(startedNode(events));
    const failure = new Error('test close failed');
    openDocument(peerborne, '/a', events, failure);
    openDocument(peerborne, '/b', events);

    const error = await peerborne.stop().catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(AggregateError);
    expect((error as AggregateError).errors).toEqual([failure]);
    expect(events).toEqual(['close /a', 'close /b', 'node stop', 'store close']);
    expect(peerborne.hasLocalDocument('/a')).toBe(false);
    jest
      .mocked(createAndStartHeliaNode)
      .mockResolvedValueOnce(startedNode([]) as never);
    await expect(peerborne.initialize(config)).resolves.toBeUndefined();
  });

  test('rejects initialize() and document registration while stopping', async () => {
    const events: string[] = [];
    const nodeStopped = deferred();
    const peerborne = await initialized(startedNode(events, nodeStopped.promise));

    const stopping = peerborne.stop();

    await expect(peerborne.initialize(config)).rejects.toThrow(
      /stop\(\) is active/,
    );
    expect(() => peerborne.registerDocument('/late', {} as never)).toThrow(
      /stop\(\) is active/,
    );
    nodeStopped.resolve();
    await stopping;
    expect(peerborne.hasLocalDocument('/late')).toBe(false);
    expect(createAndStartHeliaNode).toHaveBeenCalledTimes(1);
  });

  test('rejects while initialize() is active', async () => {
    const events: string[] = [];
    const node = startedNode(events);
    const peerborne = await initialized(node);
    const nodeStarted = deferred();
    jest
      .mocked(createAndStartHeliaNode)
      .mockReturnValueOnce(nodeStarted.promise.then(() => node) as never);

    const initialization = peerborne.initialize(config);

    await expect(peerborne.stop()).rejects.toThrow(/initialization is active/);
    nodeStarted.resolve();
    await initialization;
  });

  test('rejects while invitation acceptance is active', async () => {
    const events: string[] = [];
    const node = startedNode(events);
    const peerborne = await initialized(node);
    (peerborne as any)._pendingInvitationDocuments.set('/pending', {});

    await expect(peerborne.stop()).rejects.toThrow(
      /invitation acceptance is active/,
    );
    expect(node.heliaNode.stop).not.toHaveBeenCalled();
  });
});
