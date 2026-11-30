import { expect, jest, test } from '@jest/globals';
import fc from 'fast-check';
import { isDocumentRedeliveryFrame } from './document-redelivery-wire.js';
import {
  documentFrameNonce,
  splitDocumentPublication,
} from './document-security-wire.js';
import { bytesToHex } from './internal/hex.js';
import { testCRDT, testChanges } from './__testutils__/coordinated-document.js';
import {
  coordinatedGroupFixture,
  groupPeer,
  type GroupPublication,
} from './__testutils__/coordinated-group.js';

jest.mock('it-pipe', () => ({ pipe: jest.fn() }), { virtual: true });
jest.mock('libp2p', () => ({}), { virtual: true });
jest.mock('multiformats', () => ({ CID: class {} }), { virtual: true });
jest.mock('@helia/unixfs', () => ({ unixfs: jest.fn() }), { virtual: true });
jest.mock(
  '@libp2p/gossipsub',
  () => ({
    TopicValidatorResult: {
      Accept: 'accept',
      Ignore: 'ignore',
      Reject: 'reject',
    },
  }),
  { virtual: true },
);
jest.mock('@libp2p/peer-id', () => ({ peerIdFromString: jest.fn() }), {
  virtual: true,
});
jest.mock('@multiformats/multiaddr', () => ({ multiaddr: jest.fn() }), {
  virtual: true,
});
jest.mock('./helia-node.js', () => ({ createAndStartHeliaNode: jest.fn() }));
jest.mock('./peerborne-config.js', () => ({
  defaultBootstrapConfig: jest.fn(),
  defaultConfig: jest.fn(),
}));

const RELAY = '12D3KooWTestRelay';
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const isRequest = (publication: GroupPublication) =>
  isDocumentRedeliveryFrame(publication.data);

type Command =
  | { readonly kind: 'edit'; readonly lost: boolean }
  | { readonly kind: 'request' }
  | { readonly kind: 'restart' }
  | { readonly kind: 'route'; readonly member: boolean };

const command: fc.Arbitrary<Command> = fc.oneof(
  {
    weight: 6,
    arbitrary: fc.record({
      kind: fc.constant('edit' as const),
      lost: fc.boolean(),
    }),
  },
  { weight: 2, arbitrary: fc.constant({ kind: 'request' as const }) },
  { weight: 2, arbitrary: fc.constant({ kind: 'restart' as const }) },
  {
    weight: 1,
    arbitrary: fc.record({
      kind: fc.constant('route' as const),
      member: fc.boolean(),
    }),
  },
);

interface Engine {
  hasReceivedBacklog(): boolean;
  receipts: Map<string, { sequence: number }>;
  held?: { frames: { author: string; sequence: number }[] };
  own?: { frames: { sequence: number; nonce?: Uint8Array }[] };
  options: {
    journal: { pendingPublications(): Promise<readonly Uint8Array[]> };
  };
}
const engine = (document: unknown) =>
  (document as { _coordinated: Engine })._coordinated;

test('a writer reaching only a relay keeps each frame queued until a member holds it, and resends every one', async () => {
  const clock = { now: Date.now() };
  const now = jest.spyOn(Date, 'now').mockImplementation(() => clock.now);
  try {
    await fc.assert(
      fc.asyncProperty(
        fc.array(command, { minLength: 1, maxLength: 24 }),
        async (commands) => {
          const g = await coordinatedGroupFixture(testCRDT, testChanges, {
            members: 2,
            peers: true,
          });
          try {
            await g.addMember(1);
            await g.open(0);
            await g.open(1);
            await pause(20);
            g.take();
            const writer = bytesToHex(g.members[1]);
            let route: 'relay' | 'member' = 'relay';
            const routes = () =>
              g.recipients.set(
                1,
                route === 'member' ? [RELAY, groupPeer(0)] : [RELAY],
              );
            routes();
            const values: number[] = [];
            // Wait for the writer to finish handling what it was sent and for
            // its publications to stop. A late answer only costs a round below.
            const settle = async () => {
              let seen = -1;
              while (
                g.publications.length !== seen ||
                engine(g.doc(1)).hasReceivedBacklog()
              ) {
                seen = g.publications.length;
                await pause(50);
              }
            };
            const forward = async (delivered: boolean) => {
              await settle();
              for (const publication of g.take())
                if (
                  publication.sender === 1 &&
                  !isRequest(publication) &&
                  (delivered || route === 'member')
                )
                  expect(await g.deliver(publication, [0])).toEqual([]);
            };
            const ask = async () => {
              clock.now += 2_100;
              await settle();
              g.take();
              await g.doc(0).requestSecurityRedelivery();
              const [request] = g.take().filter(isRequest);
              g.dispatch(request, 1);
              await forward(true);
            };
            const holds = (sequence: number) =>
              (engine(g.doc(0)).receipts.get(writer)?.sequence ?? 0) >=
                sequence ||
              (engine(g.doc(0)).held?.frames.some(
                (frame) =>
                  frame.author === writer && frame.sequence === sequence,
              ) ??
                false);
            const check = async () => {
              const queued = new Set(
                (await engine(g.doc(1)).options.journal.pendingPublications())
                  .flatMap((row) => splitDocumentPublication(row))
                  .map((frame) => bytesToHex(documentFrameNonce(frame))),
              );
              for (const frame of engine(g.doc(1)).own?.frames ?? [])
                if (frame.nonce)
                  expect(
                    queued.has(bytesToHex(frame.nonce)) ||
                      holds(frame.sequence),
                  ).toBe(true);
            };
            for (const step of commands) {
              if (step.kind === 'edit') {
                const value = values.length + 1;
                values.push(value);
                await g.doc(1).change((document) => {
                  document.push(value);
                });
                await forward(!step.lost);
              } else if (step.kind === 'request') await ask();
              else if (step.kind === 'restart') {
                await g.doc(1).close();
                await g.open(1);
                await forward(false);
              } else {
                route = step.member ? 'member' : 'relay';
                routes();
              }
              await check();
            }
            route = 'relay';
            routes();
            // Ask until the conditions hold, within a deadline in real time:
            // the clock is mocked, and a loaded runner can delay any answer.
            const deadline = performance.now() + 60_000;
            while (
              g.doc(0).document.length < values.length &&
              performance.now() < deadline
            )
              await ask();
            expect(g.doc(0).document).toEqual(values);
            // Member 0's heads release every queued frame.
            const rows = () =>
              engine(g.doc(1)).options.journal.pendingPublications();
            do await ask();
            while ((await rows()).length !== 0 && performance.now() < deadline);
            expect(await rows()).toEqual([]);
          } finally {
            await g.close();
          }
        },
      ),
      {
        seed: 202611291,
        numRuns: 16,
        examples: [
          [
            [
              { kind: 'edit', lost: true },
              { kind: 'restart' },
              { kind: 'edit', lost: false },
            ],
          ],
        ],
      },
    );
  } finally {
    now.mockRestore();
  }
}, 600_000);
