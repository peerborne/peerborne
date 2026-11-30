import { describe, expect, jest, test } from '@jest/globals';
import { createGroupSecurityDurableAcceptance } from './group-security-durable-acceptance.js';
import type { GroupSecurityDelivery } from './group-security-coordinator.js';
import { isDocumentCatchUpRequestFrame } from './document-catch-up-wire.js';
import { isDocumentRedeliveryFrame } from './document-redelivery-wire.js';
import {
  documentContextsMatch,
  MAX_DOCUMENT_SECURITY_FRAME_BYTES,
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
const push =
  (value: number) =>
  (document: number[]): void => {
    document.push(value);
  };
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const isRequest = (publication: GroupPublication) =>
  isDocumentRedeliveryFrame(publication.data);

async function eventually(
  condition: () => boolean | Promise<boolean>,
  ms = 30_000,
): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; await pause(10))
    if (await condition()) return true;
  return condition();
}

interface OwnFrame {
  readonly context: object;
  readonly sequence: number;
  readonly changes: Uint8Array;
  readonly authorityHead: Uint8Array;
  readonly hash: Uint8Array;
}
interface Engine {
  hasReceivedBacklog(): boolean;
  own?: { context: object; frames: OwnFrame[] };
  receipts: Map<string, { sequence: number; hash: Uint8Array }>;
  options: {
    coordinator: { documentContext: object };
    journal: { pendingPublications(): Promise<readonly Uint8Array[]> };
  };
  frameKey(): Promise<{ material: object; aad: Uint8Array }>;
  authority(context: object): { headId: Uint8Array };
  resealOwn(
    frame: OwnFrame,
    authorityHead: Uint8Array,
    material: object,
    aad: Uint8Array,
  ): Promise<Uint8Array | undefined>;
}
const engine = (document: unknown) =>
  (document as { _coordinated: Engine })._coordinated;
const rows = (document: unknown) =>
  engine(document).options.journal.pendingPublications();

/** Members with PeerIds; member 1's publications reach only a relay. */
async function group(
  members = 3,
  options: { catchUp?: boolean; crdt?: typeof testCRDT } = {},
) {
  const g = await coordinatedGroupFixture(
    options.crdt ?? testCRDT,
    testChanges,
    {
      members,
      peers: true,
      catchUp: options.catchUp ?? false,
    },
  );
  for (let index = 1; index < members; index++) await g.addMember(index);
  for (let index = 0; index < members; index++) await g.open(index);
  // Let the requests sent shortly after open go out first.
  await pause(900);
  g.take();
  g.recipients.set(1, [RELAY]);
  const content = () =>
    g.take().filter((publication) => !isRequest(publication));
  /** A member's redelivery request, taken from the topic. */
  const request = async (index: number) => {
    g.take();
    await g.doc(index).requestSecurityRedelivery();
    const [value] = g.take().filter(isRequest);
    expect(value.sender).toBe(index);
    return value;
  };
  return { g, content, request };
}

describe('coordinated delivery evidence', () => {
  test('a removed member’s PeerId no longer counts as delivery', async () => {
    const { g, content, request } = await group();
    try {
      await g.doc(1).change(push(1));
      for (const publication of content())
        expect(await g.deliver(publication, [2])).toEqual([]);
      g.dispatch(await request(2), 1);
      expect(
        await eventually(async () => (await rows(g.doc(1))).length === 0),
      ).toBe(true);
      // Member 2's PeerId is proven, so handing a frame to it delivers it.
      g.recipients.set(1, [RELAY, groupPeer(2)]);
      await g.doc(1).change(push(2));
      expect(content()).toHaveLength(1);
      expect(await rows(g.doc(1))).toEqual([]);
      await g.coordinators[0].createCommit(
        { changes: [{ kind: 'remove', memberId: g.members[2] }] },
        {
          operationId: g.nextId(),
          requestDigest: g.nextId(),
          action: 'remove',
          subjectId: g.members[2],
        },
      );
      let delivery!: GroupSecurityDelivery;
      await g.coordinators[0].flushOutbox(async (pending) => {
        delivery = pending;
        return createGroupSecurityDurableAcceptance(pending);
      });
      await g.coordinators[1].applyCommit(
        delivery.commit!,
        delivery.controlRecord,
        [],
      );
      g.roster.splice(2, 1);
      const record = await g.signRoster();
      await g.applyRole(record, [0, 1]);
      g.take();
      // Member 2's node stays connected after its removal.
      await g.doc(1).change(push(3));
      expect(content().length).toBeGreaterThan(0);
      expect(await rows(g.doc(1))).toHaveLength(1);
    } finally {
      await g.close();
    }
  }, 120_000);

  test('a forked head neither releases frames nor gets them resent', async () => {
    const { g, content, request } = await group(2);
    try {
      for (const value of [1, 2, 3]) await g.doc(1).change(push(value));
      const sent = content();
      for (const publication of sent.slice(0, 2))
        expect(await g.deliver(publication, [0])).toEqual([]);
      const writer = bytesToHex(g.members[1]);
      const receipts = engine(g.doc(0)).receipts;
      const accepted = receipts.get(writer)!;
      expect(accepted.sequence).toBe(2);
      receipts.set(writer, {
        sequence: 2,
        hash: crypto.getRandomValues(new Uint8Array(32)),
      });
      g.dispatch(await request(0), 1);
      await pause(500);
      expect(content()).toEqual([]);
      expect(await rows(g.doc(1))).toHaveLength(1);
      receipts.set(writer, accepted);
      await pause(2_100);
      g.dispatch(await request(0), 1);
      expect(
        await eventually(() =>
          g.publications.some((publication) => !isRequest(publication)),
        ),
      ).toBe(true);
      const resent = content();
      expect(resent).toHaveLength(1);
      expect(await g.deliver(resent[0], [0])).toEqual([]);
      expect(g.doc(0).document).toEqual([1, 2, 3]);
      // A head at the author's latest frame with another hash releases nothing.
      const head = receipts.get(writer)!;
      receipts.set(writer, {
        sequence: 3,
        hash: crypto.getRandomValues(new Uint8Array(32)),
      });
      await pause(2_100);
      g.dispatch(await request(0), 1);
      await pause(500);
      expect(await rows(g.doc(1))).toHaveLength(1);
      receipts.set(writer, head);
      await pause(2_100);
      g.dispatch(await request(0), 1);
      expect(
        await eventually(async () => (await rows(g.doc(1))).length === 0),
      ).toBe(true);
    } finally {
      await g.close();
    }
  }, 120_000);

  test('stale or replayed requests release nothing', async () => {
    const { g, content, request } = await group(2);
    try {
      for (const value of [1, 2]) await g.doc(1).change(push(value));
      for (const publication of content())
        expect(await g.deliver(publication, [0])).toEqual([]);
      const now = Date.now();
      const clock = jest.spyOn(Date, 'now').mockReturnValue(now - 61_000);
      let stale: GroupPublication;
      try {
        stale = await request(0);
      } finally {
        clock.mockRestore();
      }
      const covering = await request(0);
      // A newer request without member 1's head makes the covering one a replay.
      const writer = bytesToHex(g.members[1]);
      const receipts = engine(g.doc(0)).receipts;
      const accepted = receipts.get(writer)!;
      receipts.delete(writer);
      await pause(5);
      const newer = await request(0);
      receipts.set(writer, accepted);
      // Each request is handled before the next is sent.
      for (const value of [stale, newer, covering]) {
        g.dispatch(value, 1);
        expect(
          await eventually(() => !engine(g.doc(1)).hasReceivedBacklog()),
        ).toBe(true);
      }
      expect(g.doc(1).securityRedeliveryStaleRequests).toBe(1);
      expect(await rows(g.doc(1))).toHaveLength(1);
      g.dispatch(await request(0), 1);
      expect(
        await eventually(async () => (await rows(g.doc(1))).length === 0),
      ).toBe(true);
    } finally {
      await g.close();
    }
  }, 120_000);

  test('never reseals a frame bound to an earlier context or authority, or one that does not hash to its content', async () => {
    const { g, content, request } = await group(2);
    try {
      g.recipients.delete(1);
      for (const value of [1, 2]) await g.doc(1).change(push(value));
      for (const publication of content())
        expect(await g.deliver(publication, [0])).toEqual([]);
      const author = engine(g.doc(1));
      const earlier = author.own!;
      const renewal = await g.renew();
      await g.applyRenewal(0, renewal);
      await g.applyRenewal(1, renewal);
      for (const value of [3, 4]) await g.doc(1).change(push(value));
      content();
      const current = author.own!;
      expect(documentContextsMatch(current.context, earlier.context)).toBe(
        false,
      );
      // A stale store of own frames is never resent under the current key.
      author.own = earlier;
      const reseal = jest.spyOn(author, 'resealOwn');
      g.dispatch(await request(0), 1);
      await pause(500);
      expect(content()).toEqual([]);
      expect(
        reseal.mock.calls.filter(
          ([frame]) => !documentContextsMatch(frame.context, current.context),
        ),
      ).toEqual([]);
      reseal.mockRestore();
      author.own = current;
      const { material, aad } = await author.frameKey();
      const head = author.authority(
        author.options.coordinator.documentContext,
      ).headId;
      const [first] = current.frames;
      for (const frame of [
        earlier.frames[0],
        { ...first, authorityHead: new Uint8Array(32).fill(7) },
        { ...first, changes: new TextEncoder().encode('[9]') },
      ])
        await expect(
          author.resealOwn(frame, head, material, aad),
        ).resolves.toBeUndefined();
      const resealed = await author.resealOwn(first, head, material, aad);
      expect(resealed).toBeInstanceOf(Uint8Array);
      expect(await g.doc(0).receiveSecurityFrame(resealed!)).toBe(true);
    } finally {
      await g.close();
    }
  }, 120_000);

  test('keeps an answer of resealed frames within its byte bound', async () => {
    const { g, content, request } = await group(2);
    try {
      const large =
        (offset: number) =>
        (document: number[]): void => {
          for (let index = 0; index < 1_000; index++)
            document.push(1e15 + offset * 1_000 + index);
        };
      for (let round = 0; round < 60; round++)
        await g.doc(1).change(large(round));
      content();
      // Retained ciphertext is gone after a restart, so every frame is resealed.
      await g.doc(1).close();
      await g.open(1);
      await pause(300);
      content();
      let answers = 0;
      for (
        const end = Date.now() + 90_000;
        g.doc(0).document.length < 60 * 1_000 && Date.now() < end;
      ) {
        g.dispatch(await request(0), 1);
        expect(
          await eventually(() =>
            g.publications.some((publication) => !isRequest(publication)),
          ),
        ).toBe(true);
        // A loaded runner can split an answer; that only costs a round.
        for (let seen = -1; g.publications.length !== seen; await pause(500))
          seen = g.publications.length;
        const answer = content();
        answers++;
        // The bytes bound, not the 64-frame cap, ends each answer.
        expect(answer.length).toBeLessThan(60);
        expect(
          answer.reduce((sum, { data }) => sum + data.length, 0),
        ).toBeLessThanOrEqual(MAX_DOCUMENT_SECURITY_FRAME_BYTES);
        for (const publication of answer)
          expect(await g.deliver(publication, [0])).toEqual([]);
        await pause(2_100);
      }
      expect(g.doc(0).document).toHaveLength(60 * 1_000);
      expect(answers).toBeGreaterThan(1);
    } finally {
      await g.close();
    }
  }, 180_000);

  test('acknowledgments do not keep a replica from asking the controller for held frames', async () => {
    const mergingCRDT: typeof testCRDT = {
      ...testCRDT,
      createDocumentSession(initial) {
        const session = testCRDT.createDocumentSession!(initial);
        return Object.assign(session, {
          prepareMergeSnapshot: (snapshot: number[]) =>
            session.prepareSnapshot!([
              ...new Set([...session.document, ...snapshot]),
            ]),
        });
      },
    };
    const { g } = await group(3, { catchUp: true, crdt: mergingCRDT });
    try {
      g.recipients.delete(1);
      const flood = async (until: () => boolean) => {
        for (const end = Date.now() + 10_000; !until() && Date.now() < end;) {
          for (const publication of g.take())
            for (const index of [0, 1, 2])
              if (index !== publication.sender) g.dispatch(publication, index);
          await pause(50);
        }
      };
      for (const index of [0, 1, 2]) await g.doc(index).change(push(-index));
      await flood(
        () =>
          [0, 1, 2].every((index) => g.doc(index).document.length === 3) &&
          [1, 2].every(
            (index) =>
              !(
                engine(g.doc(index)) as unknown as {
                  needsJoinCatchUp(): boolean;
                }
              ).needsJoinCatchUp(),
          ),
      );
      await pause(1_500);
      g.take();
      // Member 2 misses more of member 1's frames than member 0 retains.
      for (let value = 1; value <= 70; value++) {
        await g.doc(1).change(push(value));
        for (const publication of g.take())
          if (!isRequest(publication)) await g.deliver(publication, [0]);
      }
      await g.doc(1).change(push(71));
      for (const publication of g.take())
        if (!isRequest(publication)) await g.deliver(publication, [0, 2]);
      // Member 1 is unreachable, and member 0 keeps editing.
      let checkpoints = 0,
        next = 100,
        edited = 0;
      for (
        const end = Date.now() + 60_000;
        checkpoints === 0 && Date.now() < end;
      ) {
        if (Date.now() - edited > 400) {
          edited = Date.now();
          await g.doc(0).change(push(next++));
        }
        for (const publication of g.take()) {
          if (publication.sender === 1) continue;
          if (
            publication.sender === 2 &&
            isDocumentCatchUpRequestFrame(publication.data)
          )
            checkpoints++;
          g.dispatch(publication, publication.sender === 0 ? 2 : 0);
        }
        await pause(50);
      }
      expect(checkpoints).toBeGreaterThan(0);
    } finally {
      await g.close();
    }
  }, 180_000);
});
