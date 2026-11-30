import { describe, expect, jest, test } from '@jest/globals';
import { isDocumentRedeliveryFrame } from './document-redelivery-wire.js';
import { splitDocumentPublication } from './document-security-wire.js';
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
const range = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, index) => from + index);
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const isRequest = (publication: GroupPublication) =>
  isDocumentRedeliveryFrame(publication.data);

async function eventually(
  condition: () => boolean | Promise<boolean>,
  ms = 5_000,
): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; await pause(10))
    if (await condition()) return true;
  return condition();
}

const rows = (document: unknown) =>
  (
    document as {
      _coordinated: {
        options: {
          journal: { pendingPublications(): Promise<readonly Uint8Array[]> };
        };
      };
    }
  )._coordinated.options.journal.pendingPublications();

/** Members with PeerIds; member 1's publications reach only a relay. */
async function group(members = 3) {
  const g = await coordinatedGroupFixture(testCRDT, testChanges, {
    members,
    peers: true,
  });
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
  /**
   * Wait for an answer to start, then for it to stop. A loaded runner can
   * split an answer, which only costs the callers another round.
   */
  const answered = async (ms = 30_000) => {
    await eventually(
      () => g.publications.some((value) => !isRequest(value)),
      ms,
    );
    for (let seen = -1; g.publications.length !== seen; await pause(500))
      seen = g.publications.length;
  };
  /** Ask `author` for what `index` lacks and deliver the answer to it. */
  const redeliver = async (index: number, author: number) => {
    g.dispatch(await request(index), author);
    await answered();
    const answer = content();
    for (const publication of answer)
      expect(await g.deliver(publication, [index])).toEqual([]);
    return answer;
  };
  return { g, content, request, redeliver, answered };
}

describe('coordinated delivery through a relay', () => {
  test('keeps frames only a relay took until a member shows it holds them, without sending them again', async () => {
    const { g, content, request } = await group();
    try {
      for (const value of [1, 2, 3]) await g.doc(1).change(push(value));
      // Each edit joins the queued publication, and only its new frame is sent.
      const sent = content();
      expect(
        sent.map(({ data }) => splitDocumentPublication(data).length),
      ).toEqual([1, 1, 1]);
      const queued = await rows(g.doc(1));
      expect(queued).toHaveLength(1);
      expect(splitDocumentPublication(queued[0])).toHaveLength(3);
      await expect(g.doc(1).retrySecurityPublications()).resolves.toEqual({
        sent: 0,
        pending: true,
        dropped: 0,
      });
      expect(content()).toEqual([]);
      for (const publication of sent)
        expect(await g.deliver(publication, [0])).toEqual([]);
      expect(g.doc(0).document).toEqual([1, 2, 3]);
      const shown = await request(0);
      // The relay forwarding a member's request under its own PeerId proves nothing.
      g.dispatch(shown, 1, RELAY);
      await pause(300);
      expect(await rows(g.doc(1))).toHaveLength(1);
      g.dispatch(shown, 1);
      expect(
        await eventually(
          async () => (await rows(g.doc(1))).length === 0,
          30_000,
        ),
      ).toBe(true);
      await expect(g.doc(1).retrySecurityPublications()).resolves.toEqual({
        sent: 0,
        pending: false,
        dropped: 0,
      });
      // Member 0's PeerId is now proven, so handing a frame to it delivers it.
      g.recipients.set(1, [RELAY, groupPeer(0)]);
      await g.doc(1).change(push(4));
      expect(await rows(g.doc(1))).toEqual([]);
      expect(content()).toHaveLength(1);
    } finally {
      await g.close();
    }
  }, 60_000);

  test('resends frames only a relay took from its journal after a restart past a checkpoint', async () => {
    const { g, content, request, redeliver } = await group();
    try {
      const values = range(1, 200);
      for (const value of values) await g.doc(1).change(push(value));
      content();
      await g.doc(1).close();
      await g.open(1);
      // The reopened outbox is handed to the relay again, which loses it.
      expect(await eventually(() => content().length === 1, 30_000)).toBe(true);
      expect(await rows(g.doc(1))).toHaveLength(1);
      let rounds = 0;
      for (
        const end = Date.now() + 90_000;
        g.doc(0).document.length < values.length && Date.now() < end;
        rounds++
      ) {
        await redeliver(0, 1);
        // Past the author's interval between answers to one member.
        await pause(2_100);
      }
      expect(g.doc(0).document).toEqual(values);
      // One answer carries at most 64 frames.
      expect(rounds).toBeGreaterThanOrEqual(4);
      g.dispatch(await request(0), 1);
      expect(
        await eventually(
          async () => (await rows(g.doc(1))).length === 0,
          30_000,
        ),
      ).toBe(true);
    } finally {
      await g.close();
    }
  }, 180_000);

  test('re-signs frames only a relay took after a peer frame was accepted', async () => {
    const { g, content } = await group(2);
    try {
      await g.doc(1).change(push(1));
      await g.doc(1).change(push(2));
      content();
      await g.doc(0).change(push(10));
      for (const publication of content())
        expect(await g.deliver(publication, [1])).toEqual([]);
      const renewal = await g.renew();
      await g.applyRenewal(0, renewal);
      await g.coordinators[1].applyCommit(
        renewal.delivery.commit!,
        renewal.delivery.controlRecord,
        [],
      );
      await expect(
        g.doc(1).applySecurityAuthorityUpdate(renewal.record),
      ).resolves.toEqual({
        resent: 2,
        waiting: 0,
        skipped: 0,
        dropped: 0,
        diverged: false,
      });
      await g.doc(1).retrySecurityPublications();
      for (const publication of content())
        expect(await g.deliver(publication, [0])).toEqual([]);
      expect(g.doc(0).document).toEqual([10, 1, 2]);
    } finally {
      await g.close();
    }
  }, 60_000);

  test('a sole member has no one to wait for', async () => {
    const { g } = await group(1);
    try {
      g.recipients.set(0, [RELAY]);
      await g.doc(0).change(push(1));
      expect(await rows(g.doc(0))).toEqual([]);
      await expect(g.doc(0).retrySecurityPublications()).resolves.toEqual({
        sent: 0,
        pending: false,
        dropped: 0,
      });
    } finally {
      await g.close();
    }
  }, 30_000);

  test('keeps asking while answers close the gap before the author’s latest frame', async () => {
    const { g, content, request, answered } = await group();
    try {
      const values = range(1, 300);
      for (const value of values) await g.doc(2).change(push(value));
      content();
      const asks = (publication: GroupPublication) =>
        isRequest(publication) && publication.sender === 1;
      const scheduler = g.doc(1) as unknown as {
        _redeliveryTimer?: unknown;
        _redeliveryDue: number;
        _redeliverySentAt: number;
      };
      g.dispatch(await request(1), 2);
      for (const end = Date.now() + 90_000; Date.now() < end;) {
        await answered();
        for (const publication of content())
          expect(await g.deliver(publication, [1])).toEqual([]);
        if (g.doc(1).document.length === values.length) break;
        // Applying the answer scheduled the next request within 2 s, and
        // no sooner than 2.5 s after the last, not after the 30-60 s period.
        if (scheduler._redeliveryTimer !== undefined)
          expect(scheduler._redeliveryDue).toBeLessThanOrEqual(
            Math.max(Date.now() + 2_000, scheduler._redeliverySentAt + 2_500) +
              50,
          );
        // Member 1 asks again by itself.
        expect(await eventually(() => g.publications.some(asks), 30_000)).toBe(
          true,
        );
        g.dispatch(g.take().filter(asks).at(-1)!, 2);
      }
      expect(g.doc(1).document).toEqual(values);
    } finally {
      await g.close();
    }
  }, 180_000);

  test('asks at once when a peer that disconnected subscribes again', async () => {
    const { g } = await group(2);
    try {
      const pubsub = g.pubsubs[0];
      const libp2p = (
        g.doc(0) as unknown as {
          swarm: { heliaNode: { libp2p: EventTarget } };
        }
      ).swarm.heliaNode.libp2p;
      const topic = (g.doc(0) as unknown as { _topic: string })._topic;
      const subscribe = () =>
        pubsub.dispatchEvent(
          new CustomEvent('subscription-change', {
            detail: {
              peerId: { toString: () => RELAY },
              subscriptions: [{ topic, subscribe: true }],
            },
          }),
        );
      const asked = (ms = 30_000) =>
        eventually(() => g.take().some((value) => isRequest(value)), ms);
      subscribe();
      expect(await asked()).toBe(true);
      // Debounced: the next request is the periodic one, 30-60 s away.
      subscribe();
      expect(await asked(4_000)).toBe(false);
      libp2p.dispatchEvent(
        new CustomEvent('peer:disconnect', { detail: RELAY }),
      );
      subscribe();
      expect(await asked()).toBe(true);
    } finally {
      await g.close();
    }
  }, 90_000);
});
