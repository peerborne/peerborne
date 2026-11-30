import { describe, expect, jest, test } from '@jest/globals';
import { DocumentPublicationBacklogError } from './coordinated-document.js';
import { isDocumentRedeliveryFrame } from './document-redelivery-wire.js';
import { testCRDT, testChanges } from './__testutils__/coordinated-document.js';
import {
  coordinatedGroupFixture,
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

async function eventually(
  condition: () => boolean | Promise<boolean>,
  ms = 30_000,
): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; await pause(10))
    if (await condition()) return true;
  return condition();
}

/**
 * The controller 0 and writers 1 and 2 with PeerIds. Publications are
 * delivered only where a test sends them, so a member that is never sent
 * anything is offline.
 */
async function group(members = 3, crdt = testCRDT) {
  const g = await coordinatedGroupFixture(crdt, testChanges, {
    members,
    peers: true,
  });
  for (let index = 1; index < 3; index++) await g.addMember(index);
  for (let index = 0; index < 3; index++) await g.open(index);
  await pause(900);
  g.take();
  /** Deliver a member's frames to `recipients`, dropping every request. */
  const send = async (sender: number, recipients: number[]) => {
    for (const publication of g.take())
      if (publication.sender === sender && !isRequest(publication))
        expect(await g.deliver(publication, recipients)).toEqual([]);
  };
  /** A member's redelivery request answered by `responders`; their answers reach it. */
  const ask = async (index: number, responders: number[]) => {
    g.take();
    await g.doc(index).requestSecurityRedelivery();
    const [request] = g.take().filter(isRequest);
    for (const responder of responders) g.dispatch(request, responder);
    // Wait for the responders to handle it and for their answers to stop; a
    // loaded runner can split an answer, which only costs a round.
    const busy = () =>
      responders.some((responder) =>
        (
          g.doc(responder) as unknown as {
            _coordinated: { hasReceivedBacklog(): boolean };
          }
        )._coordinated.hasReceivedBacklog(),
      );
    for (
      let seen = -1;
      g.publications.length !== seen || busy();
      await pause(300)
    )
      seen = g.publications.length;
    for (const publication of g.take())
      if (!isRequest(publication) && publication.sender !== index)
        expect(await g.deliver(publication, [index])).toEqual([]);
  };
  // Everyone holds everyone's first edit, and the controller has shown it.
  for (const index of [0, 1, 2]) {
    await g.doc(index).change(push(index));
    await send(
      index,
      [0, 1, 2].filter((other) => other !== index),
    );
  }
  await ask(0, [1, 2]);
  await pause(2_100);
  /** While the controller is offline, member 2 alone acknowledges writer 1's frames. */
  const writeAcknowledgedByMemberTwo = async (values: number[]) => {
    for (const value of values) {
      await g.doc(1).change(push(value));
      await send(1, [2]);
    }
    await ask(2, [1]);
    expect(
      await eventually(async () => (await rows(g.doc(1))).length === 0),
    ).toBe(true);
  };
  return { g, send, ask, writeAcknowledgedByMemberTwo };
}

describe('frames the controller has not shown it holds', () => {
  test('are re-signed at an epoch change after another member acknowledged them and a peer frame was accepted', async () => {
    const { g, send, writeAcknowledgedByMemberTwo } = await group();
    try {
      await writeAcknowledgedByMemberTwo([11, 12, 13]);
      await g.doc(2).change(push(21));
      await send(2, [1]);
      const renewal = await g.renew();
      await g.applyRenewal(0, renewal);
      const reports = [];
      for (const index of [1, 2]) {
        await g.coordinators[index].applyCommit(
          renewal.delivery.commit!,
          renewal.delivery.controlRecord,
          [],
        );
        reports.push(
          await g.doc(index).applySecurityAuthorityUpdate(renewal.record),
        );
        await g.doc(index).retrySecurityPublications();
        await send(index, [0]);
      }
      expect(reports[0]).toMatchObject({ resent: 3, dropped: 0 });
      for (const value of [11, 12, 13, 21])
        expect(g.doc(0).document).toContain(value);
      await g.doc(1).change(push(14));
      await send(1, [0, 2]);
      expect(g.doc(0).document).toContain(14);
    } finally {
      await g.close();
    }
  }, 120_000);

  test('reach a member the controller adds, which inherits nothing missing from the controller', async () => {
    const { g, send, writeAcknowledgedByMemberTwo } = await group(4);
    try {
      await writeAcknowledgedByMemberTwo([11, 12, 13]);
      await g.doc(2).change(push(21));
      await send(2, [1]);
      const added = await g.addMember(3, { applyTo: [] });
      await g.open(3);
      g.take();
      for (const index of [1, 2]) {
        await g.coordinators[index].applyCommit(
          added.delivery.commit!,
          added.delivery.controlRecord,
          added.delivery.welcomes,
        );
        await g.doc(index).applySecurityAuthorityUpdate(added.record);
        await g.doc(index).retrySecurityPublications();
        await send(index, [0, 3]);
      }
      for (const index of [0, 3])
        for (const value of [11, 12, 13, 21])
          expect(g.doc(index).document).toContain(value);
    } finally {
      await g.close();
    }
  }, 120_000);

  test('stay servable to the controller after the writer restarts past a journal checkpoint', async () => {
    const { g, send, ask, writeAcknowledgedByMemberTwo } = await group();
    try {
      const written = range(1_000, 1_099);
      await writeAcknowledgedByMemberTwo(written);
      // Accepted peer entries push the writer's journal past a checkpoint.
      for (const value of range(2_000, 2_039)) {
        await g.doc(2).change(push(value));
        await send(2, [1]);
      }
      await g.doc(1).close();
      await g.open(1);
      await pause(300);
      g.take();
      for (
        const end = Date.now() + 90_000;
        !written.every((value) => g.doc(0).document.includes(value)) &&
        Date.now() < end;
      ) {
        await ask(0, [1, 2]);
        await pause(2_100);
      }
      for (const value of written) expect(g.doc(0).document).toContain(value);
    } finally {
      await g.close();
    }
  }, 180_000);

  test('stop local edits at their bound until the controller shows it holds them', async () => {
    // The test CRDT caps one remote change at 1,000 values; these edits are
    // close to the 512 KiB delta bound, so few of them fill the 16 MiB budget.
    const wideCRDT: typeof testCRDT = {
      ...testCRDT,
      createDocumentSession(initial) {
        const session = testCRDT.createDocumentSession!(initial);
        return Object.assign(session, {
          prepareRemote: (changes: number[]) => ({
            ...session.prepareSnapshot!([...session.document, ...changes]),
            changes,
          }),
        });
      },
    };
    const { g, ask } = await group(3, wideCRDT);
    try {
      const large =
        (offset: number) =>
        (document: number[]): void => {
          for (let index = 0; index < 28_000; index++)
            document.push(1e15 + offset * 28_000 + index);
        };
      // Every handoff counts as delivery here, so the outbox stays empty.
      let accepted = 0,
        failure: unknown;
      for (let round = 0; round < 60 && failure === undefined; round++) {
        try {
          await g.doc(1).change(large(round));
          accepted++;
        } catch (error) {
          failure = error;
        }
      }
      expect(failure).toBeInstanceOf(DocumentPublicationBacklogError);
      expect((failure as Error).message).toMatch(/controller/);
      expect(await rows(g.doc(1))).toEqual([]);
      // About 476 KB each: 16 MiB holds 35, less the frames kept from setup.
      expect(accepted).toBeGreaterThanOrEqual(30);
      expect(accepted).toBeLessThanOrEqual(36);
      for (const publication of g.take())
        if (publication.sender === 1 && !isRequest(publication))
          await g.deliver(publication, [0]);
      await ask(0, [1]);
      await expect(g.doc(1).change(large(10_000))).resolves.toBeUndefined();
    } finally {
      await g.close();
    }
  }, 120_000);
});
