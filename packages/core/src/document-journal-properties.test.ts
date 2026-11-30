import { describe, expect, jest, test } from '@jest/globals';
import fc from 'fast-check';
import {
  IDBFactory as FakeIDBFactory,
  IDBObjectStore as FakeObjectStore,
} from 'fake-indexeddb';
import { CoordinatedDocument } from './coordinated-document.js';
import {
  DocumentAuthorityLog,
  DocumentGroupControlAuthority,
} from './document-authority-log.js';
import { GroupSecurityCoordinator } from './group-security-coordinator.js';
import {
  context,
  config,
  protocol,
  groupId,
  id,
  control,
  createGroupInput,
  flushAndCollect,
} from './__testutils__/group-security-coordinator.js';
import {
  DocumentReplayJournal,
  InMemoryDocumentJournalRollbackAnchor,
  type DocumentJournalStore,
} from './document-replay-journal.js';
import {
  InMemoryDocumentJournalStore,
  IndexedDBDocumentJournalStore,
} from './document-journal-store.js';
import {
  documentFixture,
  testCRDT,
  testChanges,
  testAuth,
} from './__testutils__/coordinated-document.js';
import { DocumentBinaryWriter } from './internal/document-binary.js';
import { bytesToHex } from './internal/hex.js';

const deviceKey = () =>
  crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);

test.each([0, 1, 2, 3])(
  'preserves authenticated publication state across mixed storage faults (batch %s)',
  async (batch) => {
    const action = fc.record({
      cut: fc.constantFrom(
        'accepted',
        'before-stage',
        'after-stage',
        'before-commit',
        'after-commit',
        'after-anchor',
        'ack',
      ),
      value: fc.integer(),
      restart: fc.boolean(),
      drain: fc.boolean(),
    });
    await fc.assert(
      fc.asyncProperty(
        fc.array(action, { minLength: 1, maxLength: 9 }),
        async (actions) => {
          const f = await documentFixture(),
            key = await deviceKey(),
            anchor = new InMemoryDocumentJournalRollbackAnchor(),
            store =
              batch < 2
                ? new InMemoryDocumentJournalStore()
                : new IndexedDBDocumentJournalStore(
                    `fault-history-${batch}`,
                    new FakeIDBFactory(),
                  );
          let document = engine(f, key, store, anchor, true),
            pending = 0;
          const expected: number[] = [],
            abandoned: Array<{ id: Uint8Array; frame: Uint8Array }> = [];
          await document.activate();
          try {
            for (const action of actions) {
              if (action.cut === 'ack') {
                const frames = await document.pendingPublications();
                for (const frame of action.drain
                  ? frames
                  : frames.slice(0, 1)) {
                  await document.publicationDispatched(
                    frame,
                    frame,
                    undefined,
                  );
                  pending--;
                }
              } else {
                const stage = store.stage.bind(store),
                  commit = store.commit.bind(store),
                  compare = anchor.compareAndSwap.bind(anchor);
                store.stage = async (...args) => {
                  if (action.cut === 'before-stage')
                    throw new Error('Injected before-stage failure');
                  await stage(...args);
                  if (action.cut === 'after-stage')
                    throw new Error('Injected after-stage failure');
                };
                store.commit = async (...args) => {
                  if (action.cut === 'before-commit') {
                    abandoned.push({
                      id: args[5]!.id.slice(),
                      frame: args[5]!.frame.slice(),
                    });
                    throw new Error('Injected before-commit failure');
                  }
                  await commit(...args);
                  if (action.cut === 'after-commit')
                    throw new Error('Injected after-commit failure');
                };
                anchor.compareAndSwap = async (...args) => {
                  const result = await compare(...args);
                  if (action.cut === 'after-anchor')
                    throw new Error('Injected after-anchor failure');
                  return result;
                };
                try {
                  const changing = document.change((draft) => {
                    draft.push(action.value);
                  });
                  if (action.cut === 'accepted') await changing;
                  else await expect(changing).rejects.toThrow('Injected');
                } finally {
                  store.stage = stage;
                  store.commit = commit;
                  anchor.compareAndSwap = compare;
                }
                if (
                  ['accepted', 'after-commit', 'after-anchor'].includes(
                    action.cut,
                  )
                ) {
                  expected.push(action.value);
                  pending++;
                }
              }
              if (
                (action.cut !== 'accepted' && action.cut !== 'ack') ||
                action.restart
              ) {
                await document.close();
                document = engine(f, key, store, anchor, true);
                await document.activate();
              }
              expect(document.document).toEqual(expected);
              expect(await document.pendingPublications()).toHaveLength(
                pending,
              );
              if (abandoned.length) {
                await document.close();
                const hostile: DocumentJournalStore = {
                  load: store.load.bind(store),
                  stage: store.stage.bind(store),
                  commit: store.commit.bind(store),
                  discard: store.discard.bind(store),
                  loadPublications: async () => [
                    abandoned[abandoned.length - 1],
                  ],
                  publicationSent: store.publicationSent.bind(store),
                };
                const rejected = engine(f, key, hostile, anchor, true);
                await expect(rejected.activate()).rejects.toThrow(
                  'accepted journal branch',
                );
                expect(() => rejected.document).toThrow();
                await rejected.close();
                document = engine(f, key, store, anchor, true);
                await document.activate();
                expect(document.document).toEqual(expected);
              }
            }
          } finally {
            await document.close();
            if (store instanceof IndexedDBDocumentJournalStore)
              await store.close();
          }
        },
      ),
      {
        seed:
          batch === 0
            ? 2011203
            : batch === 1
              ? 2011204
              : batch === 2
                ? 2011205
                : 2011206,
        numRuns: 2,
        examples: [
          [
            [
              { cut: 'before-commit', value: 1, restart: true, drain: false },
              { cut: 'accepted', value: 2, restart: true, drain: false },
              { cut: 'after-commit', value: 3, restart: true, drain: false },
              { cut: 'after-anchor', value: 4, restart: true, drain: false },
              { cut: 'ack', value: 0, restart: true, drain: true },
            ],
          ],
        ],
      },
    );
  },
);
type Fixture = Awaited<ReturnType<typeof documentFixture>>;
function engine(
  f: Fixture,
  key: CryptoKey,
  store: DocumentJournalStore,
  anchor: InMemoryDocumentJournalRollbackAnchor,
  persistPublications = false,
) {
  return new CoordinatedDocument(
    f.authority.documentId,
    [],
    testCRDT,
    testChanges,
    f.auth,
    f.identity,
    f.identity,
    {
      coordinator: f.coordinator,
      authority: f.authority,
      persistPublications,
      journal: new DocumentReplayJournal(
        f.authority.documentId,
        f.authority.genesisId,
        key,
        store,
        anchor,
      ),
    },
  );
}

describe('accepted document WAL and replay persistence', () => {
  test('keeps recovered data private until coordinated activation commits', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom('accepted', 'authority-changed', 'identity-error', 'closed'),
        fc.integer(),
        async (outcome, value) => {
          const f = await documentFixture(),
            key = await deviceKey(),
            store = new InMemoryDocumentJournalStore(),
            anchor = new InMemoryDocumentJournalRollbackAnchor();
          const original = engine(f, key, store, anchor);
          try {
            await original.activate();
            await original.change((document) => {
              document.push(value);
            });
          } finally {
            await original.close();
          }

          const reopened = engine(f, key, store, anchor);
          let enterIdentityCheck!: () => void;
          let releaseIdentityCheck!: () => void;
          const entered = new Promise<void>((resolve) => {
            enterIdentityCheck = resolve;
          });
          const waiting = new Promise<void>((resolve) => {
            releaseIdentityCheck = resolve;
          });
          const serializePublicKey = f.auth.serializePublicKey;
          f.auth.serializePublicKey = async (key) => {
            enterIdentityCheck();
            await waiting;
            if (outcome === 'identity-error')
              throw new Error('Identity validation did not complete');
            return serializePublicKey(key);
          };

          const activating = reopened.activate();
          const settled = activating.then(
            () => true,
            () => false,
          );
          let closing: Promise<void> | undefined;
          try {
            await Promise.race([
              entered,
              settled.then(() => {
                throw new Error('Activation finished before identity validation');
              }),
            ]);
            expect(() => reopened.document).toThrow();
            if (outcome === 'authority-changed') f.authority.version++;
            if (outcome === 'closed') closing = reopened.close();
            releaseIdentityCheck();
            expect(await settled).toBe(outcome === 'accepted');
            if (outcome === 'accepted') expect(reopened.document).toEqual([value]);
            else expect(() => reopened.document).toThrow();
          } finally {
            releaseIdentityCheck();
            await settled;
            await (closing ?? reopened.close());
          }
        },
      ),
      {
        seed: 2011620,
        numRuns: 12,
        examples: [
          ['accepted', 1],
          ['authority-changed', 2],
          ['identity-error', 3],
          ['closed', 4],
        ],
      },
    );
  });

  test('runs queued changes only after authenticated journal activation', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.integer(), { minLength: 1, maxLength: 6 }),
        fc.integer(),
        async (accepted, next) => {
          const f = await documentFixture(),
            key = await deviceKey(),
            store = new InMemoryDocumentJournalStore(),
            anchor = new InMemoryDocumentJournalRollbackAnchor();
          const original = engine(f, key, store, anchor, true);
          let originalFrame: Uint8Array;
          try {
            await original.activate();
            originalFrame = await original.change((draft) => {
              draft.push(...accepted);
            });
          } finally {
            await original.close();
          }

          const reopened = engine(f, key, store, anchor, true);
          const earlyChange = jest.fn((_draft: number[]) => {});
          const resumedChange = jest.fn((draft: number[]) => {
            expect(draft).toEqual(accepted);
            draft.push(next);
          });
          try {
            const beforeActivation = Promise.all([
              expect(reopened.change(earlyChange)).rejects.toThrow(/activation/),
              expect(reopened.receive(originalFrame)).rejects.toThrow(
                /activation/,
              ),
              expect(reopened.pendingPublications()).rejects.toThrow(
                /activation/,
              ),
              expect(
                reopened.publicationDispatched(
                  originalFrame,
                  originalFrame,
                  undefined,
                ),
              ).rejects.toThrow(
                /activation/,
              ),
            ]);
            const activating = reopened.activate();
            const changing = reopened.change(resumedChange);
            const [, , newFrame] = await Promise.all([
              beforeActivation,
              activating,
              changing,
            ]);

            expect(earlyChange).not.toHaveBeenCalled();
            expect(resumedChange).toHaveBeenCalledTimes(1);
            expect(reopened.document).toEqual([...accepted, next]);
            expect(await reopened.pendingPublications()).toEqual([
              originalFrame,
              newFrame,
            ]);
          } finally {
            await reopened.close();
          }
        },
      ),
      { seed: 20261121, numRuns: 12 },
    );
  });

  test.each(['memory', 'indexeddb'] as const)(
    'preserves accepted state and replay floors over generated %s restarts',
    async (backend) => {
      await fc.assert(
        fc.asyncProperty(
          fc.array(
            fc.record({
              value: fc.integer({ min: -10000, max: 10000 }),
              restart: fc.boolean(),
            }),
            { minLength: 1, maxLength: 22 },
          ),
          async (actions) => {
            const f = await documentFixture(),
              key = await deviceKey(),
              anchor = new InMemoryDocumentJournalRollbackAnchor();
            const store =
              backend === 'memory'
                ? new InMemoryDocumentJournalStore()
                : new IndexedDBDocumentJournalStore(
                    'generated-journal',
                    new FakeIDBFactory(),
                  );
            if (backend === 'memory') {
              const stage = store.stage.bind(store),
                commit = store.commit.bind(store),
                compare = anchor.compareAndSwap.bind(anchor);
              store.stage = async (...args) => {
                await stage(...args);
                args[2].fill(0xff);
                args[3].fill(0xee);
              };
              store.commit = async (...args) => {
                await commit(...args);
                args[2].fill(0xdd);
              };
              anchor.compareAndSwap = async (...args) => {
                const result = await compare(...args);
                args[2].commitment.fill(0xcc);
                return result;
              };
            }
            let document = engine(f, key, store, anchor);
            await document.activate();
            const expected: number[] = [],
              frames: Uint8Array[] = [];
            for (const action of actions) {
              frames.push(
                await document.change((doc) => {
                  doc.push(action.value);
                }),
              );
              expected.push(action.value);
              if (action.restart) {
                await document.close();
                document = engine(f, key, store, anchor);
                await document.activate();
              }
              expect(document.document).toEqual(expected);
              expect(await document.receive(frames[0])).toBe(false);
            }
            await document.close();
            if (store instanceof IndexedDBDocumentJournalStore)
              await store.close();
          },
        ),
        { seed: backend === 'memory' ? 2011141 : 2011142, numRuns: 18 },
      );
    },
  );

  test('compacts into a snapshot without forgetting author receipts or replaying the entire operation log', async () => {
    const f = await documentFixture(),
      key = await deviceKey(),
      store = new InMemoryDocumentJournalStore(),
      anchor = new InMemoryDocumentJournalRollbackAnchor();
    let document = engine(f, key, store, anchor);
    await document.activate();
    let first!: Uint8Array;
    for (let index = 0; index < 260; index++) {
      const frame = await document.change((doc) => {
        doc.push(index);
      });
      if (!index) first = frame;
    }
    const saved = await store.load(bytesToHex(f.authority.genesisId));
    expect(saved.revision).toBe(260);
    expect(saved.entries.length).toBeLessThan(128);
    expect(saved.pending).toBeUndefined();
    await document.close();
    document = engine(f, key, store, anchor);
    await document.activate();
    expect(document.document).toEqual(
      Array.from({ length: 260 }, (_, index) => index),
    );
    expect(await document.receive(first)).toBe(false);
    await document.change((doc) => {
      doc.push(260);
    });
    expect(document.document).toHaveLength(261);
    await document.close();
  });

  test.each([
    'staged',
    'before-marker',
    'after-marker',
    'after-anchor',
    'noop-marker',
    'noop-anchor',
  ] as const)(
    'recovers the defined durable result at the %s crash cut',
    async (cut) => {
      const f = await documentFixture(),
        key = await deviceKey(),
        backing = new InMemoryDocumentJournalStore(),
        anchor = new InMemoryDocumentJournalRollbackAnchor();
      let armed = true;
      const store: DocumentJournalStore = {
        load: (key) => backing.load(key),
        discard: (key, token) => backing.discard(key, token),
        stage: async (...args) => {
          await backing.stage(...args);
          if (armed && cut === 'staged') {
            armed = false;
            throw new Error('Simulated process cut');
          }
        },
        commit: async (...args) => {
          if (armed && cut === 'noop-marker') {
            armed = false;
            return;
          }
          if (armed && cut === 'before-marker') {
            armed = false;
            throw new Error('Simulated process cut');
          }
          await backing.commit(...args);
          if (armed && cut === 'after-marker') {
            armed = false;
            throw new Error('Simulated process cut');
          }
        },
      };
      const compare = anchor.compareAndSwap.bind(anchor);
      anchor.compareAndSwap = async (...args) => {
        if (armed && cut === 'noop-anchor') {
          armed = false;
          return true;
        }
        const accepted = await compare(...args);
        if (armed && cut === 'after-anchor') {
          armed = false;
          throw new Error('Simulated process cut');
        }
        return accepted;
      };
      const first = engine(f, key, store, anchor);
      await first.activate();
      await expect(
        first.change((doc) => {
          doc.push(77);
        }),
      ).rejects.toThrow();
      await first.close();
      const recovered = engine(f, key, backing, anchor);
      await recovered.activate();
      expect(recovered.document).toEqual(
        cut === 'after-marker' ||
          cut === 'after-anchor' ||
          cut === 'noop-anchor'
          ? [77]
          : [],
      );
      await recovered.change((doc) => {
        doc.push(88);
      });
      expect(recovered.document.at(-1)).toBe(88);
      await recovered.close();
    },
  );

  test('fails closed on rollback, ciphertext substitution, wrong device keys, and storage eviction', async () => {
    const f = await documentFixture(),
      key = await deviceKey(),
      backing = new InMemoryDocumentJournalStore(),
      anchor = new InMemoryDocumentJournalRollbackAnchor();
    const document = engine(f, key, backing, anchor);
    await document.activate();
    await document.change((doc) => {
      doc.push(1);
    });
    const old = await backing.load(bytesToHex(f.authority.genesisId));
    await document.change((doc) => {
      doc.push(2);
    });
    await document.close();
    const actual = await backing.load(bytesToHex(f.authority.genesisId));
    const modified = {
      ...actual,
      entries: actual.entries.map((entry) => entry.slice()),
    };
    modified.entries[1][modified.entries[1].length - 1] ^= 1;
    for (const snapshot of [old, modified, { revision: 0, entries: [] }]) {
      const store: DocumentJournalStore = {
        load: async () => snapshot,
        stage: async () => {},
        commit: async () => {},
        discard: async () => {},
      };
      const recovered = engine(f, key, store, anchor);
      await expect(recovered.activate()).rejects.toThrow();
      expect(() => recovered.document).toThrow();
      await recovered.close();
    }
    const wrongKey = engine(f, await deviceKey(), backing, anchor);
    await expect(wrongKey.activate()).rejects.toThrow();
    await wrongKey.close();
  });
});

test.each([0, 1, 2, 3])(
  'retains a bounded encrypted outbox across generated restarts and resumes after capacity is freed (batch %s)',
  async (batch) => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.record({ send: fc.boolean(), restart: fc.boolean() }), {
          minLength: 18,
          maxLength: 30,
        }),
        async (actions) => {
          const f = await documentFixture(),
            key = await deviceKey(),
            store = new IndexedDBDocumentJournalStore(
              'outbox',
              new FakeIDBFactory(),
            ),
            anchor = new InMemoryDocumentJournalRollbackAnchor();
          let document = engine(f, key, store, anchor, true),
            accepted = 0;
          await document.activate();
          for (const action of actions) {
            const pending = await document.pendingPublications();
            if (pending.length === 16)
              await expect(
                document.change((doc) => {
                  doc.push(99);
                }),
              ).rejects.toThrow('capacity');
            else {
              await document.change((doc) => {
                doc.push(accepted);
              });
              accepted++;
            }
            if (action.send)
              for (const frame of await document.pendingPublications())
                await document.publicationDispatched(
                  frame,
                  frame,
                  undefined,
                );
            const unsent = await document.pendingPublications();
            expect(unsent.length).toBeLessThanOrEqual(16);
            if (action.restart) {
              await document.close();
              document = engine(f, key, store, anchor, true);
              await document.activate();
              expect(await document.pendingPublications()).toEqual(unsent);
            }
            expect(document.document).toHaveLength(accepted);
          }
          await document.close();
          await store.close();
        },
      ),
      {
        seed:
          batch === 0
            ? 2011143
            : batch === 1
              ? 2011145
              : batch === 2
                ? 2011146
                : 2011147,
        numRuns: 4,
        examples: [
          [
            Array.from({ length: 19 }, (_, index) => ({
              send: index === 17,
              restart: index === 16,
            })),
          ],
        ],
      },
    );
  },
);

test('IndexedDB delta commits and outbox draining never read or rewrite a two-megabyte checkpoint', async () => {
  const f = await documentFixture(),
    store = new IndexedDBDocumentJournalStore(
      'io-proportionality',
      new FakeIDBFactory(),
    ),
    key = await deviceKey();
  const journal = new DocumentReplayJournal(
    f.authority.documentId,
    f.authority.genesisId,
    key,
    store,
    new InMemoryDocumentJournalRollbackAnchor(),
  );
  await journal.restore();
  await (
    await journal.prepare({
      checkpoint: true,
      context: f.coordinator.documentContext,
      changes: new Uint8Array(2 * 1024 * 1024),
      receipts: [],
      authorityHead: f.authority.headId,
      authorityRecords: [],
    })
  ).commit();
  const get = FakeObjectStore.prototype.get,
    put = FakeObjectStore.prototype.put;
  let checkpointReads = 0,
    writtenBytes = 0;
  const getSpy = jest
    .spyOn(FakeObjectStore.prototype, 'get')
    .mockImplementation(function (this: any, ...args: any[]) {
      if (
        this.transaction.db.name === 'io-proportionality' &&
        this.name === 'entries' &&
        Array.isArray(args[0]) &&
        args[0][1] === 1
      )
        checkpointReads++;
      return Reflect.apply(get, this, args);
    });
  const putSpy = jest
    .spyOn(FakeObjectStore.prototype, 'put')
    .mockImplementation(function (this: any, value: any, ...args: any[]) {
      if (this.transaction.db.name === 'io-proportionality') {
        if (this.name === 'entries') writtenBytes += value.byteLength;
        if (this.name === 'pending') writtenBytes += value.entry.byteLength;
        if (this.name === 'publications')
          writtenBytes += value.frame.byteLength;
      }
      return Reflect.apply(put, this, [value, ...args]);
    });
  try {
    for (let sequence = 1; sequence <= 10; sequence++) {
      await (
        await journal.prepare({
          checkpoint: false,
          operationPaths: [],
          context: f.coordinator.documentContext,
          changes: new Uint8Array(17),
          receipts: [
            {
              memberId: f.identity,
              sequence,
              hash: new Uint8Array(32).fill(sequence),
            },
          ],
          authorityHead: f.authority.headId,
          authorityRecords: [],
          outboundFrame: new Uint8Array(32).fill(sequence),
        })
      ).commit();
      for (const frame of await journal.pendingPublications())
        await journal.publicationSent(frame);
    }
    expect(checkpointReads).toBe(0);
    expect(writtenBytes).toBeLessThan(32 * 1024);
  } finally {
    getSpy.mockRestore();
    putSpy.mockRestore();
    await store.close();
  }
});

test('captures a journal item before waiting on its independent anchor', async () => {
  const f = await documentFixture(),
    store = new InMemoryDocumentJournalStore(),
    anchor = new InMemoryDocumentJournalRollbackAnchor(),
    key = await deviceKey();
  const journal = new DocumentReplayJournal(
    f.authority.documentId,
    f.authority.genesisId,
    key,
    store,
    anchor,
  );
  await journal.restore();
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  const originalLoad = anchor.load.bind(anchor);
  anchor.load = async (value) => {
    await blocked;
    return originalLoad(value);
  };
  const changes = new Uint8Array([1, 2, 3]);
  const receipt = {
    memberId: f.identity.slice(),
    sequence: 1,
    hash: new Uint8Array(32).fill(7),
  };
  const preparing = journal.prepare({
    checkpoint: false,
    operationPaths: [],
    context: f.coordinator.documentContext,
    changes,
    receipts: [receipt],
    authorityHead: f.authority.headId,
    authorityRecords: [],
  });
  changes.fill(99);
  receipt.hash.fill(88);
  receipt.sequence = 9;
  release();
  await (await preparing).commit();
  const restored = await new DocumentReplayJournal(
    f.authority.documentId,
    f.authority.genesisId,
    key,
    store,
    anchor,
  ).restore();
  expect(restored[0].changes).toEqual(new Uint8Array([1, 2, 3]));
  expect(restored[0].receipts[0].sequence).toBe(1);
  expect(restored[0].receipts[0].hash).toEqual(new Uint8Array(32).fill(7));
});

test('storage cannot promote a prepared ciphertext into an accepted journal entry', async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.uint8Array({ minLength: 28, maxLength: 28 }),
      async (forgedMarker) => {
        const f = await documentFixture(),
          key = await deviceKey(),
          backing = new InMemoryDocumentJournalStore(),
          anchor = new InMemoryDocumentJournalRollbackAnchor();
        const journal = new DocumentReplayJournal(
          f.authority.documentId,
          f.authority.genesisId,
          key,
          backing,
          anchor,
        );
        await journal.restore();
        const pending = await journal.prepare({
          checkpoint: false,
          operationPaths: [],
          context: f.coordinator.documentContext,
          changes: testChanges.serializeChanges([99]),
          authorityHead: f.authority.headId,
          receipts: [
            {
              memberId: f.identity,
              sequence: 1,
              hash: new Uint8Array(32).fill(7),
            },
          ],
          authorityRecords: [],
        });
        const staged = await backing.load(
          bytesToHex(f.authority.genesisId),
        );
        const encoded = new DocumentBinaryWriter()
          .bytes(staged.pending!.entry)
          .fixed(forgedMarker)
          .finish();
        await pending.discard();
        const hostile: DocumentJournalStore = {
          load: async () => ({ revision: 1, entries: [encoded] }),
          stage: async () => {},
          commit: async () => {},
          discard: async () => {},
        };
        const recovered = engine(f, key, hostile, anchor);
        await expect(recovered.activate()).rejects.toThrow('acceptance');
        expect(
          await anchor.load(bytesToHex(f.authority.genesisId)),
        ).toBeUndefined();
        expect(() => recovered.document).toThrow();
        await recovered.close();
      },
    ),
    { seed: 2011144, numRuns: 24 },
  );
});

test.each([true, false])(
  'outbox reads wait for the complete journal anchor decision (%s)',
  async (accepted) => {
    const f = await documentFixture(),
      key = await deviceKey(),
      store = new InMemoryDocumentJournalStore(),
      anchor = new InMemoryDocumentJournalRollbackAnchor();
    const original = anchor.compareAndSwap.bind(anchor);
    let entered!: () => void, release!: () => void;
    const started = new Promise<void>((resolve) => {
        entered = resolve;
      }),
      blocked = new Promise<void>((resolve) => {
        release = resolve;
      });
    anchor.compareAndSwap = async (...args) => {
      entered();
      await blocked;
      return accepted ? original(...args) : false;
    };
    const document = engine(f, key, store, anchor, true);
    await document.activate();
    const mutation = document.change((doc) => {
      doc.push(1);
    });
    const mutationResult = mutation.then(
      (value) => ({ value }),
      (error) => ({ error }),
    );
    await started;
    let observed = false;
    const read = document.pendingPublications();
    const readResult = read.then(
      (value) => {
        observed = true;
        return { value };
      },
      (error) => ({ error }),
    );
    await new Promise((resolve) => setImmediate(resolve));
    expect(observed).toBe(false);
    expect(
      (await store.load(bytesToHex(f.authority.genesisId))).publications,
    ).toHaveLength(1);
    release();
    const changed = await mutationResult,
      publications = await readResult;
    if (accepted) {
      expect('value' in changed).toBe(true);
      expect('value' in publications && publications.value.length).toBe(1);
    } else {
      expect('error' in changed).toBe(true);
      expect('error' in publications).toBe(true);
      expect(observed).toBe(false);
    }
    await document.close();
  },
);

test('coordinated IndexedDB writes stay proportional to deltas with a large signed role history', async () => {
  const f = await context(),
    baseAuth = testAuth(f),
    padding = 'x'.repeat(3500);
  const auth = {
    ...baseAuth,
    serializePublicKey: async (key: Uint8Array) =>
      padding + (await baseAuth.serializePublicKey(key)),
    deserializePublicKey: async (key: string) => {
      if (!key.startsWith(padding)) throw new Error('Noncanonical fixture key');
      return baseAuth.deserializePublicKey(key.slice(padding.length));
    },
  };
  const authority = new DocumentGroupControlAuthority(
    protocol,
    groupId,
    f.identities.actorId,
  );
  const coordinator = await GroupSecurityCoordinator.bootstrap(
    { ...config(f), authorizeControl: authority.authorize },
    createGroupInput,
    { operationId: id(1), subjectId: f.identities.actorId },
  );
  const roster = [
    {
      memberId: f.identities.actorId,
      publicKey: await auth.serializePublicKey(f.identities.actorId),
      role: 3 as const,
    },
    {
      memberId: f.identities.attackerId,
      publicKey: await auth.serializePublicKey(f.identities.attackerId),
      role: 2 as const,
    },
  ];
  const log = await DocumentAuthorityLog.create(
    '/history-cost',
    coordinator.documentContext,
    roster,
    f.identities.actorId,
    auth,
    authority,
  );
  for (let index = 0; index < 12; index++) {
    await flushAndCollect(coordinator);
    await coordinator.createCommit(
      { changes: [] },
      control(index + 2, 'update', f.identities.actorId),
    );
    await log.applyUpdate(
      coordinator,
      await log.signUpdate(
        coordinator.documentContext,
        roster,
        f.identities.actorId,
      ),
    );
  }
  expect(
    log.exportRecords().reduce((sum, record) => sum + record.byteLength, 0),
  ).toBeGreaterThan(90 * 1024);
  const store = new IndexedDBDocumentJournalStore(
      'authority-cost',
      new FakeIDBFactory(),
    ),
    key = await deviceKey(),
    anchor = new InMemoryDocumentJournalRollbackAnchor();
  const document = new CoordinatedDocument(
    log.documentId,
    [],
    testCRDT,
    testChanges,
    auth,
    f.identities.actorId,
    f.identities.actorId,
    {
      coordinator,
      authority: log,
      journal: new DocumentReplayJournal(
        log.documentId,
        log.genesisId,
        key,
        store,
        anchor,
      ),
    },
  );
  await document.activate();
  await document.change((draft) => {
    draft.push(0);
  });
  const exportSpy = jest.spyOn(log, 'exportRecords');
  const put = FakeObjectStore.prototype.put;
  let writtenBytes = 0;
  const putSpy = jest
    .spyOn(FakeObjectStore.prototype, 'put')
    .mockImplementation(function (this: any, value: any, ...args: any[]) {
      if (this.transaction.db.name === 'authority-cost') {
        if (this.name === 'entries') writtenBytes += value.byteLength;
        if (this.name === 'pending') writtenBytes += value.entry.byteLength;
        if (this.name === 'publications')
          writtenBytes += value.frame.byteLength;
      }
      return Reflect.apply(put, this, [value, ...args]);
    });
  try {
    for (let index = 1; index <= 10; index++)
      await document.change((draft) => {
        draft.push(index);
      });
    expect(exportSpy).not.toHaveBeenCalled();
    expect(writtenBytes).toBeLessThan(32 * 1024);
  } finally {
    putSpy.mockRestore();
    exportSpy.mockRestore();
    await document.close();
    await store.close();
  }
});

test('staging reveals no publishable ciphertext and rejected admission cannot mint an outbox entry', async () => {
  const f = await documentFixture(),
    key = await deviceKey(),
    store = new InMemoryDocumentJournalStore(),
    anchor = new InMemoryDocumentJournalRollbackAnchor();
  const stage = store.stage.bind(store);
  let reservation: unknown;
  store.stage = async (...args) => {
    reservation = args[4];
    await stage(...args);
    f.authority.version++;
  };
  const document = engine(f, key, store, anchor, true);
  await document.activate();
  await expect(
    document.change((draft) => {
      draft.push(99);
    }),
  ).rejects.toThrow();
  expect(reservation).toEqual({
    id: expect.any(Uint8Array),
    bytes: expect.any(Number),
  });
  const snapshot = await store.load(bytesToHex(f.authority.genesisId));
  expect(snapshot.publications).toEqual([]);
  expect(snapshot.pending).toBeUndefined();
  expect(document.document).toEqual([]);
  await document.close();
});

test('authenticates each stored publication after its original journal entry was pruned', async () => {
  const f = await documentFixture(),
    key = await deviceKey(),
    store = new InMemoryDocumentJournalStore(),
    anchor = new InMemoryDocumentJournalRollbackAnchor();
  const document = engine(f, key, store, anchor, true);
  await document.activate();
  let first!: Uint8Array;
  for (let index = 0; index < 130; index++) {
    const frame = await document.change((draft) => {
      draft.push(index);
    });
    if (index === 0) first = frame;
    else await document.publicationDispatched(frame, frame, undefined);
  }
  expect(await document.pendingPublications()).toEqual([first]);
  await document.close();
  const snapshot = await store.load(bytesToHex(f.authority.genesisId));
  expect(snapshot.entries.length).toBeLessThan(10);
  expect(snapshot.publications).toHaveLength(1);
  const publication = snapshot.publications![0];
  expect(publication.frame).not.toEqual(first);
  await fc.assert(
    fc.asyncProperty(
      fc.integer({ min: 0, max: publication.frame.length - 1 }),
      fc.integer({ min: 1, max: 255 }),
      async (offset, mask) => {
        const corrupt = publication.frame.slice();
        corrupt[offset] ^= mask;
        const hostile: DocumentJournalStore = {
          load: async () => snapshot,
          loadPublications: async () => [
            { id: publication.id, frame: corrupt },
          ],
          stage: async () => {},
          commit: async () => {},
          discard: async () => {},
        };
        const journal = new DocumentReplayJournal(
          f.authority.documentId,
          f.authority.genesisId,
          key,
          hostile,
          anchor,
        );
        await expect(
          (async () => {
            await journal.restore();
            return journal.pendingPublications();
          })(),
        ).rejects.toThrow();
      },
    ),
    { seed: 2011148, numRuns: 24 },
  );
});

test.each([false, true])(
  'rejects an aborted publication after its revision is reused (compacted=%s)',
  async (compacted) => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer(),
        fc.integer(),
        async (abortedValue, acceptedValue) => {
          const f = await documentFixture(),
            key = await deviceKey(),
            store = new InMemoryDocumentJournalStore(),
            anchor = new InMemoryDocumentJournalRollbackAnchor();
          const commit = store.commit.bind(store);
          let abandoned!: { id: Uint8Array; frame: Uint8Array };
          store.commit = async (...args) => {
            abandoned = {
              id: args[5]!.id.slice(),
              frame: args[5]!.frame.slice(),
            };
            throw new Error('Injected transaction abort');
          };
          let document = engine(f, key, store, anchor, true);
          await document.activate();
          await expect(
            document.change((draft) => {
              draft.push(abortedValue);
            }),
          ).rejects.toThrow('abort');
          await document.close();
          store.commit = commit;
          document = engine(f, key, store, anchor, true);
          await document.activate();
          expect(document.document).toEqual([]);
          const acceptedFrame = await document.change((draft) => {
            draft.push(acceptedValue);
          });
          if (compacted) {
            for (let index = 0; index < 129; index++) {
              const frame = await document.change((draft) => {
                draft.push(index);
              });
              await document.publicationDispatched(
                frame,
                frame,
                undefined,
              );
            }
          }
          expect(await document.pendingPublications()).toEqual([acceptedFrame]);
          await document.close();
          store.loadPublications = async () => [abandoned];
          const recovered = engine(f, key, store, anchor, true);
          await expect(recovered.activate()).rejects.toThrow(
            'accepted journal branch',
          );
          expect(() => recovered.document).toThrow();
          await recovered.close();
        },
      ),
      { seed: compacted ? 2011149 : 2011150, numRuns: 2 },
    );
  },
);
