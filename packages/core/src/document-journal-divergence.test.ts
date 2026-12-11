import { expect, test } from '@jest/globals';
import fc from 'fast-check';
import { IDBFactory as FakeIDBFactory } from 'fake-indexeddb';
import {
  DocumentReplayJournal,
  InMemoryDocumentJournalRollbackAnchor,
  MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES,
  type DocumentJournalItem,
  type DocumentJournalSnapshot,
  type DocumentJournalStore,
} from './document-replay-journal.js';
import {
  InMemoryDocumentJournalStore,
  IndexedDBDocumentJournalStore,
} from './document-journal-store.js';
import { documentFixture } from './__testutils__/coordinated-document.js';
import { DocumentBinaryWriter } from './internal/document-binary.js';
import { bytesToHex } from './internal/hex.js';
import { writeDocumentContext } from './document-security-wire.js';
import {
  MAX_RECORDED_OPERATION_PATHS,
  recordDocumentOperationPaths,
} from './document-field-authorization.js';
import {
  firstUnauthorizedFieldPath,
  isFieldPathPrefix,
} from './policy/field-authorization.js';

type Fixture = Awaited<ReturnType<typeof documentFixture>>;
type Writer = (writer: DocumentBinaryWriter) => void;

let databases = 0;

async function setup(kind: 'memory' | 'indexeddb' = 'memory') {
  const f = await documentFixture();
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const anchor = new InMemoryDocumentJournalRollbackAnchor();
  const store =
    kind === 'memory'
      ? new InMemoryDocumentJournalStore()
      : new IndexedDBDocumentJournalStore(
          `journal-divergence-${++databases}`,
          new FakeIDBFactory(),
        );
  const make = (
    backing: DocumentJournalStore = store,
    rollback = anchor,
    documentId = f.authority.documentId,
  ) =>
    new DocumentReplayJournal(
      documentId,
      f.authority.genesisId,
      key,
      backing,
      rollback,
    );
  const checkpoint = (): DocumentJournalItem => ({
    checkpoint: true,
    context: f.coordinator.documentContext,
    changes: new Uint8Array([0]),
    receipts: [],
    authorityHead: f.authority.headId,
    authorityRecords: [],
  });
  const entry = (
    sequence: number,
    operationPaths: readonly (readonly string[])[] = [['a']],
    outboundFrame?: Uint8Array,
  ): DocumentJournalItem => ({
    checkpoint: false,
    context: f.coordinator.documentContext,
    changes: new Uint8Array([sequence]),
    receipts: [
      {
        memberId: f.identity,
        sequence,
        hash: new Uint8Array(32).fill(sequence),
      },
    ],
    authorityHead: f.authority.headId,
    authorityRecords: [],
    operationPaths,
    ...(outboundFrame ? { outboundFrame } : {}),
  });
  return {
    f,
    store,
    anchor,
    make,
    checkpoint,
    entry,
    storageKey: bytesToHex(f.authority.genesisId),
    close: async () => {
      if (store instanceof IndexedDBDocumentJournalStore) await store.close();
    },
  };
}

async function append(
  journal: DocumentReplayJournal,
  item: DocumentJournalItem,
) {
  await (await journal.prepare(item)).commit();
}

/** Seal arbitrary plaintext under the device key and accept it on the anchored path. */
async function appendRaw(
  journal: DocumentReplayJournal,
  store: DocumentJournalStore,
  storageKey: string,
  marker: number,
  plaintext: Uint8Array,
) {
  const internal = journal as any;
  const expected = internal.head,
    revision = journal.revision + 1,
    token = crypto.getRandomValues(new Uint8Array(32)),
    checkpoint = marker === 1;
  const sealed = await internal.sealEntry(
    expected,
    revision,
    marker,
    plaintext,
  );
  await store.stage(
    storageKey,
    expected?.revision ?? 0,
    token,
    sealed,
    undefined,
    checkpoint,
  );
  internal.head = (
    await internal.acceptStaged(expected, revision, token, checkpoint, sealed)
  ).next;
}

/** The current entry plaintext with a caller-written operation path tail. */
function encodeEntry(
  f: Fixture,
  checkpoint: boolean,
  tail?: Writer,
  trailer = true,
) {
  const writer = new DocumentBinaryWriter(4 * 1024 * 1024);
  writeDocumentContext(writer, f.coordinator.documentContext);
  writer.fixed(f.authority.headId).bytes(new Uint8Array([1]));
  if (checkpoint) writer.integer(0, 2);
  else
    writer
      .integer(1, 2)
      .fixed(f.identity)
      .integer(1, 8)
      .fixed(new Uint8Array(32).fill(1));
  writer.integer(0, 2).integer(0, 1);
  tail?.(writer);
  // No carried frames on a checkpoint, and no frame nonce on an entry.
  if (trailer) writer.integer(0, checkpoint ? 2 : 1);
  return writer.finish();
}

const pathList =
  (paths: readonly (readonly string[])[]): Writer =>
  (writer) => {
    writer.integer(paths.length, 2);
    for (const path of paths) {
      writer.integer(path.length, 1);
      for (const segment of path) writer.text(segment, 4096);
    }
  };

function hostile(
  store: DocumentJournalStore,
  snapshot: DocumentJournalSnapshot,
): DocumentJournalStore {
  return {
    load: async () => snapshot,
    loadPublications: async () => [],
    stage: store.stage.bind(store),
    commit: store.commit.bind(store),
    discard: store.discard.bind(store),
    publicationSent: store.publicationSent!.bind(store),
  };
}

test.each(['memory', 'indexeddb'] as const)(
  'a divergence marker survives restart and closes the %s journal to new entries',
  async (kind) => {
    const s = await setup(kind);
    try {
      const journal = s.make();
      await journal.restore();
      expect(journal.diverged).toBe(false);
      await append(journal, s.checkpoint());
      await append(journal, s.entry(1));
      await journal.markDiverged();
      expect(journal.diverged).toBe(true);
      await expect(journal.prepare(s.entry(2))).rejects.toThrow('unavailable');
      await journal.markDiverged();
      expect(journal.revision).toBe(3);

      const reopened = s.make();
      const items = await reopened.restore();
      expect(reopened.diverged).toBe(true);
      expect(items.map((item) => item.checkpoint)).toEqual([true, false]);
      expect(items[1].operationPaths).toEqual([['a']]);
      await expect(reopened.prepare(s.checkpoint())).rejects.toThrow(
        'unavailable',
      );

      const fresh = s.make(
        kind === 'memory'
          ? new InMemoryDocumentJournalStore()
          : new IndexedDBDocumentJournalStore(
              `journal-divergence-${++databases}`,
              new FakeIDBFactory(),
            ),
        new InMemoryDocumentJournalRollbackAnchor(),
      );
      expect(await fresh.restore()).toEqual([]);
      expect(fresh.diverged).toBe(false);
      await append(fresh, s.checkpoint());
      expect(fresh.revision).toBe(1);
    } finally {
      await s.close();
    }
  },
);

test('storage rolled back to before the divergence marker is rejected', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  await append(journal, s.checkpoint());
  await append(journal, s.entry(1));
  const before = await s.store.load(s.storageKey);
  await journal.markDiverged();
  await expect(s.make(hostile(s.store, before)).restore()).rejects.toThrow(
    'rollback',
  );
  const restored = s.make();
  await restored.restore();
  expect(restored.diverged).toBe(true);
});

test.each([0, 1, 3, 255])(
  'a divergence marker whose header flag reads %s is rejected',
  async (flag) => {
    const s = await setup();
    const journal = s.make();
    await journal.restore();
    await append(journal, s.checkpoint());
    await journal.markDiverged();
    const snapshot = await s.store.load(s.storageKey);
    const tampered = snapshot.entries.map((value) => value.slice());
    expect(tampered[1][12]).toBe(2);
    tampered[1][12] = flag;
    await expect(
      s.make(hostile(s.store, { ...snapshot, entries: tampered })).restore(),
    ).rejects.toThrow(/causal chain|acceptance marker/);
  },
);

test('a divergence marker with content, or an entry after one, is rejected', async () => {
  const withContent = await setup();
  const first = withContent.make();
  await first.restore();
  await append(first, withContent.checkpoint());
  await appendRaw(
    first,
    withContent.store,
    withContent.storageKey,
    2,
    new Uint8Array([0]),
  );
  await expect(withContent.make().restore()).rejects.toThrow(
    'divergence marker',
  );

  const followed = await setup();
  const second = followed.make();
  await second.restore();
  await append(second, followed.checkpoint());
  await second.markDiverged();
  (second as any).divergedMarker = false;
  await append(second, followed.entry(1));
  await expect(followed.make().restore()).rejects.toThrow(
    'follows a divergence marker',
  );
});

test('a divergence marker or path list replayed into another document or position is rejected', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  await append(journal, s.checkpoint());
  await append(journal, s.entry(1, [['x', 'y']]));
  await journal.markDiverged();
  const snapshot = await s.store.load(s.storageKey);
  const other = new InMemoryDocumentJournalRollbackAnchor();
  await expect(
    s.make(hostile(s.store, snapshot), other, '/other-document').restore(),
  ).rejects.toThrow('acceptance marker');
  const [base, delta, marker] = snapshot.entries;
  for (const entries of [
    [base, delta, delta],
    [base, marker],
    [base, marker, delta],
  ])
    await expect(
      s
        .make(
          hostile(s.store, { revision: entries.length, entries }),
          new InMemoryDocumentJournalRollbackAnchor(),
        )
        .restore(),
    ).rejects.toThrow();
});

test('restores each entry with its operation paths and its still-unsent publication', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  await append(journal, s.checkpoint());
  const sent = new Uint8Array([7, 7]),
    unsent = new Uint8Array([8, 8]);
  await append(journal, s.entry(1, [['a'], ['b', 'c']], sent));
  await append(journal, s.entry(2, [], unsent));
  await journal.publicationSent(sent);
  const items = await s.make().restore();
  expect(items[1].operationPaths).toEqual([['a'], ['b', 'c']]);
  expect(items[1].outboundFrame).toBeUndefined();
  expect(items[2].operationPaths).toEqual([]);
  expect(items[2].outboundFrame).toEqual(unsent);
});

test.each(['memory', 'indexeddb'] as const)(
  'a %s journal restores carried frames and frame nonces',
  async (kind) => {
    const s = await setup(kind);
    try {
      const journal = s.make();
      await journal.restore();
      const context = s.f.coordinator.documentContext;
      const earlier = {
        ...context,
        controlHead: new Uint8Array(32).fill(9),
      };
      const binding = (value: number) => ({
        authorityHead: new Uint8Array(32).fill(value),
        parent: new Uint8Array(32).fill(value + 1),
        hash: new Uint8Array(32).fill(value + 2),
      });
      const carried = [
        {
          context: earlier,
          sequence: 4,
          nonce: new Uint8Array(12).fill(1),
          changes: new Uint8Array([1]),
          operationPaths: [['a']],
          ...binding(10),
        },
        {
          context,
          sequence: 1,
          nonce: new Uint8Array(12).fill(2),
          changes: new Uint8Array([2]),
          operationPaths: [[]],
          ...binding(20),
        },
        {
          context,
          sequence: 2,
          nonce: new Uint8Array(12).fill(3),
          changes: new Uint8Array([3]),
          operationPaths: [],
          ...binding(30),
        },
      ];
      await append(journal, { ...s.checkpoint(), carriedFrames: carried });
      const nonce = new Uint8Array(12).fill(4);
      await append(journal, { ...s.entry(3), frameNonce: nonce });
      await append(journal, s.entry(4));
      const items = await s.make().restore();
      expect(items[0].carriedFrames).toEqual(carried);
      expect(items[1].frameNonce).toEqual(nonce);
      expect(items[2].frameNonce).toBeUndefined();
    } finally {
      await s.close();
    }
  },
);

test('only checkpoints carry frames and only entries carry a frame nonce', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  const frame = {
    context: s.f.coordinator.documentContext,
    sequence: 1,
    nonce: new Uint8Array(12),
    changes: new Uint8Array([1]),
    operationPaths: [],
    authorityHead: new Uint8Array(32),
    parent: new Uint8Array(32),
    hash: new Uint8Array(32),
  };
  await expect(
    journal.prepare({ ...s.checkpoint(), frameNonce: new Uint8Array(12) }),
  ).rejects.toThrow();
  await expect(
    journal.prepare({
      ...s.checkpoint(),
      carriedFrames: [{ ...frame, nonce: new Uint8Array(11) }],
    }),
  ).rejects.toThrow();
  await expect(
    journal.prepare({ ...s.checkpoint(), carriedFrames: [{ ...frame, sequence: 0 }] }),
  ).rejects.toThrow();
  for (const field of ['authorityHead', 'parent', 'hash'])
    await expect(
      journal.prepare({
        ...s.checkpoint(),
        carriedFrames: [{ ...frame, [field]: new Uint8Array(31) }],
      }),
    ).rejects.toThrow();
  const fresh = s.make(
    new InMemoryDocumentJournalStore(),
    new InMemoryDocumentJournalRollbackAnchor(),
  );
  await fresh.restore();
  await append(fresh, s.checkpoint());
  await expect(
    fresh.prepare({ ...s.entry(1), carriedFrames: [frame] }),
  ).rejects.toThrow('Only journal checkpoints carry frames');
});

test('a checkpoint stores a path record its carried frames share once and restores it shared', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  const shared = [
    Array.from({ length: 32 }, (_, depth) => `${depth}/`.padEnd(1024, 'x')),
  ];
  const own = [['own']];
  const carried = Array.from(
    { length: MAX_DOCUMENT_JOURNAL_CARRIED_FRAMES },
    (_, index) => ({
      context: s.f.coordinator.documentContext,
      sequence: index + 1,
      nonce: new Uint8Array(12),
      changes: new Uint8Array([1]),
      operationPaths: index === 1 ? own : shared,
      authorityHead: new Uint8Array(32),
      parent: new Uint8Array(32),
      hash: new Uint8Array(32),
    }),
  );
  await append(journal, { ...s.checkpoint(), carriedFrames: carried });
  const [restored] = await s.make().restore();
  const frames = restored.carriedFrames!;
  expect(frames).toHaveLength(carried.length);
  expect(frames[0].operationPaths).toEqual(shared);
  expect(frames[1].operationPaths).toEqual(own);
  expect(
    frames.filter(
      (frame, index) =>
        index !== 1 && frame.operationPaths !== frames[0].operationPaths,
    ),
  ).toEqual([]);
}, 60_000);

const carriedFrame =
  (
    f: Fixture,
    same: number,
    explicit: boolean,
    record = 0,
    paths: readonly (readonly string[])[] | null = [],
  ): Writer =>
  (writer) => {
    writer.integer(same, 1);
    if (explicit) writeDocumentContext(writer, f.coordinator.documentContext);
    writer
      .integer(1, 8)
      .fixed(new Uint8Array(12))
      .bytes(new Uint8Array([1]))
      .integer(record, 2);
    if (paths) pathList(paths)(writer);
    writer.fixed(new Uint8Array(96));
  };

test.each<[string, (f: Fixture) => Writer]>([
  [
    'a first frame that repeats a context it has not named',
    (f) => (writer) => {
      writer.integer(1, 2);
      carriedFrame(f, 1, false)(writer);
    },
  ],
  [
    'a context named again for the next frame',
    (f) => (writer) => {
      writer.integer(2, 2);
      carriedFrame(f, 0, true)(writer);
      carriedFrame(f, 0, true, 0, null)(writer);
    },
  ],
  [
    'a path record named before any is stored',
    (f) => (writer) => {
      writer.integer(1, 2);
      carriedFrame(f, 0, true, 1)(writer);
    },
  ],
  [
    'a later frame naming a path record past the next one',
    (f) => (writer) => {
      writer.integer(2, 2);
      carriedFrame(f, 0, true, 0, [['a']])(writer);
      carriedFrame(f, 1, false, 2)(writer);
    },
  ],
  [
    'a later frame naming a stored path record and storing another',
    (f) => (writer) => {
      writer.integer(2, 2);
      carriedFrame(f, 0, true, 0, [['a']])(writer);
      carriedFrame(f, 1, false, 0, [['b']])(writer);
    },
  ],
  [
    'more frames than it holds',
    (f) => (writer) => {
      writer.integer(2, 2);
      carriedFrame(f, 0, true)(writer);
    },
  ],
  [
    'a frame without its signed binding',
    (f) => (writer) => {
      writer.integer(1, 2).integer(0, 1);
      writeDocumentContext(writer, f.coordinator.documentContext);
      writer
        .integer(1, 8)
        .fixed(new Uint8Array(12))
        .bytes(new Uint8Array([1]))
        .integer(0, 2)
        .integer(0, 2)
        .fixed(new Uint8Array(64));
    },
  ],
  [
    'trailing bytes after its frames',
    (f) => (writer) => {
      writer.integer(1, 2);
      carriedFrame(f, 0, true)(writer);
      writer.integer(0, 1);
    },
  ],
])('a sealed checkpoint carrying %s is rejected', async (_name, tail) => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  await appendRaw(
    journal,
    s.store,
    s.storageKey,
    1,
    encodeEntry(s.f, true, (writer) => tail(s.f)(writer), false),
  );
  await expect(s.make().restore()).rejects.toThrow();
});

test('a sealed checkpoint whose later frames name stored path records restores them shared', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  await appendRaw(
    journal,
    s.store,
    s.storageKey,
    1,
    encodeEntry(
      s.f,
      true,
      (writer) => {
        writer.integer(4, 2);
        carriedFrame(s.f, 0, true, 0, [['a']])(writer);
        carriedFrame(s.f, 1, false, 1, [['b'], ['c']])(writer);
        carriedFrame(s.f, 1, false, 0, null)(writer);
        carriedFrame(s.f, 1, false, 1, null)(writer);
      },
      false,
    ),
  );
  const [restored] = await s.make().restore();
  const paths = restored.carriedFrames!.map((frame) => frame.operationPaths);
  expect(paths).toEqual([[['a']], [['b'], ['c']], [['a']], [['b'], ['c']]]);
  expect(paths[2]).toBe(paths[0]);
  expect(paths[3]).toBe(paths[1]);
});

test.each(['memory', 'indexeddb'] as const)(
  'a %s journal replaces an unsent publication in its place and keeps its binding',
  async (kind) => {
    const s = await setup(kind);
    try {
      const journal = s.make();
      await journal.restore();
      await append(journal, s.checkpoint());
      const first = new Uint8Array([1, 1]),
        second = new Uint8Array([2, 2, 2]),
        replaced = new Uint8Array([3]);
      await append(journal, s.entry(1, [['a']], first));
      await append(journal, s.entry(2, [['a']], second));
      await journal.replacePublication(first, replaced);
      expect(await journal.pendingPublications()).toEqual([replaced, second]);
      await expect(journal.replacePublication(first, second)).rejects.toThrow(
        'not queued',
      );
      const restored = s.make();
      const items = await restored.restore();
      expect(items[1].outboundFrame).toEqual(replaced);
      expect(await restored.pendingPublications()).toEqual([replaced, second]);
      await restored.publicationSent(replaced);
      expect(await restored.pendingPublications()).toEqual([second]);
    } finally {
      await s.close();
    }
  },
);

test('journal entries require operation paths exactly on non-checkpoints', async () => {
  const s = await setup();
  const journal = s.make();
  await journal.restore();
  await expect(
    journal.prepare({ ...s.checkpoint(), operationPaths: [] }),
  ).rejects.toThrow('operation paths');
  const { operationPaths: _paths, ...missing } = s.entry(1);
  for (const item of [
    missing,
    s.entry(
      1,
      Array.from({ length: 4097 }, (_, index) => [`${index}`]),
    ),
    s.entry(1, [[long(1025)]]),
  ]) {
    const fresh = s.make(
      new InMemoryDocumentJournalStore(),
      new InMemoryDocumentJournalRollbackAnchor(),
    );
    await fresh.restore();
    await append(fresh, s.checkpoint());
    await expect(fresh.prepare(item)).rejects.toThrow(
      /field authorization|operation paths/,
    );
  }
});

const long = (units: number) => 'x'.repeat(units);

test.each<[string, boolean, Writer | undefined]>([
  ['a missing path list', false, undefined],
  [
    '4,097 paths',
    false,
    pathList(Array.from({ length: 4097 }, (_, i) => [`${i}`])),
  ],
  [
    'a 33-segment path',
    false,
    pathList([Array.from({ length: 33 }, () => 'a')]),
  ],
  ['a 1,025-unit segment', false, pathList([[long(1025)]])],
  [
    'more than 1,048,576 units',
    false,
    pathList(Array.from({ length: 1025 }, (_, i) => [`${i}`, long(1023)])),
  ],
  [
    'an invalid UTF-8 segment',
    false,
    (writer) => {
      writer
        .integer(1, 2)
        .integer(1, 1)
        .bytes(new Uint8Array([0xff]), 4096);
    },
  ],
  [
    'trailing bytes after the path list',
    false,
    (writer) => {
      pathList([['a']])(writer);
      writer.integer(0, 1);
    },
  ],
  ['a checkpoint with a path list', true, pathList([['a']])],
])(
  'a sealed journal entry with %s is rejected',
  async (_name, checkpoint, tail) => {
    const s = await setup();
    const journal = s.make();
    await journal.restore();
    if (!checkpoint) {
      await append(journal, s.checkpoint());
      await appendRaw(
        journal,
        s.store,
        s.storageKey,
        0,
        encodeEntry(s.f, false, pathList([['a']])),
      );
      expect((await s.make().restore())[1].operationPaths).toEqual([['a']]);
      await append(journal, s.checkpoint());
    }
    await appendRaw(
      journal,
      s.store,
      s.storageKey,
      checkpoint ? 1 : 0,
      encodeEntry(s.f, checkpoint, tail),
    );
    await expect(s.make().restore()).rejects.toThrow();
  },
);

const segment = fc.constantFrom('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h');
const fieldPath = fc.array(segment, { maxLength: 5 });

test('recorded operation paths are exact: grants cover the record exactly when they cover every path', () => {
  fc.assert(
    fc.property(
      fc.array(fieldPath, { maxLength: 400 }),
      fc.array(fieldPath, { maxLength: 6 }),
      (paths, grants) => {
        const record = recordDocumentOperationPaths(paths);
        const inputs = paths.map((path) => JSON.stringify(path));
        for (const path of record)
          expect(inputs).toContain(JSON.stringify(path));
        for (const [index, path] of record.entries())
          for (const [other, prefix] of record.entries())
            if (index !== other)
              expect(isFieldPathPrefix(prefix, path)).toBe(false);
        for (const path of paths)
          expect(record.some((prefix) => isFieldPathPrefix(prefix, path))).toBe(
            true,
          );
        expect(firstUnauthorizedFieldPath(grants, record) === -1).toBe(
          firstUnauthorizedFieldPath(grants, paths) === -1,
        );
      },
    ),
    { seed: 6920301, numRuns: 300 },
  );
  const bulk = [
    ['a'],
    ...Array.from({ length: 70 }, (_, index) => ['a', `x${index}`]),
    ['b', 'c'],
  ];
  expect(recordDocumentOperationPaths(bulk.slice(1))).toHaveLength(71);
  expect(recordDocumentOperationPaths(bulk)).toEqual([['a'], ['b', 'c']]);
  expect(
    recordDocumentOperationPaths(
      Array.from({ length: MAX_RECORDED_OPERATION_PATHS }, (_, index) => [
        'root',
        `${index}`,
      ]),
    ),
  ).toHaveLength(MAX_RECORDED_OPERATION_PATHS);
});

test.each(['memory', 'indexeddb'] as const)(
  'a diverged %s journal is deleted only once its unsent frames are drained or discarded, and a rebuild reuses the store with a new anchor',
  async (kind) => {
    const s = await setup(kind);
    try {
      const journal = s.make();
      await journal.restore();
      await append(journal, s.checkpoint());
      await expect(journal.deleteDiverged()).rejects.toThrow('diverged');
      await append(journal, s.entry(1, [['a']], new Uint8Array([5])));
      await journal.markDiverged();
      const stale = s.make();
      await stale.restore();
      await expect(stale.deleteDiverged()).rejects.toThrow('unsent');
      expect((await s.store.load(s.storageKey)).entries).toHaveLength(3);
      if (kind === 'memory') {
        await stale.publicationSent(new Uint8Array([5]));
        await stale.deleteDiverged();
      } else await stale.deleteDiverged({ discardUnsent: true });
      expect((await s.store.load(s.storageKey)).entries).toEqual([]);
      await expect(s.make().restore()).rejects.toThrow('rollback');
      const rebuilt = s.make(
        s.store,
        new InMemoryDocumentJournalRollbackAnchor(),
      );
      expect(await rebuilt.restore()).toEqual([]);
      expect(rebuilt.diverged).toBe(false);
      expect(await rebuilt.pendingPublications()).toEqual([]);
      await append(rebuilt, s.checkpoint());
    } finally {
      await s.close();
    }
  },
);

test('IndexedDBDocumentJournalStore.commit preserves the specific pending validation error on abort', async () => {
  const factory = new FakeIDBFactory();
  const dbName = `journal-commit-error-${++databases}`;
  const store = new IndexedDBDocumentJournalStore(dbName, factory);
  const key = 'doc-commit-error';
  const token = new Uint8Array(32).fill(7);
  const entry = new Uint8Array(16).fill(1);
  const accepted = new Uint8Array(16 + 32).fill(2);
  try {
    await store.stage(key, 0, token, entry, undefined, false);
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = factory.open(dbName, 1);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(['pending'], 'readwrite');
      tx.objectStore('pending').delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
    await expect(
      store.commit(key, 0, token, false, accepted),
    ).rejects.toThrow('Pending journal changed');
  } finally {
    await store.close();
  }
});
