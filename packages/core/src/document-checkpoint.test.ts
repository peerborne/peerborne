import { describe, expect, jest, test } from '@jest/globals';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { crdtDocumentChangeNode } from './crdt-change-node.js';
import type { ChangesSerializer } from './changes-serializer.js';
import {
  assertCheckpointChangeHistory,
  checkpointChanges,
  checkpointDecode,
  decodeCheckpointState,
  documentCheckpointCommitment,
  DocumentCheckpointLimitError,
  encodeCheckpointState,
  MAX_DOCUMENT_CHECKPOINT_BYTES,
  openSealedDocumentCheckpoint,
  restoreCheckpointChanges,
  sealDocumentCheckpoint,
  type DocumentCheckpointSnapshot,
  type DocumentCheckpointState,
} from './document-checkpoint.js';

jest.mock(
  'multiformats',
  () => ({
    CID: {
      parse: (value: string) => ({ toString: () => value.toLowerCase() }),
    },
  }),
  { virtual: true },
);

const LIMIT = 100_000;
const GC_CANDIDATE_LIMIT = 32_768;
const cids = (count: number, prefix = 'cid-') =>
  Array.from({ length: count }, (_, index) => `${prefix}${index}`);
const MAGIC = new TextEncoder().encode('peerborne/local-document-checkpoint/6');
const one = () => new Uint8Array([1]);
const serializer: ChangesSerializer<unknown> = {
  serializeChanges: (changes) =>
    new TextEncoder().encode(JSON.stringify(changes)),
  deserializeChanges: (bytes) => JSON.parse(new TextDecoder().decode(bytes)),
};

function state(
  overrides: Partial<DocumentCheckpointState> = {},
): DocumentCheckpointState {
  return {
    documentPath: '/checkpoint',
    owner: 'owner',
    documentForm: 'history',
    document: { kind: 'bytes', bytes: one() },
    readers: { kind: 'bytes', bytes: one() },
    writers: { kind: 'bytes', bytes: one() },
    keychain: { kind: 'bytes', bytes: one() },
    actors: one(),
    writerActors: one(),
    readerActors: one(),
    message: one(),
    snapshot: null,
    hashes: ['cid-root'],
    ancestors: [],
    recentTips: [['cid-root', 'document']],
    aclTips: [],
    aclTipChanges: [],
    ownBlocks: [],
    gcCandidates: [],
    snapshotCovered: [],
    documentChangeCount: 1,
    changesSinceSnapshot: 1,
    historyVisibility: 'full_history',
    invitationEpoch: null,
    beekem: null,
    readerLeaves: [],
    readerKemKeys: [],
    welcomes: [],
    ...overrides,
  };
}

const snapshot = (
  overrides: Partial<DocumentCheckpointSnapshot> = {},
): DocumentCheckpointSnapshot => ({
  state: { kind: 'list', items: [new Uint8Array([2, 3]), new Uint8Array(0)] },
  lastChangeNodeCID: 'cid-root',
  compactedCount: 4,
  includes: ['ab'.repeat(32)],
  signature: new Uint8Array([9, 9]),
  timestamp: 1_700_000_000_000,
  ...overrides,
});

function u32(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value);
  return bytes;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

interface Layout {
  magic: Uint8Array;
  header: Uint8Array;
  sections: Uint8Array[];
}

/** Split a payload by the documented layout, independently of the decoder. */
function layout(payload: Uint8Array): Layout {
  const view = new DataView(payload.buffer, payload.byteOffset);
  let offset = MAGIC.length;
  const take = () => {
    const length = view.getUint32(offset);
    const bytes = payload.subarray(offset + 4, offset + 4 + length);
    offset += 4 + length;
    return bytes;
  };
  const header = take();
  const sections = Array.from({ length: 10 }, take);
  expect(offset).toBe(payload.length);
  return { magic: payload.subarray(0, MAGIC.length), header, sections };
}

function assemble({ magic, header, sections }: Layout): Uint8Array {
  return concat([
    magic,
    u32(header.length),
    header,
    ...sections.flatMap((section) => [u32(section.length), section]),
  ]);
}

const headerOf = (payload: Uint8Array) =>
  JSON.parse(new TextDecoder().decode(layout(payload).header));

function withHeader(
  payload: Uint8Array,
  edit: (header: Record<string, unknown>) => void,
): Uint8Array {
  const parts = layout(payload);
  const header = headerOf(payload);
  edit(header);
  return assemble({
    ...parts,
    header: new TextEncoder().encode(JSON.stringify(header)),
  });
}

function withSection(
  payload: Uint8Array,
  index: number,
  section: Uint8Array,
): Uint8Array {
  const parts = layout(payload);
  parts.sections[index] = section;
  return assemble(parts);
}

describe('document checkpoint state', () => {
  test('encodes a bounded state that decodes unchanged', () => {
    const value = state({
      hashes: cids(LIMIT),
      ancestors: cids(LIMIT),
      recentTips: [['cid-1', 'document']],
      ownBlocks: cids(GC_CANDIDATE_LIMIT, 'cid-pruned-'),
      gcCandidates: cids(GC_CANDIDATE_LIMIT, 'cid-pruned-'),
      snapshotCovered: cids(LIMIT),
    });
    expect(decodeCheckpointState(encodeCheckpointState(value))).toEqual(value);
  });

  test('round-trips every section kind, a snapshot and membership state', () => {
    const value = state({
      documentForm: 'since-snapshot',
      document: { kind: 'list', items: [] },
      readers: { kind: 'serialized', bytes: new Uint8Array([7, 7]) },
      writers: { kind: 'list', items: [one(), new Uint8Array([4, 5, 6])] },
      keychain: { kind: 'bytes', bytes: new Uint8Array(0) },
      snapshot: snapshot(),
      hashes: ['cid-root', 'cid-reader', 'cid-writer'],
      recentTips: [
        ['cid-reader', 'reader'],
        ['cid-root', 'document'],
        ['cid-writer', 'writer'],
      ],
      aclTips: [
        ['cid-reader', 'reader'],
        ['cid-writer', 'writer'],
      ],
      aclTipChanges: [one(), new Uint8Array([8, 9])],
      snapshotCovered: ['cid-root'],
      invitationEpoch: new Uint8Array(32).fill(1),
      beekem: {
        generation: 3,
        leafPublicKey: new Uint8Array(65).fill(2),
        sealedLeafPrivateKey: new Uint8Array(40).fill(3),
        welcome: null,
        digest: new Uint8Array(32).fill(4),
        parentTreeHash: null,
      },
      readerLeaves: [['reader', 1]],
      readerKemKeys: [['reader', new Uint8Array(65).fill(5)]],
    });
    const encoded = encodeCheckpointState(value);
    expect(Buffer.from(encoded.subarray(0, MAGIC.length))).toEqual(
      Buffer.from(MAGIC),
    );
    expect(decodeCheckpointState(encoded)).toEqual(value);
  });

  test('stores section bytes once, without a text encoding', () => {
    const documentBytes = new Uint8Array(4 * 1024 * 1024).map(
      (_, index) => index % 251,
    );
    const snapshotBytes = documentBytes.slice(0, 1024 * 1024);
    const encoded = encodeCheckpointState(
      state({
        documentForm: 'snapshot',
        document: { kind: 'bytes', bytes: documentBytes },
        snapshot: snapshot({ state: { kind: 'bytes', bytes: snapshotBytes } }),
      }),
    );
    expect(encoded.length).toBeLessThan(
      documentBytes.length + snapshotBytes.length + 4096,
    );
    const decoded = decodeCheckpointState(encoded);
    expect(decoded.document).toEqual({ kind: 'bytes', bytes: documentBytes });
    expect(decoded.snapshot?.state).toEqual({
      kind: 'bytes',
      bytes: snapshotBytes,
    });
  });

  test('round-trips a document near the size limit', () => {
    const documentBytes = new Uint8Array(MAX_DOCUMENT_CHECKPOINT_BYTES - 4096);
    documentBytes[documentBytes.length - 1] = 7;
    const decoded = decodeCheckpointState(
      encodeCheckpointState(
        state({ document: { kind: 'bytes', bytes: documentBytes } }),
      ),
    );
    expect(decoded.document.kind).toBe('bytes');
    expect(
      decoded.document.kind === 'bytes' && decoded.document.bytes.at(-1),
    ).toBe(7);
  });

  test('refuses a state over the size limit with a typed error', () => {
    const half = new Uint8Array(MAX_DOCUMENT_CHECKPOINT_BYTES / 2);
    let error: unknown;
    try {
      encodeCheckpointState(
        state({ document: { kind: 'list', items: [half, half] } }),
      );
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(DocumentCheckpointLimitError);
    expect(error).toBeInstanceOf(RangeError);
    expect(error).toMatchObject({
      name: 'DocumentCheckpointLimitError',
      limit: MAX_DOCUMENT_CHECKPOINT_BYTES,
    });
    expect((error as DocumentCheckpointLimitError).byteLength).toBeGreaterThan(
      MAX_DOCUMENT_CHECKPOINT_BYTES,
    );
    expect(() =>
      decodeCheckpointState(new Uint8Array(MAX_DOCUMENT_CHECKPOINT_BYTES + 1)),
    ).toThrow('Invalid document checkpoint');
  });

  describe('refuses any field over the size limit with the typed error', () => {
    const big = new Uint8Array(MAX_DOCUMENT_CHECKPOINT_BYTES + 1);
    test.each([
      ['the document', { document: { kind: 'bytes', bytes: big } }],
      ['the change tree', { message: big }],
      ['an actor manifest', { writerActors: big }],
      [
        'the snapshot state',
        { snapshot: snapshot({ state: { kind: 'list', items: [big] } }) },
      ],
      ['the snapshot signature', { snapshot: snapshot({ signature: big }) }],
      ['the invitation epoch', { invitationEpoch: big }],
      ['a reader KEM key', { readerKemKeys: [['reader', big]] }],
    ] as [string, Partial<DocumentCheckpointState>][])(
      '%s',
      (_name, overrides) => {
        expect(() => encodeCheckpointState(state(overrides))).toThrow(
          DocumentCheckpointLimitError,
        );
      },
    );
  });

  test.each([
    ['too many known hashes', { hashes: cids(LIMIT + 1) }, /collection/],
    ['too many ancestors', { ancestors: cids(LIMIT + 1) }, /collection/],
    ['a duplicate hash', { hashes: ['cid-root', 'cid-root'] }, /Duplicate/],
    ['a duplicate ancestor', { ancestors: ['cid-a', 'cid-a'] }, /Duplicate/],
    [
      'a non-canonical CID',
      { ancestors: ['cid-NotCanonical'] },
      /Invalid checkpoint CID/,
    ],
    ['no known hashes', { hashes: [], recentTips: [] }, /no document history/],
    [
      'a tip that is no longer known',
      { recentTips: [['cid-forgotten', 'document']] as [string, string][] },
      /Invalid checkpoint tip/,
    ],
    [
      'too many own blocks',
      { ownBlocks: cids(GC_CANDIDATE_LIMIT + 1) },
      /own block/,
    ],
    [
      'a duplicate own block',
      { ownBlocks: ['cid-stored', 'cid-stored'] },
      /own block/,
    ],
    [
      'a non-canonical own block',
      { ownBlocks: ['cid-NotCanonical'] },
      /Invalid checkpoint CID/,
    ],
    [
      'too many garbage collection candidates',
      {
        ownBlocks: cids(GC_CANDIDATE_LIMIT),
        gcCandidates: cids(GC_CANDIDATE_LIMIT + 1),
      },
      /garbage collection candidate/,
    ],
    [
      'a duplicate garbage collection candidate',
      {
        ownBlocks: ['cid-pruned'],
        gcCandidates: ['cid-pruned', 'cid-pruned'],
      },
      /garbage collection candidate/,
    ],
    [
      'a garbage collection candidate the document did not store',
      {
        ownBlocks: ['cid-stored'],
        gcCandidates: ['cid-stored', 'cid-foreign'],
      },
      /garbage collection candidate/,
    ],
    [
      'a non-canonical garbage collection candidate',
      { gcCandidates: ['cid-NotCanonical'] },
      /Invalid checkpoint CID/,
    ],
    [
      'a garbage collection candidate that is not a CID string',
      { gcCandidates: [7] as unknown as string[] },
      /Invalid checkpoint CID/,
    ],
    [
      'snapshot coverage of a change it does not know',
      { snapshotCovered: ['cid-forgotten'] },
      /snapshot coverage/,
    ],
    [
      'duplicate snapshot coverage',
      { snapshotCovered: ['cid-root', 'cid-root'] },
      /snapshot coverage/,
    ],
    [
      'non-canonical snapshot coverage',
      { snapshotCovered: ['cid-NotCanonical'] },
      /Invalid checkpoint CID/,
    ],
    [
      'snapshot coverage that is not a CID string',
      { snapshotCovered: [7] as unknown as string[] },
      /Invalid checkpoint CID/,
    ],
    [
      'changes after a snapshot it does not hold',
      { documentForm: 'since-snapshot' },
      /Invalid checkpoint snapshot/,
    ],
    [
      'an empty change tree',
      { message: new Uint8Array(0) },
      /Invalid document/,
    ],
    [
      'a snapshot that includes one snapshot twice',
      { snapshot: snapshot({ includes: ['ab'.repeat(32), 'ab'.repeat(32)] }) },
      /Invalid checkpoint snapshot/,
    ],
    [
      'a snapshot that includes a non-canonical identity',
      { snapshot: snapshot({ includes: ['AB'.repeat(32)] }) },
      /Invalid checkpoint snapshot/,
    ],
    [
      'a snapshot that includes too many snapshots',
      {
        snapshot: snapshot({
          includes: Array.from({ length: 33 }, (_, index) =>
            index.toString(16).padStart(64, '0'),
          ),
        }),
      },
      /Invalid checkpoint snapshot/,
    ],
    [
      'a snapshot with a negative timestamp',
      { snapshot: snapshot({ timestamp: -1 }) },
      /Invalid checkpoint snapshot/,
    ],
    [
      'a snapshot count past 32 bits',
      { snapshot: snapshot({ compactedCount: 2 ** 32 }) },
      /Invalid checkpoint snapshot/,
    ],
    [
      'a snapshot boundary that is not a canonical CID',
      { snapshot: snapshot({ lastChangeNodeCID: 'cid-NotCanonical' }) },
      /Invalid checkpoint CID/,
    ],
    [
      'an epoch of the wrong length',
      { invitationEpoch: new Uint8Array(31) },
      /Invalid checkpoint epoch/,
    ],
    [
      'a reader KEM key of the wrong length',
      { readerKemKeys: [['reader', new Uint8Array(64)]] },
      /Invalid checkpoint KEM key/,
    ],
    [
      'an ACL tip that is not a recent tip',
      {
        hashes: ['cid-root', 'cid-acl'],
        aclTips: [['cid-acl', 'writer']],
        aclTipChanges: [one()],
      },
      /Invalid checkpoint ACL tip/,
    ],
    [
      'an ACL tip of another kind than its recent tip',
      {
        hashes: ['cid-root', 'cid-acl'],
        recentTips: [
          ['cid-root', 'document'],
          ['cid-acl', 'reader'],
        ],
        aclTips: [['cid-acl', 'writer']],
        aclTipChanges: [one()],
      },
      /Invalid checkpoint ACL tip/,
    ],
    [
      'a document tip stored as an ACL tip',
      {
        aclTips: [['cid-root', 'document']] as unknown as [string, 'writer'][],
        aclTipChanges: [one()],
      },
      /Invalid checkpoint ACL tip/,
    ],
    [
      'an ACL tip stored twice',
      {
        hashes: ['cid-root', 'cid-acl'],
        recentTips: [['cid-acl', 'writer']],
        aclTips: [
          ['cid-acl', 'writer'],
          ['cid-acl', 'writer'],
        ],
        aclTipChanges: [one(), one()],
      },
      /Invalid checkpoint ACL tip/,
    ],
    [
      'an ACL tip without its change',
      {
        hashes: ['cid-root', 'cid-acl'],
        recentTips: [['cid-acl', 'writer']],
        aclTips: [['cid-acl', 'writer']],
      },
      /Invalid checkpoint ACL tip/,
    ],
    [
      'an ACL tip change without an ACL tip',
      { aclTipChanges: [one()] },
      /Invalid checkpoint ACL tip/,
    ],
    [
      'an empty ACL tip change',
      {
        hashes: ['cid-root', 'cid-acl'],
        recentTips: [['cid-acl', 'writer']],
        aclTips: [['cid-acl', 'writer']],
        aclTipChanges: [new Uint8Array(0)],
      },
      /Invalid checkpoint ACL tip/,
    ],
  ])('refuses to encode a state with %s', (_name, overrides, error) => {
    const value = state(overrides as Partial<DocumentCheckpointState>);
    expect(() => encodeCheckpointState(value)).toThrow(error);
  });

  describe('decoding untrusted bytes', () => {
    const valid = () =>
      encodeCheckpointState(
        state({
          documentForm: 'since-snapshot',
          document: { kind: 'list', items: [one(), new Uint8Array([2, 2])] },
          snapshot: snapshot(),
        }),
      );

    test('rejects every truncation and any trailing byte', () => {
      const payload = valid();
      for (let length = 0; length < payload.length; length++)
        expect(() =>
          decodeCheckpointState(payload.subarray(0, length)),
        ).toThrow(/Invalid/);
      expect(() =>
        decodeCheckpointState(concat([payload, new Uint8Array(1)])),
      ).toThrow('Invalid document checkpoint');
    });

    test.each([
      [
        'another format',
        (payload: Uint8Array) => {
          const altered = payload.slice();
          altered[MAGIC.length - 1] = '4'.charCodeAt(0);
          return altered;
        },
        /Invalid document checkpoint/,
      ],
      [
        'a JSON checkpoint',
        () =>
          new TextEncoder().encode(
            JSON.stringify({ format: 'peerborne/local-document-checkpoint/4' }),
          ),
        /Invalid document checkpoint/,
      ],
      [
        'a header length past the end',
        (payload: Uint8Array) => {
          const altered = payload.slice();
          new DataView(altered.buffer).setUint32(MAGIC.length, 0xffff_ffff);
          return altered;
        },
        /Invalid document checkpoint/,
      ],
      [
        'a header that is not UTF-8',
        (payload: Uint8Array) =>
          assemble({ ...layout(payload), header: new Uint8Array([0xff]) }),
        /Invalid document checkpoint/,
      ],
      [
        'a header that is not JSON',
        (payload: Uint8Array) =>
          assemble({
            ...layout(payload),
            header: new TextEncoder().encode('{"documentPath":'),
          }),
        /Invalid document checkpoint/,
      ],
      [
        'a header that is an array',
        (payload: Uint8Array) =>
          assemble({
            ...layout(payload),
            header: new TextEncoder().encode('[]'),
          }),
        /Invalid document checkpoint/,
      ],
      [
        'a missing header field',
        (payload: Uint8Array) =>
          withHeader(payload, (header) => {
            delete header.welcomes;
          }),
        /Invalid document checkpoint/,
      ],
      [
        'an unknown header field',
        (payload: Uint8Array) =>
          withHeader(payload, (header) => {
            header.document = 'AQ==';
          }),
        /Invalid document checkpoint/,
      ],
      [
        'an unknown document form',
        (payload: Uint8Array) =>
          withHeader(payload, (header) => {
            header.documentForm = 'changes';
          }),
        /Invalid document checkpoint/,
      ],
      [
        'an extra snapshot field',
        (payload: Uint8Array) =>
          withHeader(payload, (header) => {
            (header.snapshot as Record<string, unknown>).state = 'AQ==';
          }),
        /Invalid checkpoint snapshot/,
      ],
      [
        'a non-canonical snapshot signature',
        (payload: Uint8Array) =>
          withHeader(payload, (header) => {
            (header.snapshot as Record<string, unknown>).signature = 'CQl=';
          }),
        /Invalid checkpoint byte encoding/,
      ],
      [
        'a snapshot state without a snapshot',
        (payload: Uint8Array) =>
          withHeader(payload, (header) => {
            header.snapshot = null;
            header.documentForm = 'history';
          }),
        /Invalid checkpoint snapshot/,
      ],
      [
        'no snapshot for changes after one',
        (payload: Uint8Array) =>
          withSection(
            withHeader(payload, (header) => {
              header.snapshot = null;
            }),
            8,
            new Uint8Array(0),
          ),
        /Invalid checkpoint snapshot/,
      ],
      [
        'a snapshot without its state',
        (payload: Uint8Array) => withSection(payload, 8, new Uint8Array(0)),
        /Invalid checkpoint snapshot/,
      ],
      [
        'an empty changes section',
        (payload: Uint8Array) => withSection(payload, 0, new Uint8Array(0)),
        /Invalid document checkpoint/,
      ],
      [
        'an empty ACL tip section',
        (payload: Uint8Array) => withSection(payload, 9, new Uint8Array(0)),
        /Invalid document checkpoint/,
      ],
      [
        'an ACL tip section that is not a list',
        (payload: Uint8Array) => withSection(payload, 9, new Uint8Array([1])),
        /Invalid checkpoint ACL tip/,
      ],
      [
        'an ACL tip change for an ACL tip the header does not name',
        (payload: Uint8Array) =>
          withSection(
            payload,
            9,
            concat([new Uint8Array([2]), u32(1), u32(1), one()]),
          ),
        /Invalid checkpoint ACL tip/,
      ],
      [
        'an unknown changes kind',
        (payload: Uint8Array) =>
          withSection(payload, 1, new Uint8Array([3, 1])),
        /Invalid document checkpoint/,
      ],
      [
        'a list without its count',
        (payload: Uint8Array) =>
          withSection(payload, 0, new Uint8Array([2, 0])),
        /Invalid document checkpoint/,
      ],
      [
        'a list count larger than its items could fill',
        (payload: Uint8Array) =>
          withSection(
            payload,
            0,
            concat([new Uint8Array([2]), u32(1_000_000)]),
          ),
        /Invalid document checkpoint/,
      ],
      [
        'a list item past the end',
        (payload: Uint8Array) =>
          withSection(
            payload,
            0,
            concat([new Uint8Array([2]), u32(1), u32(9), one()]),
          ),
        /Invalid document checkpoint/,
      ],
      [
        'bytes after the last list item',
        (payload: Uint8Array) =>
          withSection(
            payload,
            0,
            concat([new Uint8Array([2]), u32(1), u32(1), one(), one()]),
          ),
        /Invalid document checkpoint/,
      ],
      [
        'an empty change tree',
        (payload: Uint8Array) => withSection(payload, 7, new Uint8Array(0)),
        /Invalid document checkpoint/,
      ],
      [
        'a list of more items than one section may decode',
        (payload: Uint8Array) =>
          withSection(
            payload,
            0,
            concat([
              new Uint8Array([2]),
              u32(65_537),
              new Uint8Array(65_537 * 4),
            ]),
          ),
        /Invalid document checkpoint/,
      ],
    ])('rejects %s', (_name, alter, error) => {
      expect(() => decodeCheckpointState(alter(valid()))).toThrow(error);
    });
  });

  test('stores byte changes as they are and other changes through the serializer', () => {
    const bytes = new Uint8Array([1, 2]);
    expect(checkpointChanges(bytes, serializer)).toEqual({
      kind: 'bytes',
      bytes,
    });
    expect(checkpointChanges([bytes, bytes], serializer)).toEqual({
      kind: 'list',
      items: [bytes, bytes],
    });
    const other = { ops: ['a'] };
    const serialized = checkpointChanges(other, serializer);
    expect(serialized.kind).toBe('serialized');
    expect(restoreCheckpointChanges(serialized, serializer)).toEqual(other);
    expect(checkpointChanges([bytes, 'a'], serializer).kind).toBe('serialized');
    const many = Array.from({ length: 65_537 }, () => new Uint8Array(0));
    expect(checkpointChanges(many.slice(1), serializer).kind).toBe('list');
    expect(checkpointChanges(many, serializer).kind).toBe('serialized');
  });

  test('accepts a snapshot boundary that is empty or no longer known', () => {
    for (const lastChangeNodeCID of ['', 'cid-forgotten']) {
      const value = state({ snapshot: snapshot({ lastChangeNodeCID }) });
      expect(decodeCheckpointState(encodeCheckpointState(value))).toEqual(
        value,
      );
    }
  });

  test('restored changes own their bytes', () => {
    const payload = encodeCheckpointState(
      state({ document: { kind: 'list', items: [new Uint8Array([5, 6])] } }),
    );
    const decoded = decodeCheckpointState(payload);
    const restored = restoreCheckpointChanges<Uint8Array[]>(
      decoded.document,
      serializer as ChangesSerializer<Uint8Array[]>,
    );
    payload.fill(0);
    expect(restored).toEqual([new Uint8Array([5, 6])]);
  });

  test('a restored checkpoint deletes blocks pruned before it was exported', async () => {
    await promisify(execFile)(
      process.execPath,
      ['--test', `${__dirname}/document-checkpoint-gc.fixture.mjs`],
      { timeout: 60_000 },
    );
  }, 70_000);

  test('after Automerge, Yjs and Loro restore a checkpoint with a large snapshot, edits publish small frames a replica applies', async () => {
    await promisify(execFile)(
      process.execPath,
      ['--test', `${__dirname}/restored-checkpoint-frame.fixture.mjs`],
      { timeout: 120_000 },
    );
  }, 130_000);

  test('Automerge, Yjs and Loro documents larger than the former limit restore, and tampered checkpoints do not', async () => {
    await promisify(execFile)(
      process.execPath,
      ['--test', `${__dirname}/large-checkpoint.fixture.mjs`],
      { timeout: 150_000 },
    );
  }, 160_000);

  test.each([
    ['a misplaced padding character', 'AA=A'],
    ['too much padding', 'A==='],
    ['a character outside the alphabet', 'AA-A'],
    ['non-canonical trailing bits', 'AB=='],
    ['a length that is not a multiple of four', 'AAAAA'],
  ])('rejects checkpoint bytes with %s', (_name, encoded) => {
    expect(() => checkpointDecode(encoded)).toThrow(
      'Invalid checkpoint byte encoding',
    );
  });
});

describe('checkpoint change history', () => {
  const message = {
    documentId: '/checkpoint',
    signatureContext: 'ordinary-sync-v1' as const,
    changeId: 'cid-head',
    changes: {
      kind: crdtDocumentChangeNode,
      change: 'head',
      children: {
        'cid-parent': {
          kind: crdtDocumentChangeNode,
          change: 'parent',
          children: { 'cid-tip': { kind: crdtDocumentChangeNode } },
        },
      },
    },
  };
  const retained = ['cid-head', 'cid-parent', 'cid-tip'];

  test.each([
    ['every node is known', retained],
    ['a node beneath the known root was forgotten', ['cid-head', 'cid-tip']],
    ['only the root is known', ['cid-head']],
  ])('accepts a retained tree when %s', (_name, known) => {
    expect(() =>
      assertCheckpointChangeHistory('/checkpoint', message, new Set(known)),
    ).not.toThrow();
  });

  test.each([
    ['a forgotten root', retained.slice(1), message, /change root/],
    [
      'another document',
      retained,
      { ...message, documentId: '/other' },
      /change root/,
    ],
    [
      'no change tree',
      retained,
      { ...message, changes: undefined },
      /change root/,
    ],
    [
      'no root CID',
      retained,
      { ...message, changeId: undefined },
      /change root/,
    ],
  ])('rejects %s', (_name, known, candidate, error) => {
    expect(() =>
      assertCheckpointChangeHistory('/checkpoint', candidate, new Set(known)),
    ).toThrow(error);
  });

  test('rejects a non-canonical node identifier', () => {
    expect(() =>
      assertCheckpointChangeHistory(
        '/checkpoint',
        {
          ...message,
          changes: {
            ...message.changes,
            children: { 'cid-NotCanonical': { kind: crdtDocumentChangeNode } },
          },
        },
        new Set(retained),
      ),
    ).toThrow(/canonical CID/);
  });

  test('rejects conflicting descriptions of one node', () => {
    expect(() =>
      assertCheckpointChangeHistory(
        '/checkpoint',
        {
          ...message,
          changes: {
            ...message.changes,
            children: {
              ...message.changes.children,
              'cid-other': {
                kind: crdtDocumentChangeNode,
                change: 'other',
                children: {
                  'cid-parent': {
                    kind: crdtDocumentChangeNode,
                    change: 'a different parent',
                  },
                },
              },
            },
          },
        },
        new Set(retained),
      ),
    ).toThrow(/conflicting descriptions/);
  });
});

describe('encrypted checkpoint', () => {
  const path = '/encrypted';
  const aesKey = (
    usages: KeyUsage[] = ['encrypt', 'decrypt'],
    length = 256,
    name = 'AES-GCM',
  ) =>
    crypto.subtle.generateKey(
      { name, length },
      false,
      usages,
    ) as Promise<CryptoKey>;
  const checkpoint = () => ({
    payload: new TextEncoder().encode(
      '{"keychain":"document key","x":"secret"}',
    ),
    signature: new Uint8Array([7, 8, 9]),
  });
  const contains = (haystack: Uint8Array, needle: Uint8Array) =>
    Buffer.from(haystack).includes(Buffer.from(needle));

  test('round-trips under its key and path without exposing the payload', async () => {
    const key = await aesKey();
    const original = checkpoint();
    const sealed = await sealDocumentCheckpoint(original, path, key);
    expect(contains(sealed, new TextEncoder().encode('secret'))).toBe(false);
    expect(contains(sealed, original.payload.subarray(0, 8))).toBe(false);
    expect(await openSealedDocumentCheckpoint(sealed, path, key)).toEqual(
      original,
    );
    const again = await sealDocumentCheckpoint(original, path, key);
    expect(Buffer.from(again).equals(Buffer.from(sealed))).toBe(false);
  });

  test('rejects another key, another path and altered bytes', async () => {
    const key = await aesKey();
    const sealed = await sealDocumentCheckpoint(checkpoint(), path, key);
    const altered = sealed.slice();
    altered[altered.length - 1] ^= 1;
    for (const [bytes, documentPath, storageKey] of [
      [sealed, path, await aesKey()],
      [sealed, '/other', key],
      [altered, path, key],
      [sealed.subarray(0, sealed.length - 1), path, key],
    ] as const)
      await expect(
        openSealedDocumentCheckpoint(bytes, documentPath, storageKey),
      ).rejects.toThrow('Encrypted checkpoint could not be authenticated');
    await expect(
      openSealedDocumentCheckpoint(sealed.subarray(0, 20), path, key),
    ).rejects.toThrow(/Encrypted checkpoint/);
  });

  test.each([
    ['an empty payload', 0, 3],
    ['an empty signature', 3, 0],
    ['a length past the end', 1_000, 3],
    ['a signature over its limit', 1, 8193],
  ])(
    'rejects authenticated bytes with %s',
    async (_name, payloadLength, signatureLength) => {
      const key = await aesKey();
      const cleartext = new Uint8Array(
        4 + Math.min(payloadLength, 3) + signatureLength,
      );
      new DataView(cleartext.buffer).setUint32(0, payloadLength);
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: nonce,
            additionalData: new TextEncoder().encode(
              JSON.stringify([
                'peerborne/encrypted-document-checkpoint/1',
                path,
              ]),
            ),
          },
          key,
          cleartext,
        ),
      );
      const sealed = new Uint8Array(nonce.length + ciphertext.length);
      sealed.set(nonce);
      sealed.set(ciphertext, nonce.length);
      await expect(
        openSealedDocumentCheckpoint(sealed, path, key),
      ).rejects.toThrow('Invalid encrypted checkpoint');
    },
  );

  test.each([
    ['an AES-CBC key', () => aesKey(['encrypt', 'decrypt'], 256, 'AES-CBC')],
    ['a 128-bit key', () => aesKey(['encrypt', 'decrypt'], 128)],
    ['a key that cannot encrypt', () => aesKey(['decrypt'])],
  ])('refuses to seal with %s', async (_name, key) => {
    await expect(
      sealDocumentCheckpoint(checkpoint(), path, await key()),
    ).rejects.toThrow('Checkpoint storage key must be a 256-bit AES-GCM key');
  });

  test('refuses to open with a key that cannot decrypt', async () => {
    const sealed = await sealDocumentCheckpoint(
      checkpoint(),
      path,
      await aesKey(),
    );
    await expect(
      openSealedDocumentCheckpoint(sealed, path, await aesKey(['encrypt'])),
    ).rejects.toThrow('that can decrypt');
  });

  test('commits to the sealed bytes', async () => {
    const key = await aesKey();
    const original = checkpoint();
    const sealed = await sealDocumentCheckpoint(original, path, key);
    expect(Buffer.from(await documentCheckpointCommitment(sealed))).toEqual(
      Buffer.from(
        await crypto.subtle.digest(
          'SHA-256',
          sealed as Uint8Array<ArrayBuffer>,
        ),
      ),
    );
    expect(Buffer.from(await documentCheckpointCommitment(original))).toEqual(
      Buffer.from(
        await crypto.subtle.digest(
          'SHA-256',
          original.payload as Uint8Array<ArrayBuffer>,
        ),
      ),
    );
  });

  test('restores only under its key, path and commitment on a real document', async () => {
    await promisify(execFile)(
      process.execPath,
      ['--test', `${__dirname}/encrypted-checkpoint.fixture.mjs`],
      { timeout: 60_000 },
    );
  }, 70_000);
});
