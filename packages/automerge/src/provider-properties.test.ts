import {
  afterAll,
  beforeAll,
  describe,
  expect,
  jest,
  test,
} from '@jest/globals';
import { createHash } from 'node:crypto';
import fc from 'fast-check';
import {
  applyChanges,
  change,
  clone,
  decodeChange,
  free,
  from,
  getActorId,
  getChangesMetaSince,
  getChangesSince,
  getHeads,
  getMissingDeps,
  hasHeads,
  init,
  load,
  merge,
  type Change,
  type Doc,
} from '@automerge/automerge';
import { mergeACLChanges } from '@peerborne/core';
import {
  AutomergeACL,
  AutomergeJSONSerializer,
  AutomergeProvider,
  serializeKey,
} from './peerborne-automerge.js';

type PropertyDocument = {
  values: Record<string, GeneratedValue>;
  witnessA?: number;
  witnessB?: number;
};

type GeneratedValue = number | string | { first: string; last: string };
const generatedValue = fc.oneof(
  fc.integer(),
  fc.string({ maxLength: 20 }),
  fc
    .record({
      first: fc.string({ maxLength: 20 }),
      last: fc.string({ maxLength: 20 }),
    })
    .map(({ first, last }) => ({ first, last })),
);

const edit = fc.record({
  key: fc.integer({ min: 0, max: 5 }).map((index) => `key${index}`),
  value: generatedValue,
  remove: fc.boolean(),
  priority: fc.integer(),
});
const program = fc.array(edit, { maxLength: 12 });

describe('Automerge provider generated delivery histories', () => {
  beforeAll(() => {
    jest.spyOn(Date, 'now').mockReturnValue(0);
  });
  afterAll(() => {
    jest.restoreAllMocks();
  });

  test('converges after concurrent edits, reordered duplicates, late ancestry and snapshot recovery', () => {
    const provider = new AutomergeProvider<PropertyDocument>();
    const serializer = new AutomergeJSONSerializer();
    fc.assert(
      fc.property(program, program, (editsA, editsB) => {
        const genesis = from<PropertyDocument>({ values: {} }, { actor: '01' });
        const packets: { changes: Change[]; priority: number }[] = [];
        const run = (
          actor: string,
          edits: typeof editsA,
          witness: 'witnessA' | 'witnessB',
        ) => {
          let doc = clone(genesis, { actor });
          let changes: Change[];
          [doc, changes] = provider.localChange(doc, '', (draft) => {
            draft[witness] = 1;
          });
          packets.push({ changes, priority: 0 });
          const expected: Record<string, GeneratedValue> = {};
          for (const operation of edits) {
            [doc, changes] = provider.localChange(doc, '', (draft) => {
              if (operation.remove) delete draft.values[operation.key];
              else draft.values[operation.key] = operation.value;
            });
            if (operation.remove) delete expected[operation.key];
            else expected[operation.key] = operation.value;
            packets.push({ changes, priority: operation.priority });
          }
          expect(doc.values).toEqual(expected);
          return doc;
        };
        let a = run('02', editsA, 'witnessA');
        let b = run('03', editsB, 'witnessB');
        let late = init<PropertyDocument>({ actor: '04' });
        const ordered = [...packets].sort(
          (left, right) => left.priority - right.priority,
        );
        const wire = (changes: Change[]) =>
          serializer.deserializeChanges(serializer.serializeChanges(changes));
        for (const packet of ordered) {
          a = provider.remoteChange(a, wire(packet.changes));
          a = provider.remoteChange(a, wire(packet.changes));
          late = provider.remoteChange(late, wire(packet.changes));
        }
        for (const packet of [...ordered].reverse()) {
          b = provider.remoteChange(b, wire(packet.changes));
          b = provider.remoteChange(b, wire(packet.changes));
        }
        late = provider.remoteChange(late, wire(provider.getHistory(genesis)));
        expect(a).toEqual(b);
        expect(late).toEqual(a);
        expect(a.witnessA).toBe(1);
        expect(a.witnessB).toBe(1);
        const snapshot = provider.getSnapshot(a);
        let recovered = provider.applySnapshot(
          init<PropertyDocument>({ actor: '05' }),
          wire(snapshot),
        );
        expect(recovered).toEqual(a);
        recovered = provider.applySnapshot(recovered, wire(snapshot));
        expect(recovered).toEqual(a);
        const fromHistory: Doc<PropertyDocument> = provider.remoteChange(
          init<PropertyDocument>({ actor: '06' }),
          wire(provider.getHistory(a)),
        );
        expect(fromHistory).toEqual(a);
      }),
      { seed: 9430, numRuns: 150, examples: [[[], []]] },
    );
  });

  test('recovers pruned history when the retained tail arrives before its snapshot', () => {
    const provider = new AutomergeProvider<PropertyDocument>();
    const serializer = new AutomergeJSONSerializer();
    const wire = (changes: Change[]) =>
      serializer.deserializeChanges(serializer.serializeChanges(changes));
    fc.assert(
      fc.property(
        program,
        fc.nat(),
        fc.nat(),
        (edits, snapshotSeed, tailSeed) => {
          const genesis = from<PropertyDocument>(
            { values: {} },
            { actor: '01' },
          );
          let source = clone(genesis, { actor: '02' });
          const packets: Change[][] = [provider.getHistory(genesis)];
          const covered = 1 + (snapshotSeed % (edits.length + 1));
          let snapshot =
            covered === 1 ? provider.getSnapshot(source) : undefined;
          for (const operation of edits) {
            let changes: Change[];
            [source, changes] = provider.localChange(source, '', (draft) => {
              if (operation.remove) delete draft.values[operation.key];
              else draft.values[operation.key] = operation.value;
            });
            packets.push(changes);
            if (packets.length === covered)
              snapshot = provider.getSnapshot(source);
          }
          let recovered = init<PropertyDocument>({ actor: '03' });
          for (const changes of packets.slice(tailSeed % (covered + 1))) {
            recovered = provider.remoteChange(recovered, wire(changes));
          }
          recovered = provider.applySnapshot(recovered, wire(snapshot!));
          expect(recovered).toEqual(source);
        },
      ),
      { seed: 9432, numRuns: 150, examples: [[[], 0, 0]] },
    );
  });
});

function decodedHashes(changes: Change[]): string[] {
  return changes.map((bytes) => decodeChange(bytes).hash);
}

function decodingRemoteChangeBatch<T>(
  document: Doc<T>,
  batch: readonly (readonly Change[][])[],
): readonly [Doc<T>, number] | undefined {
  const buffered = new Set(getMissingDeps(document, []));
  const added = new Set<string>();
  const changes: Change[] = [];
  let frames = 0;
  for (const sets of batch) {
    const frame = sets.flat();
    let headers: { hash: string; deps: string[] }[];
    try {
      headers = frame.map((bytes) => decodeChange(bytes));
    } catch {
      break;
    }
    const own = new Set(headers.map(({ hash }) => hash));
    const outside = new Set<string>();
    for (const { deps } of headers)
      for (const dependency of deps)
        if (!own.has(dependency) && !added.has(dependency))
          outside.add(dependency);
    if (
      [...own].some((hash) => buffered.has(hash)) ||
      (outside.size !== 0 && !hasHeads(document, [...outside]))
    )
      break;
    for (const hash of own) added.add(hash);
    changes.push(...frame);
    frames++;
  }
  if (frames === 0) return undefined;
  const copy = clone(document, { actor: getActorId(document) });
  let next: Doc<T>;
  try {
    [next] = applyChanges(copy, changes);
  } catch {
    free(copy);
    return undefined;
  }
  if (!hasHeads(next, [...added])) {
    free(next);
    return undefined;
  }
  return [next, frames];
}

function mergingApplySnapshot<T>(
  provider: AutomergeProvider<T>,
  document: Doc<T>,
  snapshot: Change[],
): Doc<T> {
  const empty = getHeads(document).length === 0;
  const loaded = load<T>(
    snapshot[0]!,
    empty ? { actor: getActorId(document) } : undefined,
  );
  const declared = provider.actorBinding.stateActors(snapshot);
  const actual = new Set(
    getChangesMetaSince(loaded, []).map(({ actor }) => actor),
  );
  if (
    declared.size !== actual.size ||
    [...actual].some((actor) => !declared.has(actor))
  )
    throw new Error('Automerge snapshot changes do not match its actor table');
  if (empty && getMissingDeps(document, []).length === 0) return loaded;
  return merge(document, loaded);
}

function rebuiltChangesSinceSnapshot<T>(
  document: Doc<T>,
  snapshot: Change[],
  heads: string[],
): Change[] | undefined {
  if (!hasHeads(document, heads)) return undefined;
  const changes = getChangesSince(document, heads);
  const bytes = changes.reduce((sum, change) => sum + change.length, 0);
  return bytes <= snapshot[0]!.length / 8 ? changes : undefined;
}

const historyStep = fc.record({
  author: fc.integer({ min: 0, max: 2 }),
  syncFrom: fc.integer({ min: 0, max: 3 }),
  key: fc.integer({ min: 0, max: 3 }).map((index) => `key${index}`),
  value: fc.oneof(
    fc.integer(),
    fc.string({ maxLength: 300 }),
    fc.string({ minLength: 500, maxLength: 1500 }),
  ),
  remove: fc.boolean(),
});
const corruption = fc.option(
  fc.record({
    frame: fc.nat(),
    position: fc.nat(),
    flip: fc.integer({ min: 1, max: 255 }),
    checksum: fc.boolean(),
  }),
  { nil: undefined },
);

describe('Automerge provider paths that neither decode nor rebuild changes', () => {
  beforeAll(() => {
    jest.spyOn(Date, 'now').mockReturnValue(0);
  });
  afterAll(() => {
    jest.restoreAllMocks();
  });

  test('agree with decoding each change, rebuilding history and merging each snapshot into the document', () => {
    const provider = new AutomergeProvider<PropertyDocument>();
    const serializer = new AutomergeJSONSerializer();
    const wire = (changes: Change[]) =>
      serializer.deserializeChanges(serializer.serializeChanges(changes));
    fc.assert(
      fc.property(
        fc.array(historyStep, { minLength: 1, maxLength: 10 }),
        fc.array(fc.nat(), { maxLength: 12 }),
        fc.array(fc.array(fc.nat(), { minLength: 1, maxLength: 2 }), {
          maxLength: 4,
        }),
        corruption,
        (steps, delivery, framing, corrupt) => {
          const genesis = from<PropertyDocument>(
            { values: {} },
            { actor: '01' },
          );
          const authors = ['02', '03', '04'].map((actor) =>
            clone(genesis, { actor }),
          );
          const packets: Change[][] = [provider.getHistory(genesis)];
          const snapshots: Change[][] = [provider.getSnapshot(genesis)];
          for (const step of steps) {
            if (step.syncFrom < authors.length && step.syncFrom !== step.author)
              authors[step.author] = merge(
                authors[step.author]!,
                authors[step.syncFrom]!,
              );
            let changes: Change[];
            [authors[step.author], changes] = provider.localChange(
              authors[step.author]!,
              '',
              (draft) => {
                if (step.remove) delete draft.values[step.key];
                else draft.values[step.key] = step.value;
              },
            );
            if (changes.length === 0) continue;
            packets.push(changes);
            snapshots.push(provider.getSnapshot(authors[step.author]!));
          }
          const packet = (index: number) =>
            wire(packets[index % packets.length]!);
          const delivered = () =>
            delivery.reduce(
              (document, index) =>
                provider.remoteChange(document, packet(index)),
              init<PropertyDocument>({ actor: '05' }),
            );
          const replica = delivered();
          for (const changes of packets.map((_, index) => packet(index)))
            expect(provider.hasIntegrated(replica, changes)).toBe(
              hasHeads(replica, decodedHashes(changes)),
            );
          const replicaSnapshot = provider.getSnapshot(replica);
          const history = load<PropertyDocument>(replicaSnapshot[0]!);
          expect(history).toEqual(replica);
          expect(getHeads(history)).toEqual(getHeads(replica));
          expect(getMissingDeps(history, [])).toEqual([]);

          const batch = framing.map((frame) => frame.map(packet));
          if (corrupt !== undefined && batch.length !== 0) {
            const sets = batch[corrupt.frame % batch.length]!;
            const bytes = new Uint8Array(sets[0]![0]!);
            bytes[bytes.length - 1 - (corrupt.position % (bytes.length - 9))] ^=
              corrupt.flip;
            if (corrupt.checksum)
              bytes.set(
                createHash('sha256')
                  .update(bytes.subarray(8))
                  .digest()
                  .subarray(0, 4),
                4,
              );
            sets[0] = [bytes, ...sets[0]!.slice(1)];
          }
          const batched = provider.remoteChangeBatch(replica, batch);
          const decoded = decodingRemoteChangeBatch(replica, batch);
          expect(batched?.[1]).toBe(decoded?.[1]);
          if (batched !== undefined && decoded !== undefined) {
            expect(getHeads(batched[0])).toEqual(getHeads(decoded[0]));
            expect(batched[0]).toEqual(decoded[0]);
          }

          for (const snapshot of [...snapshots, replicaSnapshot]) {
            const heads = getHeads(load(snapshot[0]!));
            for (const document of [...authors, replica])
              expect(
                provider.getChangesSinceSnapshot(document, wire(snapshot)),
              ).toEqual(
                rebuiltChangesSinceSnapshot(document, wire(snapshot), heads),
              );
          }

          const targets = [
            delivered,
            () => clone(authors[0]!, { actor: '06' }),
            () => clone(authors[2]!, { actor: '06' }),
          ];
          const edit = (draft: PropertyDocument) => {
            draft.witnessA = 1;
          };
          for (const snapshot of [
            snapshots[0]!,
            snapshots[delivery.length % snapshots.length]!,
            snapshots.at(-1)!,
            replicaSnapshot,
          ])
            for (const target of targets) {
              const applied = provider.applySnapshot(target(), wire(snapshot));
              const merged = mergingApplySnapshot(
                provider,
                target(),
                wire(snapshot),
              );
              expect(applied).toEqual(merged);
              expect(getHeads(applied)).toEqual(getHeads(merged));
              expect(getMissingDeps(applied, [])).toEqual(
                getMissingDeps(merged, []),
              );
              expect(getActorId(applied)).toBe(getActorId(merged));
              expect(provider.localChange(applied, '', edit)[1]).toEqual(
                provider.localChange(merged, '', edit)[1],
              );
            }
        },
      ),
      {
        seed: 9436,
        numRuns: 50,
        examples: [
          [
            [
              {
                author: 0,
                syncFrom: 3,
                key: 'key0',
                value: 'text',
                remove: false,
              },
            ],
            [],
            [],
            undefined,
          ],
        ],
      },
    );
  });

  test('refuse an outdated document as merging into it does', () => {
    const provider = new AutomergeProvider<PropertyDocument>();
    const source = change(
      from<PropertyDocument>({ values: {} }, { actor: '01' }),
      (draft) => {
        draft.values.key = 'saved';
      },
    );
    const snapshot = provider.getSnapshot(source);
    const outdated = from<PropertyDocument>({ values: {} }, { actor: '02' });
    change(outdated, (draft) => {
      draft.witnessA = 1;
    });
    expect(() => provider.applySnapshot(outdated, snapshot)).toThrow(
      'out of date',
    );
  });
});

const aclProgram = fc.array(
  fc.record({
    key: fc.integer({ min: 0, max: 3 }),
    remove: fc.boolean(),
    priority: fc.integer(),
  }),
  { maxLength: 10 },
);

describe('Automerge ACL generated delivery orders', () => {
  test('changes delivered in any order with duplicates keep the live ACL complete and converge', async () => {
    const keys = await Promise.all(
      Array.from({ length: 4 }, async () =>
        (
          await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-384' },
            true,
            ['sign', 'verify'],
          )
        ).publicKey,
      ),
    );
    const members = async (acl: AutomergeACL) =>
      (await Promise.all((await acl.users()).map(serializeKey))).sort();
    await fc.assert(
      fc.asyncProperty(aclProgram, async (operations) => {
        const sender = new AutomergeACL();
        const packets: { changes: Change[]; priority: number }[] = [];
        for (const { key, remove, priority } of operations) {
          const changes = remove
            ? await sender.remove(keys[key]!)
            : await sender.add(keys[key]!);
          packets.push({ changes, priority });
        }
        const ordered = packets
          .sort((left, right) => left.priority - right.priority)
          .map(({ changes }) => changes);
        const receiver = new AutomergeACL();
        let waiting: Change[][] = [];
        for (const changes of [...ordered, ...ordered.reverse()]) {
          waiting = mergeACLChanges(receiver, [...waiting, changes]);
          expect(() => receiver.current()).not.toThrow();
          await receiver.users();
        }
        expect(waiting).toEqual([]);
        expect(await members(receiver)).toEqual(await members(sender));
      }),
      { seed: 9434, numRuns: 60, examples: [[[]]] },
    );
  }, 60_000);
});
