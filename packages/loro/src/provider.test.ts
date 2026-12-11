import { describe, expect, test } from '@jest/globals';
import { PartialLocalChangeError } from '@peerborne/core';
import type { LoroDoc } from 'loro-crdt';
import { LoroProvider } from './index.js';

function capture(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  throw new Error('Expected the change to throw');
}

describe('experimental Loro provider', () => {
  test('merges concurrent offline changes after snapshot onboarding', () => {
    const provider = new LoroProvider();
    const alice = provider.newDocument();
    provider.localChange(alice, 'initial', (doc) => {
      doc.getText('body').insert(0, 'Hello');
    });
    const bob = provider.newDocument();
    provider.applySnapshot(bob, provider.getSnapshot(alice));
    const [, a] = provider.localChange(alice, 'alice', (doc) => {
      doc.getText('body').insert(5, ' Alice');
    });
    const [, b] = provider.localChange(bob, 'bob', (doc) => {
      doc.getText('body').insert(0, 'Bob ');
    });
    provider.remoteChange(alice, b);
    provider.remoteChange(bob, a);
    expect(alice.toJSON()).toEqual(bob.toJSON());
    expect(alice.getText('body').toString()).toContain('Alice');
    expect(alice.getText('body').toString()).toContain('Bob');
    const restored = provider.newDocument();
    provider.remoteChange(restored, provider.getHistory(alice));
    expect(restored.toJSON()).toEqual(alice.toJSON());
  });

  test('returns what a document added after a snapshot it holds', () => {
    const provider = new LoroProvider();
    const doc = provider.newDocument();
    provider.localChange(doc, 'base', (document) => {
      document.getText('body').insert(0, 'hello world');
    });
    const snapshot = provider.getSnapshot(doc);
    provider.localChange(doc, 'later', (document) => {
      document.getText('body').delete(0, 6);
      document.getMap('meta').set('later', true);
    });
    const since = provider.getChangesSinceSnapshot(doc, snapshot)!;
    expect(since.byteLength).toBeLessThan(snapshot.byteLength);
    const restored = provider.remoteChange(
      provider.applySnapshot(provider.newDocument(), snapshot),
      since,
    );
    expect(restored.toJSON()).toEqual(doc.toJSON());
    expect(restored.oplogVersion().compare(doc.oplogVersion())).toBe(0);
    const current = provider.getChangesSinceSnapshot(
      doc,
      provider.getSnapshot(doc),
    )!;
    expect(provider.remoteChange(restored, current).toJSON()).toEqual(
      doc.toJSON(),
    );

    const other = provider.newDocument();
    provider.localChange(other, 'other', (document) => {
      document.getText('body').insert(0, 'unrelated');
    });
    expect(
      provider.getChangesSinceSnapshot(doc, provider.getSnapshot(other)),
    ).toBe(undefined);
    expect(
      provider.getChangesSinceSnapshot(doc, provider.getHistory(doc)),
    ).toBe(undefined);
    expect(
      provider.getChangesSinceSnapshot(doc, new Uint8Array([0xff, 0xff, 0xff])),
    ).toBe(undefined);
    provider.localChange(doc, 'rewrite', (document) => {
      document.getText('body').insert(0, 'x'.repeat(2000));
    });
    expect(provider.getChangesSinceSnapshot(doc, snapshot)).toBe(undefined);
  });

  test('buffers out-of-order dependencies and tolerates replayed updates', () => {
    const provider = new LoroProvider();
    const source = provider.newDocument();
    const [, first] = provider.localChange(source, 'first', (doc) => {
      doc.getText('body').insert(0, 'one');
    });
    const [, second] = provider.localChange(source, 'second', (doc) => {
      doc.getText('body').insert(3, 'two');
    });
    const target = provider.newDocument();
    provider.remoteChange(target, second);
    provider.remoteChange(target, first);
    provider.remoteChange(target, second);
    expect(target.toJSON()).toEqual(source.toJSON());
  });

  test('hasIntegrated is false while a change waits for a dependency that history omits', () => {
    const provider = new LoroProvider();
    const [alice, bob, carol] = ['1', '2', '3'].map((peer) => {
      const doc = provider.newDocument();
      doc.setPeerId(peer);
      return doc;
    });
    const [, base] = provider.localChange(alice, 'base', (doc) => {
      doc.getList('log').push('base');
    });
    provider.remoteChange(bob, base);
    provider.remoteChange(carol, base);
    const [, dependency] = provider.localChange(bob, 'b1', (doc) => {
      doc.getList('log').push('b1');
    });
    provider.remoteChange(alice, dependency);
    const [, dependent] = provider.localChange(alice, 'a2', (doc) => {
      doc.getList('log').push('a2');
    });

    expect(provider.hasPendingChanges(carol)).toBe(false);
    provider.remoteChange(carol, dependent);
    expect(provider.hasPendingChanges(carol)).toBe(true);
    expect(provider.hasIntegrated(carol, base)).toBe(true);
    expect(provider.hasIntegrated(carol, dependent)).toBe(false);
    expect(carol.getList('log').toJSON()).toEqual(['base']);

    const restored = provider.newDocument();
    provider.remoteChange(restored, provider.getHistory(carol));
    provider.remoteChange(restored, dependency);
    expect(restored.getList('log').toJSON()).toEqual(['base', 'b1']);
    expect(provider.hasIntegrated(restored, dependent)).toBe(false);
    provider.remoteChange(restored, dependent);
    expect(provider.hasIntegrated(restored, dependent)).toBe(true);

    provider.remoteChange(carol, dependency);
    expect(provider.hasPendingChanges(carol)).toBe(false);
    expect(provider.hasIntegrated(carol, dependency)).toBe(true);
    expect(provider.hasIntegrated(carol, dependent)).toBe(true);
    expect(provider.hasIntegrated(carol, provider.getSnapshot(alice))).toBe(
      true,
    );
    for (const doc of [carol, restored])
      expect(doc.toJSON()).toEqual(alice.toJSON());
  });

  test('rejects truncated and corrupt payloads without changing accepted state', () => {
    const provider = new LoroProvider();
    const source = provider.newDocument();
    const [, update] = provider.localChange(source, 'write', (doc) => {
      doc.getMap('data').set('title', 'Private');
    });
    const target = provider.newDocument();
    const before = target.toJSON();
    expect(() => provider.remoteChange(target, update.slice(0, 5))).toThrow();
    const corrupt = new Uint8Array(update);
    corrupt[corrupt.length - 1] ^= 255;
    expect(() => provider.remoteChange(target, corrupt)).toThrow();
    expect(target.toJSON()).toEqual(before);
  });

  test('emits incremental updates and retains state across duplicate snapshots', () => {
    const provider = new LoroProvider();
    const source = provider.newDocument();
    provider.localChange(source, 'large', (doc) => {
      doc.getText('body').insert(0, 'content'.repeat(1000));
    });
    const snapshot = provider.getSnapshot(source);
    const [, delta] = provider.localChange(source, 'small', (doc) => {
      doc.getMap('data').set('done', true);
    });
    expect(delta.byteLength).toBeLessThan(
      provider.getSnapshot(source).byteLength,
    );
    const target = provider.newDocument();
    provider.applySnapshot(target, snapshot);
    provider.remoteChange(target, delta);
    provider.applySnapshot(target, snapshot);
    expect(target.toJSON()).toEqual(source.toJSON());
  });

  test('a throwing change exports its partial edit so later updates still apply', () => {
    const provider = new LoroProvider();
    const alice = provider.newDocument();
    const bob = provider.newDocument();
    const [, initial] = provider.localChange(alice, 'init', (doc) => {
      doc.getMap('data').set('title', 'v0');
    });
    provider.remoteChange(bob, initial);
    const failure = new Error('validation');
    const error = capture(() =>
      provider.localChange(alice, 'bad', (doc) => {
        doc.getMap('data').set('partial', 1);
        throw failure;
      }),
    ) as PartialLocalChangeError<LoroDoc, Uint8Array>;
    expect(error).toBeInstanceOf(PartialLocalChangeError);
    expect(error.cause).toBe(failure);
    expect(error.document).toBe(alice);
    provider.remoteChange(bob, error.changes);
    const [, next] = provider.localChange(alice, 'edit', (doc) => {
      doc.getMap('data').set('title', 'v1');
    });
    provider.remoteChange(bob, next);
    expect(bob.toJSON()).toEqual({ data: { title: 'v1', partial: 1 } });
    expect(bob.toJSON()).toEqual(alice.toJSON());
  });

  test('a change that throws before editing rethrows its own error', () => {
    const provider = new LoroProvider();
    const alice = provider.newDocument();
    const failure = new Error('rejected');
    expect(
      capture(() =>
        provider.localChange(alice, 'bad', () => {
          throw failure;
        }),
      ),
    ).toBe(failure);
    const [, next] = provider.localChange(alice, 'edit', (doc) => {
      doc.getMap('data').set('title', 'v1');
    });
    const bob = provider.newDocument();
    provider.remoteChange(bob, next);
    expect(bob.toJSON()).toEqual(alice.toJSON());
  });
});
