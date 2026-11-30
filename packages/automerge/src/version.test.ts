import { describe, expect, test } from '@jest/globals';
import { AutomergeProvider } from './peerborne-automerge.js';

describe('AutomergeProvider versions', () => {
  test('a version is covered only by a document that holds every change it names', () => {
    const provider = new AutomergeProvider<{
      items?: string[];
      bob?: number;
    }>();
    const [alice, insert] = provider.localChange(
      provider.newDocument(),
      'insert',
      (doc) => {
        doc.items = ['a', 'b', 'c'];
      },
    );
    let bob = provider.remoteChange(provider.newDocument(), insert);
    expect(provider.coversVersion(bob, provider.encodeVersion(alice))).toBe(
      true,
    );

    const [removed, remove] = provider.localChange(alice, 'remove', (doc) => {
      doc.items!.splice(1, 1);
    });
    const version = provider.encodeVersion(removed);
    expect(version.byteLength).toBe(32);
    expect(provider.coversVersion(bob, version)).toBe(false);
    bob = provider.remoteChange(bob, remove);
    expect(provider.coversVersion(bob, version)).toBe(true);

    const [ahead] = provider.localChange(bob, 'own', (doc) => {
      doc.bob = 1;
    });
    expect(provider.coversVersion(ahead, version)).toBe(true);
    expect(provider.coversVersion(removed, provider.encodeVersion(ahead))).toBe(
      false,
    );
  });

  test('a malformed version is not covered', () => {
    const provider = new AutomergeProvider();
    const document = provider.newDocument();
    for (const version of [new Uint8Array(31), new Uint8Array(32).fill(7)])
      expect(provider.coversVersion(document, version)).toBe(false);
    expect(provider.coversVersion(document, new Uint8Array(0))).toBe(true);
  });
});
