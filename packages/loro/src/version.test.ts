import { describe, expect, test } from '@jest/globals';
import { LoroProvider } from './index.js';

describe('Loro provider versions', () => {
  test('a version is covered only by a document that holds every operation it counts', () => {
    const provider = new LoroProvider();
    const alice = provider.newDocument();
    const [, insert] = provider.localChange(alice, 'insert', (doc) => {
      doc.getText('body').insert(0, 'Hello');
    });
    const bob = provider.newDocument();
    provider.remoteChange(bob, insert);
    expect(provider.coversVersion(bob, provider.encodeVersion(alice))).toBe(
      true,
    );

    const [, remove] = provider.localChange(alice, 'remove', (doc) => {
      doc.getText('body').delete(0, 1);
    });
    const version = provider.encodeVersion(alice);
    expect(provider.coversVersion(bob, version)).toBe(false);
    provider.remoteChange(bob, remove);
    expect(provider.coversVersion(bob, version)).toBe(true);

    provider.localChange(bob, 'own', (doc) => {
      doc.getText('body').insert(0, 'B');
    });
    expect(provider.coversVersion(bob, version)).toBe(true);
    expect(provider.coversVersion(alice, provider.encodeVersion(bob))).toBe(
      false,
    );
  });

  test('a malformed version is not covered', () => {
    const provider = new LoroProvider();
    const document = provider.newDocument();
    for (const version of [
      new Uint8Array([0xff, 0xff, 0xff]),
      new TextEncoder().encode('not a version'),
    ])
      expect(provider.coversVersion(document, version)).toBe(false);
    expect(
      provider.coversVersion(document, provider.encodeVersion(document)),
    ).toBe(true);
  });
});
