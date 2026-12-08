import { describe, expect, test } from '@jest/globals';
import { createHash, randomBytes } from 'node:crypto';
import { sha256 } from './sha256.js';

const reference = (bytes: Uint8Array) =>
  new Uint8Array(createHash('sha256').update(bytes).digest());

describe('sha256()', () => {
  test('matches node:crypto for every length up to 200 bytes', () => {
    for (let length = 0; length <= 200; length++) {
      const bytes = new Uint8Array(randomBytes(length));
      expect(sha256(bytes)).toEqual(reference(bytes));
    }
  });

  test('hashes only the bytes of a view into a larger buffer', () => {
    const buffer = new Uint8Array(randomBytes(4096));
    const view = buffer.subarray(13, 13 + 3000);
    expect(sha256(view)).toEqual(reference(view));
  });

  test('matches the published digests of the empty and "abc" messages', () => {
    const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
    expect(hex(sha256(new Uint8Array()))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(hex(sha256(new TextEncoder().encode('abc')))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});
