import { describe, expect, test } from '@jest/globals';
import fc from 'fast-check';
import {
  assertSharedProtocolRequestSize,
  MAX_DOCUMENT_PATH_LENGTH,
  MAX_SHARED_PROTOCOL_REQUEST_BYTES,
  readPathPrefixedProtocolHeader,
} from './shared-protocol-request.js';

describe('shared protocol path encoding', () => {
  test('routes every generated Unicode path to its exact registry entry', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.boolean(),
        fc.array(fc.constantFrom('x', 'é', '漢', '🙂', '\uFEFF', '\uFFFD'), {
          maxLength: 32,
        }),
        fc.uint8Array({ maxLength: 32 }),
        async (startsWithMark, segments, payload) => {
          const path = `${startsWithMark ? '\uFEFF' : ''}/notes/${segments.join('')}`;
          const pathBytes = new TextEncoder().encode(path);
          const frame = new Uint8Array(4 + pathBytes.length + payload.length);
          new DataView(frame.buffer).setUint32(0, pathBytes.length);
          frame.set(pathBytes, 4);
          frame.set(payload, 4 + pathBytes.length);
          async function* source() {
            yield frame.subarray(0, 5);
            yield frame.subarray(5);
          }
          const doc = {};

          await expect(
            readPathPrefixedProtocolHeader(
              source(),
              new Map([[path, doc]]),
              'test protocol',
              MAX_SHARED_PROTOCOL_REQUEST_BYTES,
              MAX_DOCUMENT_PATH_LENGTH,
            ),
          ).resolves.toEqual({ kind: 'ok', documentPath: path, doc, payload });
        },
      ),
      { seed: 132049, numRuns: 200 },
    );
  });
});

describe('shared protocol request size', () => {
  test('accepts the exact cap and rejects the next byte', () => {
    expect(() =>
      assertSharedProtocolRequestSize(MAX_SHARED_PROTOCOL_REQUEST_BYTES),
    ).not.toThrow();
    expect(() =>
      assertSharedProtocolRequestSize(MAX_SHARED_PROTOCOL_REQUEST_BYTES + 1),
    ).toThrow(/exceeds/);
  });

  test.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    'rejects invalid byte length %p',
    (byteLength) => {
      expect(() => assertSharedProtocolRequestSize(byteLength)).toThrow(
        /invalid byte length/,
      );
    },
  );
});
