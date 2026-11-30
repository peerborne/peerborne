import { describe, expect, jest, test } from '@jest/globals';
import {
  ADVERTISED_LOAD_RESPONSE_TTL_MS,
  AdvertisedLoadResponses,
  MAX_ADVERTISED_LOAD_RESPONSE_BYTES,
  MAX_ADVERTISED_LOAD_RESPONSES,
} from './advertised-load-responses.js';

const challenge = (index: number) => index.toString(16).padStart(64, '0');

const response = (bytes = 8, revision = '0:0:1', cids = ['HEAD']) => ({
  plaintext: new Uint8Array(bytes),
  hasSnapshot: false,
  revision,
  cids,
});

function cache() {
  let now = 1_000;
  const responses = new AdvertisedLoadResponses(() => now);
  return {
    responses,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

describe('advertised load responses', () => {
  test('serve only the request, challenge and revision they were advertised to', () => {
    const { responses } = cache();
    const advertised = response();
    responses.put(challenge(1), 'requester-a', advertised);

    expect(responses.get(challenge(1), 'requester-b', '0:0:1')).toBeUndefined();
    expect(responses.get(challenge(2), 'requester-a', '0:0:1')).toBeUndefined();
    expect(responses.get(challenge(1), 'requester-a', '0:0:1')?.plaintext).toBe(
      advertised.plaintext,
    );
    expect(responses.get(challenge(1), 'requester-a', '0:0:1')?.plaintext).toBe(
      advertised.plaintext,
    );
  });

  test('another requester naming the same challenge does not displace the entry', () => {
    const { responses } = cache();
    const advertised = response();
    responses.put(challenge(1), 'requester-a', advertised);
    responses.put(challenge(1), 'requester-b', response());

    expect(responses.get(challenge(1), 'requester-a', '0:0:1')?.plaintext).toBe(
      advertised.plaintext,
    );
  });

  test.each([
    ['an ACL change', '0:1:1'],
    ['a changing ACL', undefined],
  ])('drop an entry after %s', (_name, revision) => {
    const { responses } = cache();
    responses.put(challenge(1), 'requester', response());

    expect(responses.get(challenge(1), 'requester', revision)).toBeUndefined();
    expect(responses.get(challenge(1), 'requester', '0:0:1')).toBeUndefined();
    expect(responses.size).toBe(0);
    expect(responses.byteLength).toBe(0);
  });

  test('expire after their TTL and stop protecting blocks', () => {
    const { responses, advance } = cache();
    responses.put(challenge(1), 'requester', response(8, '0:0:1', ['A', 'B']));
    advance(ADVERTISED_LOAD_RESPONSE_TTL_MS - 1);
    expect(responses.protectedCids()).toEqual(['A', 'B']);
    expect(responses.get(challenge(1), 'requester', '0:0:1')).toBeDefined();

    advance(1);
    expect(responses.get(challenge(1), 'requester', '0:0:1')).toBeUndefined();
    responses.put(challenge(2), 'requester', response(8, '0:0:1', ['C']));
    advance(ADVERTISED_LOAD_RESPONSE_TTL_MS);
    expect(responses.protectedCids()).toEqual([]);
    expect(responses.size).toBe(0);
  });

  test('stay within their entry bound under a flood, evicting the oldest first', () => {
    const { responses } = cache();
    for (let index = 0; index < 10 * MAX_ADVERTISED_LOAD_RESPONSES; index++)
      responses.put(challenge(index), `flood-${index}`, response());

    expect(responses.size).toBe(MAX_ADVERTISED_LOAD_RESPONSES);
    expect(responses.byteLength).toBe(8 * MAX_ADVERTISED_LOAD_RESPONSES);
    const newest = 10 * MAX_ADVERTISED_LOAD_RESPONSES - 1;
    expect(
      responses.get(challenge(newest), `flood-${newest}`, '0:0:1'),
    ).toBeDefined();
    expect(responses.get(challenge(0), 'flood-0', '0:0:1')).toBeUndefined();
  });

  test('stay within their byte bound and refuse a response larger than it', () => {
    const { responses } = cache();
    const quarter = MAX_ADVERTISED_LOAD_RESPONSE_BYTES / 4;
    for (let index = 0; index < 6; index++)
      responses.put(challenge(index), `large-${index}`, response(quarter));

    expect(responses.byteLength).toBe(MAX_ADVERTISED_LOAD_RESPONSE_BYTES);
    expect(responses.size).toBe(4);
    expect(responses.get(challenge(1), 'large-1', '0:0:1')).toBeUndefined();
    expect(responses.get(challenge(2), 'large-2', '0:0:1')).toBeDefined();

    responses.put(
      challenge(9),
      'oversized',
      response(MAX_ADVERTISED_LOAD_RESPONSE_BYTES + 1),
    );
    expect(responses.get(challenge(9), 'oversized', '0:0:1')).toBeUndefined();
    expect(responses.byteLength).toBe(MAX_ADVERTISED_LOAD_RESPONSE_BYTES);
  });

  test('replacing a request entry does not count its bytes twice', () => {
    const { responses } = cache();
    responses.put(challenge(1), 'requester', response(16));
    responses.put(challenge(1), 'requester', response(32));

    expect(responses.size).toBe(1);
    expect(responses.byteLength).toBe(32);
  });

  test('release expired responses without a later request', () => {
    jest.useFakeTimers();
    try {
      let now = 0;
      const responses = new AdvertisedLoadResponses(() => now);
      const elapse = (ms: number) => {
        now += ms;
        jest.advanceTimersByTime(ms);
      };
      responses.put(challenge(1), 'requester', response(16));
      elapse(10_000);
      responses.put(challenge(2), 'requester', response(8));
      elapse(ADVERTISED_LOAD_RESPONSE_TTL_MS - 10_000);
      expect(responses.size).toBe(1);
      expect(responses.byteLength).toBe(8);
      elapse(10_000);
      expect(responses.size).toBe(0);
      expect(responses.byteLength).toBe(0);
      expect(jest.getTimerCount()).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  test('report a response in preparation and move their generation', () => {
    const { responses } = cache();
    const before = responses.generation;
    const release = responses.reserve();
    expect(responses.isPreparing()).toBe(true);
    expect(responses.generation).not.toBe(before);
    release();
    release();
    expect(responses.isPreparing()).toBe(false);

    const reserved = responses.generation;
    responses.put(challenge(1), 'requester', response());
    expect(responses.generation).not.toBe(reserved);
    const stored = responses.generation;
    responses.clear();
    expect(responses.generation).not.toBe(stored);
    expect(responses.size).toBe(0);
    expect(responses.protectedCids()).toEqual([]);
  });
});
