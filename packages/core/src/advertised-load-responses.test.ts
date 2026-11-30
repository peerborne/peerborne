import { describe, expect, jest, test } from '@jest/globals';
import {
  ADVERTISED_LOAD_RESPONSE_TTL_MS,
  AdvertisedLoadResponseBudget,
  AdvertisedLoadResponses,
  MAX_ADVERTISED_LOAD_RESPONSE_BYTES,
  MAX_ADVERTISED_LOAD_RESPONSES,
  MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER,
  advertisedLoadResponseBudget,
  estimateLoadResponseBytes,
  loadResponseValueBytes,
} from './advertised-load-responses.js';

const challenge = (index: number) => index.toString(16).padStart(64, '0');

const response = (bytes = 8, revision = '0:0:0:1') => ({
  plaintext: new Uint8Array(bytes),
  hasSnapshot: false,
  revision,
  securityState: { epoch: 0n },
});

function store(budget = new AdvertisedLoadResponseBudget()) {
  let now = 1_000;
  const responses = new AdvertisedLoadResponses(budget, () => now);
  const advertise = (
    signer: string,
    index: number,
    bytes = 8,
    cids: string[] = [`cid-${index}`],
  ) => {
    const preparation = responses.prepare(signer);
    if (preparation === undefined) return false;
    try {
      if (!preparation.capture(cids, bytes)) return false;
      preparation.retain(challenge(index), signer, response(bytes));
      return true;
    } finally {
      preparation.release();
    }
  };
  return {
    responses,
    budget,
    advertise,
    served: (signer: string, index: number) =>
      responses.get(challenge(index), signer, '0:0:0:1') !== undefined,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

describe('advertised load responses', () => {
  test('serve only the request, challenge and revision they were advertised to', () => {
    const { responses, advertise } = store();
    advertise('requester-a', 1);

    expect(responses.get(challenge(1), 'requester-b', '0:0:0:1')).toBeUndefined();
    expect(responses.get(challenge(2), 'requester-a', '0:0:0:1')).toBeUndefined();
    expect(responses.get(challenge(1), 'requester-a', '0:0:0:1')).toBeDefined();
    expect(responses.get(challenge(1), 'requester-a', '0:0:0:1')).toBeDefined();
  });

  test('drop an entry captured under another revision', () => {
    const { responses, budget, advertise } = store();
    advertise('requester', 1);

    expect(responses.get(challenge(1), 'requester', '0:1:0:1')).toBeUndefined();
    expect(responses.get(challenge(1), 'requester', '0:0:0:1')).toBeUndefined();
    expect(responses.size).toBe(0);
    expect(budget.byteLength).toBe(0);
  });

  test('keep an entry while an ACL change is in flight', () => {
    const { responses, advertise } = store();
    advertise('requester', 1);

    expect(responses.get(challenge(1), 'requester', undefined)).toBeUndefined();
    expect(responses.has(challenge(1), 'requester')).toBe(true);
    expect(responses.get(challenge(1), 'requester', '0:0:0:1')).toBeDefined();
  });

  test('expire after their TTL and stop protecting blocks', () => {
    const { responses, advertise, advance } = store();
    advertise('requester', 1, 8, ['A', 'B']);
    advance(ADVERTISED_LOAD_RESPONSE_TTL_MS - 1);
    expect(responses.protectedCids()).toEqual(['A', 'B']);
    expect(responses.get(challenge(1), 'requester', '0:0:0:1')).toBeDefined();

    advance(1);
    expect(responses.get(challenge(1), 'requester', '0:0:0:1')).toBeUndefined();
    advertise('requester', 2, 8, ['C']);
    advance(ADVERTISED_LOAD_RESPONSE_TTL_MS);
    expect(responses.protectedCids()).toEqual([]);
    expect(responses.size).toBe(0);
  });

  test('protect the blocks of a response in preparation until it is released', () => {
    const { responses } = store();
    const preparation = responses.prepare('requester')!;
    expect(preparation.capture(['A'], 8)).toBe(true);
    expect(responses.protectedCids()).toEqual(['A']);
    preparation.release();
    expect(responses.protectedCids()).toEqual([]);
  });

  test('let each signer prepare and retain only its own few, displacing and evicting its own oldest first', () => {
    const { responses, budget, advertise, served } = store();
    advertise('victim', 1);
    const held = Array.from(
      { length: MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER },
      () => responses.prepare('flooder')!,
    );
    held.forEach((preparation, index) =>
      expect(preparation.capture([`held-${index}`], 8)).toBe(true),
    );
    const displacing = responses.prepare('flooder')!;
    expect(displacing).toBeDefined();
    expect(responses.preparing).toBe(MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER);
    expect(responses.protectedCids()).not.toContain('held-0');
    expect(held[0].capture(['again'], 8)).toBe(false);
    held[0].retain(challenge(2), 'flooder', response());
    expect(served('flooder', 2)).toBe(false);
    expect(displacing.capture(['displacing'], 8)).toBe(true);
    for (const preparation of [...held, displacing]) preparation.release();
    expect(responses.preparing).toBe(0);
    expect(budget.byteLength).toBe(8);

    for (let index = 10; index < 10 + 4 * MAX_ADVERTISED_LOAD_RESPONSES; index++)
      expect(advertise('flooder', index)).toBe(true);

    expect(served('victim', 1)).toBe(true);
    expect(responses.size).toBe(1 + MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER);
    const newest = 9 + 4 * MAX_ADVERTISED_LOAD_RESPONSES;
    expect(served('flooder', newest)).toBe(true);
    expect(served('flooder', newest - MAX_ADVERTISED_LOAD_RESPONSES_PER_SIGNER)).toBe(false);
  });

  test('stay within their entry bound across many signers, evicting the oldest first', () => {
    const { responses, advertise, served } = store();
    for (let index = 0; index < 2 * MAX_ADVERTISED_LOAD_RESPONSES; index++)
      advertise(`signer-${index}`, index);

    expect(responses.size).toBe(MAX_ADVERTISED_LOAD_RESPONSES);
    expect(served('signer-0', 0)).toBe(false);
    const newest = 2 * MAX_ADVERTISED_LOAD_RESPONSES - 1;
    expect(served(`signer-${newest}`, newest)).toBe(true);
  });

  test('share one byte budget across the documents of a node', () => {
    const budget = new AdvertisedLoadResponseBudget(32);
    const first = store(budget);
    const second = store(budget);
    first.advertise('a', 1, 12);
    first.advertise('b', 2, 12);
    expect(budget.byteLength).toBe(24);

    second.advertise('c', 3, 12);
    expect(budget.byteLength).toBe(24);
    expect(first.served('a', 1)).toBe(false);
    expect(first.served('b', 2)).toBe(true);
    expect(second.served('c', 3)).toBe(true);
    expect(first.responses.byteLength + second.responses.byteLength).toBe(24);
  });

  test('count responses in preparation in the budget, and never evict them', () => {
    const budget = new AdvertisedLoadResponseBudget(32);
    const { responses, advertise, served } = store(budget);
    advertise('a', 1, 12);
    const preparing = responses.prepare('b')!;
    expect(preparing.capture(['B'], 16)).toBe(true);
    expect(budget.byteLength).toBe(28);

    const other = responses.prepare('c')!;
    expect(other.capture(['C'], 8)).toBe(true);
    expect(served('a', 1)).toBe(false);
    expect(budget.byteLength).toBe(24);
    const refused = responses.prepare('d')!;
    expect(refused.capture(['D'], 20)).toBe(false);
    expect(budget.byteLength).toBe(24);
    refused.release();
    other.release();

    preparing.retain(challenge(2), 'b', response(10));
    expect(budget.byteLength).toBe(10);
    expect(served('b', 2)).toBe(true);
  });

  test('refuse a response larger than the budget', () => {
    const { responses, budget, advertise } = store();
    expect(advertise('a', 1, MAX_ADVERTISED_LOAD_RESPONSE_BYTES + 1)).toBe(false);
    const preparation = responses.prepare('b')!;
    expect(preparation.capture([], 8)).toBe(true);
    preparation.retain(
      challenge(2),
      'b',
      response(MAX_ADVERTISED_LOAD_RESPONSE_BYTES + 1),
    );
    preparation.release();
    expect(responses.size).toBe(0);
    expect(budget.byteLength).toBe(0);
  });

  test('replacing a request entry does not count its bytes twice', () => {
    const { responses, budget, advertise } = store();
    advertise('requester', 1, 16);
    advertise('requester', 1, 32);

    expect(responses.size).toBe(1);
    expect(responses.byteLength).toBe(32);
    expect(budget.byteLength).toBe(32);
  });

  test('retain nothing once cleared, even from a preparation already under way', () => {
    const { responses, budget } = store();
    const preparation = responses.prepare('requester')!;
    expect(preparation.capture(['A'], 8)).toBe(true);
    responses.clear();

    preparation.retain(challenge(1), 'requester', response());
    preparation.release();
    expect(responses.size).toBe(0);
    expect(budget.byteLength).toBe(0);
    expect(responses.prepare('requester')).toBeUndefined();
    expect(responses.protectedCids()).toEqual([]);
  });

  test('release expired responses without a later request', () => {
    jest.useFakeTimers();
    try {
      let now = 0;
      const budget = new AdvertisedLoadResponseBudget();
      const responses = new AdvertisedLoadResponses(budget, () => now);
      const elapse = (ms: number) => {
        now += ms;
        jest.advanceTimersByTime(ms);
      };
      const retain = (index: number, bytes: number) => {
        const preparation = responses.prepare(`signer-${index}`)!;
        preparation.capture([], bytes);
        preparation.retain(challenge(index), `signer-${index}`, response(bytes));
      };
      retain(1, 16);
      elapse(10_000);
      retain(2, 8);
      elapse(ADVERTISED_LOAD_RESPONSE_TTL_MS - 10_000);
      expect(responses.size).toBe(1);
      expect(budget.byteLength).toBe(8);
      elapse(10_000);
      expect(responses.size).toBe(0);
      expect(budget.byteLength).toBe(0);
      expect(jest.getTimerCount()).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  test('give each node one budget', () => {
    const node = {};
    expect(advertisedLoadResponseBudget(node)).toBe(
      advertisedLoadResponseBudget(node),
    );
    expect(advertisedLoadResponseBudget({})).not.toBe(
      advertisedLoadResponseBudget(node),
    );
  });

  test('estimate the bytes a response serializing binary state takes', () => {
    expect(loadResponseValueBytes([new Uint8Array(3_000), [new Uint8Array(600)]])).toBe(3_600);
    expect(loadResponseValueBytes([undefined, 'abc', { a: new Uint16Array(3) }])).toBe(9);
    expect(estimateLoadResponseBytes(3_600)).toBe(4_800 + 64 * 1024);
    expect(estimateLoadResponseBytes(9)).toBe(12 + 64 * 1024);
  });
});
