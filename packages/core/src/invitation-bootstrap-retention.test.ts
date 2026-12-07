import { expect, test } from '@jest/globals';
import {
  InvitationBootstrapRetention,
  MAX_RETAINED_INVITATION_BOOTSTRAPS,
} from './invitation-bootstrap-retention.js';

function retention() {
  const clock = { now: 1_000 };
  return { clock, retained: new InvitationBootstrapRetention(() => clock.now) };
}

const cids = (request: number, count: number) =>
  Array.from({ length: count }, (_, index) => `cid-${request}-${index}`);

test('a bootstrap keeps its blocks until its catch-up window ends', () => {
  const { clock, retained } = retention();
  retained.retain('request', ['a', 'b', 'a'], 2_000, 0);
  expect(retained.protectedCids(0)).toEqual(['a', 'b']);
  clock.now = 1_999;
  expect(retained.protectedCids(0)).toEqual(['a', 'b']);
  clock.now = 2_000;
  expect(retained.protectedCids(0)).toEqual([]);
  expect(retained.size).toBe(0);
});

test('removing a reader releases the blocks of every bootstrap built before it', () => {
  const { retained } = retention();
  retained.retain('before', ['a'], 2_000, 0);
  expect(retained.protectedCids(1)).toEqual([]);
  expect(retained.size).toBe(0);
  retained.retain('after', ['b'], 2_000, 1);
  expect(retained.protectedCids(1)).toEqual(['b']);
});

test('a bootstrap built again for the same request replaces the one before it', () => {
  const { retained } = retention();
  retained.retain('request', ['a'], 2_000, 0);
  retained.retain('other', ['c'], 2_000, 0);
  retained.retain('request', ['b'], 3_000, 0);
  expect(retained.protectedCids(0).sort()).toEqual(['b', 'c']);
  retained.retain('request', [], 3_000, 0);
  expect(retained.protectedCids(0)).toEqual(['c']);
  expect(retained.size).toBe(1);
});

test('a bootstrap that cannot outlive the current time, or cites nothing, is not retained', () => {
  const { retained } = retention();
  for (const untilMs of [1_000, 999, Number.NaN, -Infinity])
    retained.retain(`request-${untilMs}`, ['a'], untilMs, 0);
  retained.retain('empty', [], 2_000, 0);
  expect(retained.size).toBe(0);
  expect(retained.protectedCids(0)).toEqual([]);
});

test('many outstanding acceptances retain at most the newest bootstraps', () => {
  const { retained } = retention();
  const perBootstrap = 64;
  for (let request = 0; request < 1_000; request++)
    retained.retain(
      `request-${request}`,
      cids(request, perBootstrap),
      Number.MAX_SAFE_INTEGER,
      0,
    );
  expect(retained.size).toBe(MAX_RETAINED_INVITATION_BOOTSTRAPS);
  const protectedCids = retained.protectedCids(0);
  expect(protectedCids).toHaveLength(
    MAX_RETAINED_INVITATION_BOOTSTRAPS * perBootstrap,
  );
  expect(new Set(protectedCids)).toEqual(
    new Set(
      Array.from({ length: MAX_RETAINED_INVITATION_BOOTSTRAPS }, (_, index) =>
        cids(1_000 - MAX_RETAINED_INVITATION_BOOTSTRAPS + index, perBootstrap),
      ).flat(),
    ),
  );
});

test('a retained bootstrap does not alias the caller array', () => {
  const { retained } = retention();
  const cited = ['a'];
  retained.retain('request', cited, 2_000, 0);
  cited.push('b');
  expect(retained.protectedCids(0)).toEqual(['a']);
});
