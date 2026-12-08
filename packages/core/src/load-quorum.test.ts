import { describe, expect, test } from '@jest/globals';
import fc from 'fast-check';
import {
  constantTimeHexEquals,
  decideLoadQuorum,
  decideSingleWriterLoad,
  dedupePeersByPeerId,
  defaultQuorumQ,
  effectiveK,
  formatConfigValue,
  LOAD_QUORUM_TIMEOUT_MS_MAX,
  LoadQuorumFailedError,
  validateLoadQuorumConfig,
} from './load-quorum.js';

function bytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error('hex must be even-length');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const HASH_A = bytes('aa'.repeat(32));
const HASH_B = bytes('bb'.repeat(32));
const HASH_C = bytes('cc'.repeat(32));

describe('decideLoadQuorum (initial-load quorum gate, #189 §5.4.2)', () => {
  test('3-of-3 agreement passes quorum (Q=2)', () => {
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: HASH_A },
        { peerId: 'p2', hash: HASH_A },
        { peerId: 'p3', hash: HASH_A },
      ],
      2,
    );
    expect(decision.ok).toBe(true);
    if (decision.ok) {
      expect(decision.respondingCount).toBe(3);
      expect(decision.agreeingPeerIds).toEqual(['p1', 'p2', 'p3']);
    }
  });

  test('2-of-3 agreement still meets Q=2', () => {
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: HASH_A },
        { peerId: 'p2', hash: HASH_A },
        { peerId: 'p3', hash: HASH_B },
      ],
      2,
    );
    expect(decision.ok).toBe(true);
    if (decision.ok) {
      expect(decision.agreeingPeerIds).toEqual(['p1', 'p2']);
    }
  });

  test('3-way disagreement fails quorum (no-agreement)', () => {
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: HASH_A },
        { peerId: 'p2', hash: HASH_B },
        { peerId: 'p3', hash: HASH_C },
      ],
      2,
    );
    expect(decision.ok).toBe(false);
    if (!decision.ok) {
      expect(decision.reason).toBe('no-agreement');
      expect(decision.respondingCount).toBe(3);
      expect(decision.agreement.size).toBe(3);
    }
  });

  test('two hashes both reaching a non-majority Q fail as conflicting-quorum', () => {
    for (const order of [
      [HASH_A, HASH_A, HASH_B, HASH_B],
      [HASH_B, HASH_B, HASH_A, HASH_A],
    ]) {
      const decision = decideLoadQuorum(
        order.map((hash, i) => ({ peerId: `p${i}`, hash })),
        2,
      );
      expect(decision.ok).toBe(false);
      if (!decision.ok) {
        expect(decision.reason).toBe('conflicting-quorum');
      }
    }
  });

  test('a larger bucket does not win when a conflicting bucket also reaches Q', () => {
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: HASH_A },
        { peerId: 'p2', hash: HASH_A },
        { peerId: 'p3', hash: HASH_A },
        { peerId: 'p4', hash: HASH_B },
        { peerId: 'p5', hash: HASH_B },
      ],
      2,
    );
    expect(decision.ok).toBe(false);
    if (!decision.ok) {
      expect(decision.reason).toBe('conflicting-quorum');
    }
  });

  test('timeouts (null hashes) are not counted as disagreement', () => {
    // Two real votes for HASH_A, one timeout. With Q=2 this should pass:
    // the timeout is a non-vote, not a disagreement.
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: HASH_A },
        { peerId: 'p2', hash: HASH_A },
        { peerId: 'p3', hash: null },
      ],
      2,
    );
    expect(decision.ok).toBe(true);
    if (decision.ok) {
      expect(decision.respondingCount).toBe(2);
      expect(decision.agreeingPeerIds).toEqual(['p1', 'p2']);
    }
  });

  test('all timeouts fails with insufficient-responses', () => {
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: null },
        { peerId: 'p2', hash: null },
        { peerId: 'p3', hash: null },
      ],
      2,
    );
    expect(decision.ok).toBe(false);
    if (!decision.ok) {
      expect(decision.reason).toBe('insufficient-responses');
      expect(decision.respondingCount).toBe(0);
    }
  });

  test('empty advertisement list fails with no-peers-queried', () => {
    const decision = decideLoadQuorum([], 2);
    expect(decision.ok).toBe(false);
    if (!decision.ok) {
      expect(decision.reason).toBe('no-peers-queried');
    }
  });

  // `decideLoadQuorum` is exported, so a
  // direct caller (or future refactor that bypasses `runLoadQuorum`)
  // passing `q <= 0` or a non-integer would silently disable the quorum
  // gate -- the largest-bucket size is always `>= 0 >= q` and a single
  // peer's vote would pass. Throw on programming errors so the failure
  // is loud at the first call site rather than relying on the docstring
  // precondition.
  test('non-positive q is a programming error and throws', () => {
    expect(() => decideLoadQuorum([{ peerId: 'p1', hash: HASH_A }], 0)).toThrow(
      /q must be a positive integer.*got 0/,
    );
    expect(() =>
      decideLoadQuorum([{ peerId: 'p1', hash: HASH_A }], -1),
    ).toThrow(/q must be a positive integer.*got -1/);
  });

  test('non-integer q is a programming error and throws', () => {
    expect(() =>
      decideLoadQuorum([{ peerId: 'p1', hash: HASH_A }], 1.5),
    ).toThrow(/q must be a positive integer.*got 1\.5/);
    expect(() =>
      decideLoadQuorum([{ peerId: 'p1', hash: HASH_A }], Number.NaN),
    ).toThrow(/q must be a positive integer.*got NaN/);
    expect(() =>
      decideLoadQuorum(
        [{ peerId: 'p1', hash: HASH_A }],
        Number.POSITIVE_INFINITY,
      ),
    ).toThrow(/q must be a positive integer.*got Infinity/);
  });

  test('single peer with Q=1 (allowSinglePeer path) passes', () => {
    const decision = decideLoadQuorum([{ peerId: 'p1', hash: HASH_A }], 1);
    expect(decision.ok).toBe(true);
    if (decision.ok) {
      expect(decision.agreeingPeerIds).toEqual(['p1']);
    }
  });

  test('single peer with Q=2 (allowSinglePeer false) fails', () => {
    const decision = decideLoadQuorum([{ peerId: 'p1', hash: HASH_A }], 2);
    expect(decision.ok).toBe(false);
    if (!decision.ok) {
      expect(decision.reason).toBe('insufficient-responses');
    }
  });

  test('two byte-identical hashes from different instances collide on the same bucket', () => {
    // Reference inequality, value equality.
    const a1 = bytes('11'.repeat(32));
    const a2 = bytes('11'.repeat(32));
    expect(a1).not.toBe(a2);
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: a1 },
        { peerId: 'p2', hash: a2 },
      ],
      2,
    );
    expect(decision.ok).toBe(true);
  });
});

describe('effectiveK', () => {
  test('effectiveK clamps to known-peer count', () => {
    expect(effectiveK(3, 5)).toBe(3);
    expect(effectiveK(3, 2)).toBe(2);
    expect(effectiveK(3, 0)).toBe(0);
    expect(effectiveK(0, 5)).toBe(0);
  });

  // A fractional `configuredK`
  // previously slipped through `Math.min(...)` to produce a non-integer
  // value (e.g. 1.5), which `peers.slice(0, 1.5)` collapsed to a 1-peer
  // probe — silent single-peer load. The `k === 1 && !allowSinglePeer`
  // guard did not fire because `1.5 !== 1`. The defensive `Math.floor`
  // in `effectiveK` now collapses fractional K to an integer.
  describe('effectiveK defensive guards', () => {
    test('fractional K is floored to an integer', () => {
      expect(effectiveK(1.5, 3)).toBe(1);
      expect(effectiveK(2.99, 5)).toBe(2);
      expect(effectiveK(3.7, 5)).toBe(3);
    });

    test('NaN configuredK collapses to 0 (defends against missed startup validation)', () => {
      expect(effectiveK(NaN, 3)).toBe(0);
    });

    test('Infinity configuredK collapses to 0', () => {
      expect(effectiveK(Infinity, 3)).toBe(0);
      expect(effectiveK(-Infinity, 3)).toBe(0);
    });

    test('integer K still flows through unchanged', () => {
      expect(effectiveK(3, 5)).toBe(3);
      expect(effectiveK(1, 5)).toBe(1);
      expect(effectiveK(7, 10)).toBe(7);
    });
  });
});

describe('validateLoadQuorumConfig startup input validation', () => {
  // The validator runs at `Peerborne.initialize()` time so a
  // misconfigured `loadQuorumK`/`loadQuorumQ` surfaces immediately
  // rather than silently degrading every subsequent `load()` call.
  // Must reject all non-finite-positive-integer values; must accept
  // `undefined` (operator did not override; orchestrator defaults apply).

  test('accepts undefined (no operator override)', () => {
    expect(() => validateLoadQuorumConfig({})).not.toThrow();
    expect(() =>
      validateLoadQuorumConfig({
        loadQuorumK: undefined,
        loadQuorumQ: undefined,
      }),
    ).not.toThrow();
  });

  test('accepts positive integers', () => {
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumK: 1, loadQuorumQ: 1 }),
    ).not.toThrow();
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumK: 3, loadQuorumQ: 2 }),
    ).not.toThrow();
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumK: 7, loadQuorumQ: 4 }),
    ).not.toThrow();
  });

  test.each([
    ['loadQuorumEnabled', 0],
    ['loadQuorumEnabled', 'false'],
    ['loadQuorumEnabled', null],
    ['loadQuorumAllowSinglePeer', 1],
    ['loadQuorumAllowSinglePeer', 'true'],
    ['loadQuorumAllowSinglePeer', null],
  ])('rejects non-boolean %s=%p', (name, value) => {
    expect(() => validateLoadQuorumConfig({ [name]: value } as any)).toThrow(
      /must be a boolean/,
    );
  });

  test('disabled quorum still rejects non-boolean policy switches', () => {
    expect(() =>
      validateLoadQuorumConfig({
        loadQuorumEnabled: false,
        loadQuorumAllowSinglePeer: 'true' as any,
        loadQuorumK: NaN,
      }),
    ).toThrow(/loadQuorumAllowSinglePeer must be a boolean/);
  });

  test('rejects loadQuorumQ greater than loadQuorumK', () => {
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumK: 3, loadQuorumQ: 4 }),
    ).toThrow(/loadQuorumQ \(4\) must not exceed loadQuorumK \(3\)/);
  });

  test('rejects loadQuorumQ greater than the default K', () => {
    expect(() => validateLoadQuorumConfig({ loadQuorumQ: 4 })).toThrow(
      /must not exceed loadQuorumK \(3\)/,
    );
  });

  test('ignores dormant Q > K when quorum is disabled', () => {
    expect(() =>
      validateLoadQuorumConfig({
        loadQuorumEnabled: false,
        loadQuorumK: 1,
        loadQuorumQ: 4,
      }),
    ).not.toThrow();
  });

  test.each([NaN, Infinity, 0, -1, 1.5])(
    'disabled quorum still rejects active full-response timeout %p',
    (loadQuorumTimeoutMs) => {
      expect(() =>
        validateLoadQuorumConfig({
          loadQuorumEnabled: false,
          loadQuorumK: NaN,
          loadQuorumQ: NaN,
          loadQuorumTimeoutMs,
        }),
      ).toThrow(/loadQuorumTimeoutMs must be a positive integer/);
    },
  );

  test('rejects fractional loadQuorumK with invalid-config error (issue #2)', () => {
    // The exact bug: `loadQuorumK: 1.5` slipped through to
    // `peers.slice(0, 1.5)` and silently probed only 1 peer.
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumK: 1.5 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumK must be a positive integer/,
    );
    expect((err as LoadQuorumFailedError).message).toMatch(/1\.5/);
  });

  test('rejects NaN loadQuorumK with "got NaN" rather than "got null"', () => {
    // `JSON.stringify(NaN)` is
    // the literal string `'null'`, so the previous error message read
    // `got null` for a `NaN` input — indistinguishable from explicitly
    // passing `null` and actively misleading. The fix renders non-finite
    // numbers via `String(...)` so they show their JS literal.
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumK: NaN });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumK must be a positive integer; got NaN/,
    );
    // Defence: a misleading `got null` rendering must NOT appear.
    expect((err as LoadQuorumFailedError).message).not.toMatch(/got null/);
  });

  test('rejects Infinity loadQuorumK with "got Infinity" in message', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumK: Infinity });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumK must be a positive integer; got Infinity/,
    );
    expect((err as LoadQuorumFailedError).message).not.toMatch(/got null/);
  });

  test('rejects -Infinity loadQuorumK with "got -Infinity" in message', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumK: -Infinity });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumK must be a positive integer; got -Infinity/,
    );
    expect((err as LoadQuorumFailedError).message).not.toMatch(/got null/);
  });

  test('rejects loadQuorumK = 0', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumK: 0 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumK must be a positive integer/,
    );
  });

  test('rejects negative loadQuorumK', () => {
    expect(() => validateLoadQuorumConfig({ loadQuorumK: -1 })).toThrow(
      LoadQuorumFailedError,
    );
  });

  test('rejects fractional loadQuorumQ with invalid-config error', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumQ: 1.5 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumQ must be a positive integer/,
    );
  });

  test('rejects NaN loadQuorumQ with "got NaN" rather than silently passing or reporting null', () => {
    // The exact bug: `effectiveQ(NaN, k)` returned `NaN`,
    // `decideLoadQuorum` evaluated `bestPeers.length < NaN` as false,
    // and quorum passed with a single responder. Now refused at startup.
    // Also verify the rendered value is `NaN`, not the
    // misleading `null` from `JSON.stringify(NaN)`.
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumQ: NaN });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumQ must be a positive integer; got NaN/,
    );
    expect((err as LoadQuorumFailedError).message).not.toMatch(/got null/);
  });

  test('rejects Infinity loadQuorumQ with "got Infinity" in message', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumQ: Infinity });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumQ must be a positive integer; got Infinity/,
    );
    expect((err as LoadQuorumFailedError).message).not.toMatch(/got null/);
  });

  test('rejects loadQuorumQ = 0', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumQ: 0 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
  });

  test('rejects negative loadQuorumQ', () => {
    expect(() => validateLoadQuorumConfig({ loadQuorumQ: -1 })).toThrow(
      LoadQuorumFailedError,
    );
  });

  test('only the FIRST offending knob is reported (K checked before Q)', () => {
    // When both are invalid the validator throws on K first; the
    // operator fixes K, re-runs, and then sees the Q error. Surfacing
    // both at once would require an aggregate error which the existing
    // LoadQuorumFailedError shape doesn't support.
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumK: 0, loadQuorumQ: NaN });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).message).toMatch(/loadQuorumK/);
    expect((err as LoadQuorumFailedError).message).not.toMatch(/loadQuorumQ/);
  });

  // ---------------------------------------------------------------------
  // loadQuorumTimeoutMs validation
  // ---------------------------------------------------------------------
  // The bug: `loadQuorumTimeoutMs` is passed directly into `setTimeout(...)`
  // inside the security-advertisement probe race in
  // `_raceSecurityAdvertiseProbe`. Values
  // like `NaN`, `Infinity`, `0`, and negative are coerced by the timer queue
  // to immediate-fire / overflow behaviour — every probe then resolves as a
  // non-vote, quorum fails on EVERY load even with a fully healthy mesh, and
  // the operator has no visible signal pointing back at the misconfig. The
  // validator now requires a finite positive integer in
  // `[1, LOAD_QUORUM_TIMEOUT_MS_MAX]` so the misconfig is loud at startup.

  test('accepts undefined loadQuorumTimeoutMs (orchestrator default applies)', () => {
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumTimeoutMs: undefined }),
    ).not.toThrow();
  });

  test('accepts valid integer loadQuorumTimeoutMs (1 ms, default 5 s, max)', () => {
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumTimeoutMs: 1 }),
    ).not.toThrow();
    expect(() =>
      validateLoadQuorumConfig({ loadQuorumTimeoutMs: 5000 }),
    ).not.toThrow();
    expect(() =>
      validateLoadQuorumConfig({
        loadQuorumTimeoutMs: LOAD_QUORUM_TIMEOUT_MS_MAX,
      }),
    ).not.toThrow();
  });

  test('rejects NaN loadQuorumTimeoutMs with "got NaN" in message', () => {
    // Was: silently coerced to immediate-fire setTimeout, every probe
    // recorded as non-vote, quorum failed every load.
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumTimeoutMs: NaN });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumTimeoutMs must be a positive integer.*got NaN/,
    );
    // Defence: must NOT render NaN as the misleading `null` from JSON.stringify.
    expect((err as LoadQuorumFailedError).message).not.toMatch(/got null/);
  });

  test('rejects Infinity loadQuorumTimeoutMs', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumTimeoutMs: Infinity });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumTimeoutMs must be a positive integer.*got Infinity/,
    );
  });

  test('rejects loadQuorumTimeoutMs = 0 (would fire setTimeout immediately)', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumTimeoutMs: 0 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumTimeoutMs must be a positive integer.*got 0/,
    );
  });

  test('rejects negative loadQuorumTimeoutMs (-1)', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumTimeoutMs: -1 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumTimeoutMs must be a positive integer.*got -1/,
    );
  });

  test('rejects fractional loadQuorumTimeoutMs (1.5)', () => {
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumTimeoutMs: 1.5 });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumTimeoutMs must be a positive integer.*got 1\.5/,
    );
  });

  test('rejects loadQuorumTimeoutMs above the 5-minute upper bound (catches typos)', () => {
    // The upper bound catches typos like `5000000` (5 000 s = 83 min)
    // or mistakenly-passed nanosecond values — far larger than any
    // realistic per-probe budget on a wide-area mesh.
    const tooLarge = LOAD_QUORUM_TIMEOUT_MS_MAX + 1;
    const err = (() => {
      try {
        validateLoadQuorumConfig({ loadQuorumTimeoutMs: tooLarge });
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(LoadQuorumFailedError);
    expect((err as LoadQuorumFailedError).reason).toBe('invalid-config');
    expect((err as LoadQuorumFailedError).message).toMatch(
      /loadQuorumTimeoutMs must be a positive integer no greater than/,
    );
    expect((err as LoadQuorumFailedError).message).toMatch(
      new RegExp(String(tooLarge)),
    );
  });

  test('accepts loadQuorumTimeoutMs combined with valid K/Q', () => {
    expect(() =>
      validateLoadQuorumConfig({
        loadQuorumK: 3,
        loadQuorumQ: 2,
        loadQuorumTimeoutMs: 5000,
      }),
    ).not.toThrow();
  });
});

describe('formatConfigValue renders non-finite numbers literally rather than as "null"', () => {
  // The root cause: `JSON.stringify(NaN)`, `JSON.stringify(Infinity)`,
  // and `JSON.stringify(-Infinity)` all return the literal string
  // `'null'` because JSON has no representation for those values. An
  // operator who set `loadQuorumK: NaN` would then see `got null` in
  // the error message, indistinguishable from explicitly passing
  // `null` and actively misleading about which misconfiguration
  // they triggered. The helper coerces non-finite numbers via
  // `String(...)` so they render as their JS literal.

  test('NaN renders as "NaN" (was: "null" under JSON.stringify)', () => {
    expect(formatConfigValue(NaN)).toBe('NaN');
    expect(formatConfigValue(NaN)).not.toBe('null');
  });

  test('Infinity renders as "Infinity"', () => {
    expect(formatConfigValue(Infinity)).toBe('Infinity');
    expect(formatConfigValue(Infinity)).not.toBe('null');
  });

  test('-Infinity renders as "-Infinity"', () => {
    expect(formatConfigValue(-Infinity)).toBe('-Infinity');
    expect(formatConfigValue(-Infinity)).not.toBe('null');
  });

  test('finite numbers pass through JSON.stringify unchanged', () => {
    expect(formatConfigValue(0)).toBe('0');
    expect(formatConfigValue(-1)).toBe('-1');
    expect(formatConfigValue(1.5)).toBe('1.5');
    expect(formatConfigValue(42)).toBe('42');
  });

  test('explicit null still renders as "null" (distinct from NaN now)', () => {
    // An operator who explicitly passes `null` (e.g. via a YAML parse
    // of an empty value) should see `null` in the error — and the
    // rendered value must now be DISTINGUISHABLE from a NaN input.
    expect(formatConfigValue(null)).toBe('null');
    // Sanity contrast: NaN and null no longer collide.
    expect(formatConfigValue(NaN)).not.toBe(formatConfigValue(null));
  });

  test("undefined coerces to the string 'undefined'", () => {
    // `JSON.stringify(undefined)` returns `undefined` (NOT a string),
    // which would break the function's declared `string` return type
    // under strict-mode TypeScript and also surface as `got undefined`
    // through coercion in operator-visible error messages. The helper
    // always returns a string. For `undefined` we fall back to
    // `String(undefined)` so callers
    // (and the type system) see a clean string. `validateLoadQuorumConfig`
    // still early-returns on `undefined` before calling the helper, so
    // this fallback is defensive — the helper's behaviour is pinned here.
    expect(formatConfigValue(undefined)).toBe('undefined');
  });

  test('strings, objects, arrays still flow through JSON.stringify', () => {
    expect(formatConfigValue('hello')).toBe('"hello"');
    expect(formatConfigValue({ k: 3 })).toBe('{"k":3}');
    expect(formatConfigValue([1, 2, 3])).toBe('[1,2,3]');
    expect(formatConfigValue(true)).toBe('true');
    expect(formatConfigValue(false)).toBe('false');
  });

  // `JSON.stringify` raises a `TypeError` on BigInt values and another on
  // any object that contains a cycle. Before guarding with try/catch those
  // raw errors would escape the validator and surface to operators as a
  // bare `TypeError`, masking the actual config-validation message. The
  // helper now catches and falls back to `String(value)` so the surrounding
  // `LoadQuorumFailedError(invalid-config, ...)` message stays well-formed.
  test('BigInt falls back to String() instead of throwing TypeError', () => {
    expect(() => formatConfigValue(BigInt(42))).not.toThrow();
    expect(formatConfigValue(BigInt(42))).toBe('42');
  });

  test('circular object falls back to String() instead of throwing', () => {
    const cyclic: Record<string, unknown> = { name: 'cycle' };
    cyclic['self'] = cyclic;
    expect(() => formatConfigValue(cyclic)).not.toThrow();
    // `String({})` is `'[object Object]'`; we only pin that the helper
    // returns *some* string and does not crash on a cycle.
    expect(typeof formatConfigValue(cyclic)).toBe('string');
  });
});

describe('defaultQuorumQ JavaScript/model calibration', () => {
  test('matches exact BigInt arithmetic throughout the safe-integer domain', () => {
    // LemmaScript proves the integer law; this checks its IEEE-754 boundary.
    fc.assert(
      fc.property(fc.maxSafeInteger(), (k) => {
        const expected = k <= 0 ? 0n : BigInt(k) / 2n + 1n;
        expect(BigInt(defaultQuorumQ(k))).toBe(expected);
      }),
      {
        seed: 9420,
        numRuns: 1000,
        examples: [
          [0],
          [3],
          [Number.MAX_SAFE_INTEGER],
          [Number.MIN_SAFE_INTEGER],
        ],
      },
    );
  });
});

describe('dedupePeersByPeerId (multi-connection vote inflation, #186)', () => {
  // libp2p's `getConnections()` returns one entry per OPEN connection, not
  // per remote peer. A peer with both a direct and a relay-circuit
  // connection shows up twice; without dedup they cast two quorum votes,
  // letting a single malicious peer with two connections out-vote one
  // honest peer.
  test('collapses two entries with the same peerId into one', () => {
    const peers = [
      { addr: '/ip4/1.1.1.1/tcp/1/p2p/A' },
      { addr: '/ip4/2.2.2.2/tcp/2/p2p/A' }, // same peerId A, different multiaddr
      { addr: '/ip4/3.3.3.3/tcp/3/p2p/B' },
    ];
    const out = dedupePeersByPeerId(peers, (p) => {
      const m = [...p.addr.matchAll(/\/p2p\/([^/]+)/g)];
      return m.length > 0 ? m[m.length - 1][1] : p.addr;
    });
    expect(out).toHaveLength(2);
    expect(out[0].addr).toBe('/ip4/1.1.1.1/tcp/1/p2p/A');
    expect(out[1].addr).toBe('/ip4/3.3.3.3/tcp/3/p2p/B');
  });

  test('preserves first representatives, order, input ownership and idempotence', () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            peerId: fc.integer({ min: 0, max: 8 }),
            address: fc.string(),
          }),
          { maxLength: 80 },
        ),
        (peers) => {
          const input = peers.map((peer) => Object.freeze({ ...peer }));
          Object.freeze(input);
          const original = [...input];
          const identify = (peer: (typeof peers)[number]) =>
            String(peer.peerId);
          const result = dedupePeersByPeerId(input, identify);
          const expected = input.filter(
            (peer, index) =>
              input.findIndex((other) => other.peerId === peer.peerId) ===
              index,
          );
          expect(result).toEqual(expected);
          result.forEach((peer, index) => expect(peer).toBe(expected[index]));
          expect(input).toEqual(original);
          expect(dedupePeersByPeerId(result, identify)).toEqual(result);
        },
      ),
      { seed: 9421, numRuns: 500, examples: [[[]]] },
    );
  });

  test('treats relay-circuit + direct multiaddrs of one peer as one vote', () => {
    // Real-world case: a peer reachable both directly and via a relay
    // circuit shows up as `.../p2p/<remote>` and `.../p2p/<relay>/p2p-circuit/p2p/<remote>`.
    // `_peerIdOf` extracts the LAST `/p2p/<id>` (the remote peer id), so
    // both entries collapse to the same key.
    const peers = [
      { addr: '/ip4/1.1.1.1/tcp/9000/p2p/Q' },
      { addr: '/ip4/2.2.2.2/tcp/9001/p2p/R/p2p-circuit/p2p/Q' },
    ];
    const out = dedupePeersByPeerId(peers, (p) => {
      const m = [...p.addr.matchAll(/\/p2p\/([^/]+)/g)];
      return m.length > 0 ? m[m.length - 1][1] : p.addr;
    });
    expect(out).toHaveLength(1);
  });
});

describe('founding-case removal (#186)', () => {
  // Regression coverage for the unsafe `_hashes.size === 0` bypass. Before
  // this fix, the loader skipped the quorum gate whenever its local
  // `_hashes` was empty on the theory that an empty set could not be
  // "poisoned" — but `_hashes` is ALSO empty on the very first `open()` of
  // an EXISTING document (before load populates it), which is exactly the
  // case the quorum check is meant to defend. The fix removes the bypass
  // entirely; the gate now runs uniformly. These tests verify that the
  // decision logic does not give the gate any escape hatch keyed on the
  // local hash-set state — the only legitimate "no quorum" paths are
  // `k === 0` (no peers at all) and the explicit `allowSinglePeer` knob.
  test('with K>=2 known peers, decideLoadQuorum still requires Q votes regardless of caller state', () => {
    // Caller passes Q=2; a single agreeing vote (the rest non-votes) is
    // not enough. This holds whether the caller is a fresh founder or
    // a partitioned existing-document opener — `decideLoadQuorum` is
    // stateless w.r.t. the caller, by design.
    const decision = decideLoadQuorum(
      [
        { peerId: 'p1', hash: new Uint8Array(32).fill(0xaa) },
        { peerId: 'p2', hash: null },
        { peerId: 'p3', hash: null },
      ],
      2,
    );
    expect(decision.ok).toBe(false);
    if (!decision.ok) {
      expect(decision.reason).toBe('insufficient-responses');
    }
  });

  test('effectiveK + defaultQuorumQ together force the gate on K>=2 even when local state is empty', () => {
    // Simulate "fresh open with peers available": local hashes empty
    // (irrelevant to these pure helpers), known peers = 3, configured K = 3.
    const k = effectiveK(3, 3);
    const q = defaultQuorumQ(k);
    expect(k).toBe(3);
    expect(q).toBe(2); // strict majority; founders no longer get a free pass
  });
});

describe('constantTimeHexEquals (hash-binding comparison)', () => {
  test('has exact, symmetric equality semantics over JavaScript UTF-16 strings', () => {
    const utf16 = fc
      .array(fc.integer({ min: 0, max: 0xffff }), { maxLength: 80 })
      .map((units) => String.fromCharCode(...units));
    fc.assert(
      fc.property(utf16, utf16, (a, b) => {
        expect(constantTimeHexEquals(a, b)).toBe(a === b);
        expect(constantTimeHexEquals(b, a)).toBe(a === b);
        expect(constantTimeHexEquals(a, a)).toBe(true);
      }),
      {
        seed: 9422,
        numRuns: 1000,
        examples: [
          ['', ''],
          ['aa', 'aabb'],
          ['aabb', 'AABB'],
          ['\ud800', '\ud801'],
          ['\u0000', ''],
        ],
      },
    );
  });
});

describe('LoadQuorumFailedError', () => {
  test('carries structured fields for application-level recovery', () => {
    const err = new LoadQuorumFailedError({
      documentPath: '/docs/x',
      reason: 'no-agreement',
      respondingCount: 3,
      requiredQ: 2,
      agreement: new Map([
        ['aa', 1],
        ['bb', 1],
        ['cc', 1],
      ]),
    });
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('LoadQuorumFailedError');
    expect(err.documentPath).toBe('/docs/x');
    expect(err.reason).toBe('no-agreement');
    expect(err.respondingCount).toBe(3);
    expect(err.requiredQ).toBe(2);
    expect(err.agreement.size).toBe(3);
    expect(err.message).toMatch(/quorum failed/i);
  });

  test('invalid-config reason carries operator-visible detail', () => {
    // The 'invalid-config' variant is surfaced by `runLoadQuorum` when
    // `loadQuorumK <= 0`, where the structured `respondingCount`/
    // `requiredQ` fields are not meaningful (no probes were run). The
    // `detail` constructor field is the surface used to carry the
    // offending value into the operator-visible message.
    const err = new LoadQuorumFailedError({
      documentPath: '/docs/x',
      reason: 'invalid-config',
      respondingCount: 0,
      requiredQ: 0,
      agreement: new Map(),
      detail: 'loadQuorumK must be >= 1; got 0',
    });
    expect(err.reason).toBe('invalid-config');
    expect(err.message).toMatch(/loadQuorumK must be >= 1; got 0/);
  });

  test('bind-check-failed-all-agreeing-peers carries per-peer agreeingPeerBindFailures', () => {
    // The 'bind-check-failed-all-agreeing-peers' variant is surfaced by
    // `PeerborneDocument.load()` after the agreeing cohort is exhausted
    // and every peer failed the post-load digest bind check. The
    // `agreeingPeerBindFailures` field records, per peer, the hex digest
    // the responder's served state actually produced (or the sentinel
    // `'(missing tips)'` for an omitted-tips response).
    const failures = new Map<string, string>([
      ['12D3KooWPeer1', 'ff'.repeat(32)],
      ['12D3KooWPeer2', '(missing tips)'],
    ]);
    const err = new LoadQuorumFailedError({
      documentPath: '/docs/x',
      reason: 'bind-check-failed-all-agreeing-peers',
      respondingCount: 0,
      requiredQ: 0,
      agreement: new Map([['aa'.repeat(32), 0]]),
      agreeingPeerBindFailures: failures,
    });
    expect(err.reason).toBe('bind-check-failed-all-agreeing-peers');
    expect(err.agreeingPeerBindFailures).toBe(failures);
    expect(err.agreeingPeerBindFailures.size).toBe(2);
    expect(err.agreeingPeerBindFailures.get('12D3KooWPeer2')).toBe(
      '(missing tips)',
    );
    // The composed message names the cohort size for operator observability.
    expect(err.message).toMatch(/agreeing cohort.*2 peer/);
    expect(err.message).toMatch(/Byzantine equivocation/);
  });

  test('agreeingPeerBindFailures defaults to empty map for non-bind reasons', () => {
    // Reasons other than `bind-check-failed-all-agreeing-peers` do not
    // populate `agreeingPeerBindFailures`; the field must still be a
    // readable empty map (NOT undefined) so callers can iterate
    // unconditionally without a null-check.
    const err = new LoadQuorumFailedError({
      documentPath: '/docs/x',
      reason: 'no-agreement',
      respondingCount: 1,
      requiredQ: 2,
      agreement: new Map(),
    });
    expect(err.agreeingPeerBindFailures).toBeInstanceOf(Map);
    expect(err.agreeingPeerBindFailures.size).toBe(0);
  });
});

describe('decideSingleWriterLoad', () => {
  const WRITER = 'writer';
  const vote = (peerId: string, hash: unknown, signerAuthority = WRITER) => ({
    peerId,
    hash: hash as Uint8Array,
    signerAuthority,
  });

  test('accepts one device and binds it to its own digest', () => {
    expect(decideSingleWriterLoad([vote('phone', HASH_A)], WRITER)).toEqual({
      ok: true,
      winningHashHex: 'aa'.repeat(32),
      cohort: [{ index: 0, peerId: 'phone', hashHex: 'aa'.repeat(32) }],
      respondingCount: 1,
      stateCount: 1,
    });
  });

  test('orders states by device count, then first appearance', () => {
    const decision = decideSingleWriterLoad(
      [
        vote('c1', HASH_C),
        vote('b1', HASH_B),
        vote('a1', HASH_A),
        vote('b2', HASH_B),
        vote('a2', HASH_A),
      ],
      WRITER,
    );
    expect(decision).toMatchObject({
      ok: true,
      winningHashHex: 'bb'.repeat(32),
      respondingCount: 5,
      stateCount: 3,
    });
    if (!decision.ok) throw new Error('expected a decision');
    expect(decision.cohort.map(({ peerId }) => peerId)).toEqual([
      'b1',
      'b2',
      'a1',
      'a2',
      'c1',
    ]);
    expect(decision.cohort.map(({ index }) => index)).toEqual([1, 3, 2, 4, 0]);
  });

  test('ignores other authorities, absent and malformed digests, and repeated peers', () => {
    const shared =
      typeof SharedArrayBuffer === 'undefined'
        ? null
        : new Uint8Array(new SharedArrayBuffer(32));
    const decision = decideSingleWriterLoad(
      [
        vote('reader', HASH_B, 'reader'),
        vote('impostor', HASH_B, 'writer '),
        { peerId: 'unsigned', hash: HASH_B },
        vote('silent', null),
        vote('short', HASH_B.slice(1)),
        vote('shared', shared),
        vote('text', 'bb'.repeat(32)),
        vote('phone', HASH_A),
        vote('phone', HASH_B),
      ],
      WRITER,
    );
    expect(decision).toMatchObject({
      ok: true,
      winningHashHex: 'aa'.repeat(32),
      cohort: [{ index: 7, peerId: 'phone', hashHex: 'aa'.repeat(32) }],
      respondingCount: 1,
      stateCount: 1,
    });
  });

  test('fails closed without a valid response from the writer', () => {
    expect(
      decideSingleWriterLoad(
        [vote('reader', HASH_A, 'reader'), vote('silent', null)],
        WRITER,
      ),
    ).toEqual({
      ok: false,
      reason: 'insufficient-responses',
      respondingCount: 0,
    });
    expect(decideSingleWriterLoad([], WRITER)).toMatchObject({ ok: false });
  });

  test('every accepted peer appears once, bound to the digest it advertised', () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            peer: fc.integer({ min: 0, max: 5 }),
            state: fc.option(fc.integer({ min: 0, max: 2 }), { nil: null }),
            trusted: fc.boolean(),
          }),
          { maxLength: 12 },
        ),
        (specs) => {
          const hashes = [HASH_A, HASH_B, HASH_C];
          const votes = specs.map(({ peer, state, trusted }) =>
            vote(
              `p${peer}`,
              state === null ? null : hashes[state],
              trusted ? WRITER : 'other',
            ),
          );
          const decision = decideSingleWriterLoad(votes, WRITER);
          const accepted = new Map<string, number>();
          votes.forEach((candidate, index) => {
            if (
              candidate.hash !== null &&
              candidate.signerAuthority === WRITER &&
              !accepted.has(candidate.peerId)
            )
              accepted.set(candidate.peerId, index);
          });
          if (accepted.size === 0) {
            expect(decision.ok).toBe(false);
            return;
          }
          if (!decision.ok) throw new Error('expected a decision');
          expect(decision.cohort).toHaveLength(accepted.size);
          for (const { index, peerId, hashHex } of decision.cohort) {
            expect(accepted.get(peerId)).toBe(index);
            expect(hashHex).toBe(
              Array.from(votes[index].hash!, (byte) =>
                byte.toString(16).padStart(2, '0'),
              ).join(''),
            );
          }
          const counts = decision.cohort.map(
            ({ hashHex }) =>
              decision.cohort.filter((entry) => entry.hashHex === hashHex)
                .length,
          );
          expect(decision.cohort[0].hashHex).toBe(decision.winningHashHex);
          expect(Math.max(...counts)).toBe(counts[0]);
        },
      ),
      { seed: 6620001, numRuns: 200 },
    );
  });
});

test('unauthenticated absence markers never count as quorum votes', () => {
  expect(
    decideLoadQuorum(
      [
        { peerId: 'a', hash: 'unknown-doc' as any },
        { peerId: 'b', hash: null },
      ],
      1,
    ),
  ).toMatchObject({
    ok: false,
    reason: 'insufficient-responses',
    respondingCount: 0,
  });
});

test('validateLoadQuorumConfig rejects non-safe integer K, Q, and timeout values', () => {
  expect(() =>
    validateLoadQuorumConfig({ loadQuorumEnabled: true, loadQuorumK: 1e20 }),
  ).toThrow(LoadQuorumFailedError);
  expect(() =>
    validateLoadQuorumConfig({ loadQuorumEnabled: true, loadQuorumQ: 1e20 }),
  ).toThrow(LoadQuorumFailedError);
  expect(() =>
    validateLoadQuorumConfig({ loadQuorumEnabled: true, loadQuorumK: Number.NaN }),
  ).toThrow(LoadQuorumFailedError);
  expect(() =>
    validateLoadQuorumConfig({ loadQuorumEnabled: true, loadQuorumK: -1 }),
  ).toThrow(LoadQuorumFailedError);
});
