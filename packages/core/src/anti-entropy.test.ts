import { describe, expect, test } from '@jest/globals';
import fc from 'fast-check';
import {
  AntiEntropy,
  AntiEntropyBudget,
  CATCH_UP_LOAD_DEADLINE_MS,
  defaultAntiEntropyConfig,
  resolveAntiEntropyConfig,
  type AntiEntropyClock,
  type AntiEntropyConfig,
  type AntiEntropyEvent,
  type AntiEntropyHost,
  type AntiEntropyRequestOutcome,
} from './anti-entropy.js';
import { LoadQuorumFailedError, type LoadQuorumFailedReason } from './load-quorum.js';

const START = 1_000_000;

const quorumFailure = (reason: LoadQuorumFailedReason) =>
  new LoadQuorumFailedError({
    documentPath: '/doc',
    reason,
    respondingCount: 0,
    requiredQ: 1,
    agreement: new Map(),
  });

async function flush(): Promise<void> {
  for (let i = 0; i < 20; i++) await Promise.resolve();
}

function fakeClock(random: () => number = () => 0.5) {
  let now = START;
  let next = 0;
  const timers = new Map<number, { at: number; callback: () => void }>();
  const clock: AntiEntropyClock = {
    now: () => now,
    setTimeout(callback, ms) {
      const handle = ++next;
      timers.set(handle, { at: now + ms, callback });
      return handle;
    },
    clearTimeout(handle) {
      timers.delete(handle as number);
    },
    random: () => random(),
  };
  return {
    clock,
    get now() {
      return now - START;
    },
    get timers() {
      return timers.size;
    },
    setRandom(value: () => number) {
      random = value;
    },
    /** Advance to `START + at` without running timers, as a blocked loop does. */
    stall(at: number): void {
      now = Math.max(now, START + at);
    },
    /** Advance to `START + at`, running due timers in order. */
    async to(at: number): Promise<void> {
      const end = START + at;
      for (;;) {
        await flush();
        let due: [number, { at: number; callback: () => void }] | undefined;
        for (const entry of timers)
          if (due === undefined || entry[1].at < due[1].at) due = entry;
        if (due === undefined || due[1].at > end) break;
        timers.delete(due[0]);
        now = Math.max(now, due[1].at);
        due[1].callback();
      }
      now = end;
      await flush();
    },
  };
}

function fakeHost() {
  const state = {
    known: new Set<string>(),
    connected: new Set<string>(),
    pending: false,
    loadable: true,
    outcome: 'sent' as AntiEntropyRequestOutcome,
    load: async (
      _peer: string | undefined,
      _signal: AbortSignal,
    ): Promise<boolean> => true,
    requestTimes: [] as number[],
    loads: [] as Array<{ peer?: string; at: number }>,
    signals: [] as AbortSignal[],
  };
  let clockNow = () => 0;
  const host: AntiEntropyHost = {
    request: async () => {
      state.requestTimes.push(clockNow());
      return state.outcome;
    },
    hasPendingChanges: () => state.pending,
    isKnown: (cid) => state.known.has(cid),
    canLoad: () => state.loadable,
    isConnected: (peer) => state.connected.has(peer),
    load: (peer, signal) => {
      state.loads.push({
        ...(peer === undefined ? {} : { peer }),
        at: clockNow(),
      });
      state.signals.push(signal);
      return state.load(peer, signal);
    },
  };
  return {
    host,
    state,
    bind(now: () => number) {
      clockNow = now;
    },
  };
}

function setup(
  config: Partial<AntiEntropyConfig> = {},
  options: { budget?: AntiEntropyBudget; random?: () => number } = {},
) {
  const time = fakeClock(options.random);
  const fake = fakeHost();
  fake.bind(() => time.now);
  const events: AntiEntropyEvent[] = [];
  const antiEntropy = new AntiEntropy(
    resolveAntiEntropyConfig(config),
    fake.host,
    options.budget ?? new AntiEntropyBudget(),
    (event) => events.push(event),
    time.clock,
  );
  return { time, ...fake, events, antiEntropy };
}

describe('anti-entropy configuration', () => {
  test('defaults to an enabled 30-60 s cycle and rejects malformed options', () => {
    expect(resolveAntiEntropyConfig()).toEqual(defaultAntiEntropyConfig);
    expect(resolveAntiEntropyConfig({ enabled: false }).enabled).toBe(false);
    expect(
      resolveAntiEntropyConfig({
        intervalMs: 3_000,
        minRequestIntervalMs: 2_000,
      }),
    ).toMatchObject({ intervalMs: 3_000, minRequestIntervalMs: 2_000 });
    for (const [value, error] of [
      [null, TypeError],
      [[], TypeError],
      [{ enabled: 'yes' }, TypeError],
      [{ interval: 1_000 }, TypeError],
      [{ intervalMs: 999 }, RangeError],
      [{ intervalMs: 1.5e3 + 0.5 }, RangeError],
      [{ intervalMs: '45000' }, RangeError],
      [{ loadAfterMs: Number.MAX_SAFE_INTEGER }, RangeError],
      [{ minRequestIntervalMs: 1_999 }, RangeError],
      [{ intervalMs: 4_000, minRequestIntervalMs: 5_000 }, RangeError],
    ] as const)
      expect(() =>
        resolveAntiEntropyConfig(value as Partial<AntiEntropyConfig>),
      ).toThrow(error);
  });
});

describe('anti-entropy triggering', () => {
  test('coalesces the open request with signals that arrive while it settles', async () => {
    const { time, state, events, antiEntropy } = setup();
    antiEntropy.start();
    antiEntropy.peerSubscribed('a');
    antiEntropy.peerSubscribed('b');
    antiEntropy.peerSubscribed('a');
    await time.to(999);
    expect(state.requestTimes).toEqual([]);
    await time.to(1_000);
    expect(state.requestTimes).toEqual([1_000]);
    expect(events).toEqual([
      expect.objectContaining({
        type: 'request',
        triggers: ['open', 'peer-subscribed'],
        outcome: 'sent',
      }),
    ]);
    expect(antiEntropy.status()).toMatchObject({
      enabled: true,
      running: true,
      requests: 1,
      suppressed: 2,
      gap: false,
      lastRequestAt: START + 1_000,
      nextRunAt: START + 46_000,
    });
  });

  test('requests when the CRDT waits for dependencies, spacing requests while the gap persists', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.loadable = false;
    antiEntropy.start();
    await time.to(1_000);
    state.pending = true;
    antiEntropy.remoteStateApplied();
    antiEntropy.remoteStateApplied();
    await time.to(200_000);
    expect(state.requestTimes).toEqual([
      1_000, 6_000, 16_000, 36_000, 76_000, 121_000, 166_000,
    ]);
    expect(events.filter((event) => event.type === 'gap')).toEqual([
      expect.objectContaining({ trigger: 'pending-changes' }),
    ]);
    state.pending = false;
    antiEntropy.remoteStateApplied();
    expect(events.at(-1)).toMatchObject({ type: 'repaired', afterMs: 199_000 });
    expect(antiEntropy.status().gap).toBe(false);
    await time.to(210_999);
    expect(state.requestTimes).toHaveLength(7);
    await time.to(211_000);
    expect(state.requestTimes.at(-1)).toBe(211_000);
  });

  test('a missing change opens a gap until it is recorded', async () => {
    const { time, state, antiEntropy } = setup();
    state.loadable = false;
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.missingChange('bafy-known');
    state.known.add('bafy-known');
    antiEntropy.missingChange('bafy-known');
    antiEntropy.missingChange('bafy-missing');
    await time.to(6_000);
    expect(state.requestTimes).toEqual([1_000, 6_000]);
    expect(antiEntropy.status().gap).toBe(true);
    state.known.add('bafy-missing');
    antiEntropy.remoteStateApplied();
    expect(antiEntropy.status().gap).toBe(false);
  });

  test('one member or peer triggers at most one request per kind of signal within its cooldown', async () => {
    const { time, state, antiEntropy } = setup();
    state.loadable = false;
    antiEntropy.start();
    await time.to(1_000);
    for (let i = 0; i < 20; i++) antiEntropy.peerSubscribed('flapping');
    await time.to(10_000);
    expect(state.requestTimes).toEqual([1_000, 6_000]);
    expect(antiEntropy.status().suppressed).toBe(19);
    expect(antiEntropy.admitAdvertisement('flapping', 'head')).toBe(true);
    antiEntropy.advertisement('flapping', 'peer-flapping', 'head', true);
    expect(antiEntropy.admitAdvertisement('flapping', 'head')).toBe(false);
    expect(antiEntropy.admitAdvertisement('flapping', 'newer')).toBe(false);
    await time.to(31_000);
    antiEntropy.peerSubscribed('flapping');
    expect(antiEntropy.admitAdvertisement('flapping', 'newer')).toBe(false);
    await time.to(41_000);
    expect(antiEntropy.admitAdvertisement('flapping', 'newer')).toBe(true);
  });

  test('admits at most four advertisement checks at once, refilled at one per two seconds', async () => {
    const { time, state, antiEntropy } = setup();
    state.loadable = false;
    antiEntropy.start();
    const admitted = Array.from({ length: 10 }, (_, i) =>
      antiEntropy.admitAdvertisement(`peer-${i}`, `head-${i}`),
    );
    expect(admitted.filter(Boolean)).toHaveLength(4);
    expect(antiEntropy.admitAdvertisement('peer-10', 'head-10')).toBe(false);
    await time.to(2_000);
    expect(antiEntropy.admitAdvertisement('peer-11', 'head-11')).toBe(true);
    expect(antiEntropy.admitAdvertisement('peer-12', 'head-12')).toBe(false);
    state.known.add('known');
    expect(antiEntropy.admitAdvertisement('peer-13', 'known')).toBe(false);
  });

  test('periodic requests are jittered across two thirds to four thirds of the interval', async () => {
    const draws = [0, 0.999, 0.25, 0, 0.75];
    let index = 0;
    const { time, state, antiEntropy } = setup(
      {},
      { random: () => draws[index++ % draws.length]! },
    );
    antiEntropy.start();
    await time.to(1_000_000);
    const gaps = state.requestTimes
      .slice(1)
      .map((at, i) => at - state.requestTimes[i]!);
    expect(gaps.length).toBeGreaterThan(15);
    for (const gap of gaps) {
      expect(gap).toBeGreaterThanOrEqual(30_000);
      expect(gap).toBeLessThanOrEqual(60_000);
    }
    expect(new Set(gaps).size).toBeGreaterThan(1);
  });

  test("another member's equivalent request postpones one periodic request per interval", async () => {
    const { time, state, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    await time.to(40_000);
    antiEntropy.equivalentRequest();
    antiEntropy.equivalentRequest();
    await time.to(84_999);
    expect(state.requestTimes).toEqual([1_000]);
    await time.to(85_000);
    expect(state.requestTimes).toEqual([1_000, 85_000]);
    expect(antiEntropy.status().suppressed).toBe(1);
    state.pending = true;
    antiEntropy.remoteStateApplied();
    antiEntropy.equivalentRequest();
    expect(antiEntropy.status().suppressed).toBe(1);
  });

  test('a manual request restarts the periodic delay and counts toward spacing', async () => {
    const { time, state, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    await time.to(20_000);
    antiEntropy.manualRequest();
    antiEntropy.peerSubscribed('a');
    await time.to(24_999);
    expect(state.requestTimes).toEqual([1_000]);
    await time.to(25_000);
    expect(state.requestTimes).toEqual([1_000, 25_000]);
    await time.to(69_999);
    expect(state.requestTimes).toHaveLength(2);
    await time.to(70_000);
    expect(state.requestTimes).toHaveLength(3);
  });

  test('acknowledges applied changes one to two seconds later, two seconds after the previous request', async () => {
    const { time, state, events, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    await time.to(20_000);
    antiEntropy.acknowledge();
    await time.to(20_400);
    antiEntropy.acknowledge();
    await time.to(21_499);
    expect(state.requestTimes).toEqual([1_000]);
    await time.to(21_500);
    expect(state.requestTimes).toEqual([1_000, 21_500]);
    expect(events.at(-1)).toMatchObject({
      type: 'request',
      triggers: ['acknowledgment'],
      outcome: 'sent',
    });
    await time.to(21_600);
    antiEntropy.acknowledge();
    await time.to(23_499);
    expect(state.requestTimes).toHaveLength(2);
    await time.to(23_500);
    expect(state.requestTimes).toEqual([1_000, 21_500, 23_500]);
    expect(antiEntropy.status().nextRunAt).toBe(START + 68_500);
    await time.to(68_499);
    expect(state.requestTimes).toHaveLength(3);
  });

  test('a request sent first acknowledges changes applied before it, and one applied during it is acknowledged again', async () => {
    const { time, state, host, events, antiEntropy } = setup();
    antiEntropy.start();
    antiEntropy.acknowledge();
    await time.to(1_000);
    expect(events.at(-1)).toMatchObject({
      triggers: ['open', 'acknowledgment'],
    });
    await time.to(10_000);
    expect(state.requestTimes).toEqual([1_000]);
    let during = true;
    host.request = async () => {
      state.requestTimes.push(time.now);
      if (during) antiEntropy.acknowledge();
      during = false;
      return 'sent';
    };
    antiEntropy.acknowledge();
    await time.to(11_500);
    expect(state.requestTimes).toEqual([1_000, 11_500]);
    await time.to(13_500);
    expect(state.requestTimes).toEqual([1_000, 11_500, 13_500]);
    await time.to(20_000);
    expect(state.requestTimes).toHaveLength(3);
  });

  test('a sent manual request covers pending acknowledgments and keeps later changes eligible', async () => {
    const { time, state, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    await time.to(10_000);
    antiEntropy.acknowledge();
    await time.to(11_000);
    antiEntropy.manualRequest();
    await time.to(20_000);
    expect(state.requestTimes).toEqual([1_000]);
    antiEntropy.acknowledge();
    await time.to(21_500);
    expect(state.requestTimes).toEqual([1_000, 21_500]);
  });

  test('manual requests sent more often than the gap spacing do not hold back the load of a reopened gap', async () => {
    const { time, host, state, antiEntropy } = setup({
      intervalMs: 4_000,
      minRequestIntervalMs: 2_000,
      peerCooldownMs: 2_000,
      loadAfterMs: 3_000,
      loadIntervalMs: 5_000,
    });
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['laptop']);
    let held = false;
    let serving = false;
    state.load = async () => {
      held = serving;
      return serving;
    };
    const witness = {
      writerVersion: 1,
      issuedAtMs: START,
      ownKey: true,
    };
    let manualAt = 12_600;
    const advance = async (until: number) => {
      for (let at = time.now + 100; at <= until; at += 100) {
        await time.to(at);
        if (at >= manualAt) {
          antiEntropy.manualRequest();
          manualAt = at + 2_600;
        }
      }
    };
    antiEntropy.start();
    await time.to(10_000);
    antiEntropy.loadNotice('me', 'laptop', () => false, witness, true);
    await advance(30_000);
    expect(state.loads).toHaveLength(1);
    expect(antiEntropy.status().gap).toBe(false);

    serving = true;
    const requests = state.requestTimes.length;
    antiEntropy.loadNotice('me', 'laptop', () => held, witness, true);
    await advance(40_000);
    expect(state.requestTimes).toHaveLength(requests);
    expect(state.loads).toHaveLength(2);
    expect(state.loads[1]!.at).toBeLessThanOrEqual(36_000);
    expect(antiEntropy.status().gap).toBe(false);
    antiEntropy.close();
  });

  test('an acknowledgment that cannot be sent is not retried, and none is scheduled once closed', async () => {
    const { time, state, host, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    state.outcome = 'rate-limited';
    antiEntropy.acknowledge();
    await time.to(3_000);
    expect(state.requestTimes).toEqual([1_000, 3_000]);
    await time.to(15_000);
    state.outcome = 'not-ready';
    antiEntropy.acknowledge();
    await time.to(30_000);
    expect(state.requestTimes).toEqual([1_000, 3_000, 16_500]);
    host.request = async () => {
      state.requestTimes.push(time.now);
      throw new Error('offline');
    };
    antiEntropy.acknowledge();
    await time.to(45_000);
    expect(state.requestTimes).toEqual([1_000, 3_000, 16_500, 31_500]);
    antiEntropy.close();
    antiEntropy.acknowledge();
    await time.to(1_000_000);
    expect(state.requestTimes).toHaveLength(4);
    expect(time.timers).toBe(0);
  });

  test('requests that are not ready or fail keep the schedule without counting', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.outcome = 'not-ready';
    antiEntropy.start();
    await time.to(1_000);
    const failing = setup();
    failing.host.request = async () => {
      throw new Error('boom');
    };
    failing.antiEntropy.start();
    await failing.time.to(1_000);
    expect(antiEntropy.status().requests).toBe(0);
    expect(events.at(-1)).toMatchObject({ outcome: 'not-ready' });
    expect(failing.events.at(-1)).toMatchObject({ outcome: 'failed' });
    expect(failing.antiEntropy.status()).toMatchObject({
      requests: 0,
      nextRunAt: START + 46_000,
    });
    await time.to(46_000);
    expect(state.requestTimes).toEqual([1_000, 46_000]);
  });

  test('closing cancels timers, ignores later signals and runs close callbacks once', async () => {
    const { time, state, antiEntropy } = setup();
    let closed = 0;
    antiEntropy.onClose(() => closed++);
    antiEntropy.start();
    antiEntropy.close();
    antiEntropy.close();
    antiEntropy.peerSubscribed('a');
    antiEntropy.missingChange('cid');
    antiEntropy.advertisement('a', 'peer-a', 'head', true);
    antiEntropy.remoteStateApplied();
    await time.to(1_000_000);
    expect(state.requestTimes).toEqual([]);
    expect(time.timers).toBe(0);
    expect(closed).toBe(1);
    antiEntropy.onClose(() => closed++);
    expect(closed).toBe(2);
    expect(antiEntropy.status()).toMatchObject({ running: false, gap: false });
  });

  test('observer failures do not interrupt scheduling', async () => {
    const time = fakeClock();
    const fake = fakeHost();
    fake.bind(() => time.now);
    const antiEntropy = new AntiEntropy(
      resolveAntiEntropyConfig(),
      fake.host,
      new AntiEntropyBudget(),
      () => {
        throw new Error('observer');
      },
      time.clock,
    );
    antiEntropy.start();
    await time.to(47_000);
    expect(fake.state.requestTimes).toEqual([1_000, 46_000]);
  });
});

describe('anti-entropy load escalation', () => {
  test('loads a head two members advertise from its newest connected writer', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.connected = new Set(['reader', 'w1', 'w2']);
    state.load = async () => {
      state.known.add('h1');
      state.known.add('h2');
      return true;
    };
    antiEntropy.start();
    await time.to(1_000);
    await time.to(2_000);
    antiEntropy.advertisement('m-reader', 'reader', 'h1', false);
    antiEntropy.advertisement('m-w1', 'w1', 'h1', true);
    antiEntropy.advertisement('m-w2', 'w2', 'h2', true);
    antiEntropy.advertisement('m-w3', 'w3', 'h1', true);
    await time.to(20_999);
    expect(state.requestTimes).toEqual([1_000, 6_000, 16_000]);
    expect(state.loads).toEqual([]);
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'w1', at: 21_000 }]);
    expect(events.slice(-2)).toEqual([
      expect.objectContaining({ type: 'repaired', afterMs: 19_000 }),
      expect.objectContaining({ type: 'load', peer: 'w1', outcome: 'loaded' }),
    ]);
    expect(antiEntropy.status()).toMatchObject({
      loads: 1,
      gap: false,
      lastLoad: { at: START + 21_000, peer: 'w1', outcome: 'loaded' },
    });
  });

  test('a gap advertised only by readers is repaired over gossip, never by load', async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(['reader']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m-reader', 'reader', 'h', false);
    await time.to(600_000);
    expect(state.loads).toEqual([]);
    expect(state.requestTimes.length).toBeGreaterThan(10);
  });

  test('without the load path, a local gap keeps asking at the periodic rate', async () => {
    const { time, state, antiEntropy } = setup();
    state.loadable = false;
    state.pending = true;
    antiEntropy.start();
    await time.to(1_000_000);
    expect(state.loads).toEqual([]);
    const gaps = state.requestTimes
      .slice(1)
      .map((at, i) => at - state.requestTimes[i]!);
    expect(Math.max(...gaps)).toBe(45_000);
  });

  test('local evidence keeps loading an open gap, at the longest backoff after three answered loads', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.pending = true;
    let attempt = 0;
    state.load = async () => {
      if (attempt++ % 2) throw quorumFailure('no-agreement');
      return true;
    };
    antiEntropy.start();
    await time.to(9_000_000);
    expect(state.loads).toEqual([
      { at: 16_000 },
      { at: 136_000 },
      { at: 376_000 },
      { at: 4_216_000 },
      { at: 8_056_000 },
    ]);
    expect(
      events
        .filter((event) => event.type === 'load')
        .map((event) => event.type === 'load' && event.outcome),
    ).toEqual(['loaded', 'failed', 'loaded', 'failed', 'loaded']);
    expect(antiEntropy.status().gap).toBe(true);
  });

  test('loads that reach no responder or fail only on transport double the backoff without the longest wait', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.pending = true;
    let attempt = 0;
    state.load = async () => {
      if (attempt++ % 2) throw quorumFailure('insufficient-responses');
      return false;
    };
    antiEntropy.start();
    await time.to(9_000_000);
    expect(state.loads).toEqual([
      { at: 16_000 },
      { at: 136_000 },
      { at: 376_000 },
      { at: 856_000 },
      { at: 1_816_000 },
      { at: 3_736_000 },
      { at: 7_576_000 },
    ]);
    expect(
      events
        .filter((event) => event.type === 'load')
        .map((event) => event.type === 'load' && event.outcome),
    ).toEqual([
      'not-served',
      'failed',
      'not-served',
      'failed',
      'not-served',
      'failed',
      'not-served',
    ]);
    expect(antiEntropy.status().gap).toBe(true);
  });

  test.each([
    ['time out', [undefined, undefined, undefined]],
    ['reach no peer and then time out', [false, false, undefined]],
  ])(
    'three catch-up loads that %s keep the doubling backoff, the missing change and the sole writer unpenalized',
    async (_name, failures) => {
      const { time, host, state, antiEntropy } = setup({
        intervalMs: 4_000,
        minRequestIntervalMs: 2_000,
        peerCooldownMs: 2_000,
        loadAfterMs: 3_000,
        loadIntervalMs: 5_000,
      });
      host.canLoadFromSoleWriter = () => true;
      state.connected = new Set(['peer-c']);
      let attempt = 0;
      state.load = async () => {
        if (attempt < failures.length) {
          if (failures[attempt++] === false) return false;
          throw quorumFailure('insufficient-responses');
        }
        state.known.add('head');
        state.known.add('missing');
        return true;
      };
      antiEntropy.start();
      antiEntropy.memberPeer('peer-c');
      antiEntropy.missingChange('missing');
      antiEntropy.advertisement('c', 'peer-c', 'head', true, {
        writerVersion: 1,
        issuedAtMs: START,
      });
      await time.to(35_000);
      expect(state.loads.map(({ at }) => at)).toEqual([4_000, 14_000, 34_000]);
      expect(state.loads[0]).toEqual({ peer: 'peer-c', at: 4_000 });
      expect(antiEntropy.admitAdvertisement('c', 'head')).toBe(true);
      const suppressed = antiEntropy.status().suppressed;
      antiEntropy.missingChange('missing');
      expect(antiEntropy.status().suppressed).toBe(suppressed);

      await time.to(80_000);
      expect(state.loads.map(({ at }) => at)).toEqual([
        4_000, 14_000, 34_000, 74_000,
      ]);
      expect(antiEntropy.status()).toMatchObject({
        gap: false,
        lastLoad: { at: START + 74_000, outcome: 'loaded' },
      });
      antiEntropy.close();
    },
  );

  test('a current sole-writer advertisement is preferred to local evidence and loads only from its writer', async () => {
    const { time, host, state, antiEntropy } = setup();
    const witnesses: unknown[] = [];
    const load = host.load;
    host.load = (peer, signal, soleWriter) => {
      witnesses.push(soleWriter);
      return load(peer, signal);
    };
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['other', 'w']);
    state.pending = true;
    state.load = async () => false;
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m', 'w', 'head', true, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    await time.to(136_000);
    expect(state.loads).toEqual([{ peer: 'w', at: 16_000 }, { at: 136_000 }]);
    expect(witnesses).toEqual([
      { member: 'm', peer: 'w', writerVersion: 1, issuedAtMs: START + 1_000 },
      undefined,
    ]);
    antiEntropy.close();
  });

  test('a repaired gap resets request and load backoff', async () => {
    const { time, state, antiEntropy } = setup();
    state.pending = true;
    state.load = async () => {
      state.pending = false;
      return true;
    };
    antiEntropy.start();
    await time.to(16_000);
    expect(state.loads).toEqual([{ at: 16_000 }]);
    expect(antiEntropy.status().gap).toBe(false);
    state.pending = true;
    antiEntropy.remoteStateApplied();
    await time.to(17_000);
    expect(state.requestTimes.at(-1)).toBe(17_000);
    await time.to(75_999);
    expect(state.loads).toEqual([{ at: 16_000 }]);
    await time.to(76_000);
    expect(state.loads).toEqual([{ at: 16_000 }, { at: 76_000 }]);
  });
});

describe('anti-entropy after loads that reached no responder', () => {
  test('a sole writer that reconnects after a partition is loaded from promptly and unpenalized', async () => {
    const { time, host, state, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['c']);
    state.pending = true;
    state.load = async () => {
      if (!state.connected.has('c')) return false;
      state.pending = false;
      state.known.add('head-2');
      return true;
    };
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m', 'c', 'head-1', true, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    state.connected.delete('c');
    await time.to(400_000);
    expect(state.loads).toEqual([
      { at: 16_000 },
      { at: 136_000 },
      { at: 376_000 },
    ]);

    state.connected.add('c');
    expect(antiEntropy.admitAdvertisement('m', 'head-2')).toBe(true);
    antiEntropy.advertisement('m', 'c', 'head-2', true, {
      writerVersion: 1,
      issuedAtMs: START + 400_000,
    });
    await time.to(436_000);
    expect(state.loads.at(-1)).toEqual({ peer: 'c', at: 436_000 });
    expect(antiEntropy.status()).toMatchObject({
      gap: false,
      lastLoad: { peer: 'c', outcome: 'loaded' },
    });
  });

  test('an advertisement that expires during a load from its peer waits for the load to decide', async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(['c', 'd']);
    state.pending = true;
    let finish!: () => void;
    state.load = () =>
      new Promise<boolean>((_resolve, reject) => {
        finish = () => reject(quorumFailure('insufficient-responses'));
      });
    antiEntropy.start();
    await time.to(1_000);
    expect(antiEntropy.admitAdvertisement('n', 'head-x')).toBe(true);
    antiEntropy.advertisement('n', 'd', 'head-x', true);
    expect(antiEntropy.admitAdvertisement('m', 'head-1')).toBe(true);
    antiEntropy.advertisement('m', 'c', 'head-1', true);
    await time.to(16_000);
    expect(state.loads).toEqual([{ peer: 'c', at: 16_000 }]);
    await time.to(150_000);
    antiEntropy.remoteStateApplied();
    await time.to(160_000);
    finish();
    await time.to(161_000);
    expect(antiEntropy.status().lastLoad).toMatchObject({
      peer: 'c',
      outcome: 'failed',
    });
    expect(antiEntropy.admitAdvertisement('m', 'head-2')).toBe(true);
    expect(antiEntropy.admitAdvertisement('n', 'head-y')).toBe(false);
  });

  test("a member's advertisement that expires while it is disconnected earns no penalty", async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(['c']);
    state.pending = true;
    state.load = async () => state.connected.has('c');
    antiEntropy.start();
    await time.to(1_000);
    expect(antiEntropy.admitAdvertisement('m', 'head-1')).toBe(true);
    antiEntropy.advertisement('m', 'c', 'head-1', true);
    await time.to(10_000);
    state.connected.delete('c');
    await time.to(250_000);
    expect(state.loads).toEqual([{ at: 16_000 }, { at: 136_000 }]);

    state.connected.add('c');
    expect(antiEntropy.admitAdvertisement('m', 'head-2')).toBe(true);
  });

  test('a member that reconnects within its restore window restores the backoff again', async () => {
    const { time, host, state, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['c']);
    state.pending = true;
    let answering = false;
    state.load = async () => {
      if (!state.connected.has('c')) return false;
      if (!answering) throw quorumFailure('insufficient-responses');
      state.pending = false;
      state.known.add('head-3');
      return true;
    };
    const advertise = (head: number, at: number) => {
      expect(antiEntropy.admitAdvertisement('m', `head-${head}`)).toBe(true);
      antiEntropy.advertisement('m', 'c', `head-${head}`, true, {
        writerVersion: 1,
        issuedAtMs: START + at,
      });
    };
    antiEntropy.start();
    await time.to(1_000);
    advertise(1, 1_000);
    await time.to(40_000);
    advertise(2, 40_000);
    state.connected.delete('c');
    await time.to(300_000);
    expect(state.loads).toEqual([
      { peer: 'c', at: 16_000 },
      { at: 76_000 },
      { at: 196_000 },
    ]);

    state.connected.add('c');
    answering = true;
    advertise(3, 300_000);
    await time.to(330_000);
    expect(state.loads.at(-1)).toEqual({ peer: 'c', at: 300_000 });
    expect(antiEntropy.status()).toMatchObject({
      gap: false,
      lastLoad: { peer: 'c', outcome: 'loaded' },
    });
  });

  test('a member whose loads never answer restores the backoff at most once per window, which doubles', async () => {
    const { time, host, state, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['c']);
    state.load = async () => {
      throw quorumFailure('insufficient-responses');
    };
    antiEntropy.start();
    await time.to(1_000);
    for (let at = 1_000, head = 0; at < 3_600_000; at += 31_000) {
      await time.to(at);
      if (antiEntropy.admitAdvertisement('m', `head-${head}`))
        antiEntropy.advertisement('m', 'c', `head-${head++}`, true, {
          writerVersion: 1,
          issuedAtMs: START + at,
        });
    }
    expect(state.loads.map(({ at }) => at)).toEqual([
      21_000, 81_000, 201_000, 342_000, 462_000, 702_000, 962_000, 1_082_000,
      1_322_000, 1_802_000, 2_171_000, 2_291_000, 2_531_000, 3_011_000,
    ]);
    antiEntropy.close();
  });

  test("a sole writer's later notices are never penalized while loads from its peer time out", async () => {
    const { time, host, state, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['w']);
    state.pending = true;
    state.load = async () => {
      throw quorumFailure('insufficient-responses');
    };
    antiEntropy.start();
    let refused = 0;
    for (let at = 1_000; at < 1_200_000; at += 31_000) {
      await time.to(at);
      if (antiEntropy.admitLoadNotice('m'))
        antiEntropy.loadNotice('m', 'w', () => false, {
          writerVersion: 1,
          issuedAtMs: START + at,
        });
      else refused++;
    }
    expect(refused).toBe(0);
    expect(state.loads.length).toBeGreaterThan(3);
    antiEntropy.close();
  });

  test('loads that fail with blame keep escalating while other members advertise', async () => {
    const { time, state, antiEntropy } = setup();
    state.pending = true;
    state.load = async () => {
      throw quorumFailure('no-agreement');
    };
    antiEntropy.start();
    for (let at = 1_000, head = 0; at < 4_300_000; at += 31_000) {
      await time.to(at);
      if (antiEntropy.admitAdvertisement('r', `head-${head}`))
        antiEntropy.advertisement('r', 'r', `head-${head++}`, false);
    }
    expect(state.loads).toEqual([
      { at: 16_000 },
      { at: 136_000 },
      { at: 376_000 },
      { at: 4_216_000 },
    ]);
    antiEntropy.close();
  });
});

describe('anti-entropy while its timer is overdue', () => {
  test("a sole writer's advertisement and notice outlast a blocked event loop and are then asked for and loaded", async () => {
    const { time, host, state, events, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['c']);
    let held = false;
    state.load = async (peer) => {
      if (peer !== 'c') return false;
      held = true;
      state.known.add('head-1');
      return true;
    };
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m', 'c', 'head-1', true, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    antiEntropy.loadNotice('m', 'c', () => held, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    time.stall(200_000);
    antiEntropy.remoteStateApplied();
    await time.to(200_000);
    expect(state.requestTimes.at(-1)).toBe(200_000);
    expect(antiEntropy.status().gap).toBe(true);
    expect(antiEntropy.admitAdvertisement('m', 'head-2')).toBe(true);

    await time.to(215_000);
    expect(state.loads).toEqual([{ peer: 'c', at: 215_000 }]);
    expect(antiEntropy.status()).toMatchObject({
      gap: false,
      lastLoad: { peer: 'c', outcome: 'loaded' },
    });
    expect(events.some((event) => event.type === 'abandoned')).toBe(false);
  });

  test('an unresolved advertisement still expires with a penalty once it is open for three intervals outside overdue time', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.connected = new Set(['w']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m', 'w', 'fake-1', true);
    time.stall(200_000);
    await time.to(329_000);
    expect(events.some((event) => event.type === 'abandoned')).toBe(false);

    await time.to(400_000);
    const abandoned = events.find((event) => event.type === 'abandoned')!;
    expect(abandoned.at - START).toBeGreaterThanOrEqual(330_000);
    expect(antiEntropy.admitAdvertisement('m', 'fake-2')).toBe(false);
    expect(state.loads).toEqual([]);
  });
});

describe('anti-entropy shared budget', () => {
  test('documents sharing a budget spread their requests', async () => {
    const budget = new AntiEntropyBudget(1, 2);
    const time = fakeClock();
    const documents = Array.from({ length: 3 }, () => {
      const fake = fakeHost();
      fake.bind(() => time.now);
      const antiEntropy = new AntiEntropy(
        resolveAntiEntropyConfig(),
        fake.host,
        budget,
        () => {},
        time.clock,
      );
      antiEntropy.start();
      return fake.state;
    });
    await time.to(1_000);
    expect(documents.map((state) => state.requestTimes)).toEqual([
      [1_000],
      [1_000],
      [],
    ]);
    await time.to(3_000);
    expect(documents[2]!.requestTimes).toEqual([3_000]);
  });

  test('loads are serialized across documents and spaced per peer', async () => {
    const budget = new AntiEntropyBudget(4, 16, 1, 10_000);
    const release = budget.acquireLoad('p', 0)!;
    expect(budget.acquireLoad('q', 0)).toBeUndefined();
    release();
    release();
    expect(budget.acquireLoad('p', 5_000)).toBeUndefined();
    const second = budget.acquireLoad('q', 5_000)!;
    second();
    expect(budget.acquireLoad('p', 10_000)).toBeDefined();
  });

  test('a document waiting for the shared load slot retries without loading twice', async () => {
    const budget = new AntiEntropyBudget();
    const time = fakeClock();
    let finish!: (loaded: boolean) => void;
    const states = Array.from({ length: 2 }, (_, index) => {
      const fake = fakeHost();
      fake.bind(() => time.now);
      fake.state.pending = true;
      fake.state.load = () =>
        index === 0
          ? new Promise<boolean>((resolve) => {
              finish = resolve;
            })
          : Promise.resolve(true);
      new AntiEntropy(
        resolveAntiEntropyConfig(),
        fake.host,
        budget,
        () => {},
        time.clock,
      ).start();
      return fake.state;
    });
    await time.to(30_000);
    expect(states[0]!.loads).toHaveLength(1);
    expect(states[1]!.loads).toHaveLength(0);
    finish(false);
    await time.to(35_000);
    expect(states[1]!.loads).toHaveLength(1);
    expect(states[0]!.loads).toHaveLength(1);
  });

  test('a load that ignores its deadline releases the shared slot', async () => {
    const budget = new AntiEntropyBudget();
    const time = fakeClock();
    const started: number[] = [];
    const states = Array.from({ length: 2 }, (_, index) => {
      const fake = fakeHost();
      fake.bind(() => time.now);
      fake.state.pending = true;
      fake.state.load = () => {
        started.push(index);
        return index === 0
          ? new Promise<boolean>(() => {})
          : Promise.resolve(true);
      };
      const events: AntiEntropyEvent[] = [];
      new AntiEntropy(
        resolveAntiEntropyConfig(),
        fake.host,
        budget,
        (event) => events.push(event),
        time.clock,
      ).start();
      return { ...fake.state, events };
    });
    await time.to(30_000);
    expect(started).toEqual([0]);
    const loadStart = states[0]!.loads[0]!.at;
    await time.to(loadStart + CATCH_UP_LOAD_DEADLINE_MS - 1);
    expect(started).toEqual([0]);
    expect(states[0]!.signals[0]!.aborted).toBe(false);
    await time.to(loadStart + CATCH_UP_LOAD_DEADLINE_MS + 5_000);
    expect(states[0]!.signals[0]!.aborted).toBe(true);
    expect(states[0]!.events).toContainEqual(
      expect.objectContaining({ type: 'load', outcome: 'failed' }),
    );
    expect(started).toEqual([0, 1]);
  });
});

describe('anti-entropy evidence and abuse bounds', () => {
  test('subscriptions from peers not seen as members share one cooldown per document', async () => {
    const { time, state, antiEntropy } = setup();
    state.loadable = false;
    antiEntropy.start();
    await time.to(1_000);
    for (let i = 0; i < 50; i++) antiEntropy.peerSubscribed(`throwaway-${i}`);
    await time.to(30_000);
    expect(state.requestTimes).toEqual([1_000, 6_000]);
    antiEntropy.memberPeer('member-a');
    antiEntropy.memberPeer('member-b');
    antiEntropy.peerSubscribed('member-a');
    antiEntropy.peerSubscribed('member-b');
    antiEntropy.peerSubscribed('throwaway-50');
    await time.to(40_000);
    expect(state.requestTimes).toEqual([1_000, 6_000, 31_000]);
    antiEntropy.peerSubscribed('member-a');
    antiEntropy.peerSubscribed('throwaway-51');
    await time.to(45_000);
    expect(state.requestTimes).toHaveLength(4);
    expect(antiEntropy.status().suppressed).toBe(51);
    antiEntropy.peerSubscribed('throwaway-52');
    antiEntropy.peerSubscribed('dialed-relay', true);
    await time.to(55_000);
    expect(state.requestTimes).toHaveLength(5);
    expect(antiEntropy.status().suppressed).toBe(52);
  });

  test('one member counts once however many PeerIds it advertises from', async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(Array.from({ length: 20 }, (_, i) => `p${i}`));
    antiEntropy.start();
    await time.to(1_000);
    for (let i = 0; i < 20; i++) {
      await time.to(1_000 + i * 31_000);
      if (antiEntropy.admitAdvertisement('member', 'head'))
        antiEntropy.advertisement('member', `p${i}`, 'head', true);
    }
    await time.to(2_000_000);
    expect(state.loads).toEqual([]);
  });

  test('only a current connected sole writer can trigger an uncorroborated load without local evidence', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          connected: fc.boolean(),
          writer: fc.boolean(),
          advertisedVersion: fc.integer({ min: 1, max: 2 }),
          stillFreshAtMs: fc.integer({ min: 2_000, max: 30_000 }),
        }),
        async ({ connected, writer, advertisedVersion, stillFreshAtMs }) => {
          const { time, host, state, antiEntropy } = setup();
          host.canLoadFromSoleWriter = (ad) =>
            ad.writerVersion === 2 &&
            ad.issuedAtMs === START + 1_000 &&
            time.now <= stillFreshAtMs;
          state.connected = new Set(
            connected ? ['unrelated', 'w'] : ['unrelated'],
          );
          state.load = async () => {
            state.known.add('head');
            return true;
          };
          antiEntropy.start();
          await time.to(1_000);
          antiEntropy.advertisement('m', 'w', 'head', writer, {
            writerVersion: advertisedVersion,
            issuedAtMs: START + 1_000,
          });
          await time.to(30_000);
          expect(state.loads).toEqual(
            connected &&
              writer &&
              advertisedVersion === 2 &&
              stillFreshAtMs >= 21_000
              ? [{ peer: 'w', at: 21_000 }]
              : [],
          );
          antiEntropy.close();
        },
      ),
      { seed: 1946, numRuns: 100 },
    );
  });

  test.each([
    ['a probe timeout', () => quorumFailure('insufficient-responses')],
    ['an unreachable cohort', () => quorumFailure('agreeing-peers-unreachable')],
    ['a transport error', () => new Error('stream reset')],
    ['the load deadline', () => new Error('Catch-up load deadline exceeded')],
  ])(
    'a sole-writer load that fails on %s blames nobody and retries after the backoff',
    async (_name, failure) => {
      const { time, host, state, events, antiEntropy } = setup({
        loadIntervalMs: 20_000,
      });
      host.canLoadFromSoleWriter = () => true;
      state.connected = new Set(['w']);
      let attempt = 0;
      state.load = async () => {
        if (attempt++ === 0) throw failure();
        state.known.add('head');
        return true;
      };
      antiEntropy.start();
      await time.to(1_000);
      antiEntropy.advertisement('m', 'w', 'head', true, {
        writerVersion: 1,
        issuedAtMs: START + 1_000,
      });
      await time.to(21_000);
      expect(events.at(-1)).toMatchObject({ type: 'load', outcome: 'failed' });
      expect(antiEntropy.status().gap).toBe(true);
      await time.to(61_000);

      expect(state.loads).toEqual([
        { peer: 'w', at: 21_000 },
        { peer: 'w', at: 61_000 },
      ]);
      expect(events.some((event) => event.type === 'repaired')).toBe(true);
      expect(events.some((event) => event.type === 'abandoned')).toBe(false);
      expect(antiEntropy.admitAdvertisement('m', 'next')).toBe(true);
      antiEntropy.close();
    },
  );

  test.each([
    'bind-check-failed-all-agreeing-peers',
    'divergent-authority',
    'no-agreement',
    'conflicting-quorum',
  ] as const)(
    'a load whose responses fail verification (%s) penalizes the advertiser',
    async (reason) => {
      const { time, host, state, events, antiEntropy } = setup({
        loadIntervalMs: 20_000,
      });
      host.canLoadFromSoleWriter = () => true;
      state.connected = new Set(['w']);
      state.load = async () => {
        throw quorumFailure(reason);
      };
      antiEntropy.start();
      await time.to(1_000);
      antiEntropy.advertisement('m', 'w', 'head', true, {
        writerVersion: 1,
        issuedAtMs: START + 1_000,
      });
      await time.to(61_000);

      expect(state.loads).toEqual([{ peer: 'w', at: 21_000 }]);
      expect(events.some((event) => event.type === 'abandoned')).toBe(true);
      expect(antiEntropy.admitAdvertisement('m', 'next')).toBe(false);
      antiEntropy.close();
    },
  );

  test("an unresolved advertisement from this replica's own key is dropped without a penalty", async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(['own-device', 'w']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('own', 'own-device', 'own-head', true, undefined, true);
    antiEntropy.advertisement('other', 'w', 'other-head', true);
    await time.to(200_000);

    expect(antiEntropy.status().gap).toBe(false);
    expect(antiEntropy.admitAdvertisement('own', 'next')).toBe(true);
    expect(antiEntropy.admitAdvertisement('other', 'next')).toBe(false);
    antiEntropy.close();
  });

  test('a head only one member advertises is asked for, then abandoned with a growing penalty, never loaded', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.connected = new Set(['w']);
    antiEntropy.start();
    await time.to(1_000);
    expect(antiEntropy.admitAdvertisement('m', 'fake-1')).toBe(true);
    antiEntropy.advertisement('m', 'w', 'fake-1', true);
    await time.to(200_000);
    expect(state.loads).toEqual([]);
    const abandoned = events.find((event) => event.type === 'abandoned')!;
    expect(abandoned).toBeDefined();
    expect(events.some((event) => event.type === 'repaired')).toBe(false);
    expect(abandoned.at - START).toBeGreaterThanOrEqual(136_000);
    const firstStrike = abandoned.at - START;
    await time.to(firstStrike + 299_000);
    expect(antiEntropy.admitAdvertisement('m', 'fake-2')).toBe(false);
    await time.to(firstStrike + 300_000);
    expect(antiEntropy.admitAdvertisement('m', 'fake-2')).toBe(true);
    antiEntropy.advertisement('m', 'w', 'fake-2', true);
    await time.to(firstStrike + 600_000);
    const second = events.filter((event) => event.type === 'abandoned')[1]!;
    const secondStrike = second.at - START;
    await time.to(secondStrike + 599_000);
    expect(antiEntropy.admitAdvertisement('m', 'fake-3')).toBe(false);
    await time.to(secondStrike + 600_000);
    expect(antiEntropy.admitAdvertisement('m', 'fake-3')).toBe(true);
    expect(state.loads).toEqual([]);
  });

  test('a sole writer can renew an unusable same-head advertisement through the existing cooldown', async () => {
    const { time, host, state, antiEntropy } = setup({ loadAfterMs: 65_000 });
    host.canLoadFromSoleWriter = (ad) =>
      START + time.now - ad.issuedAtMs <= 60_000;
    state.connected.add('initial');
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m', 'initial', 'head', true, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    state.connected.delete('initial');
    expect(antiEntropy.admitAdvertisement('m', 'head')).toBe(false);
    await time.to(62_000);
    state.connected.add('reconnected');
    expect(antiEntropy.admitAdvertisement('m', 'head')).toBe(true);
    antiEntropy.advertisement('m', 'reconnected', 'head', true, {
      writerVersion: 1,
      issuedAtMs: START + 62_000,
    });
    await time.to(80_000);
    expect(state.loads).toEqual([{ at: 71_000, peer: 'reconnected' }]);
    antiEntropy.close();
  });

  test('a corroborated load that leaves the head unknown penalizes its advertisers and keeps the backoff', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.connected = new Set(['w1', 'w2']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m1', 'w1', 'fake', true);
    antiEntropy.advertisement('m2', 'w2', 'fake', true);
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'w2', at: 21_000 }]);
    expect(events.slice(-2).map((event) => event.type)).toEqual([
      'abandoned',
      'load',
    ]);
    expect(antiEntropy.status().gap).toBe(false);
    expect(antiEntropy.admitAdvertisement('m1', 'fake')).toBe(false);
    expect(antiEntropy.admitAdvertisement('m2', 'other')).toBe(false);
    antiEntropy.advertisement('m3', 'w1', 'next', true);
    antiEntropy.advertisement('m4', 'w2', 'next', true);
    await time.to(140_999);
    expect(state.loads).toHaveLength(1);
    await time.to(141_000);
    expect(state.loads).toHaveLength(2);
  });

  test('an unfetched change a load does not reveal is not escalated again for an hour', async () => {
    const { time, state, events, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.missingChange('ghost');
    await time.to(21_000);
    expect(state.loads).toEqual([{ at: 21_000 }]);
    expect(events.filter((event) => event.type === 'abandoned')).toHaveLength(
      1,
    );
    const suppressed = antiEntropy.status().suppressed;
    antiEntropy.missingChange('ghost');
    expect(antiEntropy.status()).toMatchObject({
      gap: false,
      suppressed: suppressed + 1,
    });
    await time.to(21_000 + 60 * 60 * 1000);
    antiEntropy.missingChange('ghost');
    expect(antiEntropy.status().gap).toBe(true);
  });

  test("advertisements expire, a member's latest replaces its earlier one, and a retraction is not a repair", async () => {
    const { time, state, events, antiEntropy } = setup();
    state.loadable = false;
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.advertisement('m', 'p', 'h1', false);
    await time.to(32_000);
    expect(antiEntropy.admitAdvertisement('m', 'h2')).toBe(true);
    antiEntropy.advertisement('m', 'p', 'h2', false);
    state.known.add('h1');
    antiEntropy.remoteStateApplied();
    expect(antiEntropy.status().gap).toBe(true);
    expect(antiEntropy.admitRetraction('other')).toBe(false);
    expect(antiEntropy.admitRetraction('m')).toBe(true);
    antiEntropy.retractAdvertisement('m');
    expect(antiEntropy.status().gap).toBe(false);
    expect(events.at(-1)).toMatchObject({ type: 'abandoned' });
    expect(events.some((event) => event.type === 'repaired')).toBe(false);
  });

  test('many open documents stretch the periodic interval and keep tokens for gap-driven requests', async () => {
    const budget = new AntiEntropyBudget();
    const time = fakeClock();
    const documents = Array.from({ length: 300 }, () => {
      const fake = fakeHost();
      fake.bind(() => time.now);
      fake.state.loadable = false;
      const antiEntropy = new AntiEntropy(
        resolveAntiEntropyConfig(),
        fake.host,
        budget,
        () => {},
        time.clock,
      );
      antiEntropy.start();
      return { ...fake, antiEntropy };
    });
    expect(budget.openDocuments).toBe(300);
    expect(budget.periodicScale(45_000)).toBeCloseTo(300 / 90);
    await time.to(600_000);
    const counts = documents.map(({ state }) => state.requestTimes.length);
    const total = counts.reduce((sum, count) => sum + count, 0);
    expect(total).toBeLessThanOrEqual(600 * 4 + 16);
    expect(Math.max(...counts)).toBeLessThanOrEqual(6);
    const target = documents[0]!;
    target.antiEntropy.missingChange('needed');
    const before = target.state.requestTimes.length;
    await time.to(603_000);
    expect(target.state.requestTimes.length).toBe(before + 1);
    for (const { antiEntropy } of documents) antiEntropy.close();
    expect(budget.openDocuments).toBe(0);
  });

  test('closing during a load aborts it and reports nothing afterwards', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.pending = true;
    state.load = (_peer, signal) =>
      new Promise<boolean>((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), {
          once: true,
        });
      });
    antiEntropy.start();
    await time.to(16_000);
    expect(state.loads).toHaveLength(1);
    expect(antiEntropy.status().phase).toBe('loading');
    const signal = state.signals[0]!;
    expect(signal.aborted).toBe(false);
    const eventCount = events.length;
    antiEntropy.close();
    expect(signal.aborted).toBe(true);
    await time.to(200_000);
    expect(events).toHaveLength(eventCount);
    expect(antiEntropy.status()).toMatchObject({ running: false, loads: 0 });
  });
});

describe('anti-entropy load notices', () => {
  test("a sole writer's notice opens a gap, loads only from that writer and is repaired once its state is held", async () => {
    const { time, host, state, events, antiEntropy } = setup();
    const witnesses: unknown[] = [];
    const load = host.load;
    host.load = (peer, signal, soleWriter) => {
      witnesses.push(soleWriter);
      return load(peer, signal);
    };
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['other', 'w']);
    let held = false;
    state.load = async () => {
      held = true;
      return true;
    };
    antiEntropy.start();
    await time.to(1_000);
    expect(antiEntropy.admitLoadNotice('m')).toBe(true);
    antiEntropy.loadNotice('m', 'w', () => held, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    expect(events.at(-1)).toMatchObject({
      type: 'gap',
      trigger: 'load-notice',
    });
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'w', at: 21_000 }]);
    expect(witnesses).toEqual([
      { member: 'm', peer: 'w', writerVersion: 1, issuedAtMs: START + 1_000 },
    ]);
    expect(antiEntropy.status().gap).toBe(false);
    expect(events.some((event) => event.type === 'repaired')).toBe(true);
    expect(
      events.some(
        (event) =>
          event.type === 'request' && event.triggers.includes('load-notice'),
      ),
    ).toBe(true);
  });

  test('a notice whose state is already held opens no gap', async () => {
    const { time, events, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m', 'w', () => true);
    expect(antiEntropy.status().gap).toBe(false);
    expect(events.some((event) => event.type === 'gap')).toBe(false);
  });

  test('a request naming a held head does not retract a notice, and one uncorroborated writer is asked, never loaded', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.connected = new Set(['w']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m', 'w', () => false);
    antiEntropy.advertisement('m', 'w', 'head', true);
    expect(antiEntropy.admitRetraction('m')).toBe(true);
    antiEntropy.retractAdvertisement('m');
    expect(antiEntropy.status().gap).toBe(true);
    await time.to(200_000);
    expect(state.loads).toEqual([]);
    expect(events.some((event) => event.type === 'abandoned')).toBe(true);
    expect(antiEntropy.status().gap).toBe(false);
    expect(antiEntropy.admitLoadNotice('m')).toBe(false);
  });

  test('notices from two writers corroborate a load from the newest connected one', async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(['w1', 'w2']);
    let held = false;
    state.load = async () => {
      held = true;
      return true;
    };
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m1', 'w1', () => held);
    await time.to(1_500);
    antiEntropy.loadNotice('m2', 'w2', () => held);
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'w2', at: 21_000 }]);
    expect(antiEntropy.status().gap).toBe(false);
  });

  test('a load that leaves noticed state unheld penalizes the writer', async () => {
    const { time, host, state, events, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['w']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m', 'w', () => false, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'w', at: 21_000 }]);
    expect(events.some((event) => event.type === 'abandoned')).toBe(true);
    expect(antiEntropy.status().gap).toBe(false);
    expect(antiEntropy.admitLoadNotice('m')).toBe(false);
    await time.to(21_000 + 5 * 60 * 1000);
    expect(antiEntropy.admitLoadNotice('m')).toBe(true);
  });

  test('notice checks share the advertisement budget and each writer cooldown', async () => {
    const { time, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    expect(antiEntropy.admitLoadNotice('m')).toBe(true);
    antiEntropy.loadNotice('m', 'w', () => false);
    expect(antiEntropy.admitLoadNotice('m')).toBe(false);
    expect(antiEntropy.admitAdvertisement('a', 'h1')).toBe(true);
    expect(antiEntropy.admitLoadNotice('n')).toBe(true);
    expect(antiEntropy.admitLoadNotice('o')).toBe(true);
    expect(antiEntropy.admitLoadNotice('p')).toBe(false);
    await time.to(3_000);
    expect(antiEntropy.admitLoadNotice('p')).toBe(true);
    await time.to(31_000);
    expect(antiEntropy.admitLoadNotice('m')).toBe(true);
  });
});

describe('anti-entropy load notices that stay unresolved', () => {
  test('repeated notices keep the first time, so an unresolved notice expires and is reported', async () => {
    const { time, state, events, antiEntropy } = setup();
    state.connected = new Set(['w']);
    antiEntropy.start();
    await time.to(1_000);
    for (let at = 1_000; at < 200_000; at += 30_000) {
      await time.to(at);
      if (antiEntropy.admitLoadNotice('m'))
        antiEntropy.loadNotice('m', 'w', () => false);
    }
    const abandoned = events.find((event) => event.type === 'abandoned');
    expect(abandoned).toBeDefined();
    expect(abandoned!.at - START).toBeGreaterThanOrEqual(136_000);
    expect(abandoned!.at - START).toBeLessThan(170_000);
    expect(state.loads).toEqual([]);
  });

  test("a writer's notice expires without a penalty after a load from its peer timed out", async () => {
    const { time, host, state, events, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['w']);
    state.load = async () => {
      throw quorumFailure('insufficient-responses');
    };
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m', 'w', () => false, {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
    });
    await time.to(200_000);
    expect(state.loads).toEqual([{ peer: 'w', at: 21_000 }]);
    expect(events.some((event) => event.type === 'abandoned')).toBe(true);
    expect(antiEntropy.status().gap).toBe(false);
    expect(antiEntropy.admitLoadNotice('m')).toBe(true);
  });

  test("this replica's own key is never penalized for an unresolved notice", async () => {
    const { time, host, state, events, antiEntropy } = setup();
    host.canLoadFromSoleWriter = () => true;
    state.connected = new Set(['laptop']);
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice(
      'me',
      'laptop',
      () => false,
      { writerVersion: 1, issuedAtMs: START + 1_000, ownKey: true },
      true,
    );
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'laptop', at: 21_000 }]);
    expect(events.some((event) => event.type === 'abandoned')).toBe(true);
    await time.to(52_000);
    expect(antiEntropy.admitLoadNotice('me')).toBe(true);
  });

  test('a corroborated load does not penalize the other writer whose notice it leaves open', async () => {
    const { time, state, antiEntropy } = setup();
    state.connected = new Set(['w1', 'w2']);
    let second = false;
    state.load = async () => {
      second = true;
      return true;
    };
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m1', 'w1', () => false);
    await time.to(1_500);
    antiEntropy.loadNotice('m2', 'w2', () => second);
    await time.to(21_000);
    expect(state.loads).toEqual([{ peer: 'w2', at: 21_000 }]);
    expect(antiEntropy.status().gap).toBe(true);
    await time.to(32_000);
    expect(antiEntropy.admitLoadNotice('m1')).toBe(true);
  });

  test('a notice whose check throws counts as not held', async () => {
    const { time, events, antiEntropy } = setup();
    antiEntropy.start();
    await time.to(1_000);
    antiEntropy.loadNotice('m', 'w', () => {
      throw new Error('provider failed');
    });
    expect(antiEntropy.status().gap).toBe(true);
    antiEntropy.remoteStateApplied();
    await time.to(10_000);
    expect(antiEntropy.status().gap).toBe(true);
    expect(events.some((event) => event.type === 'gap')).toBe(true);
  });
});

describe('anti-entropy own-key notices beside own-key advertisements', () => {
  test("a penalty an advertisement from this replica's own key earns keeps neither its notice out nor its witness from loading", async () => {
    const { time, host, state, antiEntropy } = setup();
    const witnesses: boolean[] = [];
    let usable = false;
    let held = false;
    host.canLoadFromSoleWriter = () => usable;
    const load = host.load;
    host.load = (peer, signal, soleWriter) => {
      witnesses.push(soleWriter?.ownKey === true);
      if (soleWriter?.ownKey === true) held = true;
      return load(peer, signal);
    };
    state.connected = new Set(['laptop']);
    state.load = async () => true;
    antiEntropy.start();
    await time.to(1_000);
    state.pending = true;
    antiEntropy.advertisement('me', 'laptop', 'head', true);
    const witness = {
      writerVersion: 1,
      issuedAtMs: START + 1_000,
      ownKey: true,
    };
    antiEntropy.loadNotice('me', 'laptop', () => held, witness, true);
    await time.to(32_000);
    expect(witnesses).toEqual([false]);
    expect(antiEntropy.admitLoadNotice('me')).toBe(false);
    expect(antiEntropy.admitLoadNotice('me', true)).toBe(true);
    usable = true;
    antiEntropy.loadNotice(
      'me',
      'laptop',
      () => held,
      { ...witness, issuedAtMs: START + 32_000 },
      true,
    );
    state.pending = false;
    await time.to(200_000);
    expect(witnesses).toEqual([false, true]);
    expect(antiEntropy.status().gap).toBe(false);
  });
});
