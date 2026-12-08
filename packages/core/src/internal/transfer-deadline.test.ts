import {
  afterEach,
  beforeEach,
  describe,
  expect,
  jest,
  test,
} from '@jest/globals';
import fc from 'fast-check';
import { CATCH_UP_LOAD_DEADLINE_MS } from '../anti-entropy.js';
import { MAX_SHARED_PROTOCOL_REQUEST_BYTES } from '../shared-protocol-request.js';
import {
  MIN_LOAD_TRANSFER_BYTES_PER_SECOND,
  TransferDeadline,
  loadPeerTransferBudgetMs,
  loadTransferAllowanceMs,
} from './transfer-deadline.js';

beforeEach(() => {
  jest.useFakeTimers({ now: 0 });
});

afterEach(() => {
  jest.useRealTimers();
});

function track(graceMs: number) {
  const expiries: number[] = [];
  const deadline = new TransferDeadline(graceMs, () =>
    expiries.push(Date.now()),
  );
  return { deadline, expiries };
}

const transfers = fc.record({
  graceMs: fc.integer({ min: 1, max: 2_000 }),
  steps: fc.array(
    fc.record({
      gapMs: fc.integer({ min: 0, max: 3_000 }),
      bytes: fc.integer({ min: 0, max: 200_000 }),
    }),
    { maxLength: 30 },
  ),
});

function run(
  kind: 'read' | 'written',
  graceMs: number,
  steps: ReadonlyArray<{ gapMs: number; bytes: number }>,
) {
  const { deadline, expiries } = track(graceMs);
  let modelAt = graceMs;
  let firstAt: number | undefined;
  let bytes = 0;
  let now = 0;
  let expected: number | undefined;
  for (const step of steps) {
    jest.advanceTimersByTime(step.gapMs);
    now += step.gapMs;
    if (now >= modelAt) {
      expected = modelAt;
      break;
    }
    deadline[kind](step.bytes);
    if (step.bytes === 0) continue;
    firstAt ??= now;
    bytes += step.bytes;
    const rateLimitedAt = firstAt + graceMs + loadTransferAllowanceMs(bytes);
    modelAt = Math.max(
      modelAt,
      kind === 'read' ? Math.min(now + graceMs, rateLimitedAt) : rateLimitedAt,
    );
  }
  expected ??= modelAt;
  jest.advanceTimersByTime(Math.max(0, modelAt - now) + 1);
  return { expiries, expected, firstAt, bytes };
}

describe('load transfer deadline', () => {
  test('a read expires at the model deadline, within the minimum rate after its first bytes', () => {
    fc.assert(
      fc.property(transfers, ({ graceMs, steps }) => {
        jest.setSystemTime(0);
        const { expiries, expected, firstAt, bytes } = run(
          'read',
          graceMs,
          steps,
        );
        expect(expiries).toEqual([expected]);
        expect(jest.getTimerCount()).toBe(0);
        expect(expected).toBeLessThanOrEqual(
          firstAt === undefined
            ? graceMs
            : firstAt + graceMs + loadTransferAllowanceMs(bytes),
        );
      }),
      { seed: 20261207, numRuns: 300 },
    );
  });

  test('a write expires at the model deadline, the minimum rate after its first bytes', () => {
    fc.assert(
      fc.property(transfers, ({ graceMs, steps }) => {
        jest.setSystemTime(0);
        const { expiries, expected } = run('written', graceMs, steps);
        expect(expiries).toEqual([expected]);
        expect(jest.getTimerCount()).toBe(0);
      }),
      { seed: 20261208, numRuns: 300 },
    );
  });

  test('keeps a read alive while bytes arrive faster than the grace period', () => {
    const { deadline, expiries } = track(1_000);
    for (let elapsed = 0; elapsed < 30_000; elapsed += 500) {
      jest.advanceTimersByTime(500);
      deadline.read(64 * 1024);
    }
    expect(expiries).toEqual([]);
    expect(jest.getTimerCount()).toBe(1);
    deadline.clear();
    expect(jest.getTimerCount()).toBe(0);
  });

  test('ends a read one grace period after its bytes stall', () => {
    const { deadline, expiries } = track(1_000);
    jest.advanceTimersByTime(200);
    deadline.read(4 * 1024 * 1024);
    jest.advanceTimersByTime(999);
    expect(expiries).toEqual([]);
    jest.advanceTimersByTime(1);
    expect(expiries).toEqual([1_200]);
  });

  test('ends a read whose bytes trickle in below the minimum rate', () => {
    const { deadline, expiries } = track(1_000);
    const chunk = MIN_LOAD_TRANSFER_BYTES_PER_SECOND / 8;
    for (let step = 0; step < 100 && expiries.length === 0; step++) {
      jest.advanceTimersByTime(250);
      deadline.read(chunk);
    }
    expect(expiries).toHaveLength(1);
    expect(expiries[0]).toBeLessThan(2_500);
  });

  test('gives written bytes their allowance from the first write', () => {
    const { deadline, expiries } = track(1_000);
    jest.advanceTimersByTime(400);
    deadline.written(MIN_LOAD_TRANSFER_BYTES_PER_SECOND * 10);
    jest.advanceTimersByTime(10_999);
    expect(expiries).toEqual([]);
    jest.advanceTimersByTime(1);
    expect(expiries).toEqual([11_400]);
  });

  test('ignores bytes after it expires or is cleared', () => {
    const { deadline, expiries } = track(10);
    jest.advanceTimersByTime(10);
    deadline.read(1);
    deadline.written(1);
    jest.advanceTimersByTime(100_000);
    expect(expiries).toEqual([10]);
    expect(jest.getTimerCount()).toBe(0);
  });

  test('never extends past its cap, however fast bytes move', () => {
    const expiries: number[] = [];
    const deadline = new TransferDeadline(
      1_000,
      () => expiries.push(Date.now()),
      2_500,
    );
    for (let step = 0; step < 50 && expiries.length === 0; step++) {
      jest.advanceTimersByTime(100);
      deadline.read(MIN_LOAD_TRANSFER_BYTES_PER_SECOND);
      deadline.written(MIN_LOAD_TRANSFER_BYTES_PER_SECOND);
    }
    expect(expiries).toEqual([2_500]);
    expect(jest.getTimerCount()).toBe(0);
  });

  test('expires at once when created after its cap', () => {
    const expiries: number[] = [];
    jest.advanceTimersByTime(3_000);
    new TransferDeadline(1_000, () => expiries.push(Date.now()), 2_500);
    jest.advanceTimersByTime(0);
    expect(expiries).toEqual([3_000]);
  });

  test("leaves a catch-up load time for three peers' whole budgets after its probe", () => {
    const defaultLoadTimeoutMs = 5_000;
    const peerBudgetMs = loadPeerTransferBudgetMs(
      defaultLoadTimeoutMs,
      MAX_SHARED_PROTOCOL_REQUEST_BYTES,
    );
    expect(peerBudgetMs).toBe(90_000);
    expect(defaultLoadTimeoutMs + 3 * peerBudgetMs).toBeLessThanOrEqual(
      CATCH_UP_LOAD_DEADLINE_MS,
    );
  });
});
