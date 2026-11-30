import { SaveQueue } from './save-queue.js';

function deferred() {
  let resolve!: () => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const turn = () => new Promise((resolve) => setTimeout(resolve, 0));

function harness() {
  let note = 0;
  let running = 0;
  let mostRunning = 0;
  const runs: {
    note: number;
    option?: boolean;
    done: ReturnType<typeof deferred>;
  }[] = [];
  const saved: number[] = [];
  const queue = new SaveQueue<boolean>(async (option) => {
    running++;
    mostRunning = Math.max(mostRunning, running);
    const run = { note, option, done: deferred() };
    runs.push(run);
    try {
      await run.done.promise;
      saved.push(run.note);
    } finally {
      running--;
    }
  });
  return {
    queue,
    runs,
    saved,
    edit: () => ++note,
    mostRunning: () => mostRunning,
  };
}

test('runs at most one save and keeps one waiting, which captures the latest edit', async () => {
  const { queue, runs, saved, edit, mostRunning } = harness();
  edit();
  const first = queue.request();
  await turn();
  const waiting = [];
  for (let index = 0; index < 20; index++) {
    edit();
    waiting.push(queue.request());
  }
  await turn();
  expect(runs).toHaveLength(1);
  runs[0]!.done.resolve();
  await first;
  await turn();
  expect(runs).toHaveLength(2);
  expect(runs[1]!.note).toBe(21);
  runs[1]!.done.resolve();
  await Promise.all(waiting);
  expect(saved).toEqual([1, 21]);
  expect(mostRunning()).toBe(1);
  await queue.settled();
});

test('a request with an option joins a waiting save and keeps that option', async () => {
  const { queue, runs } = harness();
  const first = queue.request(true);
  await turn();
  const routine = queue.request();
  const marked = queue.request(false);
  const again = queue.request();
  await turn();
  runs[0]!.done.resolve();
  await first;
  await turn();
  expect(runs.map(({ option }) => option)).toEqual([true, false]);
  runs[1]!.done.resolve();
  await Promise.all([routine, marked, again]);
});

test('requests with different options save separately and in order', async () => {
  const { queue, runs } = harness();
  const running = queue.request();
  await turn();
  const set = queue.request(true);
  const cleared = queue.request(false);
  runs[0]!.done.resolve();
  await running;
  await turn();
  runs[1]!.done.resolve();
  await set;
  await turn();
  runs[2]!.done.resolve();
  await cleared;
  expect(runs.map(({ option }) => option)).toEqual([undefined, true, false]);
});

test('a failed save rejects every request it served and a later request retries', async () => {
  const { queue, runs, saved, edit } = harness();
  edit();
  const first = queue.request();
  const second = queue.request();
  await turn();
  runs[0]!.done.reject(new Error('quota exceeded'));
  await expect(first).rejects.toThrow('quota exceeded');
  await expect(second).rejects.toThrow('quota exceeded');
  edit();
  const retry = queue.request();
  await turn();
  expect(runs[1]!.note).toBe(2);
  runs[1]!.done.resolve();
  await retry;
  expect(saved).toEqual([2]);
});
