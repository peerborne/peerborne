import { spawn } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { availableParallelism } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  Simulation,
  captureConsole,
  describe,
  generate,
  print,
  recentLog,
} from './sim.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const { values } = parseArgs({
  allowNegative: true,
  options: {
    seeds: { type: 'string' },
    adapter: { type: 'string' },
    devices: { type: 'string' },
    ops: { type: 'string' },
    'max-size': { type: 'string' },
    snapshots: { type: 'string' },
    compaction: { type: 'string' },
    churn: { type: 'boolean' },
    replay: { type: 'string', multiple: true },
    shrink: { type: 'boolean', default: false },
    budget: { type: 'string', default: '40' },
    suite: { type: 'string' },
    'suites-file': { type: 'string' },
    shard: { type: 'string', default: '1/1' },
    'seed-offset': { type: 'string', default: '0' },
    jobs: { type: 'string' },
    artifacts: { type: 'string' },
    out: { type: 'string' },
    save: { type: 'string' },
    'time-scale': { type: 'string', default: '1' },
    verbose: { type: 'boolean', default: false },
  },
});

function count(name, { min = 1 } = {}) {
  if (values[name] === undefined) return undefined;
  const number = Number(values[name]);
  if (!Number.isSafeInteger(number) || number < min)
    throw new Error(`--${name} must be an integer of at least ${min}`);
  return number;
}

function seedList(spec) {
  if (Array.isArray(spec)) return spec;
  const list = [];
  for (const part of String(spec).split(',')) {
    const [lo, hi = lo] = part.split('..').map(Number);
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || hi < lo)
      throw new Error(`invalid seed range: ${part}`);
    for (let seed = lo; seed <= hi; seed++) list.push(seed);
  }
  return list;
}

const timeScale = Number(values['time-scale']);
if (!Number.isFinite(timeScale) || timeScale <= 0)
  throw new Error('--time-scale must be positive');

function signature(result) {
  return [...new Set(result.failures.map((failure) => failure.kind))]
    .sort()
    .join('+');
}

function report(schedule, result) {
  const failed = result.failures.length > 0;
  const known = result.known.map((entry) => entry.id);
  print(
    `[${failed ? 'FAIL' : 'ok'}] seed=${schedule.seed} ops=${schedule.ops.length} ms=${result.ms} known=${[...new Set(known)].join(',') || '-'} cfg=${JSON.stringify(schedule.config)}`,
  );
  if (!failed && !values.verbose) return;
  for (const failure of result.failures)
    print(`   ! ${failure.kind}: ${failure.detail}`);
  print(`   net=${JSON.stringify(result.net)}`);
  for (const event of result.events) print(`     ${event}`);
  for (const error of result.opErrors)
    print(`   op error: ${JSON.stringify(error)}`);
  if (failed) {
    print('   --- recent library log ---');
    for (const line of recentLog(120)) print(`     ${line}`);
  }
}

let running;

process.on('SIGTERM', () => {
  if (running) {
    print(`[KILLED] seed=${running.schedule.seed}`);
    for (const event of running.events) print(`     ${event}`);
    print('   --- recent library log ---');
    for (const line of recentLog(120)) print(`     ${line}`);
  }
  process.exit(1);
});

async function runSchedule(schedule) {
  running = new Simulation(schedule, { timeScale, verbose: values.verbose });
  try {
    return await running.run();
  } catch (error) {
    return {
      seed: schedule.seed,
      failures: [{ kind: 'harness', detail: String(error?.stack ?? error) }],
      known: [],
      events: [],
      opErrors: [],
      net: {},
      ms: 0,
      ops: 0,
    };
  }
}

async function shrink(schedule, kinds) {
  let current = schedule;
  let attempts = 0;
  const budget = count('budget');
  const fails = async (candidate) => {
    attempts++;
    const result = await runSchedule(candidate);
    const still = result.failures.some((failure) =>
      kinds.includes(failure.kind),
    );
    print(
      `   shrink ${attempts}/${budget}: ${candidate.ops.length} ops -> ${still ? 'still fails' : 'passes'} (${signature(result) || 'clean'})`,
    );
    return still;
  };
  let chunk = Math.max(1, Math.floor(current.ops.length / 2));
  let improved = true;
  while (improved && attempts < budget) {
    improved = false;
    for (
      let start = 0;
      start < current.ops.length && attempts < budget;
      start += chunk
    ) {
      const candidate = {
        ...current,
        ops: [
          ...current.ops.slice(0, start),
          ...current.ops.slice(start + chunk),
        ],
      };
      if (await fails(candidate)) {
        current = candidate;
        improved = true;
        start -= chunk;
      }
    }
    if (!improved && chunk > 1) {
      chunk = Math.max(1, Math.floor(chunk / 2));
      improved = true;
    }
  }
  return current;
}

function record(schedule, result, source) {
  if (values.out)
    appendFileSync(
      values.out,
      `${JSON.stringify({
        source,
        seed: schedule.seed,
        signature: signature(result),
        known: [...new Set(result.known.map((entry) => entry.id))],
        ops: schedule.ops.length,
        ms: result.ms,
        config: schedule.config,
        failures: result.failures,
      })}\n`,
    );
  if (result.failures.length && values.save) {
    mkdirSync(values.save, { recursive: true });
    const name = source ? basename(source) : `schedule-${schedule.seed}.json`;
    writeFileSync(join(values.save, name), JSON.stringify(schedule, null, 2));
  }
}

function generatorOptions() {
  return {
    adapter: values.adapter,
    devices: count('devices'),
    ops: count('ops'),
    maxSize: count('max-size', { min: 0 }),
    snapshots: values.snapshots,
    compaction: values.compaction,
    churn: values.churn,
  };
}

async function direct() {
  captureConsole();
  let failed = 0;
  let total = 0;
  const finish = (schedule, result, source) => {
    total++;
    if (result.failures.length) failed++;
    report(schedule, result);
    record(schedule, result, source);
  };
  for (const file of values.replay ?? []) {
    const schedule = JSON.parse(readFileSync(file, 'utf8'));
    const result = await runSchedule(schedule);
    finish(schedule, result, file);
    if (values.shrink && result.failures.length) {
      const minimal = await shrink(
        schedule,
        result.failures.map((failure) => failure.kind),
      );
      const target = file.replace(/(\.json)?$/, '.min.json');
      writeFileSync(target, JSON.stringify(minimal, null, 2));
      print(`minimal schedule (${minimal.ops.length} ops) -> ${target}`);
      for (const step of minimal.ops) print(`   ${describe(step)}`);
    }
  }
  if (values.seeds !== undefined || !values.replay)
    for (const seed of seedList(values.seeds ?? '1')) {
      const schedule = generate(seed, generatorOptions());
      finish(schedule, await runSchedule(schedule));
    }
  print(`done: ${total} schedules, ${failed} failing`);
  return failed === 0;
}

function cliArgs(options) {
  const args = [];
  const add = (flag, value) => {
    if (value !== undefined) args.push(`--${flag}`, String(value));
  };
  add('adapter', options.adapter);
  add('devices', options.devices);
  add('ops', options.ops);
  add('max-size', options.maxSize);
  add('snapshots', options.snapshots);
  add('compaction', options.compaction);
  if (options.churn !== undefined)
    args.push(options.churn ? '--churn' : '--no-churn');
  return args;
}

function suiteCases(name) {
  const suites = JSON.parse(
    readFileSync(values['suites-file'] ?? join(here, 'suites.json'), 'utf8'),
  );
  const suite = suites.suites[name];
  if (!suite) throw new Error(`unknown suite ${name}`);
  const offset = count('seed-offset', { min: 0 });
  const cases = [];
  const skipped = [];
  for (const group of suite.seeds ?? [])
    for (const seed of seedList(group.seeds).map((seed) => seed + offset)) {
      const id = `${group.name}-seed-${seed}`;
      const reason = group.skip?.[seed];
      if (reason) {
        skipped.push({ id, reason });
        continue;
      }
      cases.push({
        id,
        args: ['--seeds', String(seed), ...cliArgs(group.options ?? {})],
        schedule: () => generate(seed, group.options ?? {}),
      });
    }
  if (suite.repros) {
    const directory = join(here, 'repros');
    for (const file of readdirSync(directory).sort()) {
      if (!file.endsWith('.json')) continue;
      const id = `repro-${file.replace(/\.json$/, '')}`;
      const reason = suites.skippedRepros?.[file];
      if (reason) {
        skipped.push({ id, reason });
        continue;
      }
      const path = join(directory, file);
      cases.push({
        id,
        args: ['--replay', path],
        schedule: () => JSON.parse(readFileSync(path, 'utf8')),
      });
    }
  }
  return { suite, cases, skipped };
}

function runCase(entry, directory, timeoutMs) {
  const log = join(directory, `${entry.id}.log`);
  const out = join(directory, `${entry.id}.jsonl`);
  rmSync(out, { force: true });
  return new Promise((resolveCase) => {
    const started = Date.now();
    const child = spawn(
      process.execPath,
      [
        join(here, 'run.mjs'),
        ...entry.args,
        '--out',
        out,
        '--time-scale',
        String(timeScale),
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    const chunks = [];
    child.stdout.on('data', (chunk) => chunks.push(chunk));
    child.stderr.on('data', (chunk) => chunks.push(chunk));
    let timedOut = false;
    let kill;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      kill = setTimeout(() => child.kill('SIGKILL'), 10_000);
    }, timeoutMs);
    child.on('close', (code) => {
      clearTimeout(timer);
      clearTimeout(kill);
      writeFileSync(log, Buffer.concat(chunks));
      const lines = existsSync(out)
        ? readFileSync(out, 'utf8').trim().split('\n').filter(Boolean)
        : [];
      rmSync(out, { force: true });
      const result = lines.length ? JSON.parse(lines.at(-1)) : undefined;
      const failures = result?.failures ?? [];
      if (timedOut)
        failures.push({
          kind: 'case-timeout',
          detail: `killed after ${timeoutMs} ms`,
        });
      else if (!result)
        failures.push({
          kind: 'harness',
          detail: `exited with ${code} before reporting a result`,
        });
      resolveCase({
        id: entry.id,
        ms: Date.now() - started,
        seed: result?.seed,
        known: result?.known ?? [],
        failures,
        log,
      });
    });
  });
}

async function suite() {
  const { suite: definition, cases, skipped } = suiteCases(values.suite);
  const [index, shards] = values.shard.split('/').map(Number);
  if (
    !Number.isSafeInteger(index) ||
    !Number.isSafeInteger(shards) ||
    index < 1 ||
    index > shards
  )
    throw new Error('--shard must be i/n with 1 <= i <= n');
  const selected = cases.filter((_entry, at) => at % shards === index - 1);
  const directory = resolve(
    values.artifacts ?? join(here, '../results/simulation', values.suite),
  );
  mkdirSync(directory, { recursive: true });
  const jobs =
    count('jobs') ??
    definition.jobs ??
    Math.max(1, Math.min(4, availableParallelism() - 1));
  const timeoutMs = (definition.caseTimeoutMs ?? 900_000) * timeScale;
  for (const { id, reason } of skipped) print(`[skip] ${id}: ${reason}`);
  print(
    `suite ${values.suite} shard ${index}/${shards}: ${selected.length} cases, ${jobs} jobs`,
  );
  const started = Date.now();
  const results = [];
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(jobs, selected.length) }, async () => {
      while (next < selected.length) {
        const entry = selected[next++];
        const result = await runCase(entry, directory, timeoutMs);
        results.push(result);
        const known = [...new Set(result.known)].join(',');
        print(
          `[${result.failures.length ? 'FAIL' : 'ok'}] ${entry.id} ${Math.round(result.ms / 1000)} s${known ? ` known=${known}` : ''}`,
        );
        if (result.failures.length) {
          writeFileSync(
            join(directory, `${entry.id}.json`),
            JSON.stringify(entry.schedule(), null, 2),
          );
        } else rmSync(result.log, { force: true });
      }
    }),
  );
  const failing = results.filter((result) => result.failures.length);
  const summary = {
    suite: values.suite,
    shard: values.shard,
    ms: Date.now() - started,
    cases: results.map(({ id, seed, ms, known, failures }) => ({
      id,
      seed,
      ms,
      known: [...new Set(known)],
      failures: [...new Set(failures.map((failure) => failure.kind))],
    })),
    failing: failing.map(({ id, seed, failures }) => ({ id, seed, failures })),
    skipped,
  };
  writeFileSync(
    join(directory, 'summary.json'),
    `${JSON.stringify(summary, null, 2)}\n`,
  );
  for (const result of failing) {
    const kinds = [
      ...new Set(result.failures.map((failure) => failure.kind)),
    ].join(', ');
    if (process.env.GITHUB_ACTIONS === 'true')
      print(
        `::error title=Simulation ${result.id}::seed ${result.seed}: ${kinds}`,
      );
    print(`\nFAIL ${result.id} (seed ${result.seed ?? '?'})`);
    for (const failure of result.failures)
      print(`  ${failure.kind}: ${String(failure.detail).slice(0, 800)}`);
    print(`  log: ${result.log}`);
    print(
      `  replay: node verification/simulation/run.mjs --replay ${join(directory, `${result.id}.json`)}`,
    );
  }
  print(
    `\n${results.length} cases in ${Math.round(summary.ms / 1000)} s, ${failing.length} failing, ${skipped.length} skipped`,
  );
  return failing.length === 0;
}

const passed = values.suite ? await suite() : await direct();
process.exit(passed ? 0 : 1);
