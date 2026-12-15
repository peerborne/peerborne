import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import * as Y from 'yjs';
import { LOAD_SECURITY_STATE_VERSION } from '@peerborne/core';
import {
  AutomergeACLProvider,
  AutomergeJSONSerializer,
  AutomergeKeychainProvider,
  AutomergeProvider,
} from '@peerborne/automerge';
import {
  YjsACLProvider,
  YjsJSONSerializer,
  YjsKeychainProvider,
  YjsProvider,
} from '@peerborne/yjs';
import { prng } from './net.mjs';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const LOG = [];
const LOG_LIMIT = 1500;
const realConsole = { ...console };
export const oversizedReplies = new Set();
export const oversizedLoads = new Map();
let harnessTime = 0;

function logLine(arg) {
  if (arg instanceof Error) return `${arg.name}: ${arg.message}`;
  if (typeof arg === 'string') return arg;
  try {
    return JSON.stringify(arg)?.slice(0, 200);
  } catch {
    return String(arg);
  }
}

export function captureConsole() {
  for (const method of ['log', 'info', 'debug', 'warn', 'error'])
    console[method] = (...args) => {
      const line = args.map(logLine).join(' ').slice(0, 400);
      const oversized =
        /Sync response for (\S+) exceeds the GossipSub frame limit/.exec(line);
      if (oversized) oversizedReplies.add(oversized[1]);
      const oversizedLoad =
        /Load response for (\S+) (?:is \d+ bytes|carries a \d+-byte snapshot), over the \d+-byte load limit/.exec(
          line,
        );
      if (oversizedLoad)
        oversizedLoads.set(oversizedLoad[1], [
          ...(oversizedLoads.get(oversizedLoad[1]) ?? []),
          Date.now(),
        ]);
      LOG.push(
        `${new Date().toISOString().slice(11, 23)} ${method[0]} ${line}`,
      );
      if (LOG.length > LOG_LIMIT) LOG.splice(0, LOG.length - LOG_LIMIT);
    };
  process.on('unhandledRejection', (error) => {
    LOG.push(`unhandledRejection ${logLine(error)}`);
  });
}

export function recentLog(count = LOG_LIMIT) {
  return LOG.slice(-count);
}

export const print = (...args) => realConsole.log(...args);

export function measured(fn) {
  const started = performance.now();
  try {
    return fn();
  } finally {
    harnessTime += performance.now() - started;
  }
}

const BUSY_UTILIZATION = 0.5;
export const LOAD_RESPONSE_LIMIT = 10 * 1024 * 1024;
// Replicas share one event loop; see Timing in README.md.
export const LOAD_DEADLINE_MS = 30_000;
export const LOAD_QUORUM_TIMEOUT_MS_MAX = 5 * 60_000;

export class Progress {
  constructor(marker) {
    this.marker = marker;
    this.last = marker();
    this.elu = performance.eventLoopUtilization();
    this.harness = harnessTime;
    this.at = Date.now();
  }

  check() {
    const elu = performance.eventLoopUtilization(this.elu);
    const own = harnessTime - this.harness;
    this.elu = performance.eventLoopUtilization();
    this.harness = harnessTime;
    const total = elu.active + elu.idle;
    const busy = total > 0 && (elu.active - own) / total >= BUSY_UTILIZATION;
    const marker = this.marker();
    if (busy || marker !== this.last) this.at = Date.now();
    this.last = marker;
    return Date.now() - this.at;
  }
}

export function settle(promise, label, { idleMs, capMs, marker = () => 0 }) {
  const started = Date.now();
  const progress = new Progress(marker);
  let timer;
  return Promise.race([
    promise,
    new Promise((_resolve, reject) => {
      timer = setInterval(() => {
        const idle = progress.check();
        if (idle >= idleMs)
          reject(new Error(`${label} did not settle: idle for ${idle} ms`));
        else if (Date.now() - started >= capMs)
          reject(new Error(`${label} did not settle within ${capMs} ms`));
      }, 1_000);
    }),
  ]).finally(() => clearInterval(timer));
}

export function stack(adapter) {
  if (adapter === 'automerge') {
    return [
      new AutomergeProvider(),
      new AutomergeJSONSerializer(),
      new AutomergeACLProvider(),
      new AutomergeKeychainProvider(),
    ];
  }
  if (adapter === 'yjs') {
    return [
      new YjsProvider(),
      new YjsJSONSerializer(),
      new YjsACLProvider(),
      new YjsKeychainProvider(),
    ];
  }
  throw new Error(`unsupported adapter ${adapter}`);
}

export const commitments = () => ({
  version: LOAD_SECURITY_STATE_VERSION,
  controlHead: new Uint8Array(32).fill(1),
  groupId: 'simulation',
  epoch: 0n,
  treeHash: new Uint8Array(32).fill(2),
  confirmedTranscriptHash: new Uint8Array(32).fill(3),
});

export function syntheticText(length, seed) {
  const random = prng(seed);
  const parts = [];
  for (let offset = 0; offset < length; offset += 8192) {
    const bytes = new Uint8Array(Math.min(8192, length - offset));
    for (let i = 0; i < bytes.length; i++)
      bytes[i] = 33 + Math.floor(random() * 90);
    parts.push(String.fromCharCode(...bytes));
  }
  return parts.join('');
}

export const digest = (value) =>
  createHash('sha256').update(value).digest('hex').slice(0, 16);

export const publicKeyId = async (key) =>
  digest(new Uint8Array(await crypto.subtle.exportKey('spki', key)));

export function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort())
      sorted[key] = sortKeys(value[key]);
    return sorted;
  }
  return value;
}

// The first struct of each client that a Yjs document's pending structs and
// deletions wait for, as [client, clock] pairs.
export function yjsDependencies(document) {
  const { store } = document;
  const dependencies = [...(store.pendingStructs?.missing ?? [])];
  if (store.pendingDs)
    for (const [client, ranges] of Y.decodeUpdateV2(store.pendingDs).ds.clients)
      for (const { clock } of ranges)
        dependencies.push([client, Math.max(clock, Y.getState(store, client))]);
  return dependencies;
}

export function identity() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['sign', 'verify'],
  );
}

export function kemPair() {
  return crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
}

export function errorText(error) {
  if (!error) return String(error);
  const cause = error.cause ? ` <- ${errorText(error.cause)}` : '';
  return `${error.name ?? 'Error'}: ${error.message ?? String(error)}${cause}`.slice(
    0,
    600,
  );
}


export const KNOWN = [
  {
    id: 'K1-frame-limit-retire',
    test: (text) =>
      /GossipFrameLimitError|exceeds the .*frame|frame limit|oversized edit/i.test(
        text,
      ),
  },
  {
    id: 'K5-bootstrap-writers',
    test: (text) => /Invitation bootstrap writers do not match/.test(text),
  },
  { id: 'L-bootstrap-size', test: (text) => /BootstrapTooLarge/.test(text) },
  {
    id: 'L-checkpoint-size',
    test: (text) =>
      /Document checkpoint exceeds its size limit|Document checkpoint of \d+ bytes exceeds|DocumentCheckpointLimitError/.test(
        text,
      ),
  },
];

