import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import * as A from '@automerge/automerge';
import * as Y from 'yjs';
import { createHeliaLight } from 'helia';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  LOAD_SECURITY_STATE_VERSION,
  Peerborne,
  SubtleCrypto,
} from '@peerborne/core';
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
import { SimLibp2p, SimNet, prng, simBlockBroker, simPeerId } from './net.mjs';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const LOG = [];
const LOG_LIMIT = 1500;
const realConsole = { ...console };
const oversizedReplies = new Set();
const oversizedLoads = new Map();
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

function measured(fn) {
  const started = performance.now();
  try {
    return fn();
  } finally {
    harnessTime += performance.now() - started;
  }
}

const BUSY_UTILIZATION = 0.5;
const LOAD_RESPONSE_LIMIT = 10 * 1024 * 1024;
// Replicas share one event loop; see Timing in README.md.
const LOAD_DEADLINE_MS = 30_000;
const LOAD_QUORUM_TIMEOUT_MS_MAX = 5 * 60_000;

class Progress {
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

function stack(adapter) {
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

const commitments = () => ({
  version: LOAD_SECURITY_STATE_VERSION,
  controlHead: new Uint8Array(32).fill(1),
  groupId: 'simulation',
  epoch: 0n,
  treeHash: new Uint8Array(32).fill(2),
  confirmedTranscriptHash: new Uint8Array(32).fill(3),
});

function syntheticText(length, seed) {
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

const digest = (value) =>
  createHash('sha256').update(value).digest('hex').slice(0, 16);

const publicKeyId = async (key) =>
  digest(new Uint8Array(await crypto.subtle.exportKey('spki', key)));

function sortKeys(value) {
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
function yjsDependencies(document) {
  const { store } = document;
  const dependencies = [...(store.pendingStructs?.missing ?? [])];
  if (store.pendingDs)
    for (const [client, ranges] of Y.decodeUpdateV2(store.pendingDs).ds.clients)
      for (const { clock } of ranges)
        dependencies.push([client, Math.max(clock, Y.getState(store, client))]);
  return dependencies;
}

function identity() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['sign', 'verify'],
  );
}

function kemPair() {
  return crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
}

function errorText(error) {
  if (!error) return String(error);
  const cause = error.cause ? ` <- ${errorText(error.cause)}` : '';
  return `${error.name ?? 'Error'}: ${error.message ?? String(error)}${cause}`.slice(
    0,
    600,
  );
}

class Device {
  constructor(sim, { name, index, identity, kem, adapter, role }) {
    this.sim = sim;
    this.name = name;
    this.index = index;
    this.identity = identity;
    this.kem = kem;
    this.adapter = adapter;
    this.role = role;
    this.blockstore = new MemoryBlockstore();
    this.datastore = new MemoryDatastore();
    this.saved = undefined;
    this.savedEdits = new Set();
    this.incarnation = 0;
    this.active = true;
    this.persistChain = Promise.resolve();
    this.persistOnUpdate = false;
    this.busy = false;
    this.crashing = false;
    this.inflight = new Set();
  }

  async boot() {
    const { peerId, privateKey } = await simPeerId(this.index);
    this.incarnation++;
    const libp2p = new SimLibp2p(this.sim.net, {
      peerId,
      privateKey,
      name: this.name,
      incarnation: this.incarnation,
      blockstore: this.blockstore,
    });
    const helia = createHeliaLight({
      blockstore: this.blockstore,
      datastore: this.datastore,
      blockBrokers: [simBlockBroker(libp2p)],
    });
    helia.libp2p = libp2p;
    const cancelReprovide = helia.routing.cancelReprovide.bind(helia.routing);
    helia.routing.cancelReprovide = async (key, options) => {
      try {
        await cancelReprovide(key, options);
      } catch (error) {
        if (error?.name !== 'NoContentRoutersError') throw error;
      }
    };
    const [provider, serializer, acl, keychain] = stack(this.adapter);
    const swarm = new Peerborne(
      this.identity.privateKey,
      this.identity.publicKey,
      provider,
      serializer,
      serializer,
      serializer,
      new SubtleCrypto(),
      acl,
      keychain,
    );
    const config = this.sim.swarmConfig(this);
    swarm._heliaNode = helia;
    swarm._openedStores = [];
    swarm._config = Object.freeze({
      ...config,
      ...(config.compaction && {
        compaction: Object.freeze({ ...config.compaction }),
      }),
      ...(config.antiEntropy && {
        antiEntropy: Object.freeze({ ...config.antiEntropy }),
      }),
    });
    swarm._loadTrustPolicy = Object.freeze({
      resolveTrustedDocumentWriters: config.resolveTrustedDocumentWriters,
      resolveLoadSecurityCommitments: config.resolveLoadSecurityCommitments,
      validateDocumentPath: config.validateDocumentPath,
      beekemForkStore: config.beekemForkStore,
    });
    swarm._sharedHandlersRegistration = undefined;
    swarm._networkStats = undefined;
    libp2p.addEventListener('peer:connect', (event) => {
      const id = event.detail.toString();
      swarm._peerIds.push(id);
      for (const [, handler] of swarm._peerConnectHandlers) handler(id, event);
    });
    libp2p.addEventListener('peer:disconnect', (event) => {
      const id = event.detail.toString();
      const at = swarm._peerIds.indexOf(id);
      if (at >= 0) swarm._peerIds.splice(at, 1);
      for (const [, handler] of swarm._peerDisconnectHandlers)
        handler(id, event);
    });
    swarm._peerId = peerId;
    const processJoin = swarm._processInvitationJoin.bind(swarm);
    swarm._processInvitationJoin = async (...args) => {
      try {
        return await processJoin(...args);
      } catch (error) {
        this.sim.lastJoinRefusal = errorText(error);
        this.sim.note(
          `${this.name} refused invitation join: ${errorText(error).slice(0, 200)}`,
        );
        throw error;
      }
    };
    await swarm._registerSharedProtocolHandlers();
    this.swarm = swarm;
    this.libp2p = libp2p;
    this.helia = helia;
    this.sim.net.attach(libp2p);
    return swarm;
  }

  newDoc() {
    const doc = this.swarm.doc(this.sim.path);
    if (this.adapter === 'yjs') doc.document.getMap('root');
    return doc;
  }

  attach(doc) {
    this.doc = doc;
    doc.subscribe('sim', () => {
      if (this.doc !== doc || !this.persistOnUpdate || this.updateQueued)
        return;
      this.updateQueued = true;
      void this.persistChain
        .then(() => {
          this.updateQueued = false;
          return this.persist();
        })
        .catch(() => {});
    });
  }

  state(doc = this.doc) {
    if (!doc) return undefined;
    try {
      return doc.document;
    } catch {
      return doc._document;
    }
  }

  get(key) {
    const document = this.state();
    if (!document) return undefined;
    if (this.adapter === 'yjs') return document.getMap('root').get(key);
    return document[key];
  }

  keys(doc) {
    const document = this.state(doc);
    if (!document) return [];
    if (this.adapter === 'yjs') return [...document.getMap('root').keys()];
    return Object.keys(document);
  }

  set(key, value) {
    if (this.adapter === 'yjs')
      return this.doc.change((draft) => draft.getMap('root').set(key, value));
    return this.doc.change((draft) => {
      draft[key] = value;
    });
  }

  stateBytes() {
    const document = this.state();
    if (!document) return 0;
    return this.adapter === 'yjs'
      ? Y.encodeStateAsUpdate(document).byteLength
      : A.save(document).byteLength;
  }

  heads() {
    const document = this.state();
    if (!document) return [];
    if (this.adapter === 'yjs') return [digest(Y.encodeStateVector(document))];
    return [...A.getHeads(document)].sort();
  }

  projection() {
    const document = this.state();
    if (!document) return { json: 'none', heads: [] };
    const value =
      this.adapter === 'yjs'
        ? document.getMap('root').toJSON()
        : JSON.parse(JSON.stringify(document));
    return {
      json: digest(JSON.stringify(sortKeys(value))),
      heads: this.heads(),
    };
  }

  persist(kind = this.sim.rand() < 0.5 ? 'plaintext' : 'encrypted') {
    const doc = this.doc;
    const run = this.persistChain.then(async () => {
      if (!doc || this.doc !== doc || doc.retired) return;
      const edits = new Set(this.keys().filter((key) => key.startsWith('e_')));
      if (kind === 'encrypted') {
        this.storageKey ??= await crypto.subtle.generateKey(
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt'],
        );
        const sealed = await doc.exportEncryptedCheckpoint(this.storageKey);
        this.saved = { kind, sealed };
      } else {
        const checkpoint = await doc.exportPlaintextCheckpoint();
        this.saved = {
          kind,
          checkpoint: {
            payload: checkpoint.payload.slice(),
            signature: checkpoint.signature.slice(),
          },
        };
      }
      this.savedEdits = edits;
    });
    this.persistChain = run.catch(() => {});
    return run;
  }

  async restore(doc) {
    if (this.saved.kind === 'encrypted')
      await doc.restoreEncryptedCheckpoint(this.saved.sealed, this.storageKey);
    else
      await doc.restorePlaintextCheckpoint({
        payload: this.saved.checkpoint.payload.slice(),
        signature: this.saved.checkpoint.signature.slice(),
      });
  }

  async stop({ crash = false } = {}) {
    const doc = this.doc;
    if (crash) this.sim.net.detach(this.libp2p);
    if (!crash) await this.persistChain;
    this.doc = undefined;
    if (doc) await doc.close().catch(() => {});
    await this.libp2p?.stop();
  }
}

const KNOWN = [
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

export function generate(seed, options = {}) {
  const random = prng(seed * 7919 + 17);
  const pick = (items) => items[Math.floor(random() * items.length)];
  const chance = (p) => random() < p;
  const int = (lo, hi) => lo + Math.floor(random() * (hi - lo + 1));
  const adapter = options.adapter ?? 'automerge';
  const founderDevices =
    options.devices ?? (adapter === 'automerge' ? 1 : int(1, 2));
  const compactionMode =
    options.compaction ??
    pick(
      options.snapshots === 'founder'
        ? ['off', 'off', 'founder']
        : ['off', 'off', 'founder', 'both'],
    );
  const config = {
    adapter,
    founderDevices,
    compactionMode,
    gc: chance(0.5),
    validators: chance(0.8),
    loads: chance(0.5),
    persistOnUpdate: chance(0.6),
    keepRecent: int(2, 6),
    snapshotInterval: int(4, 12),
  };
  if (founderDevices > 1) config.loads = true;
  config.churn = options.churn ?? random() < 0.5;
  config.late = options.late ?? random() < 0.5;
  const ops = [];
  const writers = () => {
    const list = ['F'];
    if (founderDevices > 1) list.push('F2');
    if (adapter === 'automerge') list.push('C');
    return list;
  };
  const count = options.ops ?? int(10, 28);
  const maxSize = options.maxSize ?? Infinity;
  let key = 0;
  const edit = (replica) => {
    const roll = random();
    const uncapped =
      roll < 0.7
        ? 0
        : roll < 0.9
          ? int(1_000, 16_000)
          : roll < 0.98
            ? int(60_000, 500_000)
            : int(900_000, 1_300_000);
    const size = Math.min(uncapped, maxSize);
    return { replica, key: `e_${replica}_${key++}`, size, seed: int(1, 1e9) };
  };
  for (let i = 0; i < count; i++) {
    const roll = random() * 100;
    if (roll < 26) ops.push({ op: 'edit', ...edit(pick(writers())) });
    else if (roll < 36)
      ops.push({
        op: 'concurrent',
        edits: writers()
          .map((replica) => edit(replica))
          .filter(() => chance(0.85)),
      });
    else if (roll < 44) {
      const names = writers();
      if (names.length < 2) continue;
      const split = names.filter(() => chance(0.5));
      ops.push({
        op: 'partition',
        groups: [split, names.filter((name) => !split.includes(name))],
      });
    } else if (roll < 51) ops.push({ op: 'heal' });
    else if (roll < 56)
      ops.push({
        op: 'faults',
        drop: pick([0, 0, 0.05, 0.2, 0.4]),
        dup: pick([0, 0, 0.05, 0.2]),
        maxDelay: pick([5, 15, 40, 120]),
        reset: pick([0, 0, 0.02]),
      });
    else if (roll < 62) ops.push({ op: 'wait', ms: int(100, 2_500) });
    else if (roll < 67)
      ops.push({
        op: 'persist',
        replica: pick(writers()),
        kind: pick(['plaintext', 'encrypted']),
      });
    else if (roll < 74)
      ops.push({
        op: 'restart',
        replica: pick(writers()),
        crash: chance(0.4),
        kind: pick(['plaintext', 'encrypted']),
      });
    else if (roll < 79)
      ops.push({
        op: 'snapshot',
        replica: options.snapshots === 'founder' ? 'F' : pick(writers()),
      });
    else if (roll < 82) ops.push({ op: 'gc', replica: pick(writers()) });
    else if (roll < 87)
      ops.push({ op: 'requestSync', replica: pick(writers()) });
    else if (roll < 93 && adapter === 'automerge')
      ops.push({
        op: 'acl',
        action: pick(['promote', 'demote', 'revoke', 'revoke', 'demote']),
        role: pick(['editor', 'reader']),
      });
    else if (roll < 96 && adapter === 'automerge')
      ops.push({ op: 'zombie', label: String(i) });
    else if (roll < 98) {
      const writer = pick(writers());
      const others = writers().filter((name) => name !== writer);
      ops.push({ op: 'partition', groups: [[writer], others] });
      for (let j = int(3, 6); j > 0; j--)
        ops.push({
          op: 'edit',
          ...edit(writer),
          size: Math.min(int(400_000, 900_000), maxSize),
        });
      if (chance(0.7)) ops.push({ op: 'heal' });
    } else ops.push({ op: 'edit', ...edit(pick(writers())) });
  }
  return { seed, config, ops };
}

export function describe(step) {
  switch (step.op) {
    case 'edit':
      return `edit ${step.replica} ${step.key} size=${step.size}`;
    case 'concurrent':
      return `concurrent [${step.edits.map((edit) => `${edit.replica}:${edit.size}`).join(' ')}]`;
    case 'partition':
      return `partition ${step.groups.map((group) => `{${group.join(',')}}`).join(' ')}`;
    case 'faults':
      return `faults drop=${step.drop} dup=${step.dup} delay=${step.maxDelay} reset=${step.reset ?? 0}`;
    case 'wait':
      return `wait ${step.ms}`;
    case 'persist':
      return `persist ${step.replica} ${step.kind}`;
    case 'restart':
      return `restart ${step.replica} ${step.crash ? 'crash' : 'graceful'} ${step.kind}`;
    case 'zombie':
      return `zombie-edit ${step.label}`;
    case 'acl':
      return `acl ${step.action}${step.action === 'revoke' ? ` reinvite=${step.role}` : ''}`;
    case 'blockOutage':
      return `block-outage ${step.ms}`;
    default:
      return `${step.op} ${step.replica ?? ''}`.trim();
  }
}

export class Simulation {
  constructor(schedule, options = {}) {
    this.schedule = schedule;
    this.options = options;
    this.timeScale = options.timeScale ?? 1;
    this.rand = prng(schedule.seed * 104729 + 3);
    this.net = new SimNet({ rng: prng(schedule.seed * 31337 + 11) });
    this.net.faults.lateAcrossRestart = schedule.config.late === true;
    this.path = `/sim/${schedule.seed}-${Math.random().toString(36).slice(2, 8)}`;
    this.devices = new Map();
    this.expected = new Map();
    this.events = [];
    this.opErrors = [];
    this.collaborators = 0;
    this.editSeq = 0;
    this.zombies = [];
    this.zombieKeys = new Set();
    this.aclRace = false;
    this.racedCollaborators = new Set();
    this.crashLost = new Map();
    this.lostClocks = [];
    this.lostHashes = new Set();
    this.aclEpoch = 0;
    this.verbose = options.verbose ?? false;
  }

  note(text) {
    this.events.push(`${new Date().toISOString().slice(11, 23)} ${text}`);
    if (this.verbose) print(`  . ${text}`);
  }

  limits(idleMs, capMs) {
    return { idleMs: idleMs * this.timeScale, capMs: capMs * this.timeScale };
  }

  settle(promise, label, devices, idleMs = 60_000, capMs = 360_000) {
    return settle(promise, label, {
      ...this.limits(idleMs, capMs),
      marker: () => this.marker(devices ?? [...this.devices.values()]),
    });
  }

  swarmConfig(device) {
    const c = this.schedule.config;
    const compacts =
      c.compactionMode === 'both' ||
      (c.compactionMode === 'founder' && device.name === 'F');
    return {
      pubsubDocumentPrefix: DEFAULT_DOCUMENT_TOPIC_PREFIX,
      enableTopicValidators: c.validators,
      antiEntropy: {
        intervalMs: 4_000,
        minRequestIntervalMs: 2_000,
        peerCooldownMs: 2_000,
        loadAfterMs: 3_000,
        loadIntervalMs: 5_000,
      },
      loadQuorumTimeoutMs: Math.min(
        Math.round(LOAD_DEADLINE_MS * this.timeScale),
        LOAD_QUORUM_TIMEOUT_MS_MAX,
      ),
      ...(c.quorum === false && { loadQuorumEnabled: false }),
      ...(c.loadTimeoutMs !== undefined && {
        loadQuorumTimeoutMs: c.loadTimeoutMs,
      }),
      ...(c.loads && {
        resolveLoadSecurityCommitments: commitments,
        resolveTrustedDocumentWriters: () => [this.founderIdentity.publicKey],
      }),
      ...(compacts && {
        compaction: {
          enabled: true,
          snapshotInterval: c.snapshotInterval,
          minChangesBeforeSnapshot: Math.max(
            2,
            Math.floor(c.snapshotInterval / 2),
          ),
          pruneAfterSnapshot: true,
          gcAfterPrune: c.gc,
          keepRecentNodes: c.keepRecent,
        },
      }),
    };
  }

  device(name) {
    return this.devices.get(name);
  }

  members() {
    return [...this.devices.values()].filter(
      (device) => device.active && device.role !== 'removed',
    );
  }

  async setup() {
    const c = this.schedule.config;
    this.founderIdentity = await identity();
    const founder = new Device(this, {
      name: 'F',
      index: 1,
      identity: this.founderIdentity,
      kem: await kemPair(),
      adapter: c.adapter,
      role: 'founder',
    });
    founder.persistOnUpdate = c.persistOnUpdate;
    this.devices.set('F', founder);
    await founder.boot();
    const doc = founder.newDoc();
    await doc.setKemKeyPair(founder.kem);
    await doc.create();
    doc.historyVisibility = 'full_history';
    founder.attach(doc);
    await this.edit({ replica: 'F', key: 'e_F_init', size: 0, seed: 1 });
    await founder.persist('plaintext');
    if (c.founderDevices > 1) await this.addFounderDevice();
    if (c.adapter === 'automerge')
      await this.invite(
        c.inviteRole ?? (this.rand() < 0.75 ? 'editor' : 'reader'),
      );
  }

  async addFounderDevice() {
    const founder = this.device('F');
    const second = new Device(this, {
      name: 'F2',
      index: 2,
      identity: this.founderIdentity,
      kem: founder.kem,
      adapter: this.schedule.config.adapter,
      role: 'founder',
    });
    second.persistOnUpdate = this.schedule.config.persistOnUpdate;
    this.devices.set('F2', second);
    await second.boot();
    const doc = second.newDoc();
    doc._keychain.merge(founder.doc._keychain.history());
    await doc._keychain.keys();
    await doc.setKemKeyPair(second.kem);
    await this.settle(doc.open(), 'F2 open', undefined, 30_000, 120_000);
    second.attach(doc);
    await second
      .persist('plaintext')
      .catch((error) => this.note(`F2 persist failed ${error.message}`));
  }

  async invite(role) {
    const founder = this.device('F');
    const index = 10 + this.collaborators++;
    const previous = this.device('C');
    if (previous) {
      this.devices.delete('C');
      this.devices.set(`C#${index}`, previous);
    }
    const collaborator = new Device(this, {
      name: 'C',
      index,
      identity: await identity(),
      kem: await kemPair(),
      adapter: 'automerge',
      role,
    });
    collaborator.persistOnUpdate = this.schedule.config.persistOnUpdate;
    this.devices.set('C', collaborator);
    await collaborator.boot();
    const offer = await founder.doc.createInvitation({
      role,
      rendezvous: [String(founder.libp2p.addr)],
      beforeAcceptance: async () => {
        await founder.persist('plaintext');
        if (this.schedule.config.editDuringAcceptance)
          void this.edit({
            replica: 'F',
            key: `e_F_accept_${index}`,
            size: 0,
            seed: index,
          }).catch(() => {});
      },
    });
    collaborator.pendingOffer = offer;
    this.lastJoinRefusal = undefined;
    try {
      await this.accept(collaborator, 4);
    } catch (error) {
      if (
        /capacity|exceeds|too large|limit/i.test(this.lastJoinRefusal ?? '')
      ) {
        collaborator.active = false;
        collaborator.pendingOffer = undefined;
        collaborator.role = 'never-joined';
        const tagged = new Error(`BootstrapTooLarge: ${this.lastJoinRefusal}`);
        tagged.name = 'BootstrapTooLarge';
        throw tagged;
      }
      throw error;
    }
    this.note(`invited C(${index}) as ${role}`);
  }

  async accept(collaborator, attempts) {
    let last;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      try {
        const doc = await this.settle(
          collaborator.swarm.acceptInvitation(
            collaborator.pendingOffer,
            collaborator.kem,
          ),
          'acceptInvitation',
          undefined,
          45_000,
          180_000,
        );
        collaborator.pendingOffer = undefined;
        collaborator.attach(doc);
        await collaborator.persist('plaintext');
        if (attempt > 1)
          this.note(`acceptance succeeded on attempt ${attempt}`);
        return doc;
      } catch (error) {
        last = error;
        this.note(
          `acceptance attempt ${attempt} failed: ${errorText(error).slice(0, 120)}`,
        );
        if (/did not settle/.test(String(error?.message))) break;
        await sleep(250 * attempt);
      }
    }
    throw last;
  }

  async edit({ replica, key, size, seed }) {
    const device = this.device(replica);
    if (!device?.doc || !device.active) return 'skipped';
    if (device.role === 'reader' || device.role === 'removed') return 'skipped';
    if (device.busy) return 'skipped';
    const value = size === 0 ? seed : syntheticText(size, seed);
    const incarnation = device.incarnation;
    const role = device.role;
    const aclEpoch = this.aclEpoch;
    const pending = device.set(key, value);
    device.inflight.add(pending);
    try {
      await pending;
    } finally {
      device.inflight.delete(pending);
    }
    if (device.incarnation !== incarnation || device.crashing) {
      this.note(`${key} resolved after its instance crashed`);
      return 'late';
    }
    device.editedSinceReopen = true;
    if (
      device.role !== role ||
      (device.name === 'C' &&
        this.aclEpoch !== aclEpoch &&
        device.role !== 'founder')
    ) {
      if (this.device('F')?.get(key) === undefined) {
        this.aclRace = true;
        this.racedCollaborators.add(device);
      }
      this.note(`${key} raced an ACL change`);
      return 'acl-race';
    }
    this.expected.set(key, {
      author: replica,
      device,
      incarnation,
      value: size === 0 ? value : digest(value),
      large: size > 0,
      seq: ++this.editSeq,
    });
    return 'ok';
  }

  async zombieEdit(label) {
    const zombie = this.zombies.at(-1);
    if (!zombie?.doc || zombie.doc.retired) return 'skipped';
    const key = `z_${zombie.index}_${label}`;
    try {
      await this.settle(
        zombie.set(key, 1),
        'zombie edit',
        [zombie],
        15_000,
        60_000,
      );
      this.zombieKeys.add(key);
      return 'zombie-edit-ok';
    } catch (error) {
      return `zombie-edit-refused (${errorText(error).slice(0, 80)})`;
    }
  }

  async restart(step) {
    const device = this.device(step.replica);
    if (!device?.doc || !device.active || device.busy) return 'skipped';
    device.busy = true;
    try {
      return await this.restartUnlocked(device, step);
    } finally {
      device.busy = false;
      device.crashing = false;
    }
  }

  async restartUnlocked(device, { crash, kind }) {
    if (crash) device.crashing = true;
    else await Promise.allSettled([...device.inflight]);
    if (!crash) await device.persist(kind);
    if (!device.saved) return 'skipped';
    await device.persistChain;
    if (crash) {
      for (const [key, entry] of this.expected) {
        if (device.savedEdits.has(key)) continue;
        if (entry.device !== device && device.get(key) === undefined) continue;
        const holders = this.members().filter(
          (other) =>
            other !== device && other.doc && other.get(key) !== undefined,
        );
        if (holders.length === 0) {
          this.expected.delete(key);
          this.crashLost.set(key, entry.device);
          this.note(`crash lost unacknowledged ${key}`);
        } else if (holders.every((other) => other.role === 'reader'))
          entry.readerHeld = true;
      }
      this.rememberLost(device);
    }
    await device.stop({ crash });
    await device.boot();
    const doc = device.newDoc();
    await doc.setKemKeyPair(device.kem);
    await device.restore(doc);
    const restored = new Set(device.keys(doc));
    await this.settle(doc.open(), 'reopen', [device], 30_000, 180_000);
    if (device.role === 'founder') doc.historyVisibility = 'full_history';
    device.attach(doc);
    device.restoredEdits = restored;
    device.editedSinceReopen = false;
    if (device === this.device('F')) await this.syncCollaboratorRole();
    return crash ? 'crashed' : 'restarted';
  }

  async syncCollaboratorRole() {
    const collaborator = this.device('C');
    if (!collaborator?.doc || collaborator.role !== 'editor') return;
    const writers = await this.device('F').doc.getWriters();
    const key = await publicKeyId(collaborator.identity.publicKey);
    const ids = await Promise.all(writers.map(publicKeyId));
    if (ids.includes(key)) return;
    collaborator.role = 'reader';
    this.aclRace = true;
    this.racedCollaborators.add(collaborator);
    this.note('founder restart rolled back the collaborator promotion');
    this.excludeUnobserved(collaborator);
    this.markReaderHeld(collaborator);
  }

  async acl({ action, role }) {
    const founder = this.device('F');
    const collaborator = this.device('C');
    if (!founder?.doc || !collaborator) return 'skipped';
    const key = collaborator.identity.publicKey;
    if (action === 'promote') {
      if (collaborator.role !== 'reader') return 'skipped';
      await founder.doc.addWriter(key);
      collaborator.role = 'editor';
      collaborator.promoted = true;
      await founder.persist('plaintext');
      return 'promoted';
    }
    if (action === 'demote') {
      if (collaborator.role !== 'editor') return 'skipped';
      this.aclEpoch++;
      this.excludeUnobserved(collaborator);
      await founder.doc.removeWriter(key, { requireRemainingWriter: true });
      collaborator.role = 'reader';
      this.excludeUnobserved(collaborator);
      this.markReaderHeld(collaborator);
      await founder.persist('plaintext');
      return 'demoted';
    }
    if (action === 'revoke') {
      if (
        !collaborator.doc &&
        collaborator.pendingOffer === undefined &&
        collaborator.role !== 'removed'
      )
        return 'skipped';
      this.aclEpoch++;
      this.excludeUnobserved(collaborator);
      if (collaborator.role === 'editor')
        await founder.doc.removeWriter(key, { requireRemainingWriter: true });
      collaborator.role = 'reader';
      await founder.doc.removeReader(key);
      this.excludeUnobserved(collaborator);
      collaborator.role = 'removed';
      collaborator.active = false;
      this.excludeUnheld();
      this.rememberLost(collaborator);
      collaborator.removedAtSeq = this.editSeq;
      this.zombies.push(collaborator);
      while (this.zombies.length > 2)
        await this.zombies.shift().stop({ crash: true });
      await founder.persist('plaintext');
      this.net.heal();
      await this.invite(role);
      return 'revoked+reinvited';
    }
    return 'skipped';
  }

  excludeUnobserved(collaborator) {
    const founder = this.device('F');
    for (const [key, entry] of this.expected) {
      if (entry.device !== collaborator) continue;
      if (founder.get(key) === undefined) {
        this.aclRace = true;
        this.racedCollaborators.add(collaborator);
        this.expected.delete(key);
        this.note(`acl change excludes ${key} not yet at founder`);
      }
    }
  }

  // Mark edits that their crash-restored author lacks and that, now that
  // `collaborator` is a reader, only readers hold.
  markReaderHeld(collaborator) {
    for (const [key, entry] of this.expected) {
      const author = entry.device;
      if (
        author === collaborator ||
        !author.doc ||
        author.get(key) !== undefined ||
        collaborator.get(key) === undefined
      )
        continue;
      if (
        this.members().every(
          (device) =>
            device === author ||
            device.role === 'reader' ||
            device.get(key) === undefined,
        )
      ) {
        entry.readerHeld = true;
        this.note(`${key} is now held only by readers`);
      }
    }
  }

  excludeUnheld() {
    for (const [key, entry] of this.expected) {
      if (entry.device.get(key) !== undefined) continue;
      if (this.members().some((device) => device.get(key) !== undefined))
        continue;
      this.expected.delete(key);
      this.note(`revoke excludes ${key} held by no remaining member`);
    }
  }

  // Remember the changes that `device`, about to crash or just removed, holds
  // and no member holds.
  rememberLost(device) {
    const state = device.state();
    if (!state) return;
    const others = this.members()
      .filter((other) => other !== device)
      .map((other) => other.state())
      .filter(Boolean);
    if (this.schedule.config.adapter === 'yjs') {
      for (const [client, clock] of Y.decodeStateVector(
        Y.encodeStateVector(state),
      )) {
        const held = Math.max(
          0,
          ...others.map((other) => Y.getState(other.store, client)),
        );
        if (clock > held) this.lostClocks.push({ client, from: held, clock });
      }
      return;
    }
    for (const { hash } of A.getChangesMetaSince(state, []))
      if (!others.some((other) => A.hasHeads(other, [hash])))
        this.lostHashes.add(hash);
  }

  async apply(step) {
    switch (step.op) {
      case 'edit':
        return this.edit(step);
      case 'concurrent': {
        const results = await Promise.allSettled(
          step.edits.map((edit) => this.edit(edit)),
        );
        const failed = results.find((result) => result.status === 'rejected');
        if (failed) throw failed.reason;
        return results.map((result) => result.value).join(',');
      }
      case 'partition': {
        const ids = (names) =>
          names.map((name) => this.device(name)?.libp2p?.id).filter(Boolean);
        this.net.partition(step.groups.map(ids));
        return 'ok';
      }
      case 'heal':
        this.net.heal();
        return 'ok';
      case 'faults':
        Object.assign(this.net.faults, {
          drop: step.drop,
          dup: step.dup,
          maxDelay: step.maxDelay,
          reset: step.reset ?? 0,
        });
        return 'ok';
      case 'wait':
        await sleep(step.ms);
        return 'ok';
      case 'persist': {
        const device = this.device(step.replica);
        if (!device?.doc || !device.active) return 'skipped';
        await device.persist(step.kind);
        return 'ok';
      }
      case 'restart':
        return this.restart(step);
      case 'snapshot': {
        const device = this.device(step.replica);
        if (!device?.doc || !device.active || device.role === 'reader')
          return 'skipped';
        const node = await device.doc.snapshot();
        return node ? 'snapshot' : 'none';
      }
      case 'gc': {
        const device = this.device(step.replica);
        if (!device?.doc || !device.active) return 'skipped';
        if (!device.doc._compactionConfig?.gcAfterPrune) return 'skipped';
        const result = await device.doc.collectGarbage();
        return `pending=${result.pending}`;
      }
      case 'requestSync': {
        const device = this.device(step.replica);
        if (!device?.doc || !device.active) return 'skipped';
        await device.doc.requestSync();
        return 'ok';
      }
      case 'acl':
        return this.acl(step);
      case 'zombie':
        return this.zombieEdit(step.label);
      case 'blockOutage':
        this.net.faults.blockOutageUntil = Date.now() + step.ms;
        return 'ok';
      default:
        throw new Error(`unknown op ${step.op}`);
    }
  }

  stepDevices(step) {
    const device = step.replica && this.device(step.replica);
    return device ? [device] : undefined;
  }

  async run() {
    const started = Date.now();
    const result = {
      seed: this.schedule.seed,
      failures: [],
      known: [],
      ops: 0,
    };
    try {
      await this.settle(this.setup(), 'setup', undefined, 60_000, 600_000);
    } catch (error) {
      result.failures.push({ kind: 'setup', detail: errorText(error) });
      return this.finish(result, started);
    }
    const churn = this.schedule.config.churn
      ? this.startChurn(result)
      : undefined;
    for (const [index, step] of this.schedule.ops.entries()) {
      result.ops++;
      let outcome;
      try {
        outcome = await this.settle(
          this.apply(step),
          `op ${index} ${step.op}`,
          this.stepDevices(step),
        );
      } catch (error) {
        outcome = `ERR ${errorText(error)}`;
        this.classifyOpError(result, index, step, error);
      }
      this.note(`#${index} ${describe(step)} -> ${outcome}`);
      await this.recoverRetired(result, index);
    }
    this.stopChurn = true;
    await churn;
    await this.quiesce(result);
    return this.finish(result, started);
  }

  async startChurn(result) {
    const random = prng(this.schedule.seed * 65537 + 5);
    let n = 0;
    const loops = ['F', 'F2', 'C'].map(async (name, lane) => {
      while (!this.stopChurn) {
        await sleep(60 + Math.floor(random() * 500));
        if (this.stopChurn) break;
        const device = this.device(name);
        if (
          !device?.doc ||
          device.busy ||
          !device.active ||
          device.role === 'reader' ||
          device.role === 'removed'
        )
          continue;
        if (device.doc.retired) continue;
        const key = `e_${name}_bg${lane}_${n++}`;
        try {
          await this.settle(
            this.edit({
              replica: name,
              key,
              size: random() < 0.1 ? 3_000 : 0,
              seed: n,
            }),
            `churn edit ${key}`,
            [device],
          );
        } catch (error) {
          if (
            device.busy ||
            device.doc?.retired ||
            this.device(name) !== device
          )
            continue;
          const text = errorText(error);
          if (
            /does not have write permissions/.test(text) &&
            (device.promoted || device.role !== 'editor')
          )
            continue;
          const known = KNOWN.find((entry) => entry.test(text));
          if (known)
            result.known.push({
              id: known.id,
              detail: `churn ${key}: ${text}`,
            });
          else
            result.failures.push({
              kind: /did not settle/.test(text)
                ? 'stuck-op:churn'
                : 'edit-rejected',
              detail: `churn ${key}: ${text}`,
            });
        }
      }
    });
    await Promise.all(loops);
  }

  async recoverRetired(result, index) {
    for (const device of this.members()) {
      if (!device.doc?.retired) continue;
      const reason =
        device.doc._retirementReason ?? 'retired after an oversized edit';
      const known = KNOWN.find((entry) => entry.test(reason));
      if (known)
        result.known.push({
          id: known.id,
          op: index,
          detail: `${device.name} retired: ${reason}`,
        });
      else
        result.failures.push({
          kind: 'retired',
          op: index,
          detail: `${device.name}: ${reason}`,
        });
      this.note(
        `${device.name} retired (${reason.slice(0, 80)}); reopening from checkpoint`,
      );
      try {
        await this.settle(
          this.restart({ replica: device.name, crash: true }),
          'recover',
          [device],
        );
      } catch (error) {
        result.failures.push({
          kind: 'recover-failed',
          op: index,
          detail: `${device.name}: ${errorText(error)}`,
        });
        device.active = false;
      }
    }
  }

  classifyOpError(result, index, step, error) {
    const text = errorText(error);
    const known = KNOWN.find((entry) => entry.test(text));
    if (known) {
      result.known.push({ id: known.id, op: index, detail: text });
      return;
    }
    if (/did not settle/.test(text)) {
      result.failures.push({
        kind: `stuck-op:${step.op}`,
        op: index,
        detail: text,
      });
      return;
    }
    const edits = step.op === 'edit' || step.op === 'concurrent';
    if (
      edits &&
      /does not have write permissions/.test(text) &&
      this.device('C')?.promoted
    ) {
      this.note('edit refused before the promotion reached the collaborator');
      return;
    }
    if (edits) {
      result.failures.push({ kind: 'edit-rejected', op: index, detail: text });
      return;
    }
    if (step.op === 'restart') {
      result.failures.push({ kind: 'restart-failed', op: index, detail: text });
      return;
    }
    if (step.op === 'acl') {
      result.failures.push({
        kind: `acl-failed:${step.action}`,
        op: index,
        detail: text,
      });
      return;
    }
    if (
      step.op === 'snapshot' &&
      /write access|not a writer|not authorized/i.test(text)
    )
      return;
    if (
      step.op === 'requestSync' &&
      /rate|too soon|not ready|no peers/i.test(text)
    )
      return;
    this.opErrors.push({
      op: index,
      step: describe(step),
      detail: text,
      device: step.replica,
    });
  }

  marker(devices = this.members()) {
    return measured(() =>
      devices
        .map(
          (device) =>
            `${device.name}:${device.incarnation}:${device.heads().join(',')}`,
        )
        .join('|'),
    );
  }

  async waitUntil(condition, idleMs, capMs) {
    const { idleMs: idle, capMs: cap } = this.limits(idleMs, capMs);
    const started = Date.now();
    const progress = new Progress(() => this.marker());
    let lastSync = 0;
    while (Date.now() - started < cap) {
      await sleep(300);
      if (measured(condition)) return true;
      if (progress.check() >= idle) return false;
      if (Date.now() - lastSync > 2_600) {
        lastSync = Date.now();
        for (const device of this.members())
          void device.doc?.requestSync().catch(() => {});
      }
    }
    return false;
  }

  async quiesce(result) {
    this.net.heal();
    Object.assign(this.net.faults, {
      drop: 0,
      dup: 0,
      maxDelay: this.schedule.config.keepDelay ?? 10,
      reset: 0,
    });
    this.net.faults.blockOutageUntil = Math.min(
      this.net.faults.blockOutageUntil,
      Date.now() + 1,
    );
    this.note('quiesce: healed');
    const pending = this.device('C');
    if (
      this.schedule.config.adapter === 'automerge' &&
      pending &&
      !pending.doc &&
      pending.pendingOffer
    ) {
      try {
        await this.accept(pending, 3);
      } catch (error) {
        result.failures.push({
          kind: 'invite-retry-after-heal',
          detail: errorText(error),
        });
        pending.active = false;
        pending.role = 'never-joined';
      }
    }
    let converged = await this.waitUntil(
      () => this.converged(),
      35_000,
      300_000,
    );
    for (const device of this.members()) {
      if (!device.doc) {
        result.failures.push({ kind: 'closed', detail: device.name });
        continue;
      }
      if (device.doc.retired) {
        const reason =
          device.doc._retirementReason ?? 'retired after an oversized edit';
        const known = KNOWN.find((entry) => entry.test(reason));
        if (known)
          result.known.push({
            id: known.id,
            detail: `${device.name} retired: ${reason}`,
          });
        else
          result.failures.push({
            kind: 'retired',
            detail: `${device.name}: ${reason}`,
          });
      }
    }
    await this.zombieEdit('final');
    let readerHeld = [];
    if (!converged) {
      const raced = this.aclRace ? this.demotionRace() : undefined;
      if (raced) {
        result.known.push({
          id: 'L-demotion-race',
          detail: this.divergenceReport(),
        });
        if (raced.length)
          result.known.push({
            id: 'L-reader-held-frames',
            detail: `only the demoted collaborator holds ${raced.join(',')}`,
          });
        readerHeld = raced;
        converged = true;
      } else if (this.onlyReaderHeldFrames()) {
        result.known.push({
          id: 'L-reader-held-frames',
          detail: this.divergenceReport(),
        });
      } else if (this.onlyHeldFrames({ writers: true })) {
        const before = this.divergenceReport();
        if (await this.repairProbe())
          result.known.push({ id: 'L-writer-held-frames', detail: before });
        else
          result.failures.push({
            kind: `${this.aclRace ? 'diverged-after-acl-race' : 'diverged'}:permanent`,
            detail: `${before} || after probe: ${this.divergenceReport()}`,
          });
      } else if (this.largeCatchUpNeedsLoad()) {
        result.known.push({
          id: 'L-large-catch-up-needs-load',
          detail: this.divergenceReport(),
        });
      } else {
        const before = this.divergenceReport();
        const raced = this.racedReaderEdits();
        const limited =
          oversizedReplies.has(this.path) && this.loadLimitBlocksCatchUp(raced);
        const repaired = await this.repairProbe();
        if (limited) {
          result.known.push({
            id: 'L-load-response-size',
            detail: `repaired=${repaired} ${before}`,
          });
          if (raced.length)
            result.known.push({
              id: 'L-demotion-race',
              detail: `only the demoted collaborator holds ${raced.join(',')}`,
            });
        } else
          result.failures.push({
            kind: `${this.aclRace ? 'diverged-after-acl-race' : 'diverged'}:${repaired ? 'until-next-edit' : 'permanent'}`,
            detail: `${before}${repaired ? '' : ` || after probe: ${this.divergenceReport()}`}`,
          });
      }
    }
    if (converged) {
      const lost = this.lostEdits(readerHeld);
      if (lost.length)
        result.failures.push({
          kind: 'lost-edit',
          detail: lost.slice(0, 8).join('; '),
        });
      const pendingChanges = this.members().filter((device) =>
        device.doc?._crdtProvider?.hasPendingChanges?.(device.doc._document),
      );
      if (pendingChanges.length) {
        const detail = pendingChanges.map((device) => device.name).join(',');
        if (this.waitsOnLostChanges(pendingChanges))
          result.known.push({ id: 'L-pending-after-crash-loss', detail });
        else if (this.aclRace && this.pendingOnCollaborator(pendingChanges))
          result.known.push({
            id: 'L-demotion-race',
            detail: `${detail} wait for changes the collaborator made`,
          });
        else result.failures.push({ kind: 'pending-changes', detail });
      }
      await this.liveness(result);
    }
    this.securityChecks(result);
  }

  securityChecks(result) {
    for (const key of this.zombieKeys) {
      const holders = this.members().filter(
        (device) => device.get(key) !== undefined,
      );
      if (holders.length)
        result.failures.push({
          kind: 'removed-writer-accepted',
          detail: `${key} at ${holders.map((device) => device.name).join(',')}`,
        });
    }
    for (const zombie of this.zombies) {
      if (!zombie.doc) continue;
      const leaked = [...this.expected]
        .filter(
          ([key, entry]) =>
            entry.seq > zombie.removedAtSeq &&
            entry.device !== zombie &&
            zombie.get(key) !== undefined,
        )
        .map(([key]) => key);
      const live = this.members()
        .filter((device) => device.role !== 'reader')
        .map((device) => `live_${device.name}`)
        .filter((key) => zombie.get(key) !== undefined);
      if (leaked.length || live.length)
        result.failures.push({
          kind: 'removed-reader-reads',
          detail: `zombie ${zombie.index} holds ${[...leaked, ...live].slice(0, 6).join(',')}`,
        });
    }
  }

  // A sync reply exceeded the frame limit and no replica can load instead.
  largeCatchUpNeedsLoad() {
    return !this.schedule.config.loads && oversizedReplies.has(this.path);
  }

  // Every key the raced collaborator holds beyond the other members' state is
  // its own edit or, while it is a reader, an edit their author lacks that
  // only readers held or that no member held when the author crashed.
  // Returns those reader-held keys. A collaborator promoted again can
  // still send the raced edits the others never received, so when a large
  // catch-up needs a load the race does not explain why they lack them.
  demotionRace() {
    if (this.schedule.config.adapter !== 'automerge') return undefined;
    const collaborator = this.device('C');
    if (!this.racedCollaborators.has(collaborator)) return undefined;
    if (collaborator.role === 'editor' && this.largeCatchUpNeedsLoad())
      return undefined;
    const others = this.members().filter((device) => device !== collaborator);
    if (!collaborator?.doc || others.length === 0) return undefined;
    const reference = others[0].heads().join();
    if (!others.every((device) => device.heads().join() === reference))
      return undefined;
    const keys = new Set(others[0].keys());
    const readerHeld = [];
    for (const key of collaborator.keys()) {
      if (keys.has(key) || key.startsWith('e_C_')) continue;
      const entry = this.expected.get(key);
      const author = entry
        ? entry.readerHeld && entry.device
        : this.crashLost.get(key);
      if (collaborator.role !== 'reader' || !others.includes(author))
        return undefined;
      readerHeld.push(key);
    }
    if (!A.hasHeads(collaborator.state(), others[0].heads())) return undefined;
    return readerHeld;
  }

  onlyReaderHeldFrames() {
    return this.onlyHeldFrames({ writers: false });
  }

  // Every key some member lacks is an edit its crash-restored author lacks
  // and no member held when the author crashed, or one only readers held.
  // With `writers`, it can also be one that every holder restored from its
  // own checkpoint, so none keeps the edit's delivered history or frame.
  onlyHeldFrames({ writers }) {
    const members = this.members().filter((device) => device.doc);
    const all = new Set(members.flatMap((device) => device.keys()));
    let lacking = false;
    for (const key of all) {
      const holders = members.filter((device) => device.get(key) !== undefined);
      if (holders.some((device) => device.get(key) !== holders[0].get(key)))
        return false;
      if (holders.length === members.length) continue;
      lacking = true;
      if (!writers && holders.some((device) => device.role !== 'reader'))
        return false;
      const entry = this.expected.get(key);
      const author = entry
        ? (entry.readerHeld ||
            (writers && this.heldOnlyFromRestore(key, entry, holders))) &&
          entry.device
        : this.crashLost.get(key);
      if (
        members.some(
          (device) => device.get(key) === undefined && device !== author,
        )
      )
        return false;
    }
    return lacking;
  }

  // The author reopened after making the edit, and every holder reopened
  // from a checkpoint that held it and has not edited since.
  heldOnlyFromRestore(key, entry, holders) {
    return (
      entry.device.incarnation !== entry.incarnation &&
      holders.every(
        (device) => device.restoredEdits?.has(key) && !device.editedSinceReopen,
      )
    );
  }

  // Each of `devices` waits only for changes that no member holds and that
  // an instance held alone when it crashed or was removed.
  waitsOnLostChanges(devices) {
    const states = this.members()
      .map((device) => device.state())
      .filter(Boolean);
    if (this.schedule.config.adapter === 'yjs')
      return devices.every((device) => {
        const dependencies = yjsDependencies(device.state());
        return (
          dependencies.length > 0 &&
          dependencies.every(
            ([client, clock]) =>
              this.lostClocks.some(
                (lost) =>
                  lost.client === client &&
                  lost.from <= clock &&
                  clock < lost.clock,
              ) &&
              states.every((state) => Y.getState(state.store, client) <= clock),
          )
        );
      });
    return devices.every((device) => {
      const missing = A.getMissingDeps(device.state(), []);
      return (
        missing.length > 0 &&
        missing.every(
          (hash) =>
            this.lostHashes.has(hash) &&
            !states.some((state) => A.hasHeads(state, [hash])),
        )
      );
    });
  }

  pendingOnCollaborator(devices) {
    if (this.schedule.config.adapter !== 'automerge') return false;
    return devices.every((device) => {
      const missing = A.getMissingDeps(device.state(), []);
      return (
        missing.length > 0 &&
        missing.every((hash) => this.collaboratorChange(hash))
      );
    });
  }

  collaboratorChange(hash) {
    for (const device of this.devices.values()) {
      const state = device.state();
      const change = state && A.inspectChange(state, hash);
      if (!change) continue;
      const keys = change.ops
        .filter((op) => op.obj === '_root')
        .map((op) => op.key);
      return keys.length > 0 && keys.every((key) => key?.startsWith('e_C_'));
    }
    return false;
  }

  converged() {
    const members = this.members().filter(
      (device) => device.doc && !device.doc.retired,
    );
    if (members.length === 0) return true;
    const heads = members[0].heads().join();
    if (!members.every((device) => device.heads().join() === heads))
      return false;
    const json = members[0].projection().json;
    return members.every((device) => device.projection().json === json);
  }

  lostEdits(readerHeld = []) {
    const lost = [];
    for (const [key, entry] of this.expected) {
      for (const device of this.members()) {
        const value = device.get(key);
        if (
          value === undefined &&
          device === entry.device &&
          readerHeld.includes(key)
        )
          continue;
        const actual =
          entry.large && typeof value === 'string' ? digest(value) : value;
        if (actual !== entry.value)
          lost.push(
            `${key}@${device.name}=${actual === undefined ? 'missing' : 'wrong'}`,
          );
      }
    }
    return lost;
  }

  writers() {
    return this.members().filter(
      (device) => device.role !== 'reader' && device.doc && !device.doc.retired,
    );
  }

  async repairProbe() {
    for (const writer of this.writers())
      await this.settle(writer.set(`probe_${writer.name}`, 1), 'probe', [
        writer,
      ]).catch(() => {});
    return this.waitUntil(() => this.converged(), 20_000, 120_000);
  }

  async liveness(result) {
    for (const writer of this.writers()) {
      const key = `live_${writer.name}`;
      try {
        await this.settle(writer.set(key, 1), `liveness edit ${writer.name}`, [
          writer,
        ]);
      } catch (error) {
        result.failures.push({
          kind: 'liveness-edit',
          detail: `${writer.name}: ${errorText(error)}`,
        });
        return;
      }
      const delivered = await this.waitUntil(
        () => this.members().every((device) => device.get(key) === 1),
        20_000,
        120_000,
      );
      if (!delivered) {
        const missing = this.members().filter(
          (device) => device.get(key) !== 1,
        );
        result.failures.push({
          kind: 'liveness',
          detail: `${writer.name}'s post-heal edit missing at ${missing.map((device) => device.name).join(',')}; ${this.divergenceReport()}`,
        });
        return;
      }
    }
  }

  // The collaborator's own edits that raced its demotion and that, now that
  // it is a reader, only it holds.
  racedReaderEdits() {
    const collaborator = this.device('C');
    if (
      !collaborator?.doc ||
      collaborator.role !== 'reader' ||
      !this.racedCollaborators.has(collaborator)
    )
      return [];
    return collaborator
      .keys()
      .filter(
        (key) =>
          key.startsWith('e_C_') &&
          !this.expected.has(key) &&
          this.members().every(
            (device) =>
              device === collaborator || device.get(key) === undefined,
          ),
      );
  }

  // Every replica still behind failed its last load while a responder
  // reported a load response over the load limit. A replica that lacks only
  // `raced` edits is not behind.
  loadLimitBlocksCatchUp(raced = []) {
    const members = this.members().filter((device) => device.doc);
    const all = new Set(members.flatMap((device) => device.keys()));
    for (const key of raced) all.delete(key);
    const behind = members.filter((device) => {
      const own = new Set(device.keys());
      return [...all].some((key) => !own.has(key));
    });
    const refusals = oversizedLoads.get(this.path) ?? [];
    // A member whose state exceeds the limit cannot serve a load, whether or
    // not its responder warned with the size.
    const oversized = members.some(
      (device) => device.stateBytes() > LOAD_RESPONSE_LIMIT,
    );
    return (
      behind.length > 0 &&
      behind.every(({ doc }) => {
        const last = doc.antiEntropyStatus?.lastLoad;
        return (
          last !== undefined &&
          last.outcome !== 'loaded' &&
          (oversized ||
            refusals.some((at) => at <= last.at && at >= last.at - 300_000))
        );
      })
    );
  }

  divergenceReport() {
    const members = this.members().filter((device) => device.doc);
    const all = new Set(members.flatMap((device) => device.keys()));
    const lacking = members
      .map((device) => {
        const own = new Set(device.keys());
        const lacks = [...all].filter((key) => !own.has(key));
        if (!lacks.length) return '';
        const more = lacks.length > 8 ? `,+${lacks.length - 8}` : '';
        return `${device.name} lacks [${lacks.slice(0, 8).join(',')}${more}]`;
      })
      .filter(Boolean)
      .join('; ');
    const states = this.members().map((device) => {
      const doc = device.doc;
      if (!doc) return `${device.name}:closed`;
      const missing = [...this.expected.keys()].filter(
        (key) => device.get(key) === undefined,
      );
      const antiEntropy = JSON.stringify(
        doc.antiEntropyStatus ?? {},
        (_k, v) => (typeof v === 'bigint' ? String(v) : v),
      ).slice(0, 600);
      return [
        `${device.name}{role=${device.role}`,
        `retired=${doc.retired}`,
        `json=${device.projection().json}`,
        `heads=${device
          .heads()
          .map((head) => head.slice(0, 6))
          .join('+')}`,
        `hashes=${doc._hashes?.size}`,
        `pending=${doc._crdtProvider?.hasPendingChanges?.(doc._document)}`,
        `missingChanges=${doc._missingChanges?.size ?? 0}`,
        `snapshot=${doc._latestSnapshot ? 'y' : 'n'}`,
        `missingEdits=[${missing.slice(0, 6).join(',')}${missing.length > 6 ? `,+${missing.length - 6}` : ''}]`,
        `ae=${antiEntropy}}`,
      ].join(' ');
    });
    return `keydiff: ${lacking || 'none'} || ${states.join(' | ')}`;
  }

  async finish(result, started) {
    result.ms = Date.now() - started;
    result.events = this.events;
    result.opErrors = this.opErrors;
    result.net = { ...this.net.stats };
    for (const device of this.devices.values()) {
      await settle(device.stop({ crash: true }), 'stop', {
        idleMs: 5_000,
        capMs: 30_000,
      }).catch(() => {});
    }
    return result;
  }
}
