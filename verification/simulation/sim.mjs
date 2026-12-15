import * as A from '@automerge/automerge';
import * as Y from 'yjs';
import { DEFAULT_DOCUMENT_TOPIC_PREFIX } from '@peerborne/core';
import { SimNet, prng } from './net.mjs';
import { Device } from './sim-device.mjs';
import { describe, generate } from './sim-schedule.mjs';
import {
  KNOWN,
  LOAD_DEADLINE_MS,
  LOAD_QUORUM_TIMEOUT_MS_MAX,
  LOAD_RESPONSE_LIMIT,
  Progress,
  captureConsole,
  commitments,
  digest,
  errorText,
  identity,
  kemPair,
  measured,
  oversizedLoads,
  oversizedReplies,
  print,
  publicKeyId,
  recentLog,
  settle,
  sleep,
  syntheticText,
  yjsDependencies,
} from './sim-support.mjs';

export { captureConsole, describe, generate, print, recentLog, settle };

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
