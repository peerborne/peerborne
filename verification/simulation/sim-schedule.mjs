import { prng } from './net.mjs';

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

