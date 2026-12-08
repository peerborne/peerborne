import { generateKeyPairFromSeed } from '@libp2p/crypto/keys';
import { peerIdFromPrivateKey } from '@libp2p/peer-id';
import { multiaddr } from '@multiformats/multiaddr';
import { TopicValidatorResult } from '@libp2p/gossipsub';

export function prng(seed) {
  let a = seed >>> 0 || 0x9e3779b9;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const sleep = (ms, signal) =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new Error('aborted'));
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal.reason ?? new Error('aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });

function named(name, message) {
  const error = new Error(message);
  error.name = name;
  return error;
}

function toBytes(chunk) {
  if (chunk instanceof Uint8Array) return chunk.slice();
  if (typeof chunk?.subarray === 'function') return chunk.subarray().slice();
  throw new TypeError('stream chunk must be bytes');
}

export async function simPeerId(seedByte, incarnation = 0) {
  const seed = new Uint8Array(32);
  seed[0] = seedByte;
  seed[1] = incarnation;
  seed[31] = 0x5a;
  const privateKey = await generateKeyPairFromSeed('Ed25519', seed);
  return { privateKey, peerId: peerIdFromPrivateKey(privateKey) };
}

function peerOf(target) {
  if (typeof target === 'string') {
    const at = target.lastIndexOf('/p2p/');
    return at >= 0 ? target.slice(at + 5) : target;
  }
  if (typeof target?.getPeerId === 'function') {
    const id = target.getPeerId();
    if (id) return id;
  }
  if (target?.type !== undefined && typeof target.toMultihash === 'function')
    return target.toString();
  return peerOf(String(target));
}

export class SimNet {
  constructor({ rng }) {
    this.rng = rng;
    this.nodes = new Map();
    this.down = new Set();
    this.links = new Map();
    this.streamIds = 0;
    this.faults = {
      drop: 0,
      dup: 0,
      maxDelay: 15,
      chunk: 64 * 1024,
      reset: 0,
      lateAcrossRestart: false,
      blockOutageUntil: 0,
    };
    this.stats = {
      published: 0,
      delivered: 0,
      dropped: 0,
      duplicated: 0,
      forwarded: 0,
      streams: 0,
      streamResets: 0,
      blocksServed: 0,
      connects: 0,
      disconnects: 0,
    };
  }

  key(a, b) {
    return a < b ? `${a}|${b}` : `${b}|${a}`;
  }

  delay() {
    return Math.floor(this.rng() * (this.faults.maxDelay + 1));
  }

  linkUp(a, b) {
    return !this.down.has(this.key(a, b));
  }

  attach(node) {
    this.nodes.set(node.id, node);
    this.reconcile();
  }

  detach(node) {
    if (this.nodes.get(node.id) === node) this.nodes.delete(node.id);
    for (const [key, link] of [...this.links])
      if (link.a === node || link.b === node) this.disconnect(key);
  }

  partition(groups) {
    this.down.clear();
    const groupOf = new Map();
    groups.forEach((group, index) =>
      group.forEach((id) => groupOf.set(id, index)),
    );
    const ids = [...new Set([...groupOf.keys(), ...this.nodes.keys()])];
    for (const a of ids)
      for (const b of ids)
        if (a < b && groupOf.get(a) !== groupOf.get(b))
          this.down.add(this.key(a, b));
    this.reconcile();
  }

  heal() {
    this.down.clear();
    this.reconcile();
  }

  reconcile() {
    const nodes = [...this.nodes.values()];
    for (const [key, link] of [...this.links]) {
      if (
        this.nodes.get(link.a.id) !== link.a ||
        this.nodes.get(link.b.id) !== link.b ||
        !this.linkUp(link.a.id, link.b.id)
      )
        this.disconnect(key);
    }
    for (let i = 0; i < nodes.length; i++)
      for (let j = i + 1; j < nodes.length; j++) {
        const [a, b] = [nodes[i], nodes[j]];
        if (!this.linkUp(a.id, b.id)) continue;
        if (this.links.has(this.key(a.id, b.id))) continue;
        this.connect(a, b, this.rng() < 0.5);
      }
  }

  connect(a, b, aDials) {
    const key = this.key(a.id, b.id);
    if (this.links.has(key)) return this.links.get(key);
    const link = {
      a,
      b,
      net: this,
      open: true,
      streams: new Set(),
      id: ++this.stats.connects,
    };
    this.links.set(key, link);
    const [dialer, listener] = aDials ? [a, b] : [b, a];
    dialer._addConnection(link, listener, 'outbound');
    listener._addConnection(link, dialer, 'inbound');
    return link;
  }

  disconnect(key) {
    const link = this.links.get(key);
    if (!link) return;
    this.links.delete(key);
    link.open = false;
    this.stats.disconnects++;
    for (const stream of [...link.streams])
      stream._reset(named('ConnectionClosedError', 'connection closed'));
    link.a._removeConnection(link, link.b);
    link.b._removeConnection(link, link.a);
  }

  sendGossip(from, to, message, id, forwarded = false) {
    if (forwarded) this.stats.forwarded++;
    const link = this.links.get(this.key(from.id, to.id));
    if (
      !link ||
      (link.a !== from && link.b !== from) ||
      (link.a !== to && link.b !== to)
    ) {
      this.stats.dropped++;
      return;
    }
    if (this.rng() < this.faults.drop) {
      this.stats.dropped++;
      return;
    }
    const deliver = (duplicate) =>
      setTimeout(
        () => {
          // A relay or mesh peer can forward a frame after its sender
          // restarted; a restarted receiver never sees frames sent earlier.
          const current = this.links.get(this.key(from.id, to.id));
          const acrossRestart =
            this.faults.lateAcrossRestart &&
            current !== link &&
            current?.open &&
            this.nodes.get(to.id) === to &&
            (current.a === to || current.b === to);
          if (!acrossRestart && (current !== link || !link.open)) {
            this.stats.dropped++;
            return;
          }
          this.stats.delivered++;
          void to.services.pubsub._receive(from, message, id, acrossRestart);
        },
        this.delay() + (duplicate ? 40 + this.faults.maxDelay * 4 : 0),
      );
    deliver(false);
    if (this.rng() < this.faults.dup) {
      this.stats.duplicated++;
      deliver(true);
    }
  }
}

class SimStream {
  constructor(link, protocol, direction, remotePeer) {
    this.link = link;
    this.protocol = protocol;
    this.direction = direction;
    this.remotePeer = remotePeer;
    this.id = `s${link.id}-${++link.net.streamIds}`;
    this.status = 'open';
    this.readStatus = 'readable';
    this.writeStatus = 'writable';
    this.inbox = [];
    this.remoteWriteClosed = false;
    this.error = undefined;
    this.waiter = undefined;
    this.peer = undefined;
    this.outbound = Promise.resolve();
    this.timeline = { open: Date.now() };
    this.listeners = new Map();
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }

  removeEventListener(type, fn) {
    this.listeners.get(type)?.delete(fn);
  }

  _emit(type, detail) {
    for (const fn of this.listeners.get(type) ?? []) {
      try {
        fn(Object.assign(new Event(type), detail));
      } catch {}
    }
  }

  _wake() {
    const waiter = this.waiter;
    this.waiter = undefined;
    waiter?.();
  }

  _schedule(action) {
    const net = this.link.net;
    this.outbound = this.outbound.then(
      () =>
        new Promise((resolve) =>
          setTimeout(() => {
            action();
            resolve();
          }, net.delay()),
        ),
    );
    return this.outbound;
  }

  send(data) {
    if (this.status !== 'open' || this.writeStatus !== 'writable')
      throw named(
        'StreamStateError',
        `stream is ${this.status}/${this.writeStatus}`,
      );
    const bytes = toBytes(data);
    const size = this.link.net.faults.chunk;
    for (
      let offset = 0;
      offset < Math.max(1, bytes.byteLength);
      offset += size
    ) {
      const part = bytes.subarray(offset, offset + size);
      this._schedule(() => this.peer?._push(part));
    }
    if (this.link.net.rng() < this.link.net.faults.reset) {
      this.link.net.stats.streamResets++;
      this._schedule(() =>
        this._reset(named('StreamResetError', 'injected reset')),
      );
    }
    return true;
  }

  async onDrain() {}

  async close() {
    if (this.writeStatus !== 'writable') return;
    this.writeStatus = 'closed';
    await this._schedule(() => this.peer?._pushEnd());
    this._maybeClosed();
  }

  async closeRead() {
    this.readStatus = 'closed';
    this.inbox = [];
    this._wake();
    this._maybeClosed();
  }

  abort(error) {
    if (this.status !== 'open') return;
    this.status = 'aborted';
    this.error = error ?? named('AbortError', 'aborted');
    this.writeStatus = 'closed';
    this.readStatus = 'closed';
    this.link.streams.delete(this);
    this._wake();
    const peer = this.peer;
    setTimeout(
      () => peer?._reset(named('StreamResetError', 'remote aborted')),
      this.link.net.delay(),
    );
    this._emit('close', { error: this.error, local: true });
  }

  _reset(error) {
    if (this.status !== 'open') return;
    this.status = 'reset';
    this.error = error;
    this.writeStatus = 'closed';
    this.readStatus = 'closed';
    this.link.streams.delete(this);
    this._wake();
    this._emit('close', { error });
  }

  _push(bytes) {
    if (this.status !== 'open' || this.readStatus !== 'readable') return;
    this.inbox.push(bytes);
    this._wake();
  }

  _pushEnd() {
    this.remoteWriteClosed = true;
    this._wake();
    this._emit('remoteCloseWrite', {});
    this._maybeClosed();
  }

  _maybeClosed() {
    if (
      this.status === 'open' &&
      this.writeStatus === 'closed' &&
      (this.remoteWriteClosed || this.readStatus === 'closed')
    ) {
      this.status = 'closed';
      this.link.streams.delete(this);
      this._emit('close', {});
    }
  }

  async *[Symbol.asyncIterator]() {
    while (true) {
      if (this.inbox.length > 0) {
        yield this.inbox.shift();
        continue;
      }
      if (this.status === 'aborted' || this.status === 'reset')
        throw this.error;
      if (this.remoteWriteClosed || this.readStatus === 'closed') return;
      await new Promise((resolve) => (this.waiter = resolve));
    }
  }
}

class SimConnection {
  constructor(owner, link, remote, direction) {
    this.owner = owner;
    this.link = link;
    this.remote = remote;
    this.remotePeer = remote.peerId;
    this.remoteAddr = remote.addr;
    this.direction = direction;
    this.status = 'open';
    this.limits = undefined;
    this.id = `c${link.id}`;
    this.streams = [];
    this.timeline = { open: Date.now() };
  }

  async newStream(protocols, options = {}) {
    options.signal?.throwIfAborted?.();
    if (!this.link.open || this.status !== 'open')
      throw named('ConnectionClosedError', 'connection closed');
    const list = Array.isArray(protocols) ? protocols : [protocols];
    const protocol = list.find((candidate) =>
      this.remote.handlers.has(candidate),
    );
    await sleep(this.link.net.delay(), options.signal);
    if (!this.link.open)
      throw named('ConnectionClosedError', 'connection closed');
    if (protocol === undefined)
      throw named(
        'UnsupportedProtocolError',
        `protocol selection failed: ${list}`,
      );
    const handler = this.remote.handlers.get(protocol);
    const local = new SimStream(
      this.link,
      protocol,
      'outbound',
      this.remotePeer,
    );
    const remote = new SimStream(
      this.link,
      protocol,
      'inbound',
      this.owner.peerId,
    );
    local.peer = remote;
    remote.peer = local;
    this.link.streams.add(local);
    this.link.streams.add(remote);
    this.link.net.stats.streams++;
    const remoteConnection = this.remote.conns.get(this.owner.id);
    setTimeout(() => {
      try {
        const result = handler(remote, remoteConnection);
        if (result && typeof result.catch === 'function')
          result.catch(() => {});
      } catch {}
    }, 0);
    return local;
  }

  async close() {
    this.link.net.disconnect(this.link.net.key(this.owner.id, this.remote.id));
  }

  abort() {
    void this.close();
  }
}

class SimPubsub extends EventTarget {
  constructor(node) {
    super();
    this.node = node;
    this.topics = new Set();
    this.remoteTopics = new Map();
    this.topicValidators = new Map();
    this.seen = new Set();
    this.seqno = 0n;
  }

  get net() {
    return this.node.net;
  }

  subscribe(topic) {
    if (this.topics.has(topic)) return;
    this.topics.add(topic);
    for (const conn of this.node.conns.values())
      this._announce(conn.remote, topic, true);
  }

  unsubscribe(topic) {
    if (!this.topics.delete(topic)) return;
    for (const conn of this.node.conns.values())
      this._announce(conn.remote, topic, false);
  }

  _announce(remote, topic, subscribe) {
    const self = this.node;
    const link = this.net.links.get(this.net.key(self.id, remote.id));
    if (!link || (link.a !== self && link.b !== self)) return;
    setTimeout(() => {
      if (
        this.net.links.get(this.net.key(self.id, remote.id)) !== link ||
        !link.open
      )
        return;
      remote.services.pubsub._remoteSubscription(self, topic, subscribe);
    }, this.net.delay());
  }

  _remoteSubscription(peer, topic, subscribe) {
    let topics = this.remoteTopics.get(peer.id);
    if (!topics) this.remoteTopics.set(peer.id, (topics = new Set()));
    if (subscribe) topics.add(topic);
    else topics.delete(topic);
    this.dispatchEvent(
      new CustomEvent('subscription-change', {
        detail: { peerId: peer.peerId, subscriptions: [{ topic, subscribe }] },
      }),
    );
  }

  _peerConnected(remote) {
    for (const topic of this.topics) this._announce(remote, topic, true);
  }

  _peerDisconnected(remote) {
    this.remoteTopics.delete(remote.id);
  }

  getTopics() {
    return [...this.topics];
  }

  getPeers() {
    return [...this.node.conns.values()].map((conn) => conn.remotePeer);
  }

  getSubscribers(topic) {
    return [...this.node.conns.values()]
      .filter((conn) => this.remoteTopics.get(conn.remote.id)?.has(topic))
      .map((conn) => conn.remotePeer);
  }

  getMeshPeers(topic) {
    return this.getSubscribers(topic).map(String);
  }

  async publish(topic, data) {
    const seqno = ++this.seqno;
    const message = {
      type: 'signed',
      from: this.node.peerId,
      topic,
      data: toBytes(data),
      sequenceNumber: seqno,
      signature: new Uint8Array(64),
      key: this.node.privateKey.publicKey,
    };
    const id = `${this.node.id}:${this.node.incarnation}:${seqno}`;
    this.seen.add(id);
    this.net.stats.published++;
    const recipients = [];
    for (const conn of this.node.conns.values()) {
      if (!this.remoteTopics.get(conn.remote.id)?.has(topic)) continue;
      recipients.push(conn.remotePeer);
      this.net.sendGossip(this.node, conn.remote, message, id);
    }
    return { recipients };
  }

  async _receive(from, message, id, acrossRestart) {
    if (this.seen.has(id) && !acrossRestart) return;
    this.seen.add(id);
    if (!this.topics.has(message.topic)) return;
    const validator = this.topicValidators.get(message.topic);
    if (validator) {
      let result;
      try {
        result = await validator(from.peerId, message);
      } catch {
        result = TopicValidatorResult.Ignore;
      }
      if (result !== TopicValidatorResult.Accept) return;
    }
    if (this.node.net.nodes.get(this.node.id) !== this.node) return;
    this.dispatchEvent(new CustomEvent('message', { detail: message }));
    this.dispatchEvent(
      new CustomEvent('gossipsub:message', {
        detail: { msg: message, propagationSource: from.peerId, msgId: id },
      }),
    );
    for (const conn of this.node.conns.values()) {
      const remote = conn.remote;
      if (remote === from || remote.peerId.equals(message.from)) continue;
      if (!this.remoteTopics.get(remote.id)?.has(message.topic)) continue;
      this.net.sendGossip(this.node, remote, message, id, true);
    }
  }
}

export class SimLibp2p extends EventTarget {
  constructor(net, { peerId, privateKey, name, incarnation = 0, blockstore }) {
    super();
    this.net = net;
    this.peerId = peerId;
    this.privateKey = privateKey;
    this.id = peerId.toString();
    this.name = name;
    this.incarnation = incarnation;
    this.addr = multiaddr(
      `/dns4/${name}.sim.example.com/tcp/443/wss/p2p/${this.id}`,
    );
    this.handlers = new Map();
    this.conns = new Map();
    this.rawBlockstore = blockstore;
    this.status = 'started';
    this.services = { pubsub: new SimPubsub(this) };
    this.peerStore = undefined;
    this.addresses = { listen: [] };
  }

  getMultiaddrs() {
    return [this.addr];
  }

  getPeers() {
    return [...this.conns.values()].map((conn) => conn.remotePeer);
  }

  getConnections(peer) {
    const all = [...this.conns.values()].filter(
      (conn) => conn.status === 'open',
    );
    if (peer === undefined) return all;
    const id = peerOf(peer);
    return all.filter((conn) => conn.remote.id === id);
  }

  async handle(protocol, handler) {
    this.handlers.set(protocol, handler);
  }

  async unhandle(protocol) {
    this.handlers.delete(protocol);
  }

  async isDialable() {
    return true;
  }

  async dial(target, options = {}) {
    options.signal?.throwIfAborted?.();
    const id = peerOf(target);
    await sleep(this.net.delay(), options.signal);
    if (this.net.nodes.get(this.id) !== this)
      throw named('NotStartedError', 'node stopped');
    const existing = this.conns.get(id);
    if (existing && existing.status === 'open') return existing;
    const remote = this.net.nodes.get(id);
    if (!remote || !this.net.linkUp(this.id, id))
      throw named('DialError', `cannot dial ${id.slice(-6)}`);
    this.net.connect(this, remote, true);
    return this.conns.get(id);
  }

  async dialProtocol(target, protocols, options = {}) {
    const conn = await this.dial(target, options);
    return conn.newStream(protocols, options);
  }

  _addConnection(link, remote, direction) {
    const conn = new SimConnection(this, link, remote, direction);
    this.conns.set(remote.id, conn);
    setTimeout(() => {
      if (!link.open) return;
      this.dispatchEvent(
        new CustomEvent('peer:connect', { detail: remote.peerId }),
      );
      this.dispatchEvent(new CustomEvent('connection:open', { detail: conn }));
      this.services.pubsub._peerConnected(remote);
    }, 0);
  }

  _removeConnection(link, remote) {
    const conn = this.conns.get(remote.id);
    if (!conn || conn.link !== link) return;
    conn.status = 'closed';
    this.conns.delete(remote.id);
    this.services.pubsub._peerDisconnected(remote);
    setTimeout(() => {
      this.dispatchEvent(new CustomEvent('connection:close', { detail: conn }));
      this.dispatchEvent(
        new CustomEvent('peer:disconnect', { detail: remote.peerId }),
      );
    }, 0);
  }

  async stop() {
    this.status = 'stopped';
    this.net.detach(this);
  }
}

async function readAll(blockstore, cid) {
  const parts = [];
  for await (const part of blockstore.get(cid)) parts.push(part);
  if (parts.length === 1) return parts[0];
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.byteLength;
  }
  return bytes;
}

export function simBlockBroker(node) {
  return {
    name: 'sim-bitswap',
    async retrieve(cid, options = {}) {
      while (true) {
        options.signal?.throwIfAborted?.();
        const outage = node.net.faults.blockOutageUntil > Date.now();
        for (const conn of outage ? [] : node.conns.values()) {
          if (conn.status !== 'open') continue;
          const store = conn.remote.rawBlockstore;
          if (store && (await store.has(cid))) {
            const bytes = await readAll(store, cid);
            await sleep(node.net.delay(), options.signal);
            if (!conn.link.open) continue;
            node.net.stats.blocksServed++;
            return bytes;
          }
        }
        await sleep(60, options.signal);
      }
    },
  };
}
