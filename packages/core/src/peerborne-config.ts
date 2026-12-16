import type { LoadSecurityCommitments } from './load-security-state.js';
import type { DurableBeeKEMForkStore } from './beekem-fork-quarantine.js';
import type { HeliaInit } from 'helia';
import type { BitswapOptions } from '@helia/bitswap';
import type { CreateLibp2pOptions } from '@helia/libp2p';
import type { ServiceMap } from '@libp2p/interface';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { bootstrap, BootstrapInit } from '@libp2p/bootstrap';
import { pubsubPeerDiscovery } from '@libp2p/pubsub-peer-discovery';
import { circuitRelayTransport } from '@libp2p/circuit-relay-v2';
import { webRTC, webRTCDirect } from '@libp2p/webrtc';
import { webTransport } from '@libp2p/webtransport';
import { webSockets } from '@libp2p/websockets';
// Note: `@libp2p/websockets` v3 removed the `/filters` subpath and the
// `filter` option from `WebSocketsInit`. WebSocket dial filtering is now
// internal to the transport.
import { identify } from '@libp2p/identify';
import { dcutr } from '@libp2p/dcutr';
import { autoNAT } from '@libp2p/autonat';
import { gossipsub, type GossipsubOpts } from '@libp2p/gossipsub';
import type { RPC } from '@libp2p/gossipsub/message';
import { kadDHT } from '@libp2p/kad-dht';
import { ping } from '@libp2p/ping';
import { ipnsSelector } from 'ipns/selector';
import { ipnsValidator } from 'ipns/validator';
import { IDBDatastore } from 'datastore-idb';
import { IDBBlockstore } from 'blockstore-idb';
import { CompactionConfig } from './compaction-config.js';
import type { AntiEntropyConfig } from './anti-entropy.js';
import {
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  DEFAULT_PEER_DISCOVERY_TOPIC,
  defaultDocumentPubsubConfig,
} from './document-topic.js';
import { hasBootstrapPeers } from './bootstrap-config.js';
import { denyBrowserLocalNetworkDial } from './dial-policy.js';

const MAX_GOSSIPSUB_RPC_BYTES = 4 * 1024 * 1024;
const GOSSIPSUB_CONTROL_FIELD_BYTES = 5;
const wrappedGossipSubServices = new WeakSet<object>();

function varintBytes(value: number): number {
  let bytes = 1;
  for (let rest = value; rest >= 0x80; rest = Math.floor(rest / 0x80)) {
    bytes++;
  }
  return bytes;
}

function rpcFieldBytes(length: number): number {
  return 1 + varintBytes(length) + length;
}

function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && index + 1 < value.length) {
      const next = value.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        index++;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

function utf8FieldBytes(value: string | undefined): number {
  if (value == null) return 0;
  return rpcFieldBytes(utf8ByteLength(value));
}

function bytesFieldBytes(value: Uint8Array | undefined): number {
  if (value == null) return 0;
  return rpcFieldBytes(value.byteLength);
}

function estimateSubOptsBytes(sub: RPC.SubOpts): number {
  return (sub.subscribe !== undefined ? 2 : 0) + utf8FieldBytes(sub.topic);
}

function estimateMessageBytes(msg: RPC.Message): number {
  return (
    bytesFieldBytes(msg.from) +
    bytesFieldBytes(msg.data) +
    bytesFieldBytes(msg.seqno) +
    utf8FieldBytes(msg.topic) +
    bytesFieldBytes(msg.signature) +
    bytesFieldBytes(msg.key)
  );
}

function estimateControlEntryBytes(
  kind: 'ihave' | 'iwant' | 'graft' | 'prune' | 'idontwant',
  entry: unknown,
): number {
  if (kind === 'ihave') {
    const e = entry as RPC.ControlIHave;
    let len = utf8FieldBytes(e.topicID);
    for (const id of e.messageIDs ?? []) len += bytesFieldBytes(id);
    return len;
  }
  if (kind === 'iwant' || kind === 'idontwant') {
    const e = entry as RPC.ControlIWant;
    let len = 0;
    for (const id of e.messageIDs ?? []) len += bytesFieldBytes(id);
    return len;
  }
  if (kind === 'graft') {
    return utf8FieldBytes((entry as RPC.ControlGraft).topicID);
  }
  const e = entry as RPC.ControlPrune;
  let len = utf8FieldBytes(e.topicID) + (e.backoff !== undefined ? 11 : 0);
  for (const peer of e.peers ?? []) {
    len += rpcFieldBytes(
      bytesFieldBytes(peer.peerID) + bytesFieldBytes(peer.signedPeerRecord),
    );
  }
  return len;
}

function estimateRpcBytes(rpc: RPC): number {
  let total = 0;
  for (const sub of rpc.subscriptions ?? []) {
    total += rpcFieldBytes(estimateSubOptsBytes(sub));
  }
  for (const msg of rpc.messages ?? []) {
    total += rpcFieldBytes(estimateMessageBytes(msg));
  }
  if (rpc.control != null) {
    let ctrlBytes = 0;
    for (const kind of ['ihave', 'iwant', 'graft', 'prune', 'idontwant'] as const) {
      for (const entry of rpc.control[kind] ?? []) {
        ctrlBytes += rpcFieldBytes(estimateControlEntryBytes(kind, entry));
      }
    }
    if (ctrlBytes > 0) total += GOSSIPSUB_CONTROL_FIELD_BYTES + ctrlBytes;
  }
  return total;
}

function ensureRpcControl(rpc: RPC): RPC & { control: NonNullable<RPC['control']> } {
  if (rpc.control == null) {
    rpc.control = {
      ihave: [],
      iwant: [],
      graft: [],
      prune: [],
      idontwant: [],
    };
  }
  return rpc as RPC & { control: NonNullable<RPC['control']> };
}

/**
 * Splits an outbound GossipSub RPC whose protobuf encoding exceeds `limit`
 * (4 MiB for `it-length-prefixed`) into smaller RPCs that each fit, matching
 * go-libp2p-pubsub's `fragmentRPC` so published npm consumers do not rely on a
 * monorepo-only Yarn patch to `@libp2p/gossipsub`.
 *
 * @internal
 */
export function fragmentGossipSubRpc(
  rpc: RPC,
  limit: number = MAX_GOSSIPSUB_RPC_BYTES,
): { rpcs: RPC[]; dropped: number } {
  const rpcs: RPC[] = [];
  let current: RPC | undefined;
  let size = 0;
  let dropped = 0;
  const target = (bytes: number, control: boolean): RPC | undefined => {
    const header =
      control && current?.control === undefined
        ? GOSSIPSUB_CONTROL_FIELD_BYTES
        : 0;
    if (current !== undefined && size + header + bytes <= limit) {
      size += header + bytes;
      return current;
    }
    const alone = (control ? GOSSIPSUB_CONTROL_FIELD_BYTES : 0) + bytes;
    if (alone > limit) {
      dropped++;
      return undefined;
    }
    current = { subscriptions: [], messages: [] };
    rpcs.push(current);
    size = alone;
    return current;
  };
  for (const subscription of rpc.subscriptions ?? []) {
    target(
      rpcFieldBytes(estimateSubOptsBytes(subscription)),
      false,
    )?.subscriptions.push(subscription);
  }
  for (const message of rpc.messages ?? []) {
    target(
      rpcFieldBytes(estimateMessageBytes(message)),
      false,
    )?.messages.push(message);
  }
  if (rpc.control != null) {
    for (const kind of ['ihave', 'iwant', 'graft', 'prune', 'idontwant'] as const) {
      for (const entry of rpc.control[kind] ?? []) {
        const out = target(
          rpcFieldBytes(estimateControlEntryBytes(kind, entry)),
          true,
        );
        if (out !== undefined) {
          (ensureRpcControl(out).control[kind] as unknown[]).push(entry);
        }
      }
    }
  }
  return { rpcs, dropped };
}

function wrapGossipSubSendRpc(service: unknown): void {
  if (
    typeof service !== 'object' ||
    service === null ||
    wrappedGossipSubServices.has(service)
  ) {
    return;
  }
  const target = service as {
    sendRpc?: (id: string, rpc: RPC) => boolean;
    streamsOutbound?: Map<string, unknown>;
    control?: Map<string, unknown>;
    gossip?: Map<string, unknown>;
    piggybackControl?: (id: string, outRpc: RPC, ctrl: unknown) => void;
    piggybackGossip?: (id: string, outRpc: RPC, ihave: unknown) => void;
    log?: { error?: (...args: unknown[]) => void };
  };
  if (typeof target.sendRpc !== 'function') return;
  wrappedGossipSubServices.add(service);
  const originalSendRpc = target.sendRpc;
  target.sendRpc = function sendFragmentedRpc(id: string, rpc: RPC): boolean {
    if (!this.streamsOutbound?.get(id)) {
      return originalSendRpc.call(this, id, rpc);
    }
    const ctrl = this.control?.get(id);
    if (ctrl != null && typeof this.piggybackControl === 'function') {
      this.piggybackControl(id, rpc, ctrl);
      this.control?.delete(id);
    }
    const ihave = this.gossip?.get(id);
    if (ihave != null && typeof this.piggybackGossip === 'function') {
      this.piggybackGossip(id, rpc, ihave);
      this.gossip?.delete(id);
    }
    const restorePending = () => {
      if (ctrl != null && this.control && !this.control.has(id)) {
        this.control.set(id, ctrl);
      }
      if (ihave != null && this.gossip && !this.gossip.has(id)) {
        this.gossip.set(id, ihave);
      }
    };
    if (estimateRpcBytes(rpc) <= MAX_GOSSIPSUB_RPC_BYTES) {
      const ok = originalSendRpc.call(this, id, rpc);
      if (!ok) restorePending();
      return ok;
    }
    const { rpcs, dropped } = fragmentGossipSubRpc(
      rpc,
      MAX_GOSSIPSUB_RPC_BYTES,
    );
    if (dropped > 0) {
      this.log?.error?.(
        'Cannot send %d RPC entries longer than %d bytes to %s',
        dropped,
        MAX_GOSSIPSUB_RPC_BYTES,
        id,
      );
    }
    for (const part of rpcs) {
      if (!originalSendRpc.call(this, id, part)) {
        restorePending();
        return false;
      }
    }
    return dropped === 0;
  };
}

/** @internal */
export function fragmentedGossipsub(
  opts?: Partial<GossipsubOpts>,
): ReturnType<typeof gossipsub> {
  const factory = gossipsub(opts);
  return ((components: Parameters<typeof factory>[0]) => {
    const service = factory(components);
    wrapGossipSubSendRpc(service);
    return service;
  }) as ReturnType<typeof gossipsub>;
}

/**
 * Project-local ICE-server interface used in place of the DOM lib's
 * `RTCIceServer` so consumers don't need `lib: ["DOM"]` in their tsconfig
 * (especially Node-only consumers of `peerborne-node.ts`). The shape
 * mirrors the subset of WebIDL `RTCIceServer` peerborne actually reads
 * and forwards into libp2p's webRTC transport configuration.
 *
 * Structurally compatible with `RTCIceServer` in browser environments, so
 * values typed as `IceServer` can be cast to `RTCIceServer[]` at the
 * libp2p call site without runtime conversion.
 */
export interface IceServer {
  /** A single STUN/TURN URL or a list of URLs for this server entry. */
  urls: string | string[];
  /** Username for TURN authentication. Optional. */
  username?: string;
  /** Credential (typically a shared secret / password) for TURN
   *  authentication. Optional. */
  credential?: string;
}

/**
 * Default list of free public STUN servers used to populate the WebRTC
 * `iceServers` configuration when none is provided by the consumer.
 *
 * STUN lets peers discover their public IP/port mapping so they can attempt
 * direct browser-to-browser WebRTC connections without depending on a
 * Circuit Relay for data forwarding (issue #236, layered NAT-traversal phase 3).
 *
 * The list is intentionally kept small (3-4 servers across multiple operators)
 * so we get redundancy without flooding ICE gathering with redundant probes.
 *
 * **Privacy note:** Using these defaults discloses each peer's public
 * IP/port mapping (and approximate location/ISP) to the listed third-party
 * STUN operators. Privacy-sensitive deployments should pass `[]` to disable
 * STUN entirely, or supply their own self-hosted STUN/TURN endpoints via
 * the `webrtcIceServers` parameter.
 *
 * Sources:
 * - Google: `stun.l.google.com:19302` -- the de-facto reference public STUN
 *   server, widely used in WebRTC examples and production apps.
 * - Cloudflare: `stun.cloudflare.com:3478` -- operated by Cloudflare's
 *   public WebRTC infra; geographically diverse from Google's anycast.
 * - Twilio (Mozilla-style fallback): `global.stun.twilio.com:3478` --
 *   commonly recommended free public STUN endpoint.
 */
export const DEFAULT_WEBRTC_ICE_SERVERS: ReadonlyArray<Readonly<IceServer>> =
  Object.freeze([
    Object.freeze({ urls: 'stun:stun.l.google.com:19302' }),
    Object.freeze({ urls: 'stun:stun1.l.google.com:19302' }),
    Object.freeze({ urls: 'stun:stun.cloudflare.com:3478' }),
    Object.freeze({ urls: 'stun:global.stun.twilio.com:3478' }),
  ]);

/**
 * Inbound connections per second that the default configs accept from one
 * host, in place of libp2p's default of 5.
 *
 * libp2p attributes a relayed connection to the relay's host, so every peer
 * that arrives through one relay shares this budget. With the libp2p default,
 * a sixth peer joining or reconnecting through a relay in the same second is
 * refused, and its Noise handshake times out. libp2p still refuses inbound
 * connections while `maxIncomingPendingConnections` (10) upgrades are pending,
 * and beyond `maxConnections`.
 */
export const DEFAULT_INBOUND_CONNECTION_THRESHOLD = 128;

/**
 * Returns a deep-enough copy of an {@link IceServer} so callers can hand the
 * result to libp2p (which expects a mutable `RTCIceServer`) without sharing
 * any inner references with the source object.
 *
 * In particular:
 * - the top-level object is a fresh `{ ...server }` so mutating fields like
 *   `username`/`credential` on the copy cannot affect the source;
 * - if `urls` is an array, it is copied to a fresh array so `push()`/`splice()`
 *   on the copy cannot affect the source's URL list (a single `string` value
 *   is immutable, so it is forwarded as-is).
 *
 * `credential` is a `string` in the project-local {@link IceServer} shape
 * (and strings are immutable), so no nested copy is needed there.
 *
 * Exported so {@link defaultNodeConfig} (and any future config helpers) can
 * share the same defensive-copy behavior.
 */
export const cloneIceServer = (server: Readonly<IceServer>): IceServer => {
  const clone: IceServer = { ...server };
  if (Array.isArray(server.urls)) {
    clone.urls = [...server.urls];
  }
  return clone;
};

/**
 * Freezes an {@link IceServer} and any nested mutable structures it owns so
 * the returned value is safe to expose to consumers as deeply-immutable.
 *
 * `Object.freeze` is shallow, so without also freezing the nested `urls`
 * array (when present) a caller could still mutate it through the exposed
 * reference. This helper closes that gap. `urls` as a plain `string` and
 * the `string` `credential`/`username` fields are already immutable and
 * need no extra handling.
 *
 * Mutates the input in place (then returns it) -- callers should pair it
 * with {@link cloneIceServer} when they need to freeze a copy without
 * affecting the source.
 *
 * Exported so {@link defaultNodeConfig} (and any future config helpers) can
 * share the same deep-freeze behavior.
 */
export const freezeIceServer = (server: IceServer): Readonly<IceServer> => {
  if (Array.isArray(server.urls)) {
    Object.freeze(server.urls);
  }
  return Object.freeze(server);
};

/**
 * Internal helper: resolve the source ICE-server list (override or frozen
 * defaults) and produce a deeply-frozen, defensively-cloned `exposed` view
 * suitable for assigning to `config.webrtcIceServers`.
 *
 * Returning both halves lets the caller hand out fresh per-transport copies
 * of `sourceIceServers` (via `cloneIceServer`) without re-deriving the
 * source, while sharing the deep-freeze/clone setup between the browser
 * (`defaultConfig`) and Node (`defaultNodeConfig`) defaults so they cannot
 * drift over time.
 *
 * Not exported from the package barrel: this is an implementation detail of
 * the default config builders.
 */
export function resolveIceServers(override?: ReadonlyArray<Readonly<IceServer>>): {
  sourceIceServers: ReadonlyArray<Readonly<IceServer>>;
  exposedIceServers: ReadonlyArray<Readonly<IceServer>>;
} {
  const sourceIceServers = override ?? DEFAULT_WEBRTC_ICE_SERVERS;
  const exposedIceServers: ReadonlyArray<Readonly<IceServer>> = Object.freeze(
    sourceIceServers.map((server) => freezeIceServer(cloneIceServer(server))),
  );
  return { sourceIceServers, exposedIceServers };
}

/**
 * Options for {@link defaultConfig} and `defaultNodeConfig`.
 */
export interface DefaultConfigOptions {
  /**
   * Dial loopback, private, link-local and other non-public addresses that
   * peers advertise, as LAN deployments and local development against a
   * relay on `127.0.0.1` need. In browsers it also dials insecure `/ws`
   * WebSocket addresses. It sets {@link PeerborneConfig.allowLocalNetworkDials}
   * and a connection gater that admits every address.
   *
   * **Warning:** a remote peer can then make this node connect to any address
   * it advertises, including services on the local host or network.
   *
   * @default false
   */
  allowLocalNetworkDials?: boolean;
}

/**
 * Default peerborne config to use if none is provided.
 *
 * Browser only: it stores blocks and data in IndexedDB, so `initialize()`
 * rejects with `indexedDB is not defined` under Node.js. Use
 * `defaultNodeConfig` from `@peerborne/core/node` in Node.js.
 *
 * Note: This is a browser-compatible default. It does not include mDNS
 *       (which requires the Node-only `dgram` module). Without bootstrap
 *       nodes this node will be in a swarm of one; use
 *       `peerborne.connect()` or pass bootstrap addresses to join peers.
 *
 * Dials keep libp2p's browser connection gater, which refuses private and
 * loopback addresses and insecure `/ws` WebSockets, unless
 * {@link DefaultConfigOptions.allowLocalNetworkDials} is set.
 *
 * @param bootstrapConfig Bootstrap peer list to seed peer discovery.
 * @param webrtcIceServers Optional override for the WebRTC ICE server list.
 *   When undefined, {@link DEFAULT_WEBRTC_ICE_SERVERS} is used so peers can
 *   discover their public address mappings via STUN without relying on relay
 *   infrastructure for data plane forwarding.
 * @param options Dial policy options.
 */
export const defaultConfig = (
  bootstrapConfig: BootstrapInit,
  webrtcIceServers?: ReadonlyArray<Readonly<IceServer>>,
  options: DefaultConfigOptions = {},
) => {
  // Resolve the source list and a deeply-frozen exposed view in one place so
  // the browser and Node defaults stay in sync. Each transport below still
  // gets its own fresh `cloneIceServer`-deep-cloned copy of `sourceIceServers`
  // so mutations never leak between transport state and `config.webrtcIceServers`.
  const { sourceIceServers, exposedIceServers } = resolveIceServers(webrtcIceServers);
  return ({
    // Helia configuration (ref: https://gist.github.com/bellbind/23ad8d6e3a1509335253ff074fcd3cb6)
    helia: {
      blockstore: new IDBBlockstore('/peerborne-blocks'),
      datastore: new IDBDatastore('/peerborne-data'),
      libp2p: {
        // https://github.com/ipfs/helia/blob/main/packages/libp2p/src/utils/libp2p-defaults.browser.ts
        addresses: {
          listen: ['/p2p-circuit', '/webrtc', '/wss', '/ws'],
        },
        transports: [
          circuitRelayTransport({
            reservationConcurrency: 1,
          }),
          webSockets(),
          // Pass STUN servers so RTCPeerConnection can gather server-reflexive
          // candidates and attempt direct connections without relay forwarding.
          // Each transport gets its own fresh mutable copy (with each server
          // object also deep-enough-cloned via `cloneIceServer`) to avoid
          // aliasing with the array exposed on `config.webrtcIceServers` below.
          // Cast to `RTCIceServer[]` only at the libp2p call site so the
          // public peerborne API stays free of DOM lib types.
          webRTC({ rtcConfiguration: { iceServers: sourceIceServers.map(cloneIceServer) as RTCIceServer[] } }),
          webRTCDirect({ rtcConfiguration: { iceServers: sourceIceServers.map(cloneIceServer) as RTCIceServer[] } }),
          webTransport(),
        ],
        connectionEncrypters: [noise()],
        streamMuxers: [yamux()],
        connectionManager: {
          inboundConnectionThreshold: DEFAULT_INBOUND_CONNECTION_THRESHOLD,
        },
        // @libp2p/bootstrap rejects an empty list during construction. A
        // brand-new/offline swarm is valid, so omit that discovery service
        // until at least one bootstrap address is configured.
        peerDiscovery: [
          ...(hasBootstrapPeers(bootstrapConfig) ? [bootstrap(bootstrapConfig)] : []),
          pubsubPeerDiscovery({
            topics: [DEFAULT_PEER_DISCOVERY_TOPIC],
          }),
        ],
        services: {
          identify: identify(),
          dcutr: dcutr(),
          autoNAT: autoNAT(),
          // Required capability for the Kademlia DHT service in libp2p v3.
          ping: ping(),
          pubsub: fragmentedGossipsub({
            allowPublishToZeroTopicPeers: true,
            runOnLimitedConnection: true,
            emitSelf: false,
            canRelayMessage: true,
            globalSignaturePolicy: 'StrictSign',
            scoreParams: { IPColocationFactorWeight: 0 },
          }),
          dht: kadDHT({
            clientMode: true,
            validators: { ipns: ipnsValidator },
            selectors: { ipns: ipnsSelector },
          }),
        },
        connectionGater: {
          denyDialMultiaddr:
            options.allowLocalNetworkDials === true
              ? async () => false
              : denyBrowserLocalNetworkDial,
        },
      },
    },

    ...defaultDocumentPubsubConfig(),
    ...(options.allowLocalNetworkDials === true && {
      allowLocalNetworkDials: true,
    }),
    webrtcIceServers: exposedIceServers,
  // Cast required: libp2p sub-dependency types have version mismatches that prevent structural compatibility
  } as unknown as PeerborneConfig);
};

/**
 * PeerborneConfig is a settings object for peerborne.
 */
export interface PeerborneConfig {
  /** Opt-in independent durable admission for legacy BeeKEM documents. */
  beekemForkStore?: DurableBeeKEMForkStore;

  /** Writer identities trusted out of band for a first network load. */
  resolveTrustedDocumentWriters?: (
    documentPath: string,
  ) => readonly unknown[] | Promise<readonly unknown[]>;

  /**
   * Atomic, locally trusted control/group commitments for network loads.
   * Required when serving or loading V4 state. The loader captures one tuple
   * before probing; a missing or invalid tuple rejects the load.
   * This callback does not derive trust from a peer's response.
   */
  resolveLoadSecurityCommitments?: (
    documentPath: string,
  ) => LoadSecurityCommitments | Promise<LoadSecurityCommitments>;

  /**
   * Configuration for Helia/libp2p.
   *
   * Helia 7 accepts libp2p creation options here, not an already-created
   * libp2p node.
   *
   * Unless `libp2p.privateKey` is set, one running instance uses the libp2p
   * key persisted in `datastore`, claimed with a Web Lock for IndexedDB
   * datastores, and every other concurrent instance, such as a second browser
   * tab, starts with a new Ed25519 key. Stopping the Helia node releases the
   * claim. Never set one key in two instances running at once.
   */
  helia?: HeliaInit & {
    libp2p?: CreateLibp2pOptions<ServiceMap>;
    bitswap?: BitswapOptions;
  };

  /**
   * Prefix to apply to document pubsub topics.
   *
   * Defaults to {@link DEFAULT_DOCUMENT_TOPIC_PREFIX} to namespace document
   * traffic on the pubsub mesh. Topic names are routing labels, not
   * authentication; wire decoding and admission checks remain mandatory.
   *
   * Set to an empty string (`''`) to disable prefixing; topic strings
   * will be the bare document path. Every peer sharing a document must use
   * the same prefix.
   *
   * @default DEFAULT_DOCUMENT_TOPIC_PREFIX
   */
  pubsubDocumentPrefix: string;

  /**
   * Enable GossipSub topic validators for transport-level authorization
   * enforcement and peer scoring. They are installed during activation and
   * removed during close(). The application receiver still validates messages
   * when this optional transport check is disabled.
   *
   * Validators check writer signatures, so this setting has no effect when
   * {@link enableSigning} is false.
   *
   * A node stops forwarding every frame its validator does not accept at
   * once, including honest frames beyond its receive budget during a burst
   * and frames from a writer whose ACL change it has not applied yet. Keyless
   * relays forward all frames regardless. The default configs set no GossipSub
   * topic score parameters, so a rejection lowers no peer score unless the
   * application adds them.
   *
   * @default false
   */
  enableTopicValidators?: boolean;

  /**
   * Enable application-level signing for ordinary sync and snapshots.
   * Initial network loads, security advertisements, invitation catch-up, and
   * BeeKEM membership operations are always signed and verified, regardless
   * of this setting. Invitation creation and acceptance reject when it is
   * false.
   *
   * **WARNING: With `false`, ordinary sync and snapshot signatures are not
   * checked, so any peer that can decrypt document traffic can forge ordinary
   * changes. Only use it in trusted development or testing environments.**
   *
   * @default true
   */
  enableSigning?: boolean;

  /**
   * Configuration for history compaction.
   * When provided with `enabled: true`, the document will periodically
   * create snapshot nodes to compact the Merkle-DAG change history.
   */
  compaction?: Partial<CompactionConfig>;

  /**
   * Automatic catch-up for default (non-coordinated) documents. An open
   * document sends the existing signed sync request when it opens, when a
   * peer subscribed to its topic connects, when the CRDT waits for missing
   * dependencies, when a frame names a change that cannot be fetched, when a
   * member advertises a head it lacks, one to two seconds after a frame adds
   * a change, and every 30-60 s. The request after a frame names the change,
   * so its author's `deliveryFailure` clears even when the frame reached
   * members only through a relay. A gap that outlives
   * a request is repaired with the authenticated V4 load path when the CRDT
   * itself shows the gap, two members advertise the same head, or the
   * connected sole writer sends a fresh signed advertisement. This requires
   * `resolveLoadSecurityCommitments` and keeps every load quorum rule.
   * Observe it with `document.antiEntropyStatus` and
   * `document.subscribeToAntiEntropy()`.
   *
   * Pass `{ enabled: false }` to disable it. Default: enabled.
   */
  antiEntropy?: Partial<AntiEntropyConfig>;

  /**
   * Enable network statistics tracking.
   * When true, a `NetworkStats` counter container is created and accessible
   * via `peerborne.networkStats`. Callers must invoke `record*()` methods
   * explicitly; automatic event wiring will be added in a follow-up.
   *
   * Default: false.
   */
  enableNetworkStats?: boolean;

  /**
   * Optional override for the WebRTC ICE server list used by the `webRTC()`
   * and `webRTCDirect()` transports. When undefined, the built-in
   * {@link DEFAULT_WEBRTC_ICE_SERVERS} list (Google + Cloudflare + Twilio
   * public STUN endpoints) is used so peers can discover their public
   * address mappings without depending on Circuit Relay for the data plane.
   *
   * **Privacy note:** Using the public STUN defaults discloses each peer's
   * public IP/port mapping to the third-party STUN operators. For
   * privacy-sensitive deployments, pass `[]` to disable STUN entirely (e.g.
   * for fully-internal LAN deployments where mDNS is sufficient), or supply
   * self-hosted STUN/TURN servers.
   *
   * Note: this field is informational once the libp2p config has already
   * been built by {@link defaultConfig}; to actually change the ICE
   * configuration, pass the override into `defaultConfig(bootstrap, ice)`
   * (or `getDefaultConfig(ice)`) so it is wired into the transports at
   * construction time.
   *
   * @default DEFAULT_WEBRTC_ICE_SERVERS
   */
  webrtcIceServers?: ReadonlyArray<Readonly<IceServer>>;

  /**
   * Let the background upgrade of a relayed connection dial loopback,
   * private, link-local and other non-public addresses the peer advertises.
   * Otherwise the upgrade dials only public addresses. The libp2p connection
   * gater still decides every other dial; `defaultConfig` and
   * `defaultNodeConfig` set this field together with a gater that admits
   * every address when called with
   * {@link DefaultConfigOptions.allowLocalNetworkDials}.
   *
   * @default false
   */
  allowLocalNetworkDials?: boolean;

  /**
   * Require Q distinct trusted signing authorities to agree on one V4
   * security-state and response-manifest digest. Every vote and selected
   * response must match the locally captured trust tuple and fresh request
   * challenge. An explicit Q is a hard floor, independent of peer
   * availability. Distinct transport identities do not create extra votes.
   *
   * The digest covers the served frontier, every change CID with its kind and
   * edges, the snapshot's state bytes and boundary, and keychain changes. It
   * does not cover inline payloads, which quorum-bound loads discard before
   * fetching each CID-addressed block, or who signed the snapshot, so holders
   * with the same state agree. On a first load, the selected response's
   * snapshot must still be signed by a writer that its CID-validated writer
   * blocks establish, checked before any state is applied.
   *
   * When the trusted writer set captured for the load (the existing writer
   * ACL, or `resolveTrustedDocumentWriters` on a first load) has exactly one
   * authority, a second agreeing authority cannot exist. One valid response
   * from that authority is accepted, from any of its devices, and
   * {@link loadQuorumAllowSinglePeer} is not needed. Devices that advertise
   * different states are out of sync rather than equivocating: the state most
   * of them advertise is loaded first and each other state is a fallback
   * bound to its own digest. Live sync then merges the rest. Documents with
   * two or more trusted writers keep the Q-of-K quorum.
   *
   * Setting false permits selection of one trusted signed V4 response while
   * retaining challenge, tuple, and frontier validation. It provides no
   * independent corroboration and never permits unsigned bootstrap.
   *
   * @default true
   */
  loadQuorumEnabled?: boolean;

  /**
   * Maximum number of peers to probe in parallel for the initial-load
   * advertisement step. The effective K is
   * `min(loadQuorumK, knownPeers.length)`, so no more distinct peers are
   * selected than are currently known.
   *
   * When three peers are known, the default of 3 paired with the default Q
   * requires two matching votes while limiting open latency and bandwidth.
   * That numerical majority does not establish Byzantine fault tolerance
   * without corresponding peer identity, selection, and authentication
   * assumptions.
   *
   * @default 3
   */
  loadQuorumK?: number;

  /**
   * Minimum number of accepted votes that must agree on the same negotiated
   * advertisement digest. Together, {@link loadQuorumK} and this value define
   * the configured Q-of-K policy. Once at least one peer is known, an explicit
   * Q is a hard trust floor: if fewer than Q peers can be probed, loading fails
   * closed instead of reducing Q to the currently reachable cohort. With no
   * known peers (`effectiveK = 0`), the loader retains its new-document/no-peer
   * skip path because there is no remote state to accept.
   *
   * When Q is omitted, it is the strict numerical majority
   * `Math.floor(effectiveK / 2) + 1`, derived from the effective K after
   * limiting the configured K to the known-peer count. Votes count distinct
   * writer authorities, so a document with one trusted writer instead
   * accepts one response from any of its devices (see
   * {@link loadQuorumEnabled}). An explicit Q above 1 still applies to such a
   * document and cannot be met by it.
   *
   * Worked examples (`effectiveK -> default Q`):
   *   - effectiveK=1 -> Q=1 (single-peer pass-through; requires
   *     `loadQuorumAllowSinglePeer: true`)
   *   - effectiveK=2 -> Q=2 (both peers must agree)
   *   - effectiveK=3 -> Q=2
   *   - effectiveK=4 -> Q=3
   *   - effectiveK=5 -> Q=3
   *   - effectiveK=7 -> Q=4
   *
   * An explicit valid Q is used as configured, even when it is not a majority
   * of K. It is also preserved when a partition lowers the effective K, which
   * makes the load fail closed if Q can no longer be reached. Choosing Q=1 or
   * another non-majority threshold provides only that amount of agreement and
   * must not be interpreted as Byzantine-majority protection.
   *
   * @default Math.floor(effectiveK / 2) + 1
   */
  loadQuorumQ?: number;

  /**
   * Per-peer timeout (milliseconds) for the initial-load quorum
   * advertisement probes. A peer that does not respond within this window
   * is recorded as a non-vote (NOT a disagreement); see
   * `load-quorum.ts::decideLoadQuorum` for the distinction.
   *
   * Default chosen to be larger than typical RTT + protocol-negotiation
   * latency on a wide-area mesh, but small enough that a partitioned peer
   * does not stall document open by more than ~5 seconds.
   *
   * A load response is not held to this fixed total. The loader waits this
   * long for its first bytes and again after each chunk, and stops reading
   * once the bytes received fall behind 128 KiB/s: after the first bytes, the
   * response may take this long plus 1 s for each 128 KiB. One peer's
   * snapshot-load and doc-load together may take twice this plus 80 s, the
   * time 10 MiB takes at that rate. A responder allows itself this long before
   * its first response byte, and then this long plus 1 s for each 128 KiB it
   * writes.
   *
   * @default 5000
   */
  loadQuorumTimeoutMs?: number;

  /**
   * Allow the initial-load quorum gate to pass with a single responding
   * peer when the effective K is 1.
   *
   * Effective K can resolve to 1 because only one peer is known, or because
   * `loadQuorumK` is configured as 1 even when multiple peers are known. When
   * this flag is `true`, the loader may accept the sole probed peer's
   * negotiated advertisement and proceed with the full load. An explicit
   * Q greater than 1 remains a hard floor and is not overridden by this flag.
   *
   * **Trust caveat:** with K=1 there is no second opinion, so this flag
   * selects single-peer trust semantics regardless of which advertisement
   * protocol is negotiated. A warning is logged when this path is taken.
   *
   * When `false` (the default), any effective-K=1 load of a document with
   * two or more trusted writers fails with `LoadQuorumFailedError`. Callers
   * that intentionally use one probe should either disable the quorum gate or
   * enable this flag and accept the warning. A document with one trusted
   * writer does not need this flag (see {@link loadQuorumEnabled}).
   *
   * @default false
   */
  loadQuorumAllowSinglePeer?: boolean;

  /**
   * Optional callback to validate document paths before creation.
   *
   * Called when `open()` determines the document is new (i.e., `load()` returned
   * false -- no peers could provide the document). Note that `load()` can also
   * return false during network partitions when peers are unavailable.
   *
   * Validation runs before pubsub subscription and protocol handler registration,
   * so rejected paths never temporarily join the topic.
   *
   * - If the callback returns `false`, `open()` throws
   *   `new Error('Document path "<path>" is not allowed for the current user')`.
   * - If the callback throws, `open()` rethrows the error as-is (if it is
   *   already an `Error`) or wraps it via `new Error(String(err))`.
   *
   * May return a boolean or a Promise<boolean> for async validation.
   * Return `true` to allow creation, `false` to reject it.
   * When absent, all document paths are allowed.
   *
   * @param documentPath The path of the document being created.
   * @param userPublicKey The public key of the current user.
   */
  validateDocumentPath?: (documentPath: string, userPublicKey: unknown) => boolean | Promise<boolean>;
}

/**
 * Default bootstrap configuration to use if none is provided.
 *
 * @param clientAddresses The list of bootstrap addresses to use.
 * @returns A BootstrapInit object with the provided addresses.
 */
export const defaultBootstrapConfig = (clientAddresses: string[]) =>
  ({
    list: clientAddresses,
  } as BootstrapInit);

/**
 * Returns a fresh default config with no bootstrap peers.
 *
 * Use this as a starting point for browser applications. Connect to peers
 * after initialization via `peerborne.connect([relayMultiaddr])`.
 *
 * For configs with bootstrap peers baked in, use
 * `defaultConfig(defaultBootstrapConfig(['/ip4/.../ws/p2p/...']))` instead.
 *
 * Each call creates new IDB-backed blockstore/datastore instances so callers
 * can safely mutate the returned config without leaking state across
 * consumers. For shared/reused configs, store the result in a variable.
 *
 * **Note:** Lazily instantiated -- safe to import in Node.js test environments
 * that lack IndexedDB as long as the function is not called.
 *
 * @param webrtcIceServers Optional override for the WebRTC ICE server list.
 *   When undefined, {@link DEFAULT_WEBRTC_ICE_SERVERS} is used.
 * @param options Dial policy options.
 */
export function getDefaultConfig(
  webrtcIceServers?: ReadonlyArray<Readonly<IceServer>>,
  options?: DefaultConfigOptions,
): PeerborneConfig {
  return defaultConfig(defaultBootstrapConfig([]), webrtcIceServers, options);
}
