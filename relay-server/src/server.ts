import { createLibp2p } from 'libp2p'
import { autoNAT } from '@libp2p/autonat'
import { identify } from '@libp2p/identify'
import { noise } from '@chainsafe/libp2p-noise'
import { yamux } from '@chainsafe/libp2p-yamux'
import { gossipsub } from '@libp2p/gossipsub'
import { webSockets } from '@libp2p/websockets'
import { tcp } from '@libp2p/tcp'
import { pubsubPeerDiscovery } from '@libp2p/pubsub-peer-discovery'
import { circuitRelayServer } from '@libp2p/circuit-relay-v2'
import * as fs from 'node:fs'
import type * as net from 'node:net'
import * as path from 'node:path'

import { AutoTopicRegistry } from './auto-topic-registry.js'
import {
  listenAddresses,
  loadConfig,
  type RelayConfig,
} from './config.js'
import { denyLocalNetworkDial } from './dial-policy.js'
import { guardDiscoveryTopic } from './discovery-topic.js'
import { loadOrCreateRelayIdentity } from './identity.js'
import { IntervalGate } from './interval-gate.js'
import {
  circuitRelayServerOptions,
  relayPubsubOptions,
} from './libp2p-options.js'
import { startReadinessServer } from './readiness.js'
import { releaseReservationsOnDisconnect } from './reservations.js'

export interface StartRelayServerOptions {
  readonly handleSignals?: boolean
}

export interface RelayServerHandle {
  readonly peerId: string
  stop(): Promise<void>
}

const WS_HANDSHAKE_TIMEOUT_MS = 5_000
const MAX_GOSSIPSUB_MCACHE_BYTES = 32 * 1024 * 1024

function boundedWebSockets(
  handshakeTimeoutMs = WS_HANDSHAKE_TIMEOUT_MS,
): ReturnType<typeof webSockets> {
  const factory = webSockets()
  return ((components: Parameters<typeof factory>[0]) => {
    const transport = factory(components)
    const originalCreateListener = transport.createListener.bind(transport)
    transport.createListener = (options) => {
      const listener = originalCreateListener(options) as ReturnType<
        typeof transport.createListener
      > & {
        server?: net.Server
      }
      const pendingSockets = new Set<net.Socket>()
      const tcpServer = listener.server
      if (tcpServer && typeof tcpServer.on === 'function') {
        tcpServer.on('connection', (socket: net.Socket) => {
          pendingSockets.add(socket)
          const timer = setTimeout(() => {
            pendingSockets.delete(socket)
            socket.destroy()
          }, handshakeTimeoutMs)
          timer.unref()
          const cleanup = () => {
            clearTimeout(timer)
            pendingSockets.delete(socket)
          }
          socket.once('readable', cleanup)
          socket.once('close', cleanup)
          socket.once('error', cleanup)
        })
      }
      const originalClose = listener.close.bind(listener)
      listener.close = async () => {
        for (const socket of pendingSockets) {
          socket.destroy()
        }
        pendingSockets.clear()
        return originalClose()
      }
      return listener
    }
    return transport
  }) as ReturnType<typeof webSockets>
}

export function guardRelayPubsubMemory(
  pubsub: unknown,
  isAllowedTopic: (topic: string) => boolean,
  maxCacheBytes = MAX_GOSSIPSUB_MCACHE_BYTES,
): void {
  if (typeof pubsub !== 'object' || pubsub === null) return
  const target = pubsub as {
    handleReceivedMessage?: (from: unknown, msg: { topic?: string }) => Promise<unknown>
    mcache?: {
      msgs: Map<string, { validated?: boolean; message?: { data?: Uint8Array } }>
      notValidatedCount: number
      put: (
        messageId: { msgIdStr: string },
        msg: { data?: Uint8Array },
        validated?: boolean,
      ) => boolean
      shift: () => void
      remove: (msgId: string) => unknown
    }
  }
  if (typeof target.handleReceivedMessage === 'function') {
    const originalHandle = target.handleReceivedMessage.bind(target)
    target.handleReceivedMessage = (from, msg) => {
      if (typeof msg?.topic !== 'string' || !isAllowedTopic(msg.topic)) {
        return Promise.resolve()
      }
      return originalHandle(from, msg)
    }
  }
  const mcache = target.mcache
  if (mcache && mcache.msgs instanceof Map && typeof mcache.put === 'function') {
    const sizes = new Map<string, number>()
    let totalBytes = 0
    const originalPut = mcache.put.bind(mcache)
    const originalShift = mcache.shift.bind(mcache)
    const originalRemove = mcache.remove.bind(mcache)
    mcache.put = (messageId, msg, validated = false) => {
      const inserted = originalPut(messageId, msg, validated)
      if (!inserted) return false
      const msgIdStr = messageId.msgIdStr
      const size = msg?.data?.byteLength ?? 0
      sizes.set(msgIdStr, size)
      totalBytes += size
      while (totalBytes > maxCacheBytes && mcache.msgs.size > 0) {
        const oldest = mcache.msgs.keys().next().value as string | undefined
        if (oldest === undefined) break
        const entry = mcache.msgs.get(oldest)
        mcache.msgs.delete(oldest)
        if (entry && !entry.validated && mcache.notValidatedCount > 0) {
          mcache.notValidatedCount--
        }
        totalBytes -= sizes.get(oldest) ?? 0
        sizes.delete(oldest)
      }
      return true
    }
    mcache.shift = () => {
      originalShift()
      for (const [id, size] of sizes) {
        if (!mcache.msgs.has(id)) {
          totalBytes -= size
          sizes.delete(id)
        }
      }
    }
    mcache.remove = (msgId: string) => {
      const removed = originalRemove(msgId)
      if (removed != null) {
        totalBytes -= sizes.get(msgId) ?? 0
        sizes.delete(msgId)
      }
      return removed
    }
  }
}

export async function startRelayServer(
  config: RelayConfig = loadConfig(),
  options: StartRelayServerOptions = {},
): Promise<RelayServerHandle> {
  const {
    peerDiscoveryTopic,
    topicAllowlist,
    maxAutoTopics,
    maxAutoTopicsPerPeer,
    extraTopics,
    maxConnections,
    allowLocalNetworkDials,
    relayLimits,
  } = config
  const configuredListeners = listenAddresses(config)
  const loopbackOnly =
    configuredListeners.length > 0 &&
    configuredListeners.every(
      (address) =>
        address.startsWith('/ip4/127.0.0.1/') ||
        address.startsWith('/ip6/::1/'),
    )
  const readinessHost = loopbackOnly
    ? configuredListeners.some((address) =>
        address.startsWith('/ip4/127.0.0.1/'),
      )
      ? '127.0.0.1'
      : '::1'
    : '0.0.0.0'
  const readiness = await startReadinessServer(
    config.readinessPort,
    readinessHost,
  )

  try {
    const privateKey = await loadOrCreateRelayIdentity(config.identityKeyPath)
    const libp2p = await createLibp2p({
      privateKey,
      addresses: {
        listen: configuredListeners,
      },
      transports: [
        boundedWebSockets(),
        tcp(),
      ],
      connectionEncrypters: [noise()],
      streamMuxers: [yamux()],
      connectionGater: {
        denyDialMultiaddr: allowLocalNetworkDials
          ? async () => false
          : denyLocalNetworkDial,
      },
      connectionManager: {
        maxConnections,
        inboundConnectionThreshold: Math.max(maxConnections, 128),
        maxIncomingPendingConnections: Math.max(maxConnections, 64),
      },
      services: {
        identify: identify(),
        autoNat: autoNAT(),
        relay: circuitRelayServer(circuitRelayServerOptions(config)),
        pubsub: gossipsub(relayPubsubOptions(config)),
        pubsubPeerDiscovery: pubsubPeerDiscovery({
          topics: [peerDiscoveryTopic],
        }),
      },
    })
    releaseReservationsOnDisconnect(libp2p)
    guardDiscoveryTopic(libp2p, peerDiscoveryTopic)

    libp2p.services.pubsub.subscribe(peerDiscoveryTopic)
    for (const topic of extraTopics) {
      if (topic !== peerDiscoveryTopic) {
        libp2p.services.pubsub.subscribe(topic)
      }
    }

    const permanentTopics = new Set<string>([
      peerDiscoveryTopic,
      ...extraTopics,
    ])
    const autoTopics = new AutoTopicRegistry({
      permanentTopics,
      allowlist: topicAllowlist,
      maxAutoTopics,
      maxAutoTopicsPerPeer,
    })
    guardRelayPubsubMemory(
      libp2p.services.pubsub,
      (topic) => permanentTopics.has(topic) || autoTopics.has(topic),
    )
    const autoTopicLimitWarning = new IntervalGate(60_000)

    const unsubscribeDynamicTopic = (topic: string): void => {
      libp2p.services.pubsub.unsubscribe(topic)
      console.log('Auto-unsubscribed from an inactive dynamic topic', {
        autoTopicCount: autoTopics.size,
      })
    }

    const reconcileDynamicTopic = (topic: string): void => {
      const subscribers = libp2p.services.pubsub.getSubscribers(topic)
      const action = autoTopics.reconcileTopic(
        topic,
        subscribers.map((peerId) => peerId.toString()),
      )
      if (action.action === 'unsubscribe') {
        unsubscribeDynamicTopic(topic)
      }
    }

    libp2p.services.pubsub.addEventListener(
      'subscription-change',
      (event: any) => {
        const { peerId, subscriptions } = event.detail
        for (const sub of subscriptions) {
          const action = autoTopics.subscriptionChanged(
            peerId.toString(),
            sub.topic,
            sub.subscribe,
          )
          if (action.action === 'skip') {
            if (
              action.reason === 'CapReached' ||
              action.reason === 'PeerCapReached'
            ) {
              if (autoTopicLimitWarning.open()) {
                console.warn('Auto-subscribe limit reached; requests ignored', {
                  reason: action.reason,
                  autoTopicCount: autoTopics.size,
                  maxAutoTopics,
                  maxAutoTopicsPerPeer,
                })
              }
            }
            continue
          }
          if (action.action === 'subscribe') {
            libp2p.services.pubsub.subscribe(sub.topic)
            console.log('Auto-subscribed to a dynamic topic', {
              autoTopicCount: autoTopics.size,
              maxAutoTopics,
            })
          } else if (action.action === 'unsubscribe') {
            unsubscribeDynamicTopic(sub.topic)
          }
        }
      },
    )

    const topicReconciliation = setInterval(() => {
      for (const topic of [...autoTopics.topics()]) {
        reconcileDynamicTopic(topic)
      }
    }, 30_000)
    topicReconciliation.unref()

    console.log('Subscribed to configured relay topics', {
      seedTopicCount: 1,
      extraTopicCount: extraTopics.length,
    })

    const peerId = libp2p.peerId.toString()
    const multiaddrs = libp2p.getMultiaddrs().map((ma) => ma.toString())
    const wsMultiaddr = multiaddrs.find((ma) => ma.includes('/ws/')) ?? multiaddrs[0]

    console.log('PeerId:', peerId)
    console.log('Multiaddrs:', multiaddrs)
    console.log('Circuit Relay limits:', {
      ...relayLimits,
      maxCircuitDataBytes: relayLimits.maxCircuitDataBytes.toString(),
    })

    const relayInfo = {
      peerId,
      multiaddrs,
      wsMultiaddr,
    }

    const sharedDir = '/shared'
    const outputPath = fs.existsSync(sharedDir)
      ? path.join(sharedDir, 'relay-info.json')
      : path.join(process.cwd(), 'relay-info.json')

    fs.writeFileSync(outputPath, JSON.stringify(relayInfo, null, 2))
    console.log('Relay info written to:', outputPath)
    readiness.markReady(peerId)

    libp2p.addEventListener('peer:connect', () => {
      console.log('Peer connected')
    })
    libp2p.addEventListener('peer:disconnect', (event) => {
      const disconnectedPeerId = event.detail.toString()
      console.log('Peer disconnected')
      for (const action of autoTopics.peerDisconnected(disconnectedPeerId)) {
        if (action.action === 'unsubscribe') {
          unsubscribeDynamicTopic(action.topic)
        }
      }
    })

    let stopping = false
    const stop = async () => {
      if (stopping) return
      stopping = true
      clearInterval(topicReconciliation)
      readiness.markNotReady()
      console.log('Shutting down relay server...')
      await libp2p.stop()
      await readiness.close()
    }

    if (options.handleSignals !== false) {
      const shutdown = () => {
        void stop().finally(() => process.exit(0))
      }
      process.once('SIGTERM', shutdown)
      process.once('SIGINT', shutdown)
    }
    return { peerId, stop }
  } catch (error) {
    readiness.markNotReady()
    await readiness.close()
    throw error
  }
}
