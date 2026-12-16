import { BlockList, isIP } from 'node:net'
import type { CircuitRelayServerInit } from '@libp2p/circuit-relay-v2'
import type { GossipsubOpts } from '@libp2p/gossipsub'

import { listenAddresses, type RelayConfig } from './config.js'

/** GossipSub reads its colocation whitelist only through `has()`. */
class TrustedProxyAddresses extends Set<string> {
  readonly #ranges = new BlockList()

  constructor(entries: Iterable<string>) {
    super()
    for (const entry of entries) {
      const [address, prefix] = entry.split('/')
      if (prefix === undefined) {
        this.add(address)
        const family = isIP(address)
        if (family !== 0) {
          this.#ranges.addAddress(address, family === 4 ? 'ipv4' : 'ipv6')
        }
      } else {
        this.#ranges.addSubnet(
          address,
          Number(prefix),
          isIP(address) === 4 ? 'ipv4' : 'ipv6',
        )
      }
    }
  }

  override has(address: string): boolean {
    if (super.has(address)) return true
    const family = isIP(address)
    return (
      family !== 0 &&
      this.#ranges.check(address, family === 4 ? 'ipv4' : 'ipv6')
    )
  }
}

/**
 * Keep proxy transport addresses from becoming client Sybil identities.
 *
 * GossipSub penalizes many peer IDs sharing one source IP and retains scores
 * of disconnected peers for an hour, so behind a proxy every new browser
 * eventually falls below the graylist threshold and its subscriptions are
 * ignored. Proxied relays must enforce per-client limits at the proxy.
 */
export function relayPubsubOptions(config: RelayConfig): Partial<GossipsubOpts> {
  const options: Partial<GossipsubOpts> = {
    allowPublishToZeroTopicPeers: true,
    canRelayMessage: true,
    floodPublish: true,
    maxTopicBytesPerPeer: config.gossipsubMaxTopicBytesPerPeer,
    // Members the relay refuses to mesh with receive frames only by IWANT.
    Dhi: Math.max(config.maxConnections, 12),
  }
  if (config.trustedProxyIps === '*') {
    return { ...options, scoreParams: { IPColocationFactorWeight: 0 } }
  }
  const trusted = [...config.trustedProxyIps]
  const loopbackOnly = listenAddresses(config).every(
    (address) =>
      address.startsWith('/ip4/127.0.0.1/') || address.startsWith('/ip6/::1/'),
  )
  if (loopbackOnly) {
    // Only a local proxy, such as the Render gateway, can reach these listeners.
    trusted.push('127.0.0.1', '::1')
  }
  return trusted.length > 0
    ? {
        ...options,
        scoreParams: {
          IPColocationFactorWhitelist: new TrustedProxyAddresses(trusted),
        },
      }
    : options
}

/** Translate typed relay limits to the pinned Circuit Relay v2 API. */
export function circuitRelayServerOptions(
  config: RelayConfig,
): CircuitRelayServerInit {
  const { relayLimits } = config
  return {
    hopTimeout: relayLimits.hopTimeoutMs,
    reservations: {
      maxReservations: relayLimits.maxReservations,
      reservationTtl: relayLimits.reservationTtlMs,
      applyDefaultLimit: true,
      defaultDurationLimit: relayLimits.maxCircuitDurationMs,
      defaultDataLimit: relayLimits.maxCircuitDataBytes,
    },
    maxInboundHopStreams: relayLimits.maxInboundHopStreams,
    maxOutboundHopStreams: relayLimits.maxOutboundHopStreams,
    maxOutboundStopStreams: relayLimits.maxOutboundStopStreams,
  }
}
