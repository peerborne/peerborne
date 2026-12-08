import { describe, expect, test } from '@jest/globals'
import { multiaddr } from '@multiformats/multiaddr'
import { denyLocalNetworkDial, isLocalNetworkAddress } from '../dial-policy.js'
import { GatewayLimiter, demoGatewayLimits } from '../gateway-limits.js'

describe('relay outbound dial policy', () => {
  test.each([
    '/ip4/127.0.0.1/tcp/9001/ws',
    '/ip4/169.254.169.254/tcp/80/ws',
    '/ip4/10.0.0.1/tcp/9001/ws',
    '/ip6/::1/tcp/9001/ws',
    '/ip6/64:ff9b:1::7f00:1/tcp/9001/ws',
    '/dns/[::ffff:127.0.0.1]/tcp/9001/ws',
    '/dns4/localhost/tcp/9001/ws',
    '/dns4/metadata.google.internal/tcp/80/ws',
    '/dns4/printer.local/tcp/9001/ws',
  ])('refuses local/private address %s', async (addr) => {
    expect(isLocalNetworkAddress(multiaddr(addr))).toBe(true)
    expect(await denyLocalNetworkDial(multiaddr(addr))).toBe(true)
  })

  test.each([
    '/ip4/93.184.215.14/tcp/443/wss',
    '/dns4/relay.peerborne.io/tcp/443/wss',
  ])('permits public address %s', async (addr) => {
    expect(isLocalNetworkAddress(multiaddr(addr))).toBe(false)
    expect(await denyLocalNetworkDial(multiaddr(addr))).toBe(false)
  })
})

describe('GatewayLimiter eviction resistance', () => {
  test('rejected unseen clients above newClientsPerMinute do not evict tracked client quotas', () => {
    let now = 1_000
    const limits = {
      ...demoGatewayLimits,
      maxTrackedClients: 4,
      newClientsPerMinute: 2,
      attemptsPerClientPerMinute: 2,
      attemptsPerClientPerTenSeconds: 2,
    }
    const limiter = new GatewayLimiter(limits, () => now)

    const s1 = limiter.admit('203.0.113.1')
    expect(s1).toBeDefined()
    limiter.release(s1!)
    const s2 = limiter.admit('203.0.113.1')
    expect(s2).toBeDefined()
    limiter.release(s2!)
    // 203.0.113.1 has now exhausted its 2/min attempt quota
    expect(limiter.admit('203.0.113.1')).toBeUndefined()

    // Admit a second distinct client to reach newClientsPerMinute (2)
    const other = limiter.admit('203.0.113.2')
    expect(other).toBeDefined()
    limiter.release(other!)

    // Flood with 20 unseen IPs that are all rejected by newClientsPerMinute
    for (let i = 10; i < 30; i++) {
      expect(limiter.admit(`198.51.100.${i}`)).toBeUndefined()
    }

    // 203.0.113.1 must still be tracked and rejected
    expect(limiter.admit('203.0.113.1')).toBeUndefined()
  })
})
