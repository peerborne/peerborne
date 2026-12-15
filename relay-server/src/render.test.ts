import { describe, expect, it, jest } from '@jest/globals'
import { loadRenderConfig, runRenderGateway, type RenderGatewayDeps } from './render.js'

const VALID_SECRET = 'A'.repeat(32)
const VALID_SEED = Buffer.alloc(32, 7).toString('base64')

describe('loadRenderConfig', () => {
  it('derives typed gateway and loopback relay configs without mutating process.env', () => {
    const before = { ...process.env }
    const config = loadRenderConfig({
      PORT: '10443',
      RELAY_GATEWAY_SECRET: VALID_SECRET,
      RELAY_IDENTITY_SEED: VALID_SEED,
      RELAY_PUBLIC_HOST: ' Relay.Example.ORG ',
    })

    expect(config.port).toBe(10443)
    expect(config.secret).toBe(VALID_SECRET)
    expect(config.publicHost).toBe('relay.example.org')
    expect(config.identityPath).toBe('/shared/relay-identity.key')
    expect(config.relayConfig.wsListen).toBe('/ip4/127.0.0.1/tcp/9001/ws')
    expect(config.relayConfig.tcpListen).toBe('/ip4/127.0.0.1/tcp/9002')
    expect(config.relayConfig.ipv6Enabled).toBe(false)
    expect(config.relayConfig.readinessPort).toBe(9000)
    expect(config.relayConfig.identityKeyPath).toBe('/shared/relay-identity.key')
    expect(process.env).toEqual(before)
  })

  it.each(['80', '9000', '9001', '9002', '70000', 'not-a-port'])(
    'rejects invalid PORT %s',
    (port) => {
      expect(() =>
        loadRenderConfig({
          PORT: port,
          RELAY_GATEWAY_SECRET: VALID_SECRET,
        }),
      ).toThrow('PORT must be an unreserved TCP port between 1024 and 65535')
    },
  )

  it('rejects short or malformed RELAY_GATEWAY_SECRET', () => {
    expect(() =>
      loadRenderConfig({
        PORT: '10000',
        RELAY_GATEWAY_SECRET: 'too-short',
      }),
    ).toThrow('RELAY_GATEWAY_SECRET must contain at least 32 random ASCII characters')
  })
})

describe('runRenderGateway', () => {
  it('starts exactly one relay server with typed config and shuts down cleanly', async () => {
    const stopRelay = jest.fn(async () => undefined)
    const closeGateway = jest.fn(async () => undefined)
    const mkdirMock = jest.fn(async () => undefined)
    const prepareIdentityMock = jest.fn(async () => undefined)
    const startRelayServerMock = jest.fn(async () => ({
      peerId: '12D3KooWTestRelay',
      stop: stopRelay,
    }))
    const startRelayGatewayMock = jest.fn(async () => ({
      port: 10000,
      close: closeGateway,
    }))
    const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {})

    try {
      const deps: RenderGatewayDeps = {
        mkdir: mkdirMock as unknown as RenderGatewayDeps['mkdir'],
        prepareRenderIdentity: prepareIdentityMock,
        startRelayServer: startRelayServerMock,
        startRelayGateway: startRelayGatewayMock,
      }

      const handle = await runRenderGateway(
        {
          PORT: '10000',
          RELAY_GATEWAY_SECRET: VALID_SECRET,
          RELAY_IDENTITY_SEED: VALID_SEED,
        },
        deps,
        { handleSignals: false },
      )

      expect(mkdirMock).toHaveBeenCalledTimes(1)
      expect(prepareIdentityMock).toHaveBeenCalledWith(VALID_SEED, '/shared/relay-identity.key')
      expect(startRelayServerMock).toHaveBeenCalledTimes(1)
      expect(startRelayServerMock.mock.calls[0]?.[1]).toEqual({ handleSignals: false })
      expect(startRelayGatewayMock).toHaveBeenCalledTimes(1)

      await handle.stop()
      expect(closeGateway).toHaveBeenCalledTimes(1)
      expect(stopRelay).toHaveBeenCalledTimes(1)
    } finally {
      logSpy.mockRestore()
    }
  })

  it('stops the relay server when gateway startup fails', async () => {
    const stopRelay = jest.fn(async () => undefined)
    const deps: RenderGatewayDeps = {
      mkdir: jest.fn(async () => undefined) as unknown as RenderGatewayDeps['mkdir'],
      prepareRenderIdentity: jest.fn(async () => undefined),
      startRelayServer: jest.fn(async () => ({
        peerId: '12D3KooWTestRelay',
        stop: stopRelay,
      })),
      startRelayGateway: jest.fn(async () => {
        throw new Error('gateway port in use')
      }),
    }

    await expect(
      runRenderGateway(
        {
          PORT: '10000',
          RELAY_GATEWAY_SECRET: VALID_SECRET,
          RELAY_IDENTITY_SEED: VALID_SEED,
        },
        deps,
        { handleSignals: false },
      ),
    ).rejects.toThrow('gateway port in use')
    expect(stopRelay).toHaveBeenCalledTimes(1)
  })
})
