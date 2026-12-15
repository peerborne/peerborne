import { mkdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadConfig, type RelayConfig } from './config.js'
import { gatewayLimitsFromEnv, type GatewayLimits } from './gateway-limits.js'
import { prepareRenderIdentity } from './render-identity.js'
import { startRelayGateway } from './relay-gateway.js'
import { startRelayServer } from './server.js'

const RENDER_IDENTITY_PATH = '/shared/relay-identity.key'
const RENDER_RELAY_PORT = 9001
const RENDER_TCP_PORT = 9002
const RENDER_READINESS_PORT = 9000

export interface RenderGatewayConfig {
  readonly port: number
  readonly secret: string
  readonly publicHost: string
  readonly identitySeed: string | undefined
  readonly identityPath: string
  readonly limits: GatewayLimits
  readonly relayConfig: RelayConfig
}

export function loadRenderConfig(
  env: NodeJS.ProcessEnv = process.env,
): RenderGatewayConfig {
  const port = Number(env.PORT ?? '10000')
  if (
    !Number.isInteger(port) ||
    port < 1024 ||
    port > 65535 ||
    [RENDER_READINESS_PORT, RENDER_RELAY_PORT, RENDER_TCP_PORT].includes(port)
  ) {
    throw new Error('PORT must be an unreserved TCP port between 1024 and 65535')
  }
  const secret = env.RELAY_GATEWAY_SECRET ?? ''
  if (!/^[A-Za-z0-9+/=_-]{32,128}$/.test(secret)) {
    throw new Error('RELAY_GATEWAY_SECRET must contain at least 32 random ASCII characters')
  }
  const limits = gatewayLimitsFromEnv(env)
  const publicHost = (env.RELAY_PUBLIC_HOST ?? 'relay.peerborne.io')
    .trim()
    .toLowerCase()
  const relayConfig = loadConfig({
    ...env,
    RELAY_IDENTITY_KEY_PATH: RENDER_IDENTITY_PATH,
    WS_LISTEN: `/ip4/127.0.0.1/tcp/${RENDER_RELAY_PORT}/ws`,
    TCP_LISTEN: `/ip4/127.0.0.1/tcp/${RENDER_TCP_PORT}`,
    ENABLE_IPV6: '0',
    READINESS_PORT: String(RENDER_READINESS_PORT),
  })
  return {
    port,
    secret,
    publicHost,
    identitySeed: env.RELAY_IDENTITY_SEED,
    identityPath: RENDER_IDENTITY_PATH,
    limits,
    relayConfig,
  }
}

export interface RenderGatewayDeps {
  readonly mkdir: typeof mkdir
  readonly prepareRenderIdentity: typeof prepareRenderIdentity
  readonly startRelayServer: typeof startRelayServer
  readonly startRelayGateway: typeof startRelayGateway
}

const defaultDeps: RenderGatewayDeps = {
  mkdir,
  prepareRenderIdentity,
  startRelayServer,
  startRelayGateway,
}

export async function runRenderGateway(
  env: NodeJS.ProcessEnv = process.env,
  deps: RenderGatewayDeps = defaultDeps,
  options: { readonly handleSignals?: boolean } = {},
): Promise<{ stop(): Promise<void> }> {
  const config = loadRenderConfig(env)
  await deps.mkdir('/shared', { recursive: true, mode: 0o700 })
  await deps.prepareRenderIdentity(config.identitySeed, config.identityPath)
  const relay = await deps.startRelayServer(config.relayConfig, {
    handleSignals: false,
  })
  let gateway: Awaited<ReturnType<RenderGatewayDeps['startRelayGateway']>>
  try {
    gateway = await deps.startRelayGateway({
      port: config.port,
      secret: config.secret,
      publicHost: config.publicHost,
      relayPort: RENDER_RELAY_PORT,
      readinessPort: RENDER_READINESS_PORT,
      limits: config.limits,
    })
  } catch (error) {
    await relay.stop().catch(() => undefined)
    throw error
  }
  const stop = async () => {
    await gateway.close().catch(() => undefined)
    await relay.stop()
  }
  if (options.handleSignals !== false) {
    const shutdown = () => {
      void stop().finally(() => process.exit(0))
    }
    process.once('SIGTERM', shutdown)
    process.once('SIGINT', shutdown)
  }
  console.log('Render gateway listening with bounded demo traffic', {
    port: config.port,
    windowBytes: config.limits.windowBytes,
    clientWindowBytes: config.limits.clientWindowBytes,
  })
  return { stop }
}

const isDirectEntrypoint =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))

if (isDirectEntrypoint) {
  runRenderGateway().catch(() => {
    console.error(
      'Render relay startup failed; check seed, gateway secret, port, and traffic window configuration',
    )
    process.exit(1)
  })
}
