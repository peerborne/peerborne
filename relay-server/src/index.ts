import { startRelayServer } from './server.js'

export {
  startRelayServer,
  type RelayServerHandle,
  type StartRelayServerOptions,
} from './server.js'

startRelayServer().catch(() => {
  // Startup errors can contain environment values and identity paths.
  console.error(
    'Failed to start relay server. Check relay configuration, listener ports, and identity file permissions.',
  )
  process.exit(1)
})
