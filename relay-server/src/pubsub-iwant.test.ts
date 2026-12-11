import { createLibp2p } from 'libp2p'
import { tcp } from '@libp2p/tcp'
import { noise } from '@chainsafe/libp2p-noise'
import { yamux } from '@chainsafe/libp2p-yamux'
import { identify } from '@libp2p/identify'
import { gossipsub, type GossipsubOpts } from '@libp2p/gossipsub'
import { loadConfig } from './config.js'
import { relayPubsubOptions } from './libp2p-options.js'

const topic = 'peerborne/coordinated/v1/iwant-fragment'

async function waitFor(description: string, condition: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!condition()) {
    if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${description}`)
    await new Promise(resolve => setTimeout(resolve, 20))
  }
}

function createPeer(options: Partial<GossipsubOpts>, listen = false) {
  return createLibp2p({
    addresses: { listen: listen ? ['/ip4/127.0.0.1/tcp/0'] : [] },
    transports: [tcp()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    // Every test member dials from loopback at once.
    connectionManager: { inboundConnectionThreshold: 100 },
    services: { identify: identify(), pubsub: gossipsub(options) },
  })
}

const config = loadConfig({ WS_LISTEN: '/ip4/127.0.0.1/tcp/0/ws', TCP_LISTEN: '/ip4/127.0.0.1/tcp/0' })

it('keeps every member that grafts it in its mesh past the GossipSub default D_hi', async () => {
  const relay = await createPeer(relayPubsubOptions(config), true)
  const members = await Promise.all(Array.from({ length: 14 }, () => createPeer({ emitSelf: false })))
  try {
    relay.services.pubsub.subscribe(topic)
    for (const member of members) {
      member.services.pubsub.subscribe(topic)
      await member.dial(relay.getMultiaddrs()[0])
    }
    await waitFor('every member to join the relay mesh', () =>
      relay.services.pubsub.getMeshPeers(topic).length === members.length,
    )
  } finally {
    await Promise.all([...members, relay].map(peer => peer.stop()))
  }
}, 30_000)

// A member outside the relay mesh, such as one whose own mesh is full,
// receives frames only by answering the relay's IHAVE gossip with IWANT.
it('answers IWANT for frames that exceed one 4 MiB RPC together', async () => {
  const relay = await createPeer(relayPubsubOptions(config), true)
  const author = await createPeer({ allowPublishToZeroTopicPeers: true, emitSelf: false })
  const member = await createPeer({ D: 0, Dlo: 0, Dhi: 0, Dout: 0, emitSelf: false })
  try {
    const received: Uint8Array[] = []
    member.services.pubsub.addEventListener('message', event => received.push(event.detail.data))
    let pruned = false
    member.services.pubsub.addEventListener('gossipsub:prune', event => {
      if (event.detail.direction === 'outbound') pruned = true
    })
    for (const peer of [relay, author, member]) peer.services.pubsub.subscribe(topic)
    await author.dial(relay.getMultiaddrs()[0])
    await member.dial(relay.getMultiaddrs()[0])
    await waitFor('the member to leave the relay mesh', () => pruned)
    await waitFor('the author to see the relay subscribe', () =>
      author.services.pubsub.getSubscribers(topic).some(id => id.equals(relay.peerId)),
    )

    const frames = Array.from({ length: 10 }, (_, index) => new Uint8Array(1024 * 1024).fill(index + 1))
    for (const frame of frames) {
      const { recipients } = await author.services.pubsub.publish(topic, frame)
      expect(recipients.map(String)).toEqual([relay.peerId.toString()])
    }
    await waitFor('the member to receive every frame', () => received.length === frames.length)
    expect(received.map(data => data[0]).sort((a, b) => a - b)).toEqual(frames.map(frame => frame[0]))
    expect(received.every(data => data.length === 1024 * 1024)).toBe(true)
    expect(relay.services.pubsub.getMeshPeers(topic)).not.toContain(member.peerId.toString())
  } finally {
    await Promise.all([member.stop(), author.stop(), relay.stop()])
  }
}, 30_000)
