import { describe, expect, it } from '@jest/globals';
import { multiaddr } from '@multiformats/multiaddr';
import {
  DEFAULT_COORDINATED_TOPIC_PREFIX,
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  DEFAULT_PEER_DISCOVERY_TOPIC,
} from './document-topic.js';
import { isLocalNetworkAddress as coreIsLocalNetworkAddress } from './dial-policy.js';
import {
  DEFAULT_TOPIC_ALLOWLIST,
  PUBSUB_PEER_DISCOVERY_TOPIC,
} from '../../../relay-server/src/config.js';
import {
  isLocalNetworkAddress as relayIsLocalNetworkAddress,
} from '../../../relay-server/src/dial-policy.js';

describe('core and relay-server security/topic parity', () => {
  it('uses identical default discovery and document topic namespaces', () => {
    expect(PUBSUB_PEER_DISCOVERY_TOPIC).toBe(DEFAULT_PEER_DISCOVERY_TOPIC);
    expect(DEFAULT_TOPIC_ALLOWLIST).toEqual([
      DEFAULT_DOCUMENT_TOPIC_PREFIX,
      DEFAULT_COORDINATED_TOPIC_PREFIX,
    ]);
  });

  it.each([
    '/ip4/127.0.0.1/tcp/9001/ws',
    '/ip4/10.0.0.1/tcp/9001/ws',
    '/ip4/169.254.169.254/tcp/80/ws',
    '/ip4/93.184.215.14/tcp/443/wss',
    '/ip6/::1/tcp/9001/ws',
    '/ip6/64:ff9b:1::7f00:1/tcp/9001/ws',
    '/ip6/2606:2800:220:1:248:1893:25c8:1946/tcp/443/wss',
    '/dns/[::ffff:127.0.0.1]/tcp/9001/ws',
    '/dns4/localhost/tcp/9001/ws',
    '/dns4/metadata.google.internal/tcp/80/ws',
    '/dns4/printer.local/tcp/9001/ws',
    '/dns4/router.home.arpa/tcp/9001/ws',
    '/dns4/relay.peerborne.io/tcp/443/wss',
  ])('classifies %s identically across core and relay-server dial policies', (addr) => {
    const parsed = multiaddr(addr);
    expect(relayIsLocalNetworkAddress(parsed)).toBe(coreIsLocalNetworkAddress(parsed));
  });
});
