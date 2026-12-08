import { isPrivateIp } from '@libp2p/utils';
import type { Multiaddr } from '@multiformats/multiaddr';

const NAME_COMPONENTS = new Set(['dns', 'dns4', 'dns6', 'dnsaddr']);
const LOCAL_NAME_SUFFIXES = ['localhost', 'local', 'internal', 'home.arpa'];

function isLocalNat64V6(address: string): boolean {
  const normalized = address.toLowerCase().split('%')[0] ?? '';
  // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48
  return /^0*64:0*ff9b:0*1(?::|$)/u.test(normalized);
}

function isLocalName(value: string): boolean {
  const trimmed = value.toLowerCase().replace(/\.$/u, '');
  const hasBrackets = trimmed.includes('[') || trimmed.includes(']');
  const name =
    trimmed.startsWith('[') && trimmed.endsWith(']')
      ? trimmed.slice(1, -1)
      : trimmed;
  if (isLocalNat64V6(name)) return true;
  const literal = isPrivateIp(name);
  if (literal !== undefined) return literal;
  if (hasBrackets) return true;
  const labels = name.split('.');
  const last = labels.at(-1) ?? '';
  return (
    labels.length < 2 ||
    /^(?:\d+|0x[0-9a-f]*)$/u.test(last) ||
    LOCAL_NAME_SUFFIXES.some(
      (suffix) => name === suffix || name.endsWith(`.${suffix}`),
    )
  );
}

/**
 * Whether dialing `address` would reach a host outside the public internet:
 * a loopback, private, shared (CGNAT), link-local (including the
 * `169.254.169.254` cloud metadata service), unique-local, unspecified,
 * documentation, multicast, RFC 8215 local-use NAT64 (`64:ff9b:1::/48`), or
 * other IANA special-purpose IP address, a Unix socket, an IPv6 zone, or a DNS
 * name that cannot be a public name (`localhost`, `*.localhost`, `*.local`,
 * `*.internal`, `*.home.arpa`, a single label, or a numeric last label).
 *
 * Only the first network component is checked, which for a circuit address
 * is the relay. An address with no network component, such as
 * `/p2p/<relay>/p2p-circuit/p2p/<peer>`, opens no new socket and is not local.
 * DNS names are judged by their spelling: a public name that resolves to a
 * private address is not detected.
 */
export function isLocalNetworkAddress(address: Multiaddr): boolean {
  for (const { name, value } of address.getComponents()) {
    if (name === 'unix' || name === 'ip6zone') return true;
    if (value === undefined) continue;
    if (name === 'ip4') return isPrivateIp(value) !== false;
    if (name === 'ip6') return isLocalNat64V6(value) || isPrivateIp(value) !== false;
    if (NAME_COMPONENTS.has(name)) return isLocalName(value);
  }
  return false;
}

/**
 * Connection gater check that refuses every address
 * {@link isLocalNetworkAddress} reports, so a remote peer cannot make this
 * node connect to loopback, LAN or cloud metadata services by advertising
 * such an address.
 */
export async function denyLocalNetworkDial(
  address: Multiaddr,
): Promise<boolean> {
  return isLocalNetworkAddress(address);
}

/**
 * Browser connection gater check that refuses insecure plaintext `/ws`
 * addresses as well as every local-network address reported by
 * {@link isLocalNetworkAddress}.
 */
export async function denyBrowserLocalNetworkDial(
  address: Multiaddr,
): Promise<boolean> {
  if (isLocalNetworkAddress(address)) return true;
  const components = address.getComponents();
  const hasWs = components.some(({ name }) => name === 'ws');
  const hasTls = components.some(({ name }) => name === 'tls' || name === 'wss');
  return hasWs && !hasTls;
}
