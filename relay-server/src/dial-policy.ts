import { isPrivateIp } from '@libp2p/utils'
import type { Multiaddr } from '@multiformats/multiaddr'

const NAME_COMPONENTS = new Set(['dns', 'dns4', 'dns6', 'dnsaddr'])
const LOCAL_NAME_SUFFIXES = ['localhost', 'local', 'internal', 'home.arpa']

function isLocalNat64V6(address: string): boolean {
  const normalized = address.toLowerCase().split('%')[0] ?? ''
  return /^0*64:0*ff9b:0*1(?::|$)/u.test(normalized)
}

function isLocalName(value: string): boolean {
  const trimmed = value.toLowerCase().replace(/\.$/u, '')
  const hasBrackets = trimmed.includes('[') || trimmed.includes(']')
  const name =
    trimmed.startsWith('[') && trimmed.endsWith(']')
      ? trimmed.slice(1, -1)
      : trimmed
  if (isLocalNat64V6(name)) return true
  const literal = isPrivateIp(name)
  if (literal !== undefined) return literal
  if (hasBrackets) return true
  const labels = name.split('.')
  const last = labels.at(-1) ?? ''
  return (
    labels.length < 2 ||
    /^(?:\d+|0x[0-9a-f]*)$/u.test(last) ||
    LOCAL_NAME_SUFFIXES.some(
      (suffix) => name === suffix || name.endsWith(`.${suffix}`),
    )
  )
}

export function isLocalNetworkAddress(address: Multiaddr): boolean {
  for (const { name, value } of address.getComponents()) {
    if (name === 'unix' || name === 'ip6zone') return true
    if (value === undefined) continue
    if (name === 'ip4') return isPrivateIp(value) !== false
    if (name === 'ip6') return isLocalNat64V6(value) || isPrivateIp(value) !== false
    if (NAME_COMPONENTS.has(name)) return isLocalName(value)
  }
  return false
}

export async function denyLocalNetworkDial(address: Multiaddr): Promise<boolean> {
  return isLocalNetworkAddress(address)
}
