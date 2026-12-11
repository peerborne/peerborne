import { generateKeyPairFromSeed, privateKeyToProtobuf } from '@libp2p/crypto/keys'
import { writeRelayIdentityIfAbsent } from './identity.js'

export async function prepareRenderIdentity(seed: string | undefined, filePath: string): Promise<void> {
  if (!seed || !/^[A-Za-z0-9+/]{43}=$/.test(seed)) {
    throw new Error('RELAY_IDENTITY_SEED must be a canonical base64-encoded 32-byte random seed')
  }
  const bytes = Buffer.from(seed, 'base64')
  if (bytes.length !== 32 || bytes.toString('base64') !== seed) {
    throw new Error('RELAY_IDENTITY_SEED must be a canonical base64-encoded 32-byte random seed')
  }
  const key = await generateKeyPairFromSeed('Ed25519', bytes)
  const result = await writeRelayIdentityIfAbsent(filePath, key)
  if (
    !result.created &&
    !Buffer.from(privateKeyToProtobuf(result.key)).equals(Buffer.from(privateKeyToProtobuf(key)))
  ) {
    throw new Error('Configured seed does not match the existing relay identity')
  }
}
