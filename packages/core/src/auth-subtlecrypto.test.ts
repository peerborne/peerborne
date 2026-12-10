import { afterAll, beforeAll, describe, expect, jest, test } from '@jest/globals';
import { Crypto as PeculiarCrypto } from 'peerborne-webcrypto-test-provider';
import { SubtleCrypto } from './auth-subtlecrypto.js';
import type { AesAlgorithmName } from './auth-provider.js';
import { EncryptionUsageCounter } from './encryption-usage.js';

const nativeCryptoDescriptor = Object.getOwnPropertyDescriptor(
  globalThis,
  'crypto',
);

// These negative fixtures expect mismatched ECDSA key usages to fail at
// sign/verify time; native Web Crypto correctly rejects them during import.
beforeAll(() => {
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: new PeculiarCrypto(),
  });
});

afterAll(() => {
  Object.defineProperty(globalThis, 'crypto', nativeCryptoDescriptor!);
});

const auth = new SubtleCrypto();
const AAD = new Uint8Array([7, 7, 7]);

const privateKeyData1 = {
  key_ops: ['sign'],
  ext: true,
  kty: 'EC',
  x: 'iV0DESMDz3fcubTpUCMK4YLWbU9gDslDgdflc5OGrQVII_wCViDdqGbMTOmQLY0F',
  y: 'CQyfju2lK2mT0TIVDI-olIqFC3m3AayX0deHkw4JPCU-GwzV9k0BT295OSQ495kK',
  d: 'kr28U5k3zRtFMXAQuoUZgmqnpI0w01p9sh0spOXZBnkc6Ez6rdbN2W6ZcAJBXxge',
  crv: 'P-384',
};
const publicKeyData1 = {
  key_ops: ['verify'],
  ext: true,
  kty: 'EC',
  x: 'iV0DESMDz3fcubTpUCMK4YLWbU9gDslDgdflc5OGrQVII_wCViDdqGbMTOmQLY0F',
  y: 'CQyfju2lK2mT0TIVDI-olIqFC3m3AayX0deHkw4JPCU-GwzV9k0BT295OSQ495kK',
  crv: 'P-384',
};
const privateKeyData2 = {
  key_ops: ['sign'],
  ext: true,
  kty: 'EC',
  x: 'oodHRfDRDsXcpe2FvwctaK1y4pt8Lhx5tmiXZ-35vzXuDUD5zWhzPxgC8FZvyY0K',
  y: 'KhgG-mU2-mNbhgdK9_8nEMwPa2_bWWl_zlqY6Q4xuXYMOjhSLGydbFIDSAGBaNaJ',
  d: 'ZtP5zRvBLPK82BAwNs49-Y9227v2vtSdwhgUgH965LTdyZ-9R3qTQEPS7F6vwhyM',
  crv: 'P-384',
};
const publicKeyData2 = {
  key_ops: ['verify'],
  ext: true,
  kty: 'EC',
  x: 'oodHRfDRDsXcpe2FvwctaK1y4pt8Lhx5tmiXZ-35vzXuDUD5zWhzPxgC8FZvyY0K',
  y: 'KhgG-mU2-mNbhgdK9_8nEMwPa2_bWWl_zlqY6Q4xuXYMOjhSLGydbFIDSAGBaNaJ',
  crv: 'P-384',
};
const docKeyData1 = {
  key_ops: ['encrypt', 'decrypt'],
  ext: true,
  kty: 'oct',
  k: 'LMP1XEE0zwpmZF0XXwFg5MYr_o5ZVpJ7vyVRyPXLC1o',
  alg: 'A256GCM',
};
const docKeyData2 = {
  key_ops: ['encrypt', 'decrypt'],
  ext: true,
  kty: 'oct',
  k: '3TX-u2qZ6XAdIXL31LYVdUnspykU6J4DbQtYssWswKs',
  alg: 'A256GCM',
};

/**
 * Import a JWK key for the given algorithm.
 */
async function importKey(
  keyData: JsonWebKey,
  usage: KeyUsage[],
  algorithmName = 'ECDSA',
  format: KeyFormat = 'jwk',
) {
  let algorithm:
    | AlgorithmIdentifier
    | RsaHashedImportParams
    | EcKeyImportParams
    | HmacImportParams
    | AesKeyAlgorithm;
  switch (algorithmName) {
    case 'ECDSA': {
      algorithm = {
        name: algorithmName,
        namedCurve: 'P-384',
      };
      break;
    }
    case 'AES-GCM':
    case 'AES-CTR':
    case 'AES-CBC': {
      algorithm = {
        name: algorithmName,
      };
      break;
    }
    default: {
      throw new Error(`Unsupported algorithm: ${algorithmName}`);
    }
  }
  if (format !== 'jwk') {
    console.warn('Warning: key import format is not jwk.');
  }
  const key = await crypto.subtle.importKey(
    format as 'jwk',
    keyData,
    algorithm,
    true,
    usage,
  );
  return key;
}

/** Generate a raw 256-bit key for the given algorithm. */
async function generateKey(algorithmName: AesAlgorithmName): Promise<CryptoKey> {
  return crypto.subtle.generateKey(
    { name: algorithmName, length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
}

describe('sign and verify', () => {
  test.each([
    [
      new Uint8Array([11, 12, 250]),
      privateKeyData1,
      publicKeyData1,
      true,
      false,
      false,
    ],
    [
      new Uint8Array([11, 44, 250]),
      privateKeyData1,
      publicKeyData2,
      false,
      false,
      false,
    ],
    [
      new Uint8Array([11, 44, 250]),
      publicKeyData1,
      publicKeyData1,
      false,
      true,
      false,
    ],
    [
      new Uint8Array([11, 44, 250]),
      privateKeyData1,
      privateKeyData1,
      false,
      false,
      true,
    ],
  ])(
    `sign and verify`,
    async (
      data: Uint8Array,
      privateKeyData: JsonWebKey,
      publicKeyData: JsonWebKey,
      success: boolean,
      expectedSignCrashed: boolean,
      expectedVerifyCrashed: boolean,
    ) => {
      const privateKey = await importKey(privateKeyData, ['sign']);
      const publicKey = await importKey(publicKeyData, ['verify']);
      let signCrashed = false;
      let sig: Uint8Array | undefined;
      try {
        sig = await auth.sign(data, privateKey);
      } catch {
        signCrashed = true;
      }
      expect(signCrashed).toStrictEqual(expectedSignCrashed);
      if (sig !== undefined) {
        let verifyCrashed = false;
        let result: boolean | undefined;
        try {
          result = await auth.verify(data, publicKey, sig);
        } catch {
          verifyCrashed = true;
        }
        expect(verifyCrashed).toStrictEqual(expectedVerifyCrashed);
        if (result !== undefined) {
          expect(result).toStrictEqual(success);
        }
      }
    },
  );
});

describe('encrypt and decrypt', () => {
  const algorithms: AesAlgorithmName[] = ['AES-GCM', 'AES-CTR', 'AES-CBC'];

  test.each(algorithms)(
    'roundtrip with %s',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const plaintext = new Uint8Array([43, 99, 250, 83, 89, 90, 111]);

      const { data: encrypted, nonce } = await instance.encrypt(plaintext, key, AAD);
      expect(encrypted.length).toBeGreaterThan(0);
      expect(nonce.length).toBe(instance.nonceBytes);

      const decrypted = await instance.decrypt(encrypted, key, nonce, AAD);
      expect(decrypted).toStrictEqual(plaintext);
    },
  );

  test.each([docKeyData1, docKeyData2])(
    'roundtrip with AES-GCM JWK key',
    async (keyData) => {
      const key = await importKey(keyData, ['encrypt', 'decrypt'], 'AES-GCM');
      const plaintext = new Uint8Array([43, 99, 250, 83]);

      const { data: encrypted, nonce } = await auth.encrypt(plaintext, key, AAD);
      const decrypted = await auth.decrypt(encrypted, key, nonce, AAD);
      expect(decrypted).toStrictEqual(plaintext);
    },
  );

  test('empty plaintext roundtrip', async () => {
    const key = await generateKey('AES-GCM');
    const plaintext = new Uint8Array([]);

    const { data: encrypted, nonce } = await auth.encrypt(plaintext, key, AAD);
    const decrypted = await auth.decrypt(encrypted, key, nonce, AAD);
    expect(decrypted).toStrictEqual(plaintext);
  });
});

describe('nonce size', () => {
  test('AES-GCM nonceBytes is 12 bytes', () => {
    const instance = new SubtleCrypto(undefined, 'AES-GCM');
    expect(instance.nonceBytes).toBe(12);
  });

  test('AES-CTR nonceBytes is 16 bytes', () => {
    const instance = new SubtleCrypto(undefined, 'AES-CTR');
    expect(instance.nonceBytes).toBe(16);
  });

  test('AES-CBC nonceBytes is 16 bytes', () => {
    const instance = new SubtleCrypto(undefined, 'AES-CBC');
    expect(instance.nonceBytes).toBe(16);
  });

  test.each(['AES-GCM', 'AES-CTR', 'AES-CBC'] as AesAlgorithmName[])(
    'encrypt generates nonce of correct size for %s',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const result = await instance.encrypt(new Uint8Array([1, 2, 3]), key, AAD);
      expect(result.nonce.length).toBe(instance.nonceBytes);
    },
  );
});

describe('HMAC tamper detection (CTR/CBC)', () => {
  const nonGcmAlgorithms: AesAlgorithmName[] = ['AES-CTR', 'AES-CBC'];

  test.each(nonGcmAlgorithms)(
    '%s: flipping a ciphertext byte causes HMAC failure',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const plaintext = new Uint8Array([10, 20, 30, 40, 50]);

      const { data, nonce } = await instance.encrypt(plaintext, key, AAD);
      // Flip a byte in the ciphertext portion (before the 32-byte HMAC tag)
      const tampered = new Uint8Array(data);
      tampered[0] ^= 0xff;

      await expect(instance.decrypt(tampered, key, nonce, AAD)).rejects.toThrow(
        'HMAC verification failed',
      );
    },
  );

  test.each(nonGcmAlgorithms)(
    '%s: flipping a byte in the HMAC tag causes failure',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const plaintext = new Uint8Array([10, 20, 30, 40, 50]);

      const { data, nonce } = await instance.encrypt(plaintext, key, AAD);
      // Flip the last byte (inside the HMAC tag)
      const tampered = new Uint8Array(data);
      tampered[tampered.length - 1] ^= 0xff;

      await expect(instance.decrypt(tampered, key, nonce, AAD)).rejects.toThrow(
        'HMAC verification failed',
      );
    },
  );

  test.each(nonGcmAlgorithms)(
    '%s: data too short for HMAC tag throws',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);

      await expect(
        instance.decrypt(new Uint8Array(10), key, new Uint8Array(16), AAD),
      ).rejects.toThrow('Ciphertext too short');
    },
  );
});

describe('AES-GCM tamper detection', () => {
  test('flipping a ciphertext byte causes GCM auth failure', async () => {
    const key = await generateKey('AES-GCM');
    const { data, nonce } = await auth.encrypt(new Uint8Array([1, 2, 3]), key, AAD);
    const tampered = new Uint8Array(data);
    tampered[0] ^= 0xff;

    await expect(auth.decrypt(tampered, key, nonce, AAD)).rejects.toThrow();
  });
});

describe('_extractNonce', () => {
  const extractNonce = (params: any) => (auth as any)._extractNonce(params);

  test('extracts iv from AesGcmParams', () => {
    const iv = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    const result = extractNonce({ name: 'AES-GCM', iv });
    expect(result).toBe(iv);
  });

  test('extracts counter from AesCtrParams', () => {
    const counter = new Uint8Array(16);
    const result = extractNonce({ name: 'AES-CTR', counter, length: 64 });
    expect(result).toBe(counter);
  });

  test('handles ArrayBuffer input', () => {
    const buf = new ArrayBuffer(12);
    new Uint8Array(buf).set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    const result = extractNonce({ name: 'AES-GCM', iv: buf });
    expect(result).toEqual(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
  });

  test('handles ArrayBufferView with byteOffset', () => {
    const buf = new ArrayBuffer(20);
    // Create a view starting at offset 4 with length 12
    const view = new DataView(buf, 4, 12);
    // Write known values into the view region
    for (let i = 0; i < 12; i++) {
      view.setUint8(i, i + 1);
    }
    const result = extractNonce({ name: 'AES-GCM', iv: view });
    expect(result.length).toBe(12);
    expect(result[0]).toBe(1);
    expect(result[11]).toBe(12);
  });

  test('throws for params without iv or counter', () => {
    expect(() => extractNonce({ name: 'unknown' })).toThrow(
      'Cannot extract nonce from algorithm',
    );
  });
});

describe('cross-algorithm failure', () => {
  test('GCM-encrypted data cannot be decrypted by CTR instance using same key material', async () => {
    const gcm = new SubtleCrypto(undefined, 'AES-GCM');
    const ctr = new SubtleCrypto(undefined, 'AES-CTR');

    // Use the same raw key material imported under both algorithms
    const rawKeyBytes = new Uint8Array(32);
    crypto.getRandomValues(rawKeyBytes);
    const [gcmKey, ctrKey] = await Promise.all(
      (['AES-GCM', 'AES-CTR'] as const).map((algorithm) =>
        crypto.subtle.importKey('raw', rawKeyBytes, algorithm, true, [
          'encrypt',
          'decrypt',
        ]),
      ),
    );

    const { data, nonce } = await gcm.encrypt(new Uint8Array([1, 2, 3]), gcmKey, AAD);
    // Same key material but different algorithm = failure
    await expect(ctr.decrypt(data, ctrKey, nonce, AAD)).rejects.toThrow();
  });
});

describe('public identity serialization', () => {
  test('round-trips a P-384 verification key', async () => {
    const pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const encoded = await auth.serializePublicKey(pair.publicKey);
    const restored = await auth.deserializePublicKey(encoded);
    const payload = new Uint8Array([4, 8, 15, 16, 23, 42]);
    const signature = await auth.sign(payload, pair.privateKey);

    await expect(auth.verify(payload, restored, signature)).resolves.toBe(true);
  });

  test('serves an identity whose private key cannot be exported', async () => {
    const pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const payload = new Uint8Array([4, 8, 15, 16, 23, 42]);

    expect(pair.privateKey.extractable).toBe(false);
    await expect(
      crypto.subtle.exportKey('jwk', pair.privateKey),
    ).rejects.toThrow();
    const restored = await auth.deserializePublicKey(
      await auth.serializePublicKey(pair.publicKey),
    );
    await expect(
      auth.verify(payload, restored, await auth.sign(payload, pair.privateKey)),
    ).resolves.toBe(true);
    expect(
      auth.supportsInitialInvitationCapacity(pair.privateKey, pair.publicKey),
    ).toBe(true);
  });

  test.each([
    '',
    'not base64',
    'AA==',
    'AAAA',
  ])('rejects malformed identity encoding %#', async (encoded) => {
    await expect(auth.deserializePublicKey(encoded)).rejects.toThrow();
  });

  test('rejects a valid P-256 point', async () => {
    const pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const encoded = await auth.serializePublicKey(pair.publicKey);

    await expect(auth.deserializePublicKey(encoded)).rejects.toThrow(
      /97-byte uncompressed P-384 point/,
    );
  });
});

describe('initial invitation capacity profile', () => {
  let p384Pair: CryptoKeyPair;

  beforeAll(async () => {
    p384Pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
  });

  test('accepts P-384 identities with the bundled AES-GCM stack', () => {
    expect(
      new SubtleCrypto().supportsInitialInvitationCapacity(
        p384Pair.privateKey,
        p384Pair.publicKey,
      ),
    ).toBe(true);
  });

  test.each(['AES-CTR', 'AES-CBC'] as AesAlgorithmName[])(
    'rejects %s because bundled document keys are AES-GCM keys',
    (algorithm) => {
      expect(
        new SubtleCrypto(undefined, algorithm).supportsInitialInvitationCapacity(
          p384Pair.privateKey,
          p384Pair.publicKey,
        ),
      ).toBe(false);
    },
  );

  test('rejects an unsupported runtime encryption algorithm', () => {
    const instance = new SubtleCrypto(
      undefined,
      'AES-KW' as AesAlgorithmName,
    );

    expect(
      instance.supportsInitialInvitationCapacity(
        p384Pair.privateKey,
        p384Pair.publicKey,
      ),
    ).toBe(false);
  });

  test('rejects a signing configuration outside ECDSA SHA-384', () => {
    const instance = new SubtleCrypto({
      name: 'ECDSA',
      hash: 'SHA-256',
    });

    expect(
      instance.supportsInitialInvitationCapacity(
        p384Pair.privateKey,
        p384Pair.publicKey,
      ),
    ).toBe(false);
  });

  test('rejects identities outside P-384', async () => {
    const p256Pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;

    expect(
      auth.supportsInitialInvitationCapacity(
        p256Pair.privateKey,
        p256Pair.publicKey,
      ),
    ).toBe(false);
  });
});

describe('associated data', () => {
  const algorithms: AesAlgorithmName[] = ['AES-GCM', 'AES-CTR', 'AES-CBC'];

  test.each(algorithms)(
    '%s authenticates the associated data with the ciphertext',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const plaintext = new Uint8Array([5, 6, 7, 8]);
      const { data, nonce } = await instance.encrypt(plaintext, key, AAD);

      await expect(instance.decrypt(data, key, nonce, AAD)).resolves.toEqual(
        plaintext,
      );
      for (const other of [
        new Uint8Array(),
        new Uint8Array([7, 7, 6]),
        new Uint8Array([7, 7, 7, 0]),
        new Uint8Array([7, 7]),
      ]) {
        await expect(
          instance.decrypt(data, key, nonce, other),
        ).rejects.toThrow();
      }
    },
  );

  test.each(['AES-CTR', 'AES-CBC'] as AesAlgorithmName[])(
    '%s length-prefixes the associated data in the MAC input',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const { data, nonce } = await instance.encrypt(
        new Uint8Array(32),
        key,
        new Uint8Array([9]),
      );
      // Without a length prefix these split the same MAC input differently.
      const shiftedAAD = new Uint8Array([9, nonce[0]!]);
      const shiftedNonce = new Uint8Array([...nonce.subarray(1), data[0]!]);

      await expect(
        instance.decrypt(data.subarray(1), key, shiftedNonce, shiftedAAD),
      ).rejects.toThrow('HMAC verification failed');
    },
  );

  test.each(algorithms)(
    '%s rejects missing or non-byte associated data',
    async (alg) => {
      const instance = new SubtleCrypto(undefined, alg);
      const key = await generateKey(alg);
      const { data, nonce } = await instance.encrypt(
        new Uint8Array([1]),
        key,
        AAD,
      );
      for (const invalid of [undefined, 'aad', [7, 7, 7], AAD.buffer]) {
        await expect(
          instance.encrypt(new Uint8Array([1]), key, invalid as never),
        ).rejects.toThrow(TypeError);
        await expect(
          instance.decrypt(data, key, nonce, invalid as never),
        ).rejects.toThrow(TypeError);
      }
    },
  );
});

describe('encryption usage limit', () => {
  test('warns once and then refuses encryption under a key past its limit', async () => {
    const instance = new SubtleCrypto();
    (instance as unknown as { _encryptionUsage: unknown })._encryptionUsage =
      new EncryptionUsageCounter<CryptoKey>(2, 3);
    const key = await generateKey('AES-GCM');
    const other = await generateKey('AES-GCM');
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      for (let index = 0; index < 3; index++)
        await instance.encrypt(new Uint8Array([index]), key, AAD);
      expect(warn).toHaveBeenCalledTimes(1);
      await expect(
        instance.encrypt(new Uint8Array([3]), key, AAD),
      ).rejects.toThrow('rotate the document key');
      await expect(
        instance.encrypt(new Uint8Array([4]), other, AAD),
      ).resolves.toBeDefined();
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });
});
