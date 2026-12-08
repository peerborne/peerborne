import { afterEach, describe, expect, jest, test } from '@jest/globals';
import { PeerborneDocument } from './peerborne-document.js';
import { BeeKEM } from './beekem/beekem.js';
import { eciesSeal, exportEciesPublicKey, generateEciesKeyPair } from './ecies.js';
import { deriveEpochIdFromRootSecret } from './derive-doc-key.js';
import { serializePathUpdateV2ForWire } from './path-update-wire.js';
import { encodeWelcomeSealedPayloadV2 } from './welcome-sealed-payload.js';
import { JSONSerializer } from './json-serializer.js';

jest.mock('it-pipe', () => ({ pipe: jest.fn() }), { virtual: true });
jest.mock('multiformats', () => ({ CID: class {} }), { virtual: true });
jest.mock('@helia/unixfs', () => ({ unixfs: jest.fn() }), { virtual: true });
jest.mock(
  '@libp2p/gossipsub',
  () => ({
    TopicValidatorResult: { Accept: 'accept', Reject: 'reject' },
  }),
  { virtual: true },
);
jest.mock('@multiformats/multiaddr', () => ({ multiaddr: jest.fn() }), {
  virtual: true,
});
jest.mock('./peerborne.js', () => ({
  MAX_DOCUMENT_PATH_LENGTH: 4096,
  Peerborne: class {},
}));

const serializer = {
  serializeSyncMessage(message: any): Uint8Array {
    return new TextEncoder().encode(
      JSON.stringify({
        ...message,
        pathUpdateEpochId: Array.from(message.pathUpdateEpochId),
      }),
    );
  },
  deserializeSyncMessage(bytes: Uint8Array): any {
    const value = JSON.parse(new TextDecoder().decode(bytes));
    return {
      ...value,
      pathUpdateEpochId: new Uint8Array(value.pathUpdateEpochId),
    };
  },
};

afterEach(() => jest.restoreAllMocks());

async function currentDeliveryHarness() {
  const founderKeys = await generateEciesKeyPair();
  const readerKeys = await generateEciesKeyPair();
  const founder = new BeeKEM();
  await founder.initialize(founderKeys.privateKey, founderKeys.publicKey);
  const { welcome } = await founder.addMember(readerKeys.publicKey);
  const reader = new BeeKEM();
  await reader.processWelcome(
    welcome,
    readerKeys.privateKey,
    readerKeys.publicKey,
  );
  const staleFounder = founder.clone();
  const signing = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['sign', 'verify'],
  );
  const otherWriter = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['sign', 'verify'],
  );
  const installedEpochs: Uint8Array[] = [];
  const prepareEpochKey = jest.fn(async (epoch: Uint8Array) => ({
    claimCommit: () => ({
      finalize: () => {
        installedEpochs.push(new Uint8Array(epoch));
      },
    }),
  }));
  const document: any = Object.assign(
    Object.create(PeerborneDocument.prototype),
    {
      documentPath: '/current-beekem',
      _bootstrapLoadApplicationState: 'complete',
      _beekem: reader,
      _beekemInitialized: true,
      _writerKeysVersion: 0,
      _syncMessageSerializer: serializer,
      _keychain: { prepareEpochKey },
      _getWriterKeys: async () => [signing.publicKey, otherWriter.publicKey],
      _readerLeafIndices: new Map([['founder', founder.myLeafIndex]]),
      _deserializeSignature: (signature: string) =>
        new Uint8Array(Buffer.from(signature, 'base64')),
      _authProvider: {
        serializePublicKey: async (key: CryptoKey) =>
          key === signing.publicKey ? 'founder' : 'other-writer',
        verify: async (
          data: Uint8Array,
          key: CryptoKey,
          signature: Uint8Array,
        ) =>
          crypto.subtle.verify(
            { name: 'ECDSA', hash: 'SHA-384' },
            key,
            signature as BufferSource,
            data as BufferSource,
          ),
      },
    },
  );
  async function deliver(
    update: Awaited<ReturnType<BeeKEM['update']>>,
    signatureContext = 'beekem-path-update-v2',
    signer: CryptoKeyPair = signing,
  ) {
    const pathUpdate = serializePathUpdateV2ForWire(update.pathUpdate);
    const message = {
      documentId: document.documentPath,
      signatureContext,
      pathUpdate,
      pathUpdateEpochId: await deriveEpochIdFromRootSecret(update.rootSecret),
    };
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-384' },
      signer.privateKey,
      serializer.serializeSyncMessage(message) as BufferSource,
    );
    await document._handleBeeKEMPathUpdateRequestDataUnlocked(
      serializer.serializeSyncMessage({
        ...message,
        signature: Buffer.from(signature).toString('base64'),
      }),
    );
  }
  return {
    founder,
    reader,
    staleFounder,
    document,
    deliver,
    otherWriter,
    prepareEpochKey,
    installedEpochs,
  };
}

describe('document current BeeKEM delivery', () => {
  test('signed skipped, stale, and wrong-parent updates cannot replace the live tree or append an epoch', async () => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(console, 'log').mockImplementation(() => {});
    const debug = jest.spyOn(console, 'debug').mockImplementation(() => {});
    const error = jest.spyOn(console, 'error').mockImplementation(() => {});
    const {
      founder,
      reader,
      staleFounder,
      document,
      deliver,
      prepareEpochKey,
      installedEpochs,
    } = await currentDeliveryHarness();
    const first = await founder.updatePath();
    const second = await founder.updatePath();
    await deliver(second);
    expect(document._beekem).toBe(reader);
    expect(prepareEpochKey).not.toHaveBeenCalled();

    await deliver(first);
    await deliver(second);
    expect(installedEpochs).toHaveLength(2);
    expect(document._beekem.generation).toBe(second.pathUpdate.generation);
    const committedTree = document._beekem;
    const committedRoot = await committedTree.getRootSecret();
    expect(
      Buffer.from(committedRoot).equals(Buffer.from(second.rootSecret)),
    ).toBe(true);

    await deliver(second);
    expect(debug).toHaveBeenCalledWith('Ignoring duplicate BeeKEM PathUpdateV2');
    expect(error).not.toHaveBeenCalled();
    expect(document._beekem).toBe(committedTree);

    await deliver(first);
    await staleFounder.updatePath();
    await staleFounder.updatePath();
    const wrongParent = await staleFounder.updatePath();
    await deliver(wrongParent);
    expect(document._beekem).toBe(committedTree);
    expect(prepareEpochKey).toHaveBeenCalledTimes(2);
    expect(installedEpochs).toHaveLength(2);
    expect(
      Buffer.from(await committedTree.getRootSecret()).equals(
        Buffer.from(committedRoot),
      ),
    ).toBe(true);
  });

  test("drops another writer's signature on the founder leaf update", async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(console, 'log').mockImplementation(() => {});
    const { founder, reader, document, deliver, otherWriter, installedEpochs } =
      await currentDeliveryHarness();
    const update = await founder.updatePath();

    await deliver(update, 'beekem-path-update-v2', otherWriter);
    expect(warn).toHaveBeenCalledWith(
      'Dropping BeeKEM PathUpdateV2 not signed by its sender leaf owner',
    );
    expect(document._beekem).toBe(reader);
    expect(installedEpochs).toHaveLength(0);

    await deliver(update);
    expect(installedEpochs).toHaveLength(1);
    expect(document._beekem.generation).toBe(update.pathUpdate.generation);
  });

  test('drops a signed update that adds or re-keys a leaf', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(console, 'log').mockImplementation(() => {});
    const { founder, reader, document, deliver, installedEpochs } =
      await currentDeliveryHarness();
    const ghostKeys = await generateEciesKeyPair();
    for (const update of [
      await founder.clone().addMember(ghostKeys.publicKey),
      await founder.clone().update(),
    ]) {
      await deliver(update);
    }
    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn).toHaveBeenCalledWith('Failed to apply BeeKEM PathUpdateV2');
    expect(document._beekem).toBe(reader);
    expect(installedEpochs).toHaveLength(0);
  });

  test('drops a signed PathUpdateV2 tagged with the retired V1 context', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(console, 'log').mockImplementation(() => {});
    const { founder, reader, document, deliver, installedEpochs } =
      await currentDeliveryHarness();
    const update = await founder.updatePath();

    await deliver(update, 'beekem-path-update-v1');
    expect(warn).toHaveBeenCalledWith('Dropping malformed BeeKEM PathUpdateV2');
    expect(document._beekem).toBe(reader);
    expect(installedEpochs).toHaveLength(0);

    await deliver(update, 'beekem-path-update-v2');
    expect(installedEpochs).toHaveLength(1);
    expect(document._beekem.generation).toBe(update.pathUpdate.generation);
  });

  test('signs outbound PathUpdateV2 and Welcome V2 under their V2 contexts', async () => {
    const founderKeys = await generateEciesKeyPair();
    const readerKeys = await generateEciesKeyPair();
    const founder = new BeeKEM();
    await founder.initialize(founderKeys.privateKey, founderKeys.publicKey);
    const { welcome } = await founder.addMember(readerKeys.publicKey);
    const update = await founder.updatePath();
    const signed: unknown[] = [];
    const document: any = Object.assign(
      Object.create(PeerborneDocument.prototype),
      {
        documentPath: '/current-beekem',
        _encoder: new TextEncoder(),
        _syncMessageSerializer: new JSONSerializer<any>(),
        _keychain: { current: async () => [new Uint8Array(32)] },
        _authProvider: { serializePublicKey: async () => 'reader' },
        _signAsWriterUnconditional: async (message: {
          signatureContext?: string;
        }) => {
          signed.push(message.signatureContext);
          return 'AA==';
        },
        swarm: { heliaNode: { libp2p: { getConnections: () => [] } } },
      },
    );

    await document._distributeBeeKEMPathUpdate(
      update.pathUpdate,
      await deriveEpochIdFromRootSecret(update.rootSecret),
    );
    await document._sendBeeKEMWelcome(
      {},
      new Uint8Array(
        await crypto.subtle.exportKey('raw', readerKeys.publicKey),
      ),
      welcome,
      new Uint8Array([1]),
    );

    expect(signed).toEqual(['beekem-path-update-v2', 'beekem-welcome-v2']);
  });

  test('records founder leaf 0 on BeeKEM Welcome so subsequent founder PathUpdateV2 is accepted', async () => {
    jest.spyOn(console, 'log').mockImplementation(() => {});
    const founderKeys = await generateEciesKeyPair();
    const readerKeys = await generateEciesKeyPair();
    const readerKemRaw = await exportEciesPublicKey(readerKeys.publicKey);

    const founder = new BeeKEM();
    await founder.initialize(founderKeys.privateKey, founderKeys.publicKey);
    const { welcome } = await founder.addMember(readerKeys.publicKey);

    const founderSigning = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign', 'verify'],
    );
    const readerSigning = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign', 'verify'],
    );

    const welcomeEpochId = new Uint8Array(32).fill(7);
    const installedEpochs: Uint8Array[] = [];
    const jsonSerializer = new JSONSerializer<Uint8Array>();
    const sealedPayload = encodeWelcomeSealedPayloadV2({
      keychainChanges: new Uint8Array([1, 2, 3]),
      beekemWelcome: welcome,
    });
    const eciesSealed = await eciesSeal(sealedPayload, readerKeys.publicKey);

    const welcomeMsg: any = {
      documentId: '/welcome-pathupdate',
      signatureContext: 'beekem-welcome-v2',
      welcomeRecipient: 'reader',
      welcomeRecipientKemPublicKey: readerKemRaw,
      welcomeEpochId,
      eciesSealed,
    };
    const rawWelcome = jsonSerializer.serializeSyncMessage(welcomeMsg);
    const welcomeSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-384' },
        founderSigning.privateKey,
        rawWelcome as BufferSource,
      ),
    );
    welcomeMsg.signature = Buffer.from(welcomeSig).toString('base64');

    const document: any = Object.assign(
      Object.create(PeerborneDocument.prototype),
      {
        documentPath: '/welcome-pathupdate',
        _bootstrapLoadApplicationState: 'complete',
        _userPublicKey: readerSigning.publicKey,
        _kemKeyPair: readerKeys,
        _kemPublicKeyRaw: readerKemRaw,
        _beekem: null,
        _beekemInitialized: false,
        _invitationEpoch: undefined,
        _writerKeysVersion: 0,
        _syncMessageSerializer: jsonSerializer,
        _changesSerializer: {
          deserializeChanges: (b: Uint8Array) => b,
          serializeChanges: (b: Uint8Array) => b,
        },
        _readers: {
          check: async (pk: CryptoKey) => pk === readerSigning.publicKey,
        },
        _keychain: {
          keys: async () => [],
          prepareMerge: () => ({
            currentKeyId: welcomeEpochId,
            keyIds: [welcomeEpochId],
            hydrateKeys: async () => [[welcomeEpochId, {}]],
            getKey: () => ({}),
            claimCommit: () => ({ finalize: () => {} }),
          }),
          prepareEpochKey: async (epoch: Uint8Array) => ({
            claimCommit: () => ({
              finalize: () => {
                installedEpochs.push(new Uint8Array(epoch));
              },
            }),
          }),
        },
        _getWriterKeys: async () => [founderSigning.publicKey],
        _readerLeafIndices: new Map<string, number>(),
        _deserializeSignature: (signature: string) =>
          new Uint8Array(Buffer.from(signature, 'base64')),
        _authProvider: {
          serializePublicKey: async (key: CryptoKey) =>
            key === founderSigning.publicKey ? 'founder' : 'reader',
          verify: async (
            data: Uint8Array,
            key: CryptoKey,
            sig: Uint8Array,
          ) =>
            crypto.subtle.verify(
              { name: 'ECDSA', hash: 'SHA-384' },
              key,
              sig as BufferSource,
              data as BufferSource,
            ),
        },
        _serializedUserPublicKey: Promise.resolve('reader'),
        _runStateMutation: <T>(fn: () => Promise<T> | T) => Promise.resolve(fn()),
      },
    );

    const outcome = await document._evaluateAndApplyBeeKEMWelcome(welcomeMsg, {
      fromBuffer: false,
    });
    expect(outcome).toBe('applied');
    expect(document._readerLeafIndices.get('founder')).toBe(0);

    const update = await founder.updatePath();
    const pathMsg: any = {
      documentId: '/welcome-pathupdate',
      signatureContext: 'beekem-path-update-v2',
      pathUpdate: serializePathUpdateV2ForWire(update.pathUpdate),
      pathUpdateEpochId: await deriveEpochIdFromRootSecret(update.rootSecret),
    };
    const rawPath = jsonSerializer.serializeSyncMessage(pathMsg);
    const pathSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-384' },
        founderSigning.privateKey,
        rawPath as BufferSource,
      ),
    );
    pathMsg.signature = Buffer.from(pathSig).toString('base64');

    await document._handleBeeKEMPathUpdateRequestDataUnlocked(
      jsonSerializer.serializeSyncMessage(pathMsg),
    );
    expect(installedEpochs).toHaveLength(1);
    expect(document._beekem.generation).toBe(update.pathUpdate.generation);
  });
});
