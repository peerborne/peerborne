import { describe, expect, test, beforeAll, jest } from '@jest/globals';
import { createECDH } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import {
  applyUpdateV2,
  decodeUpdateV2,
  Doc,
  encodeStateAsUpdateV2,
  encodeStateVector,
  Map as YMap,
  mergeUpdatesV2,
  UpdateEncoderV2,
} from 'yjs';
import * as encoding from 'lib0/encoding';
import {
  ACLActorUnavailableError,
  ACLMergeDependencyError,
  ACLMergeRejectedError,
  ACLOperationInProgressError,
  MAX_KEYCHAIN_EPOCHS,
  mergeACLChanges,
  PartialLocalChangeError,
  retryACLConflict,
  snapshotDeepEnumerableData,
  type CRDTChangeNode,
  MAX_MERKLE_DAG_DEPTH,
  UCANACL,
} from '@peerborne/core';
import {
  YjsProvider,
  YjsACL,
  YjsACLProvider,
  YjsKeychain,
  YjsKeychainProvider,
  YjsJSONSerializer,
  MAX_YJS_ACL_MEMBERS,
  MAX_YJS_ACL_STRUCTURES,
  MAX_YJS_ACL_UPDATE_BYTES,
  serializeKey,
  deserializeKey,
} from './peerborne-yjs.js';

// ECDSA P-384 test keys (extractable, verify-only)
const publicKeyData1 = {
  key_ops: ['verify'] as KeyUsage[],
  ext: true,
  kty: 'EC',
  x: 'iV0DESMDz3fcubTpUCMK4YLWbU9gDslDgdflc5OGrQVII_wCViDdqGbMTOmQLY0F',
  y: 'CQyfju2lK2mT0TIVDI-olIqFC3m3AayX0deHkw4JPCU-GwzV9k0BT295OSQ495kK',
  crv: 'P-384',
};
const publicKeyData2 = {
  key_ops: ['verify'] as KeyUsage[],
  ext: true,
  kty: 'EC',
  x: 'oodHRfDRDsXcpe2FvwctaK1y4pt8Lhx5tmiXZ-35vzXuDUD5zWhzPxgC8FZvyY0K',
  y: 'KhgG-mU2-mNbhgdK9_8nEMwPa2_bWWl_zlqY6Q4xuXYMOjhSLGydbFIDSAGBaNaJ',
  crv: 'P-384',
};

let key1: CryptoKey;
let key2: CryptoKey;

beforeAll(async () => {
  key1 = await crypto.subtle.importKey(
    'jwk',
    publicKeyData1,
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['verify'],
  );
  key2 = await crypto.subtle.importKey(
    'jwk',
    publicKeyData2,
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['verify'],
  );
});

async function makeOutOfOrderRemovalUpdates(
  current: Uint8Array,
  removedKey: CryptoKey,
  transientKey: CryptoKey,
): Promise<{ predecessor: Uint8Array; dependent: Uint8Array }> {
  const source = new YjsACL();
  source.merge(current);
  const predecessor = mergeUpdatesV2([
    await source.remove(removedKey),
    await source.add(transientKey),
  ]);
  const dependent = await source.remove(transientKey);
  return { predecessor, dependent };
}

describe('YjsProvider', () => {
  test('newDocument returns a valid Yjs Doc', () => {
    const provider = new YjsProvider();
    const doc = provider.newDocument();
    expect(doc).toBeInstanceOf(Doc);
  });

  test('localChange applies change function and returns [doc, changes]', () => {
    const provider = new YjsProvider();
    const doc = provider.newDocument();
    const [resultDoc, changes] = provider.localChange(
      doc,
      'set greeting',
      (d) => {
        d.getMap('test').set('hello', 'world');
      },
    );
    expect(resultDoc).toBe(doc);
    expect(resultDoc.getMap('test').get('hello')).toBe('world');
    expect(changes).toBeInstanceOf(Uint8Array);
    expect(changes.length).toBeGreaterThan(0);
  });

  test('remoteChange applies encoded update to document', () => {
    const provider = new YjsProvider();
    const doc1 = provider.newDocument();
    const [, changes] = provider.localChange(doc1, 'set value', (d) => {
      d.getMap('data').set('key', 42);
    });

    const doc2 = provider.newDocument();
    const resultDoc = provider.remoteChange(doc2, changes);
    expect(resultDoc).toBe(doc2);
    expect(resultDoc.getMap('data').get('key')).toBe(42);
  });

  test('getHistory returns encoded state', () => {
    const provider = new YjsProvider();
    const doc = provider.newDocument();
    provider.localChange(doc, 'add data', (d) => {
      d.getMap('m').set('a', 1);
    });
    const history = provider.getHistory(doc);
    expect(history).toBeInstanceOf(Uint8Array);
    expect(history.length).toBeGreaterThan(0);
  });

  test('getChangesSinceSnapshot returns a few changes a document added after a snapshot it holds', () => {
    const provider = new YjsProvider();
    const doc = provider.newDocument();
    provider.localChange(doc, 'base', (d) => {
      d.getText('t').insert(0, 'hello world '.repeat(1000));
    });
    const snapshot = provider.getSnapshot(doc);
    provider.localChange(doc, 'later', (d) => {
      d.getText('t').delete(0, 6);
      d.getMap('m').set('later', true);
    });
    const since = provider.getChangesSinceSnapshot(doc, snapshot)!;
    expect(since.length).toBeLessThan(snapshot.length);
    const restored = provider.remoteChange(
      provider.remoteChange(provider.newDocument(), snapshot),
      since,
    );
    expect(restored.getText('t').toString()).toBe(doc.getText('t').toString());
    expect(restored.getMap('m').get('later')).toBe(true);
    expect(encodeStateVector(restored)).toEqual(encodeStateVector(doc));
    provider.localChange(doc, 'rewrite', (d) => {
      d.getText('t').insert(0, 'rewritten '.repeat(100));
    });
    expect(provider.getChangesSinceSnapshot(doc, snapshot)).toBe(undefined);

    const other = provider.newDocument();
    provider.localChange(other, 'other', (d) => {
      d.getText('t').insert(0, 'unrelated');
    });
    expect(
      provider.getChangesSinceSnapshot(doc, provider.getSnapshot(other)),
    ).toBe(undefined);
  });

  test('round-trip: localChange on doc1, remoteChange on doc2 syncs data', () => {
    const provider = new YjsProvider();
    const doc1 = provider.newDocument();
    const doc2 = provider.newDocument();

    const [, changes] = provider.localChange(doc1, 'edit', (d) => {
      d.getMap('shared').set('x', 'synced');
      d.getArray('list').push(['item1']);
    });

    provider.remoteChange(doc2, changes);
    expect(doc2.getMap('shared').get('x')).toBe('synced');
    expect(doc2.getArray('list').get(0)).toBe('item1');
  });

  test.each([
    [
      'insertion',
      (doc: Doc) => doc.getMap('data').set('partial', 1),
      { title: 'v1', partial: 1 },
    ],
    [
      'deletion',
      (doc: Doc) => doc.getMap('data').delete('title'),
      { title: 'v1' },
    ],
  ])(
    'a change that throws after an %s exports the partial edit',
    (_kind, edit, expected) => {
      const provider = new YjsProvider();
      const alice = provider.newDocument();
      const bob = provider.newDocument();
      const [, initial] = provider.localChange(alice, 'init', (doc) => {
        doc.getMap('data').set('title', 'v0');
      });
      provider.remoteChange(bob, initial);
      const failure = new Error('validation');
      let error: unknown;
      try {
        provider.localChange(alice, 'bad', (doc) => {
          edit(doc);
          throw failure;
        });
      } catch (caught) {
        error = caught;
      }
      expect(error).toBeInstanceOf(PartialLocalChangeError);
      const partial = error as PartialLocalChangeError<Doc, Uint8Array>;
      expect(partial.cause).toBe(failure);
      expect(partial.document).toBe(alice);
      provider.remoteChange(bob, partial.changes);
      expect(bob.getMap('data').toJSON()).toEqual(
        alice.getMap('data').toJSON(),
      );
      const [, next] = provider.localChange(alice, 'edit', (doc) => {
        doc.getMap('data').set('title', 'v1');
      });
      provider.remoteChange(bob, next);
      expect(bob.getMap('data').toJSON()).toEqual(expected);
      expect(bob.getMap('data').toJSON()).toEqual(
        alice.getMap('data').toJSON(),
      );
    },
  );

  test('a change that throws before editing rethrows its own error', () => {
    const provider = new YjsProvider();
    const doc = provider.newDocument();
    const failure = new Error('rejected');
    let error: unknown;
    try {
      provider.localChange(doc, 'bad', () => {
        throw failure;
      });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBe(failure);
  });
});

describe('YjsProvider delta encoding', () => {
  test("localChange carries only its own operations while a peer's are pending", () => {
    const provider = new YjsProvider();
    const peer = provider.newDocument();
    peer.clientID = 2;
    peer.getMap('m').set('first', 1);
    const before = encodeStateVector(peer);
    peer.getMap('m').set('second', 2);
    const orphan = encodeStateAsUpdateV2(peer, before);
    const doc = provider.newDocument();
    doc.clientID = 1;
    provider.remoteChange(doc, orphan);
    expect(doc.store.pendingStructs).not.toBeNull();

    const [, changes] = provider.localChange(doc, '', (current) => {
      current.getMap('m').set('a', 1);
      current.getMap('m').set('b', 2);
    });
    expect(
      new Set(decodeUpdateV2(changes).structs.map(({ id }) => id.client)),
    ).toEqual(new Set([1]));
    expect(provider.actorBinding.changeActors(changes)).toEqual(new Set(['1']));
    const [, nothing] = provider.localChange(doc, '', () => {});
    expect(decodeUpdateV2(nothing).structs).toHaveLength(0);
  });

  test('localChange returns delta smaller than full state after first change', () => {
    const provider = new YjsProvider();
    const doc = provider.newDocument();

    // Make initial change
    provider.localChange(doc, 'init', (d) => {
      d.getMap('data').set('key1', 'value1');
    });

    // Make second change -- should return only the delta
    const [, changes2] = provider.localChange(doc, 'update', (d) => {
      d.getMap('data').set('key2', 'value2');
    });

    const fullState = encodeStateAsUpdateV2(doc);
    expect(changes2.byteLength).toBeLessThan(fullState.byteLength);
  });

  test('delta from localChange applies correctly to a synced peer', () => {
    const provider = new YjsProvider();
    const doc1 = provider.newDocument();

    // Initial change
    provider.localChange(doc1, 'init', (d) => {
      d.getMap('data').set('key1', 'value1');
    });

    // Sync doc2 with full history
    const doc2 = provider.newDocument();
    provider.remoteChange(doc2, provider.getHistory(doc1));
    expect(doc2.getMap('data').get('key1')).toBe('value1');

    // Second change on doc1 -- returns delta
    const [, changes2] = provider.localChange(doc1, 'update', (d) => {
      d.getMap('data').set('key2', 'value2');
    });

    // Apply delta to doc2
    provider.remoteChange(doc2, changes2);
    expect(doc2.getMap('data').get('key1')).toBe('value1');
    expect(doc2.getMap('data').get('key2')).toBe('value2');
  });
});

describe('YjsACL delta encoding', () => {
  test('add returns delta that merges correctly into another ACL', async () => {
    const acl1 = new YjsACL();
    const changes1 = await acl1.add(key1);
    expect(changes1.byteLength).toBeGreaterThan(0);
    const changes2 = await acl1.add(key2);

    // Delta should merge correctly
    const acl2 = new YjsACL();
    acl2.merge(changes1);
    acl2.merge(changes2);
    expect(await acl2.check(key1)).toBe(true);
    expect(await acl2.check(key2)).toBe(true);
  });

  test('remove no-op produces delta that is a no-op when merged', async () => {
    const acl = new YjsACL();
    // Remove a key that was never added -- should produce a no-op delta
    const changes = await acl.remove(key1);
    expect(changes.byteLength).toBeGreaterThan(0);
    const emptyDoc = new Doc();
    expect(changes).toEqual(encodeStateAsUpdateV2(emptyDoc, encodeStateVector(emptyDoc)));
    // Applying a no-op delta should not add any users
    const acl2 = new YjsACL();
    acl2.merge(changes);
    const accepted = acl2.current();
    expect(() => acl2.merge(new Uint8Array())).toThrow(/Yjs ACL update/);
    expect(acl2.current()).toEqual(accepted);
    const users = await acl2.users();
    expect(users).toHaveLength(0);
  });
});

describe('UCANACL over YjsACL', () => {
  test('a malformed remote ACL update does not disable the reader ACL', async () => {
    const acl = new UCANACL(
      new YjsACL(),
      serializeKey,
      deserializeKey({ name: 'ECDSA', namedCurve: 'P-384' }, ['verify']),
    );
    const remote = new YjsACL();
    await acl.add(key1);

    expect(() => acl.merge(new Uint8Array([0xff, 0xff, 0xff]))).toThrow(
      ACLMergeRejectedError,
    );

    expect(await acl.check(key1)).toBe(true);
    expect(await acl.users()).toHaveLength(1);
    acl.merge(await remote.add(key2));
    expect(await acl.check(key2)).toBe(true);
    await acl.remove(key1);
    expect(await acl.check(key1)).toBe(false);
    const peer = new YjsACL();
    peer.merge(acl.current());
    expect(await peer.check(key1)).toBe(false);
    expect(await peer.check(key2)).toBe(true);
  });
});

describe('YjsACL', () => {
  test('failed merge validation does not create or replace live shared types', () => {
    const acl = new YjsACL();
    const live = (acl as any)._acl as Doc;
    const before = new Map(live.share);
    expect(() => acl.merge(new Uint8Array([255]))).toThrow(
      ACLMergeRejectedError,
    );
    expect(live.share).toEqual(before);
    expect(live.share.has('users')).toBe(false);
  });

  test('add rejects a non-P-384 identity before emitting changes', async () => {
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    );
    const acl = new YjsACL();
    const before = acl.current();

    await expect(acl.add(keyPair.publicKey)).rejects.toThrow(
      /97-byte uncompressed P-384 point/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(keyPair.publicKey)).toBe(false);
  });

  test('removal rejects a non-P-384 identity without changing state', async () => {
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    );
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();

    await expect(acl.prepareRemove(keyPair.publicKey)).rejects.toThrow(
      /97-byte uncompressed P-384 point/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);

    await expect(acl.remove(keyPair.publicKey)).rejects.toThrow(
      /97-byte uncompressed P-384 point/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
  });

  test('add() adds user and check() returns true', async () => {
    const acl = new YjsACL();
    const changes = await acl.add(key1);
    expect(changes).toBeInstanceOf(Uint8Array);
    expect(changes.length).toBeGreaterThan(0);
    expect(await acl.check(key1)).toBe(true);
  });

  test('prepareAdd() stages detached changes without changing live membership', async () => {
    const acl = new YjsACL();
    const before = acl.current();

    const prepared = await acl.prepareAdd(key1);

    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(false);

    const receiver = new YjsACL();
    receiver.merge(prepared.changes);
    expect(await receiver.check(key1)).toBe(true);

    prepared.commit();
    expect(await acl.check(key1)).toBe(true);
  });

  test('prepareAdd() claim stays invisible and preserves reservations through finalize', async () => {
    const acl = new YjsACL();
    const internals = acl as unknown as {
      _acl: Doc;
      _revision: number;
      _stagedOperations: Set<string>;
      _stagedClientIDs: Set<number>;
    };
    const liveACL = internals._acl;
    const prepared = await acl.prepareAdd(key1);
    const operations = new Set(internals._stagedOperations);
    const clientIDs = new Set(internals._stagedClientIDs);

    const claim = prepared.claimCommit();

    expect(internals._acl).toBe(liveACL);
    expect(internals._revision).toBe(0);
    expect(internals._stagedOperations).toEqual(operations);
    expect(internals._stagedClientIDs).toEqual(clientIDs);
    expect(await acl.check(key1)).toBe(false);
    expect(() => prepared.claimCommit()).toThrow(
      /already committed or claimed/,
    );
    expect(() => prepared.commit()).toThrow(/already committed or claimed/);

    claim.finalize();
    claim.finalize();
    expect(internals._acl).not.toBe(liveACL);
    expect(internals._revision).toBe(1);
    expect(internals._stagedOperations).toEqual(operations);
    expect(internals._stagedClientIDs).toEqual(clientIDs);
    expect(await acl.check(key1)).toBe(true);
  });

  test('UCAN claim composes a real Yjs addition with wrapper metadata at finalize', async () => {
    const backing = new YjsACL();
    const acl = new UCANACL(
      backing,
      serializeKey,
      deserializeKey({ name: 'ECDSA', namedCurve: 'P-384' }, ['verify']),
    );
    await acl.remove(key1);
    const prepared = await acl.prepareAdd(key1);

    const claim = prepared.claimCommit();

    expect(await backing.check(key1)).toBe(false);
    expect(await acl.check(key1)).toBe(false);

    claim.finalize();

    expect(await backing.check(key1)).toBe(true);
    expect(await acl.check(key1)).toBe(true);
  });

  test('an abandoned addition claim retains its identifiers and permits fresh staging', async () => {
    const acl = new YjsACL();
    const internals = acl as unknown as {
      _revision: number;
      _stagedOperations: Set<string>;
      _stagedClientIDs: Set<number>;
    };
    const abandoned = await acl.prepareAdd(key1);
    const firstOperations = new Set(internals._stagedOperations);
    const firstClientIDs = new Set(internals._stagedClientIDs);

    abandoned.claimCommit();
    expect(internals._revision).toBe(0);
    expect(await acl.check(key1)).toBe(false);

    const retry = await acl.prepareAdd(key1);
    expect(internals._stagedOperations.size).toBe(
      firstOperations.size + 1,
    );
    expect(internals._stagedClientIDs.size).toBe(
      firstClientIDs.size + 1,
    );
    for (const operation of firstOperations) {
      expect(internals._stagedOperations.has(operation)).toBe(true);
    }
    for (const clientID of firstClientIDs) {
      expect(internals._stagedClientIDs.has(clientID)).toBe(true);
    }

    const operationsBeforeFinalize = new Set(
      internals._stagedOperations,
    );
    const clientIDsBeforeFinalize = new Set(
      internals._stagedClientIDs,
    );
    retry.claimCommit().finalize();
    expect(internals._stagedOperations).toEqual(
      operationsBeforeFinalize,
    );
    expect(internals._stagedClientIDs).toEqual(
      clientIDsBeforeFinalize,
    );
    expect(await acl.check(key1)).toBe(true);
  });

  test('prepared commits do not look up replaceable claim methods', async () => {
    const acl = new YjsACL();
    const addition = await acl.prepareAdd(key1);
    Object.defineProperty(addition, 'claimCommit', {
      get: () => {
        throw new Error('replaceable addition claim was read');
      },
    });

    expect(() => addition.commit()).not.toThrow();
    expect(await acl.check(key1)).toBe(true);

    const removal = await acl.prepareRemove(key1);
    Object.defineProperty(removal, 'claimCommit', {
      get: () => {
        throw new Error('replaceable removal claim was read');
      },
    });

    expect(() => removal.commit()).not.toThrow();
    expect(await acl.check(key1)).toBe(false);
  });

  test('prepareAdd() releases identifiers after post-reservation validation failures', async () => {
    const acl = new YjsACL();
    await acl.add(key2);
    const internals = acl as unknown as {
      _acl: Doc;
      _stagedOperations: Set<string>;
      _stagedClientIDs: Set<number>;
    };
    internals._acl
      .getArray('padding')
      .insert(0, new Array(MAX_YJS_ACL_STRUCTURES - 1).fill(true));
    const exposedOperations = new Set(
      internals._stagedOperations,
    );
    const exposedClientIDs = new Set(internals._stagedClientIDs);

    await expect(acl.prepareAdd(key1)).rejects.toThrow(
      `${MAX_YJS_ACL_STRUCTURES}-structure limit`,
    );
    expect(internals._stagedOperations).toEqual(exposedOperations);
    expect(internals._stagedClientIDs).toEqual(exposedClientIDs);

    internals._stagedOperations.add(
      `${internals._acl.clientID}:${MAX_YJS_ACL_STRUCTURES}`,
    );
    for (let index = 0; index < MAX_YJS_ACL_STRUCTURES - 3; index++) {
      internals._stagedOperations.add(`reserved:${index}`);
    }
    for (let index = 0; index < MAX_YJS_ACL_STRUCTURES - 2; index++) {
      internals._stagedClientIDs.add(-(index + 1));
    }
    const retainedOperations = new Set(internals._stagedOperations);
    const retainedClientIDs = new Set(internals._stagedClientIDs);
    expect(retainedOperations.size).toBe(MAX_YJS_ACL_STRUCTURES - 1);
    expect(retainedClientIDs.size).toBe(MAX_YJS_ACL_STRUCTURES - 1);

    for (let attempt = 0; attempt < 3; attempt++) {
      await expect(acl.prepareAdd(key1)).rejects.toThrow(
        `${MAX_YJS_ACL_STRUCTURES}-structure limit`,
      );
      expect(internals._stagedOperations).toEqual(
        retainedOperations,
      );
      expect(internals._stagedClientIDs).toEqual(
        retainedClientIDs,
      );
    }

    const freshACL = new Doc({ gc: false });
    let availableClientID = 1;
    while (retainedClientIDs.has(availableClientID)) {
      availableClientID++;
    }
    freshACL.clientID = availableClientID;
    internals._acl = freshACL;
    const prepared = await acl.prepareAdd(key1);
    expect(prepared.changes.length).toBeGreaterThan(0);
    expect(internals._stagedOperations.size).toBe(
      MAX_YJS_ACL_STRUCTURES,
    );
    expect(internals._stagedClientIDs.size).toBe(
      MAX_YJS_ACL_STRUCTURES,
    );
  });

  test('prepareAdd() preserves one Yjs client across staged additions', async () => {
    const acl = new YjsACL();
    const first = await acl.prepareAdd(key1);
    const firstClients = new Set(
      decodeUpdateV2(first.changes).structs.map((struct) => struct.id.client),
    );
    first.commit();

    const second = await acl.prepareAdd(key2);
    const secondClients = new Set(
      decodeUpdateV2(second.changes).structs.map((struct) => struct.id.client),
    );
    second.commit();

    expect(firstClients.size).toBe(1);
    expect(secondClients).toEqual(firstClients);
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareAdd() commit is single-use', async () => {
    const acl = new YjsACL();
    const prepared = await acl.prepareAdd(key1);

    prepared.commit();

    expect(() => prepared.commit()).toThrow(
      'Prepared ACL addition was already committed',
    );
    expect(await acl.check(key1)).toBe(true);
  });

  test('prepareAdd() reserves distinct IDs and rejects stale local commits', async () => {
    const acl = new YjsACL();
    const first = await acl.prepareAdd(key1);
    const competing = await acl.prepareAdd(key2);
    const firstClient = decodeUpdateV2(first.changes).structs[0]!.id.client;
    const competingClient =
      decodeUpdateV2(competing.changes).structs[0]!.id.client;

    expect(competingClient).not.toBe(firstClient);
    const peer = new YjsACL();
    peer.merge(first.changes);
    peer.merge(competing.changes);
    expect(await peer.check(key1)).toBe(true);
    expect(await peer.check(key2)).toBe(true);
    const reversePeer = new YjsACL();
    reversePeer.merge(competing.changes);
    reversePeer.merge(first.changes);
    expect(await reversePeer.check(key1)).toBe(true);
    expect(await reversePeer.check(key2)).toBe(true);

    first.commit();
    expect(() => competing.commit()).toThrow(
      'ACL changed while addition was staged',
    );
    expect(await acl.check(key2)).toBe(false);

    const mergeStaled = await acl.prepareAdd(key2);
    const remote = new YjsACL();
    remote.merge(acl.current());
    const remoteChanges = await remote.remove(key1);
    acl.merge(remoteChanges);

    expect(() => mergeStaled.commit()).toThrow(
      'ACL changed while addition was staged',
    );
    expect(await acl.check(key2)).toBe(false);
  });

  test('addition and removal claims reject stale local and remote bases', async () => {
    const acl = new YjsACL();
    const staleAddition = await acl.prepareAdd(key2);
    await acl.add(key1);
    const afterLocalMutation = acl.current();

    expect(() => staleAddition.claimCommit()).toThrow(
      'ACL changed while addition was staged',
    );
    expect(acl.current()).toEqual(afterLocalMutation);
    expect(await acl.check(key2)).toBe(false);

    const staleRemoval = await acl.prepareRemove(key1);
    const remote = new YjsACL();
    remote.merge(acl.current());
    const remoteChanges = await remote.add(key2);
    acl.merge(remoteChanges);
    const afterRemoteMutation = acl.current();

    expect(() => staleRemoval.claimCommit()).toThrow(
      'ACL changed while removal was staged',
    );
    expect(acl.current()).toEqual(afterRemoteMutation);
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareAdd() no-op commit preserves other staged work', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const noOp = await acl.prepareAdd(key1);
    const addition = await acl.prepareAdd(key2);

    const receiver = new YjsACL();
    receiver.merge(acl.current());
    receiver.merge(noOp.changes);
    expect(await receiver.check(key1)).toBe(true);
    expect(await receiver.users()).toHaveLength(1);

    noOp.commit();
    addition.commit();

    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);
    expect(() => noOp.commit()).toThrow(
      'Prepared ACL addition was already committed',
    );
  });

  test('no-op claims preserve revision, identifiers, and compatible staged work', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const addition = await acl.prepareAdd(key2);
    const noOpAddition = await acl.prepareAdd(key1);
    const noOpRemoval = await acl.prepareRemove(key2);
    const internals = acl as unknown as {
      _acl: Doc;
      _revision: number;
      _stagedOperations: Set<string>;
      _stagedClientIDs: Set<number>;
    };
    const liveACL = internals._acl;
    const revision = internals._revision;
    const operations = new Set(internals._stagedOperations);
    const clientIDs = new Set(internals._stagedClientIDs);

    noOpAddition.claimCommit().finalize();
    noOpRemoval.claimCommit().finalize();

    expect(internals._acl).toBe(liveACL);
    expect(internals._revision).toBe(revision);
    expect(internals._stagedOperations).toEqual(operations);
    expect(internals._stagedClientIDs).toEqual(clientIDs);

    addition.claimCommit().finalize();
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareAdd() commits private state after returned changes are mutated', async () => {
    const acl = new YjsACL();
    const prepared = await acl.prepareAdd(key1);

    prepared.changes.fill(0);
    prepared.commit();

    expect(await acl.check(key1)).toBe(true);
  });

  test.each(['missing structs', 'pending deletes'] as const)(
    'prepareAdd() stays available after an update with %s is refused',
    async (dependencyType) => {
      const source = new Doc();
      const users = source.getMap('users');
      const first = await serializeKey(key1);
      users.set(first, true);
      const beforeDependentUpdate = encodeStateVector(source);
      if (dependencyType === 'missing structs') {
        users.set(await serializeKey(key2), true);
      } else {
        users.delete(first);
      }
      const dependencyIncomplete = encodeStateAsUpdateV2(
        source,
        beforeDependentUpdate,
      );
      const acl = new YjsACL();
      const before = acl.current();

      expect(() => acl.merge(dependencyIncomplete)).toThrow(
        ACLMergeDependencyError,
      );

      expect(acl.current()).toEqual(before);
      (await acl.prepareAdd(key1)).commit();
      expect(await acl.check(key1)).toBe(true);
    },
  );

  test('ordinary additions stage and commit in invocation order', async () => {
    const acl = new YjsACL();
    const external = await acl.prepareAdd(key2);
    const prepareAdd = acl.prepareAdd.bind(acl);
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    let firstStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      firstStarted = resolve;
    });
    let preparation = 0;
    acl.prepareAdd = jest.fn(async (publicKey: CryptoKey) => {
      preparation++;
      if (preparation === 1) {
        firstStarted();
        await firstGate;
      }
      return prepareAdd(publicKey);
    });

    const first = acl.add(key1);
    await started;
    const second = acl.add(key2);
    await Promise.resolve();

    expect(acl.prepareAdd).toHaveBeenCalledTimes(1);
    expect(() => external.claimCommit()).toThrow(
      'Prepared ACL addition cannot commit during a local ACL mutation',
    );
    expect(() => external.commit()).toThrow(
      'Prepared ACL addition cannot commit during a local ACL mutation',
    );
    releaseFirst();
    await expect(first).resolves.toBeInstanceOf(Uint8Array);
    await expect(second).resolves.toBeInstanceOf(Uint8Array);
    expect(acl.prepareAdd).toHaveBeenCalledTimes(2);
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);
    expect(() => external.commit()).toThrow(
      'ACL changed while addition was staged',
    );
  });

  test('prepareAdd() commit cannot overtake an admitted removal', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const external = await acl.prepareAdd(key2);
    const prepareRemove = acl.prepareRemove.bind(acl);
    let releaseRemoval!: () => void;
    const removalGate = new Promise<void>((resolve) => {
      releaseRemoval = resolve;
    });
    let removalStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      removalStarted = resolve;
    });
    acl.prepareRemove = jest.fn(async (publicKey: CryptoKey) => {
      removalStarted();
      await removalGate;
      return prepareRemove(publicKey);
    });

    const removal = acl.remove(key1);
    await started;

    expect(() => external.claimCommit()).toThrow(
      'Prepared ACL addition cannot commit during a local ACL mutation',
    );
    expect(() => external.commit()).toThrow(
      'Prepared ACL addition cannot commit during a local ACL mutation',
    );
    expect(await acl.check(key2)).toBe(false);

    releaseRemoval();
    await expect(removal).resolves.toBeInstanceOf(Uint8Array);
    expect(await acl.check(key1)).toBe(false);
    expect(() => external.commit()).toThrow(
      'ACL changed while addition was staged',
    );
  });

  test('remove() removes user and check() returns false', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    expect(await acl.check(key1)).toBe(true);
    const removeChanges = await acl.remove(key1);
    expect(removeChanges).toBeInstanceOf(Uint8Array);
    expect(await acl.check(key1)).toBe(false);
  });

  test('ordinary mutations are FIFO and reject a racing merge', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const externalRemoval = await acl.prepareRemove(key1);
    const remote = new YjsACL();
    const remoteChanges = await remote.add(key2);
    const originalPrepareRemove = acl.prepareRemove.bind(acl);
    let releasePreparation!: () => void;
    const preparationGate = new Promise<void>((resolve) => {
      releasePreparation = resolve;
    });
    let preparationStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      preparationStarted = resolve;
    });
    acl.prepareRemove = jest.fn(async (publicKey: CryptoKey) => {
      preparationStarted();
      await preparationGate;
      return originalPrepareRemove(publicKey);
    });

    const removal = acl.remove(key1);
    await started;
    const addition = acl.add(key2);
    await Promise.resolve();

    expect(await acl.check(key2)).toBe(false);
    expect(() => acl.merge(remoteChanges)).toThrow(
      ACLOperationInProgressError,
    );
    expect(() => externalRemoval.claimCommit()).toThrow(
      'Prepared ACL removal cannot commit during a local ACL mutation',
    );
    expect(() => externalRemoval.commit()).toThrow(
      'Prepared ACL removal cannot commit during a local ACL mutation',
    );

    releasePreparation();
    await expect(removal).resolves.toBeInstanceOf(Uint8Array);
    await expect(addition).resolves.toBeInstanceOf(Uint8Array);
    expect(await acl.check(key1)).toBe(false);
    expect(await acl.check(key2)).toBe(true);
    expect(() => externalRemoval.commit()).toThrow(
      'ACL changed while removal was staged',
    );
  });

  test('prepareRemove() stages detached changes without changing live membership', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    await acl.add(key2);
    const before = acl.current();

    const prepared = await acl.prepareRemove(key1);

    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.users()).toHaveLength(2);

    const receiver = new YjsACL();
    receiver.merge(before);
    receiver.merge(prepared.changes);
    expect(await receiver.check(key1)).toBe(false);
    expect(await receiver.check(key2)).toBe(true);

    prepared.commit();
    expect(await acl.check(key1)).toBe(false);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareRemove() claim stays invisible until an idempotent finalize', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const internals = acl as unknown as {
      _acl: Doc;
      _revision: number;
    };
    const prepared = await acl.prepareRemove(key1);
    const liveACL = internals._acl;
    const revision = internals._revision;

    const claim = prepared.claimCommit();

    expect(internals._acl).toBe(liveACL);
    expect(internals._revision).toBe(revision);
    expect(await acl.check(key1)).toBe(true);
    expect(() => prepared.claimCommit()).toThrow(/already committed or claimed/);
    expect(() => prepared.commit()).toThrow(/already committed or claimed/);

    claim.finalize();
    claim.finalize();
    expect(internals._acl).not.toBe(liveACL);
    expect(internals._revision).toBe(revision + 1);
    expect(await acl.check(key1)).toBe(false);
  });

  test('grants and staged revocations share one continuous Yjs actor clock', async () => {
    const acl = new YjsACL();
    const updates = [await acl.add(key1)];

    for (let iteration = 0; iteration < 2; iteration++) {
      const prepared = await acl.prepareRemove(key1);
      updates.push(prepared.changes);
      prepared.commit();
      updates.push(await acl.add(key1));
    }

    const identities = updates.map((update) => {
      const decoded = decodeUpdateV2(update);
      expect(decoded.structs).toHaveLength(1);
      return decoded.structs[0]!.id;
    });
    expect(new Set(identities.map(({ client }) => client)).size).toBe(1);
    expect(identities.map(({ clock }) => clock)).toEqual([0, 1, 2, 3, 4]);
  });

  test('competing staged revocations reserve distinct operation IDs', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    await acl.add(key2);
    const base = acl.current();
    const first = await acl.prepareRemove(key1);
    const competing = await acl.prepareRemove(key2);
    const ids = [first, competing].map(({ changes }) => {
      const { structs } = decodeUpdateV2(changes);
      expect(structs).toHaveLength(1);
      return structs[0]!.id;
    });
    expect(ids[0]).not.toEqual(ids[1]);

    const receiver = new YjsACL();
    receiver.merge(base);
    receiver.merge(competing.changes);
    receiver.merge(first.changes);
    expect(await receiver.users()).toEqual([]);

    first.commit();
    expect(() => competing.commit()).toThrow(
      'ACL changed while removal was staged',
    );
    expect(await acl.check(key1)).toBe(false);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareRemove() commit is single-use', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const prepared = await acl.prepareRemove(key1);

    prepared.commit();

    expect(() => prepared.commit()).toThrow(
      'Prepared ACL removal was already committed',
    );
    expect(await acl.check(key1)).toBe(false);
  });

  test('replayed updates do not stale a prepared removal', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const remote = new YjsACL();
    const remoteChanges = await remote.add(key2);
    acl.merge(remoteChanges);
    const prepared = await acl.prepareRemove(key1);

    acl.merge(remoteChanges);

    expect(() => prepared.commit()).not.toThrow();
    expect(await acl.check(key1)).toBe(false);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareRemove() rejects a stale commit before changing membership', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();
    const prepared = await acl.prepareRemove(key1);
    const concurrentChanges = await acl.add(key2);

    expect(() => prepared.commit()).toThrow(
      'ACL changed while removal was staged',
    );
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);

    const receiver = new YjsACL();
    receiver.merge(before);
    receiver.merge(prepared.changes);
    receiver.merge(concurrentChanges);
    expect(await receiver.check(key1)).toBe(false);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('merge() rejects late malformed input without changing live state', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();
    const prepared = await acl.prepareRemove(key1);
    const remote = new YjsACL();
    const validRemoteAddition = await remote.add(key2);
    expect(validRemoteAddition.at(-1)).toBe(0);
    // Leave complete structs followed by a truncated delete-set count.
    const malformedRemoteAddition = validRemoteAddition.subarray(
      0,
      validRemoteAddition.length - 1,
    );

    expect(() => acl.merge(malformedRemoteAddition)).toThrow();

    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(false);
    expect(await acl.users()).toHaveLength(1);
    expect(() => prepared.commit()).not.toThrow();
    expect(await acl.check(key1)).toBe(false);
  });

  test('merge rejects a malformed serialized membership key atomically', async () => {
    const invalidPoint = new Uint8Array(97);
    invalidPoint[0] = 0x04;
    const invalidSerializedPoint = Buffer.from(invalidPoint).toString('base64');
    const source = new Doc();
    source.getMap('users').set(invalidSerializedPoint, true);
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();

    expect(() => acl.merge(encodeStateAsUpdateV2(source))).toThrow(
      /valid P-384 point/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.users()).toHaveLength(1);
  });

  test('merge rejects a tombstoned non-P-384 membership key atomically', async () => {
    const nonP384Point = new Uint8Array(65);
    nonP384Point[0] = 0x04;
    const nonP384Key = Buffer.from(nonP384Point).toString('base64');
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();
    const source = new Doc();
    applyUpdateV2(source, before);
    const beforeRemoteChange = encodeStateVector(source);
    source.getMap('users').set(nonP384Key, true);
    source.getMap('users').delete(nonP384Key);
    const remoteHistory = encodeStateAsUpdateV2(
      source,
      beforeRemoteChange,
    );
    expect(source.getMap('users').has(nonP384Key)).toBe(false);

    expect(() => acl.merge(remoteHistory)).toThrow(
      /97-byte uncompressed P-384 point/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
  });

  test('merge rejects a tombstoned invalid membership value atomically', async () => {
    const serialized = await serializeKey(key2);
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();
    const source = new Doc({ gc: false });
    applyUpdateV2(source, before);
    const beforeRemoteChange = encodeStateVector(source);
    source.getMap('users').set(serialized, true);
    source.getMap('padding').set('separate-membership-structs', true);
    source.getMap('users').set(serialized, false);
    source.getMap('users').delete(serialized);
    const remoteHistory = encodeStateAsUpdateV2(
      source,
      beforeRemoteChange,
    );
    expect(source.getMap('users').has(serialized)).toBe(false);

    expect(() => acl.merge(remoteHistory)).toThrow(
      /membership values must be true/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
  });

  test('merge rejects a tombstoned structured membership value atomically', async () => {
    const serialized = await serializeKey(key2);
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();
    const source = new Doc({ gc: false });
    applyUpdateV2(source, before);
    const beforeRemoteChange = encodeStateVector(source);
    source.getMap('users').set(serialized, new YMap());
    source.getMap('users').delete(serialized);
    const remoteHistory = encodeStateAsUpdateV2(
      source,
      beforeRemoteChange,
    );
    expect(source.getMap('users').has(serialized)).toBe(false);

    expect(() => acl.merge(remoteHistory)).toThrow(
      /membership values must be true/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
  });

  test('merge rejects erased membership history from a gc-enabled peer atomically', async () => {
    const serialized = await serializeKey(key1);
    const source = new Doc();
    source.getMap('users').set(serialized, true);
    source.getMap('users').delete(serialized);
    const acl = new YjsACL();
    await acl.add(key2);
    const before = acl.current();

    expect(() => acl.merge(encodeStateAsUpdateV2(source))).toThrow(
      /erased membership value that cannot be authenticated/,
    );
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key2)).toBe(true);
  });

  test('merge accepts a complete non-GC removal history', async () => {
    const source = new YjsACL();
    await source.add(key1);
    await source.remove(key1);
    const receiver = new YjsACL();

    expect(() => receiver.merge(source.current())).not.toThrow();
    expect(await receiver.check(key1)).toBe(false);
    expect(await receiver.users()).toEqual([]);
  });

  test('merge accepts cross-realm updates and rejects byte lookalikes and shared backing', async () => {
    const source = new YjsACL();
    await source.add(key1);
    const history = source.current();
    const crossRealm = runInNewContext(
      `new Uint8Array([${Array.from(history).join(',')}])`,
    ) as Uint8Array;
    expect(crossRealm).not.toBeInstanceOf(Uint8Array);
    const receiver = new YjsACL();

    expect(() => receiver.merge(crossRealm)).not.toThrow();
    expect(await receiver.check(key1)).toBe(true);
    const before = receiver.current();
    let lookalikeAccessorRead = false;
    const lookalike = new Proxy(
      {},
      {
        get() {
          lookalikeAccessorRead = true;
          void receiver.add(key2);
          return 1;
        },
      },
    );
    expect(() =>
      receiver.merge(lookalike as unknown as Uint8Array),
    ).toThrow('Yjs ACL update must be a genuine Uint8Array');
    expect(lookalikeAccessorRead).toBe(false);
    expect(receiver.current()).toEqual(before);

    if (typeof SharedArrayBuffer !== 'undefined') {
      const shared = new Uint8Array(new SharedArrayBuffer(1));
      expect(() => receiver.merge(shared)).toThrow(
        'Yjs ACL update has an invalid length or backing buffer',
      );
      expect(receiver.current()).toEqual(before);
    }
  });

  test('merge bounds update bytes before Yjs parsing', () => {
    const acl = new YjsACL();
    const before = acl.current();

    expect(() =>
      acl.merge(new Uint8Array(MAX_YJS_ACL_UPDATE_BYTES + 1)),
    ).toThrow(/invalid length/);
    expect(acl.current()).toEqual(before);
  });

  test('merge bounds coalesced logical structures atomically', () => {
    const source = new Doc();
    source
      .getArray('padding')
      .insert(0, new Array(MAX_YJS_ACL_STRUCTURES + 1).fill(true));
    const update = encodeStateAsUpdateV2(source);
    const decoded = decodeUpdateV2(update);
    expect(decoded.structs).toHaveLength(1);
    expect(decoded.structs[0]?.length).toBe(
      MAX_YJS_ACL_STRUCTURES + 1,
    );
    const acl = new YjsACL();
    const before = acl.current();

    expect(() => acl.merge(update)).toThrow(/structure limit/);
    expect(acl.current()).toEqual(before);
  });

  test('merge rejects retained Yjs ACL state growth atomically', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const padding = new Doc();
    const chunks: Uint8Array[] = [];
    for (let index = 0; index < 5; index++) {
      const beforeSV = encodeStateVector(padding);
      padding.getMap('padding').set(`chunk-${index}`, 'x'.repeat(900_000));
      chunks.push(encodeStateAsUpdateV2(padding, beforeSV));
    }

    for (const chunk of chunks.slice(0, 4)) {
      expect(() => acl.merge(chunk)).not.toThrow();
    }
    const before = acl.current();
    expect(before.byteLength).toBeLessThanOrEqual(MAX_YJS_ACL_UPDATE_BYTES);

    expect(() => acl.merge(chunks[4]!)).toThrow(/retained state exceeds/);
    expect(acl.current()).toEqual(before);
    expect(await acl.check(key1)).toBe(true);
  });

  test('a refused update is ready only once the exact origin it needs arrives', async () => {
    const [first, second] = await Promise.all([
      serializeKey(key1),
      serializeKey(key2),
    ]);
    const author = new Doc({ gc: false });
    author.clientID = 11;
    const users = author.getMap('users');
    users.set(first, true);
    const earlier = encodeStateAsUpdateV2(author);
    const beforeOrigin = encodeStateVector(author);
    users.set(second, true);
    const origin = encodeStateAsUpdateV2(author, beforeOrigin);
    const overwriter = new Doc({ gc: false });
    applyUpdateV2(overwriter, encodeStateAsUpdateV2(author));
    overwriter.clientID = 22;
    const beforeOverwrite = encodeStateVector(overwriter);
    overwriter.getMap('users').set(second, true);
    const overwrite = encodeStateAsUpdateV2(overwriter, beforeOverwrite);
    const receiver = new YjsACL();

    let refusal: unknown;
    try {
      receiver.merge(overwrite);
    } catch (error) {
      refusal = error;
    }
    const { ready } = refusal as ACLMergeDependencyError;
    receiver.merge(earlier);
    expect(ready?.()).toBe(false);
    receiver.merge(origin);
    expect(ready?.()).toBe(true);
    expect(receiver.merge(overwrite)).toBe(true);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('ready() turns true as soon as a refused update can merge', async () => {
    const extra = await Promise.all(
      Array.from({ length: 2 }, async () =>
        serializeKey(
          (
            await crypto.subtle.generateKey(
              { name: 'ECDSA', namedCurve: 'P-384' },
              true,
              ['sign', 'verify'],
            )
          ).publicKey,
        ),
      ),
    );
    const names = [
      await serializeKey(key1),
      await serializeKey(key2),
      ...extra,
    ];
    const writer = (clientID: number, ...updates: Uint8Array[]) => {
      const doc = new Doc({ gc: false });
      for (const update of updates) applyUpdateV2(doc, update);
      doc.clientID = clientID;
      return doc;
    };
    const edit = (doc: Doc, apply: (users: YMap<boolean>) => void) => {
      const before = encodeStateVector(doc);
      doc.transact(() => apply(doc.getMap<boolean>('users')));
      return encodeStateAsUpdateV2(doc, before);
    };
    const probe = (change: Uint8Array, dependencies: Uint8Array[]) => {
      const live = new YjsACL();
      let refusal: unknown;
      try {
        live.merge(change);
      } catch (error) {
        refusal = error;
      }
      expect(refusal).toBeInstanceOf(ACLMergeDependencyError);
      const { ready } = refusal as ACLMergeDependencyError;
      for (const dependency of dependencies) {
        live.merge(dependency);
        const copy = new YjsACL();
        copy.merge(live.current());
        let merges = true;
        try {
          copy.merge(change);
        } catch {
          merges = false;
        }
        expect(ready?.()).toBe(merges);
      }
      expect(live.merge(change)).toBe(true);
    };

    // One update whose first struct integrates and whose second waits for E:0.
    const elsewhere = writer(500);
    const origin = edit(elsewhere, (users) => users.set(names[1]!, true));
    const both = writer(600, origin);
    probe(
      edit(both, (users) => {
        users.set(names[2]!, true);
        users.set(names[1]!, true);
      }),
      [origin],
    );

    // Merged updates of one client with a gap at C:0, then at C:2.
    const chain = writer(700);
    const steps = names.map((name) =>
      edit(chain, (users) => users.set(name, true)),
    );
    probe(mergeUpdatesV2([steps[1]!, steps[2]!]), [steps[0]!]);
    probe(mergeUpdatesV2([steps[1]!, steps[3]!]), [
      steps[0]!,
      mergeUpdatesV2([steps[1]!, steps[2]!]),
    ]);

    // Native overwrites carry delete ranges spanning another client's structs.
    const added = writer(800);
    const additions = edit(added, (users) => {
      for (const name of names.slice(0, 3)) users.set(name, true);
    });
    probe(
      edit(writer(801, additions), (users) => {
        for (const name of names.slice(0, 3)) users.set(name, true);
      }),
      [additions],
    );

    // A regrant depends on the original native grant and its independent
    // revocation receipt. Only the receipt gives the grant its authority.
    const first = new YjsACL();
    const addition = await first.add(key1);
    const remover = new YjsACL();
    remover.merge(addition);
    const removal = await remover.remove(key1);
    const regranting = new YjsACL();
    regranting.merge(addition);
    regranting.merge(removal);
    probe(await regranting.add(key1), [addition, removal]);
  });

  test('merge() refuses dependency-incomplete updates until dependencies arrive', async () => {
    const source = new Doc();
    const users = source.getMap('users');
    users.set(await serializeKey(key1), true);
    const dependency = encodeStateAsUpdateV2(source);
    const beforeDependent = encodeStateVector(source);
    users.set(await serializeKey(key2), true);
    const dependent = encodeStateAsUpdateV2(source, beforeDependent);
    const receiver = new YjsACL();

    let refusal: unknown;
    try {
      receiver.merge(dependent);
    } catch (error) {
      refusal = error;
    }
    expect(refusal).toBeInstanceOf(ACLMergeDependencyError);
    const { ready } = refusal as ACLMergeDependencyError;
    expect(ready?.()).toBe(false);
    expect(await receiver.check(key1)).toBe(false);
    expect(await receiver.check(key2)).toBe(false);

    receiver.merge(dependency);
    expect(ready?.()).toBe(true);
    expect(await receiver.check(key2)).toBe(false);
    expect(receiver.merge(dependent)).toBe(true);
    expect(await receiver.check(key1)).toBe(true);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('merge() rejects malformed dependency-incomplete membership structs', async () => {
    const source = new Doc({ gc: false });
    const users = source.getMap('users');
    users.set(await serializeKey(key1), true);
    const founder = encodeStateAsUpdateV2(source);
    const beforePredecessor = encodeStateVector(source);
    users.set(await serializeKey(key2), true);
    const beforeDependent = encodeStateVector(source);
    const predecessor = encodeStateAsUpdateV2(source, beforePredecessor);

    const invalidKeySource = new Doc({ gc: false });
    applyUpdateV2(invalidKeySource, encodeStateAsUpdateV2(source));
    invalidKeySource.clientID = source.clientID;
    invalidKeySource.getMap('users').set('not-a-p384-key', true);
    const invalidKey = encodeStateAsUpdateV2(invalidKeySource, beforeDependent);

    const invalidValueSource = new Doc({ gc: false });
    applyUpdateV2(invalidValueSource, encodeStateAsUpdateV2(source));
    invalidValueSource.clientID = source.clientID;
    invalidValueSource.getMap('users').set(await serializeKey(key1), 'member');
    const invalidValue = encodeStateAsUpdateV2(
      invalidValueSource,
      beforeDependent,
    );

    const receiver = new YjsACL();
    receiver.merge(founder);
    const before = receiver.current();

    expect(() => receiver.merge(invalidKey)).toThrow(ACLMergeRejectedError);
    expect(() => receiver.merge(invalidValue)).toThrow(
      'Yjs ACL membership values must be true',
    );
    expect(receiver.current()).toEqual(before);

    users.set(await serializeKey(key1), true);
    const dependent = encodeStateAsUpdateV2(source, beforeDependent);
    expect(() => receiver.merge(dependent)).toThrow(ACLMergeDependencyError);
    expect(receiver.current()).toEqual(before);
    receiver.merge(predecessor);
    receiver.merge(dependent);
    expect(await receiver.check(key1)).toBe(true);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('merge() bounds members that dependency-incomplete updates could add', async () => {
    const serialized1 = await serializeKey(key1);
    const serialized2 = await serializeKey(key2);
    const extraKeys = Array.from({ length: MAX_YJS_ACL_MEMBERS }, () =>
      createECDH('secp384r1').generateKeys('base64'),
    );
    const founderSource = new Doc({ gc: false });
    founderSource.getMap('users').set(serialized1, true);
    const founder = encodeStateAsUpdateV2(founderSource);
    const writer = new Doc({ gc: false });
    applyUpdateV2(writer, founder);
    const addKeys = (keys: string[]): Uint8Array => {
      const before = encodeStateVector(writer);
      for (const key of keys) writer.getMap('users').set(key, true);
      return encodeStateAsUpdateV2(writer, before);
    };
    const predecessor = addKeys([serialized2]);
    const firstHalf = addKeys(extraKeys.slice(0, MAX_YJS_ACL_MEMBERS / 2));
    const secondHalf = addKeys(extraKeys.slice(MAX_YJS_ACL_MEMBERS / 2));
    const allExtra = new Doc({ gc: false });
    applyUpdateV2(allExtra, firstHalf);
    applyUpdateV2(allExtra, secondHalf);
    const receiver = new YjsACL();
    receiver.merge(founder);
    const before = receiver.current();

    expect(() =>
      receiver.merge(encodeStateAsUpdateV2(allExtra)),
    ).toThrow(`${MAX_YJS_ACL_MEMBERS}-member limit`);
    expect(receiver.current()).toEqual(before);

    expect(() => receiver.merge(firstHalf)).toThrow(ACLMergeDependencyError);
    receiver.merge(predecessor);
    receiver.merge(firstHalf);
    expect(() => receiver.merge(secondHalf)).toThrow(
      `${MAX_YJS_ACL_MEMBERS}-member limit`,
    );

    expect(await receiver.check(key1)).toBe(true);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('merge() rejects malformed pending structs whose users root is still missing', async () => {
    const serialized1 = await serializeKey(key1);
    const founderSource = new Doc({ gc: false });
    founderSource.getMap('users').set(serialized1, true);
    const founder = encodeStateAsUpdateV2(founderSource);
    const overwrite = (value: unknown): Uint8Array => {
      const writer = new Doc({ gc: false });
      applyUpdateV2(writer, founder);
      const before = encodeStateVector(writer);
      writer.getMap('users').set(serialized1, value);
      return encodeStateAsUpdateV2(writer, before);
    };
    const receiver = new YjsACL();

    expect(() => receiver.merge(overwrite('member'))).toThrow(
      'Yjs ACL membership values must be true',
    );
    expect(() => receiver.merge(overwrite(false))).toThrow(
      'Yjs ACL membership values must be true',
    );

    const valid = overwrite(true);
    expect(() => receiver.merge(valid)).toThrow(ACLMergeDependencyError);
    expect(await receiver.check(key1)).toBe(false);
    receiver.merge(founder);
    receiver.merge(valid);
    expect(await receiver.check(key1)).toBe(true);
  });

  test('a refused dependency-incomplete update leaves a prepared removal current', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const prepared = await acl.prepareRemove(key1);
    const { dependent } = await makeOutOfOrderRemovalUpdates(
      acl.current(),
      key1,
      key2,
    );

    expect(() => acl.merge(dependent)).toThrow(ACLMergeDependencyError);

    prepared.commit();
    expect(await acl.check(key1)).toBe(false);
  });

  test('current(), check(), users() and add() keep the complete ACL after a refused update', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const before = acl.current();
    const { dependent } = await makeOutOfOrderRemovalUpdates(
      before,
      key1,
      key2,
    );

    expect(() => acl.merge(dependent)).toThrow(ACLMergeDependencyError);

    expect(acl.current()).toEqual(before);
    await expect(acl.check(key1)).resolves.toBe(true);
    await expect(acl.users()).resolves.toHaveLength(1);
    await acl.add(key2);
    await expect(acl.check(key2)).resolves.toBe(true);
  });

  test('an out-of-order removal merges once its predecessor arrives', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const { predecessor, dependent } = await makeOutOfOrderRemovalUpdates(
      acl.current(),
      key1,
      key2,
    );

    expect(mergeACLChanges(acl, [dependent, predecessor])).toEqual([]);

    await expect(acl.check(key1)).resolves.toBe(false);
    await expect(acl.check(key2)).resolves.toBe(false);
    await expect(acl.users()).resolves.toEqual([]);
  });

  test('check() reads the merged ACL when a merge lands during key serialization', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const remote = new YjsACL();
    remote.merge(acl.current());
    const remoteChanges = await remote.add(key2);
    let exportStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      exportStarted = resolve;
    });
    let releaseExport!: () => void;
    const release = new Promise<void>((resolve) => {
      releaseExport = resolve;
    });
    const originalExportKey = crypto.subtle.exportKey.bind(crypto.subtle);
    const exportSpy = jest
      .spyOn(crypto.subtle, 'exportKey')
      .mockImplementationOnce(async (format, key) => {
        exportStarted();
        await release;
        return originalExportKey(format, key);
      });

    try {
      const authorization = acl.check(key2);
      await started;
      acl.merge(remoteChanges);
      releaseExport();

      await expect(authorization).resolves.toBe(true);
    } finally {
      releaseExport();
      exportSpy.mockRestore();
    }
  });

  test('users() reports a retryable conflict when a removal commits during key import', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    let importStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      importStarted = resolve;
    });
    let releaseImport!: () => void;
    const release = new Promise<void>((resolve) => {
      releaseImport = resolve;
    });
    const originalImportKey = crypto.subtle.importKey.bind(crypto.subtle);
    const importSpy = jest
      .spyOn(crypto.subtle, 'importKey')
      .mockImplementationOnce(
        async (format, keyData, algorithm, extractable, keyUsages) => {
          importStarted();
          await release;
          return originalImportKey(
            format,
            keyData,
            algorithm,
            extractable,
            keyUsages,
          );
        },
      );

    try {
      const listing = acl.users();
      await started;
      await acl.remove(key1);
      releaseImport();

      await expect(listing).rejects.toBeInstanceOf(
        ACLOperationInProgressError,
      );
      await expect(retryACLConflict(() => acl.users())).resolves.toEqual([]);
      await expect(acl.check(key1)).resolves.toBe(false);
    } finally {
      releaseImport();
      importSpy.mockRestore();
    }
  });

  test('merge() refuses out-of-order revocation receipts until their author history arrives', async () => {
    const source = new YjsACL();
    const dependency = await source.add(key1);
    const pendingRevocation = await source.remove(key1);
    const receiver = new YjsACL();

    expect(() => receiver.merge(pendingRevocation)).toThrow(
      ACLMergeDependencyError,
    );
    await expect(receiver.prepareRemove(key2)).resolves.toBeDefined();

    receiver.merge(dependency);
    expect(await receiver.check(key1)).toBe(true);
    receiver.merge(pendingRevocation);
    expect(await receiver.check(key1)).toBe(false);
  });

  test('prepareRemove() rejects a commit staled by a remote merge', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const prepared = await acl.prepareRemove(key1);
    const remote = new YjsACL();
    remote.merge(acl.current());
    const remoteChanges = await remote.add(key2);

    acl.merge(remoteChanges);

    expect(() => prepared.commit()).toThrow(
      'ACL changed while removal was staged',
    );
    expect(await acl.check(key1)).toBe(true);
    expect(await acl.check(key2)).toBe(true);
  });

  test('prepareRemove() commits private state after returned changes are mutated', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    const prepared = await acl.prepareRemove(key1);

    prepared.changes.fill(0);
    prepared.commit();

    expect(await acl.check(key1)).toBe(false);
  });

  test.each(['missing structs', 'pending deletes'] as const)(
    'prepareRemove() stays available after an update with %s is refused',
    async (dependencyType) => {
      const source = new Doc();
      const users = source.getMap('users');
      const first = await serializeKey(key1);
      users.set(first, true);
      const beforeDependentUpdate = encodeStateVector(source);
      if (dependencyType === 'missing structs') {
        users.set(await serializeKey(key2), true);
      } else {
        users.delete(first);
      }
      const dependencyIncomplete = encodeStateAsUpdateV2(
        source,
        beforeDependentUpdate,
      );
      const acl = new YjsACL();
      await acl.add(key1);

      expect(() => acl.merge(dependencyIncomplete)).toThrow(
        ACLMergeDependencyError,
      );

      (await acl.prepareRemove(key1)).commit();
      expect(await acl.check(key1)).toBe(false);
    },
  );

  test('check() returns false for unknown key', async () => {
    const acl = new YjsACL();
    expect(await acl.check(key1)).toBe(false);
  });

  test('staged additions and removals converge after child-before-parent delivery', async () => {
    const additionSender = new YjsACL();
    const additionParent = await additionSender.add(key1);
    const additionChild = await additionSender.prepareAdd(key2);
    const additionReceiver = new YjsACL();

    expect(
      mergeACLChanges(additionReceiver, [
        additionChild.changes,
        additionParent,
      ]),
    ).toEqual([]);
    expect(await additionReceiver.check(key1)).toBe(true);
    expect(await additionReceiver.check(key2)).toBe(true);

    const removalSender = new YjsACL();
    const removalParent = await removalSender.add(key1);
    const removalChild = await removalSender.prepareRemove(key1);
    const removalReceiver = new YjsACL();

    expect(
      mergeACLChanges(removalReceiver, [removalChild.changes, removalParent]),
    ).toEqual([]);
    expect(await removalReceiver.check(key1)).toBe(false);
  });

  test('users() returns all added keys', async () => {
    const acl = new YjsACL();
    await acl.add(key1);
    await acl.add(key2);
    const users = await acl.users();
    expect(users).toHaveLength(2);

    // Verify the exported raw bytes match both test keys
    const rawKeys = await Promise.all(
      users.map((k) => crypto.subtle.exportKey('raw', k)),
    );
    const rawKey1 = await crypto.subtle.exportKey('raw', key1);
    const rawKey2 = await crypto.subtle.exportKey('raw', key2);

    const rawSet = new Set(
      rawKeys.map((buf) =>
        Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join(''),
      ),
    );
    const hex1 = Array.from(new Uint8Array(rawKey1))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const hex2 = Array.from(new Uint8Array(rawKey2))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    expect(rawSet.has(hex1)).toBe(true);
    expect(rawSet.has(hex2)).toBe(true);
  });

  test('current() and merge() export and sync between ACLs', async () => {
    const acl1 = new YjsACL();
    await acl1.add(key1);

    const snapshot = acl1.current();
    expect(snapshot).toBeInstanceOf(Uint8Array);

    const acl2 = new YjsACL();
    acl2.merge(snapshot);
    expect(await acl2.check(key1)).toBe(true);
  });

  test('merge() reports whether the ACL changed', async () => {
    const sender = new YjsACL();
    const added = await sender.add(key1);
    const collaborator = await sender.add(key2);
    const removed = await sender.remove(key1);
    const receiver = new YjsACL();

    expect(receiver.merge(added)).toBe(true);
    expect(receiver.merge(added)).toBe(false);
    expect(receiver.merge(collaborator)).toBe(true);
    expect(receiver.merge(removed)).toBe(true);
    expect(receiver.merge(removed)).toBe(false);
    expect(receiver.merge(sender.current())).toBe(false);
    expect(await receiver.check(key1)).toBe(false);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('merge() reports no change for updates the ACL produced', async () => {
    const acl = new YjsACL();
    const added = await acl.add(key1);
    const removed = await acl.remove(key1);

    expect(acl.merge(added)).toBe(false);
    expect(acl.merge(removed)).toBe(false);
    expect(acl.merge(acl.current())).toBe(false);
  });

  test('merge() refuses updates that would leave the ACL incomplete', async () => {
    const sender = new YjsACL();
    const first = await sender.add(key1);
    const second = await sender.add(key2);
    const receiver = new YjsACL();
    const before = receiver.current();

    expect(() => receiver.merge(second)).toThrow(ACLMergeDependencyError);
    expect(receiver.current()).toEqual(before);
    expect(receiver.merge(first)).toBe(true);
    expect(receiver.merge(second)).toBe(true);
    expect(receiver.merge(second)).toBe(false);
    expect(await receiver.check(key1)).toBe(true);
    expect(await receiver.check(key2)).toBe(true);
  });

  test('mergeACLChanges() returns the changes still waiting for history', async () => {
    const sender = new YjsACL();
    await sender.add(key1);
    const second = await sender.add(key2);
    const receiver = new YjsACL();

    expect(mergeACLChanges(receiver, [second])).toEqual([second]);
    expect(await receiver.check(key2)).toBe(false);
    expect(() => mergeACLChanges(receiver, [new Uint8Array([255])])).toThrow(
      ACLMergeRejectedError,
    );
  });

  test('merge() rejects a malformed update without hiding later updates', async () => {
    const sender = new YjsACL();
    const added = await sender.add(key1);
    const receiver = new YjsACL();

    expect(() => receiver.merge(new Uint8Array([255, 255, 255]))).toThrow();
    expect(receiver.merge(added)).toBe(true);
    expect(await receiver.check(key1)).toBe(true);
  });

  test('a bound ACL stages under its actor and never falls back to another', async () => {
    const acl = new YjsACL();
    acl.actorBinding.setLocalActor('4242');
    const first = await acl.prepareAdd(key1);

    expect([...acl.actorBinding.changeActors(first.changes)]).toEqual(['4242']);
    await expect(acl.prepareAdd(key1)).rejects.toThrow(
      ACLActorUnavailableError,
    );
    acl.actorBinding.setLocalActor('4343');
    const retried = await acl.prepareAdd(key1);
    expect([...acl.actorBinding.changeActors(retried.changes)]).toEqual([
      '4343',
    ]);
    retried.commit();
    const [prefix, bare] = acl.actorBinding.detach(
      acl.actorBinding.attach(retried.changes, new Uint8Array([1, 2])),
    );
    expect([...prefix]).toEqual([1, 2]);
    expect(bare).toEqual(retried.changes);
    expect(() => acl.actorBinding.setLocalActor('-1')).toThrow(TypeError);
    expect(() => acl.actorBinding.setLocalActor('01')).toThrow(TypeError);
  });

  test('YjsACLProvider.initialize() returns a new YjsACL', () => {
    const provider = new YjsACLProvider();
    const acl = provider.initialize();
    expect(acl).toBeInstanceOf(YjsACL);
  });
});

async function testDocumentKey(fill: number): Promise<{
  key: CryptoKey;
  serialized: string;
}> {
  const key = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(32).fill(fill),
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
  return { key, serialized: await serializeKey(key) };
}

function yjsKeychainUpdate(entries: unknown[]): Uint8Array {
  const doc = new Doc();
  doc.getArray<unknown>('keys').push(entries);
  return encodeStateAsUpdateV2(doc);
}

const KEYCHAIN_COMMITMENT_GOLDENS = [
  'afa90588687d49cacdf36100e04468733207c5544dabe98108d6b572a2fa4d1f',
  'bd87e8f14d8d98a4862512d74e47b1406b7f57773dc1f619551b7f47c49ce50f',
  '52fba32ca5e4a5f95c53a5dd845a138e0f9e6b79cf4071131a5c581839255ce6',
] as const;

const commitmentHex = (commitment: Uint8Array): string =>
  Array.from(commitment, (byte) => byte.toString(16).padStart(2, '0')).join(
    '',
  );

describe('YjsKeychain', () => {
  test('state commitment matches the cross-adapter golden vectors', async () => {
    const keychain = new YjsKeychain();
    expect(commitmentHex(await keychain.stateCommitment())).toBe(
      KEYCHAIN_COMMITMENT_GOLDENS[0],
    );
    const entries = [
      [0x11, 0xaa],
      [0x22, 0xbb],
    ] as const;
    for (let index = 0; index < entries.length; index++) {
      const [idFill, keyFill] = entries[index];
      const id = new Uint8Array(32).fill(idFill);
      const key = await crypto.subtle.importKey(
        'raw',
        new Uint8Array(32).fill(keyFill),
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt'],
      );
      await keychain.addEpochKey(id, key);
      expect(commitmentHex(await keychain.stateCommitment())).toBe(
        KEYCHAIN_COMMITMENT_GOLDENS[index + 1],
      );
    }
  });

  test('add() returns [keyIDBytes, CryptoKey, changes]', async () => {
    const keychain = new YjsKeychain();
    const [keyIDBytes, key, changes] = await keychain.add();
    expect(keyIDBytes).toBeInstanceOf(Uint8Array);
    // 32 bytes -- matches `keyIDLength` and the BeeKEM-derived epoch
    // ID width from `deriveEpochIdFromRootSecret`. A single fixed
    // width across both provisioning paths means the wire-format
    // key-ID prefix never needs to be truncated.
    expect(keyIDBytes.length).toBe(32);
    expect(key).toBeDefined();
    expect(key.type).toBe('secret');
    expect(changes).toBeInstanceOf(Uint8Array);
    expect(changes.length).toBeGreaterThan(0);
  });

  test('prepareKey() stages a bounded random key without live mutation', async () => {
    const keychain = new YjsKeychain();
    const before = keychain.history();
    const prepared = await keychain.prepareKey();
    const stableId = new Uint8Array(prepared.keyId);
    expect(stableId).toHaveLength(32);
    expect(prepared.key.algorithm).toMatchObject({
      name: 'AES-GCM',
      length: 256,
    });
    expect(keychain.history()).toEqual(before);
    expect(await keychain.keys()).toHaveLength(0);

    const independent = new YjsKeychain();
    await independent.addEpochKey(stableId, prepared.key);
    independent.merge(prepared.currentKeyChange!);
    expect((await independent.keys()).map(([id]) => id)).toEqual([stableId]);

    prepared.keyId.fill(0xff);
    prepared.commit();
    expect((await keychain.current())[0]).toEqual(stableId);
    expect(keychain.getKey(stableId)).toBe(prepared.key);
    expect(() => prepared.commit()).toThrow(
      'Prepared epoch key was already committed',
    );
  });

  test('prepareKey() commit rejects a stale live base', async () => {
    const keychain = new YjsKeychain();
    const prepared = await keychain.prepareKey();
    await keychain.add();

    expect(() => prepared.commit()).toThrow(
      'Keychain changed while epoch key was staged',
    );
    expect(await keychain.keys()).toHaveLength(1);
  });

  test('keys() returns all added keys', async () => {
    const keychain = new YjsKeychain();
    await keychain.add();
    await keychain.add();
    const allKeys = await keychain.keys();
    expect(allKeys).toHaveLength(2);
    for (const [idBytes, key] of allKeys) {
      expect(idBytes).toBeInstanceOf(Uint8Array);
      expect(idBytes.length).toBe(32);
      expect(key.type).toBe('secret');
    }
  });

  test('getKey() retrieves cached key by ID bytes', async () => {
    const keychain = new YjsKeychain();
    const [keyIDBytes, originalKey] = await keychain.add();
    const retrieved = keychain.getKey(keyIDBytes);
    expect(retrieved).toBe(originalKey);
  });

  test('getKey() returns undefined for unknown ID', () => {
    const keychain = new YjsKeychain();
    const unknownID = new Uint8Array(32);
    expect(keychain.getKey(unknownID)).toBeUndefined();
  });

  test('currentKeyChange() is stable for a one-key keychain', async () => {
    const source = new YjsKeychain();
    const [id] = await source.add();

    const first = await source.currentKeyChange();
    const repeated = await source.currentKeyChange();
    expect(repeated).toEqual(first);
    const restored = new YjsKeychain();
    restored.merge(source.history());
    expect(await restored.currentKeyChange()).toEqual(first);

    const receiver = new YjsKeychain();
    receiver.merge(first);
    receiver.merge(repeated);
    expect(await receiver.currentKeyChange()).toEqual(first);
    expect((await receiver.keys()).map(([keyID]) => keyID)).toEqual([id]);
  });

  test('currentKeyChange() exports a stable replay-safe current key after rotation', async () => {
    const source = new YjsKeychain();
    const [oldID] = await source.add();
    const [currentID, currentKey] = await source.add();
    const before = source.history();

    const first = await source.currentKeyChange();
    const repeated = await source.currentKeyChange();
    const restored = new YjsKeychain();
    restored.merge(source.history());
    const afterRestore = await restored.currentKeyChange();
    const equivalent = new YjsKeychain();
    await equivalent.addEpochKey(currentID, currentKey);

    expect(repeated).toEqual(first);
    expect(afterRestore).toEqual(first);
    expect(await equivalent.currentKeyChange()).toEqual(first);
    const freshReceiver = new YjsKeychain();
    freshReceiver.merge(first);
    freshReceiver.merge(repeated);
    freshReceiver.merge(afterRestore);
    const freshKeys = await freshReceiver.keys();
    expect(freshKeys.map(([keyID]) => keyID)).toEqual([currentID]);
    await expect(
      crypto.subtle.exportKey('raw', freshKeys[0][1]),
    ).resolves.toEqual(await crypto.subtle.exportKey('raw', currentKey));

    const establishedReceiver = new YjsKeychain();
    establishedReceiver.merge(source.history());
    establishedReceiver.merge(first);
    expect(establishedReceiver.history()).toEqual(source.history());
    expect((await establishedReceiver.keys()).map(([keyID]) => keyID)).toEqual([
      oldID,
      currentID,
    ]);
    expect(source.history()).toEqual(before);
  });

  test('a receiver seeded from a one-key export merges the next rotation delta', async () => {
    const source = new YjsKeychain();
    const [firstID] = await source.add();
    const receiver = new YjsKeychain();
    receiver.merge(await source.currentKeyChange());
    expect(receiver.history()).toEqual(source.history());

    const [nextID, , delta] = await source.add();
    receiver.merge(delta);

    expect((await receiver.keys()).map(([keyID]) => keyID)).toEqual([
      firstID,
      nextID,
    ]);
    expect(receiver.history()).toEqual(source.history());
  });

  test('a first key is authored under its projection identity', async () => {
    const source = new YjsKeychain();
    const prepared = await source.prepareKey();
    expect(prepared.currentKeyChange).toEqual(prepared.history);
    prepared.commit();

    const equivalent = new YjsKeychain();
    await equivalent.addEpochKey(prepared.keyId, prepared.key);
    expect(equivalent.history()).toEqual(source.history());
    expect(await equivalent.currentKeyChange()).toEqual(prepared.history);
  });

  test('a full-history peer keeps the author lineage when a one-key export arrives', async () => {
    for (let attempt = 0; attempt < 16; attempt++) {
      const source = new YjsKeychain();
      await source.add();
      const peer = new YjsKeychain();
      peer.merge(source.history());
      peer.merge(await source.currentKeyChange());
      expect(peer.history()).toEqual(source.history());

      const [, , delta] = await source.add();
      peer.merge(delta);
      expect(peer.history()).toEqual(source.history());
    }
  });

  test('projection client identity binds the complete key tuple', async () => {
    const id = new Uint8Array(32).fill(0x4a);
    const firstKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const secondKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const first = new YjsKeychain();
    const second = new YjsKeychain();
    await first.addEpochKey(id, firstKey);
    await second.addEpochKey(id, secondKey);

    const firstProjection = await first.currentKeyChange();
    const secondProjection = await second.currentKeyChange();
    const firstDoc = new Doc();
    const secondDoc = new Doc();
    applyUpdateV2(firstDoc, firstProjection);
    applyUpdateV2(secondDoc, secondProjection);
    expect([...firstDoc.store.clients.keys()]).not.toEqual([
      ...secondDoc.store.clients.keys(),
    ]);
    expect(firstProjection).not.toEqual(secondProjection);

    const retainedKeys: ArrayBuffer[] = [];
    for (const [accepted, conflicting] of [
      [firstProjection, secondProjection],
      [secondProjection, firstProjection],
    ] as const) {
      const receiver = new YjsKeychain();
      receiver.merge(accepted);
      const before = receiver.history();
      expect(() => receiver.merge(conflicting)).toThrow(
        'Standalone keychain history is not an append-only view',
      );
      expect(receiver.history()).toEqual(before);
      retainedKeys.push(
        await crypto.subtle.exportKey('raw', (await receiver.current())[1]),
      );
    }
    expect(new Uint8Array(retainedKeys[0])).not.toEqual(
      new Uint8Array(retainedKeys[1]),
    );
  });

  test('a current-only receiver can apply the next predecessor-bound rotation', async () => {
    const source = new YjsKeychain();
    await source.add();
    const [currentID] = await source.add();
    const receiver = new YjsKeychain();
    receiver.merge(await source.currentKeyChange());

    const next = await source.prepareKey();
    const nextID = new Uint8Array(next.keyId);
    const distributed = next.currentKeyChange!;
    next.commit();
    const prepared = receiver.prepareAppend(distributed, {
      expectedPreviousKeyId: currentID,
      expectedNewKeyId: nextID,
    });
    await prepared.hydrateKeys();
    prepared.commit();

    expect((await receiver.keys()).map(([keyID]) => keyID)).toEqual([
      currentID,
      nextID,
    ]);
    expect((await receiver.current())[0]).toEqual(nextID);
    expect(receiver.getKey(nextID)).toBeDefined();
  });

  test('a receiver that misses a rotation rejects the later successor without mutation', async () => {
    const source = new YjsKeychain();
    const [initialID] = await source.add();
    const receiver = new YjsKeychain();
    receiver.merge(await source.currentKeyChange());

    const missed = await source.prepareKey();
    const missedID = new Uint8Array(missed.keyId);
    missed.commit();
    const later = await source.prepareKey();
    const laterID = new Uint8Array(later.keyId);
    const laterProjection = later.currentKeyChange!;
    later.commit();
    const before = receiver.history();

    expect(() =>
      receiver.prepareAppend(laterProjection, {
        expectedPreviousKeyId: missedID,
        expectedNewKeyId: laterID,
      }),
    ).toThrow(/predecessor does not match current key/);
    expect(receiver.history()).toEqual(before);
    expect((await receiver.current())[0]).toEqual(initialID);
  });

  test('current() throws on empty keychain', async () => {
    const keychain = new YjsKeychain();
    await expect(keychain.current()).rejects.toThrow(
      "Can't get an empty keychain's current value",
    );
  });

  test('current() returns last added key', async () => {
    const keychain = new YjsKeychain();
    await keychain.add();
    const [keyIDBytes2, key2] = await keychain.add();
    const [currentID, currentKey] = await keychain.current();
    // Compare UUID bytes
    expect(Array.from(currentID)).toEqual(Array.from(keyIDBytes2));
    // Same raw key material
    const rawCurrent = await crypto.subtle.exportKey('raw', currentKey);
    const rawKey2 = await crypto.subtle.exportKey('raw', key2);
    expect(new Uint8Array(rawCurrent)).toEqual(new Uint8Array(rawKey2));
  });

  test('history() and merge() export and sync between keychains', async () => {
    const kc1 = new YjsKeychain();
    const [keyIDBytes] = await kc1.add();

    const snapshot = kc1.history();
    expect(snapshot).toBeInstanceOf(Uint8Array);

    const kc2 = new YjsKeychain();
    kc2.merge(snapshot);
    const kc2Keys = await kc2.keys();
    expect(kc2Keys).toHaveLength(1);
    expect(Array.from(kc2Keys[0][0])).toEqual(Array.from(keyIDBytes));
  });

  test('YjsKeychainProvider.initialize() returns YjsKeychain with keyIDLength=32', () => {
    const provider = new YjsKeychainProvider();
    const keychain = provider.initialize();
    expect(keychain).toBeInstanceOf(YjsKeychain);
    expect(provider.keyIDLength).toBe(32);
  });

  test('historySince() reuses replay-safe history at the first key', async () => {
    const source = new YjsKeychain();
    const [id1] = await source.add();
    const [id2] = await source.add();
    const [id3] = await source.add();

    const first = await source.historySince(id1);
    const repeated = await source.historySince(id1);
    expect(repeated).toEqual(first);
    const restored = new YjsKeychain();
    restored.merge(source.history());
    const restoredHistory = await restored.historySince(id1);
    expect(restoredHistory).toEqual(first);

    const receiver = new YjsKeychain();
    receiver.merge(first);
    receiver.merge(repeated);
    receiver.merge(restoredHistory);
    const keys = await receiver.keys();
    expect(keys).toHaveLength(3);
    const ids = keys.map(([id]) => Array.from(id));
    expect(ids).toContainEqual(Array.from(id1));
    expect(ids).toContainEqual(Array.from(id2));
    expect(ids).toContainEqual(Array.from(id3));
  });

  test('historySince() repeatedly rejects an unknown boundary without mutation', async () => {
    const source = new YjsKeychain();
    await source.add();
    await source.add();
    const before = source.history();

    const unknownID = new Uint8Array(32).fill(0xff);
    await expect(source.historySince(unknownID)).rejects.toThrow(
      'Unknown keychain history boundary',
    );
    await expect(source.historySince(unknownID)).rejects.toThrow(
      'Unknown keychain history boundary',
    );
    expect(source.history()).toEqual(before);
  });

  test('historySince() rejects a later boundary rather than synthesizing fresh clients', async () => {
    const source = new YjsKeychain();
    await source.add();
    const [laterID] = await source.add();

    await expect(source.historySince(laterID)).rejects.toThrow(
      'Yjs cannot export this keychain suffix replay-safely',
    );
  });

  test('addEpochKey() rejects a duplicate ID without poisoning its cache', async () => {
    const source = new YjsKeychain();
    const [id, key] = await source.add();
    const replacement = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );

    await expect(source.addEpochKey(id, replacement)).rejects.toThrow(
      'Duplicate keychain key ID',
    );
    expect(source.getKey(id)).toBe(key);
    expect(await source.keys()).toHaveLength(1);
  });

  // ───────────────────────────────────────────────────────────────────
  // BeeKEM PathUpdateV2 epoch keys: the flow installs
  // epoch keys via addEpochKey(...) using the FULL 32-byte HKDF output
  // (no truncation). The keychain MUST store the key under a cache-key
  // form that round-trips with getKey() on the exact same 32 bytes.
  // These tests pin the round-trip behaviour.
  // ───────────────────────────────────────────────────────────────────

  test('addEpochKey() round-trips through getKey() for a 32-byte epoch ID', async () => {
    const keychain = new YjsKeychain();
    const epochId = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    await keychain.addEpochKey(epochId, key);

    // The exact 32-byte ID that went in must come back out of getKey.
    // A failure here means the epoch ID bytes did not round-trip through
    // the hexadecimal cache-key encoding.
    const retrieved = keychain.getKey(epochId);
    expect(retrieved).toBe(key);

    // current() must report the same 32-byte ID (and key) so
    // `_makeChange` writes the correct wire-format key-ID prefix.
    const [currentID, currentKey] = await keychain.current();
    expect(currentID.length).toBe(32);
    expect(Array.from(currentID)).toEqual(Array.from(epochId));
    expect(currentKey).toBe(key);
  });

  test.each([31, 33])(
    'prepareEpochKey() rejects a %i-byte epoch ID without mutating state',
    async (byteLength) => {
      const keychain = new YjsKeychain();
      const historyBefore = new Uint8Array(keychain.history());
      const key = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt'],
      );

      await expect(
        keychain.prepareEpochKey(new Uint8Array(byteLength), key),
      ).rejects.toThrow('Epoch ID has an invalid length or backing buffer');
      expect(keychain.history()).toEqual(historyBefore);
      expect(await keychain.keys()).toHaveLength(0);
    },
  );

  test('rejects non-extractable document keys before staging', async () => {
    const keychain = new YjsKeychain();
    const before = keychain.history();
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    await expect(keychain.prepareEpochKey(new Uint8Array(32), key)).rejects.toThrow(
      'Document key must be extractable for serialization',
    );
    expect(keychain.history()).toEqual(before);
    expect(await keychain.keys()).toHaveLength(0);
  });

  test('addEpochKey() rejects non-AES document keys without mutation', async () => {
    const keychain = new YjsKeychain();
    const before = keychain.history();
    const hmacKey = await crypto.subtle.generateKey(
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      true,
      ['sign', 'verify'],
    );

    await expect(
      keychain.addEpochKey(new Uint8Array(32).fill(3), hmacKey),
    ).rejects.toThrow('Document key must be a 256-bit AES-GCM key');
    expect(keychain.history()).toEqual(before);
    expect(await keychain.keys()).toHaveLength(0);
  });

  test.each([31, 33])(
    'addEpochKey() rejects a %i-byte epoch ID without mutating state',
    async (byteLength) => {
      const keychain = new YjsKeychain();
      const historyBefore = new Uint8Array(keychain.history());
      const key = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt'],
      );

      await expect(
        keychain.addEpochKey(new Uint8Array(byteLength), key),
      ).rejects.toThrow('Epoch ID has an invalid length or backing buffer');
      expect(keychain.history()).toEqual(historyBefore);
      expect(await keychain.keys()).toHaveLength(0);
    },
  );

  test('prepareEpochKey() accepts cross-realm bytes and snapshots them before awaiting', async () => {
    const keychain = new YjsKeychain();
    const epochId = runInNewContext(
      'new Uint8Array(32).fill(7)',
    ) as Uint8Array;
    const expectedEpochId = new Uint8Array(32).fill(7);
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );

    expect(epochId).not.toBeInstanceOf(Uint8Array);
    const preparing = keychain.prepareEpochKey(epochId, key);
    epochId.fill(9);
    const prepared = await preparing;
    prepared.commit();

    const [currentId, currentKey] = await keychain.current();
    expect(currentId).toEqual(expectedEpochId);
    expect(currentKey).toBe(key);
    expect(keychain.getKey(expectedEpochId)).toBe(key);
  });

  test('prepareEpochKey() claim keeps history and cache hidden until constant-time finalize', async () => {
    const keychain = new YjsKeychain();
    const epochId = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const historyBefore = new Uint8Array(keychain.history());
    const prepared = await keychain.prepareEpochKey(epochId, key);

    const claim = prepared.claimCommit();
    expect(keychain.history()).toEqual(historyBefore);
    expect(keychain.getKey(epochId)).toBeUndefined();
    expect(() => prepared.claimCommit()).toThrow(
      /already committed or claimed/,
    );
    expect(() => prepared.commit()).toThrow(/already committed or claimed/);

    const cache = (
      keychain as unknown as {
        _keyCache: { set(key: string, value: CryptoKey): void };
      }
    )._keyCache;
    const set = jest.spyOn(cache, 'set').mockImplementation(() => {
      throw new Error('Live cache insertion must not run during finalization');
    });
    try {
      expect(() => claim.finalize()).not.toThrow();
      expect(() => claim.finalize()).not.toThrow();
      expect(set).not.toHaveBeenCalled();
    } finally {
      set.mockRestore();
    }

    expect((await keychain.keys()).map(([id]) => id)).toEqual([epochId]);
    expect(keychain.getKey(epochId)).toBe(key);
  });

  test('standalone epoch commit ignores an accessor replacing the returned claim method', async () => {
    const keychain = new YjsKeychain();
    const epochId = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const prepared = await keychain.prepareEpochKey(epochId, key);
    const replacement = jest.fn(() => {
      throw new Error('replaceable epoch claim was invoked');
    });
    Object.defineProperty(prepared, 'claimCommit', {
      get: replacement,
    });

    expect(() => prepared.commit()).not.toThrow();

    expect(replacement).not.toHaveBeenCalled();
    expect((await keychain.keys()).map(([id]) => id)).toEqual([epochId]);
    expect(keychain.getKey(epochId)).toBe(key);
  });

  test('an abandoned epoch claim permits same-ID restaging without exposing its key', async () => {
    const keychain = new YjsKeychain();
    const epochId = crypto.getRandomValues(new Uint8Array(32));
    const abandonedKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const committedKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const abandoned = await keychain.prepareEpochKey(epochId, abandonedKey);

    abandoned.claimCommit();
    expect(keychain.getKey(epochId)).toBeUndefined();
    const retry = await keychain.prepareEpochKey(epochId, committedKey);
    retry.claimCommit().finalize();

    expect((await keychain.keys()).map(([id]) => id)).toEqual([epochId]);
    expect(keychain.getKey(epochId)).toBe(committedKey);
    expect(keychain.getKey(epochId)).not.toBe(abandonedKey);
  });

  test('epoch claims reject revision-changing merge commits and retain intervening hydration', async () => {
    const source = new YjsKeychain();
    const baseEpochId = crypto.getRandomValues(new Uint8Array(32));
    const baseKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    await source.addEpochKey(baseEpochId, baseKey);
    const receiver = new YjsKeychain();
    receiver.merge(source.history());

    const stagedEpochId = crypto.getRandomValues(new Uint8Array(32));
    const stagedKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const claimed = await receiver.prepareEpochKey(stagedEpochId, stagedKey);
    const claim = claimed.claimCommit();
    const [, hydratedBaseKey] = await receiver.current();

    claim.finalize();
    expect(receiver.getKey(baseEpochId)).toBe(hydratedBaseKey);
    expect(receiver.getKey(stagedEpochId)).toBe(stagedKey);

    const staleEpochId = crypto.getRandomValues(new Uint8Array(32));
    const staleKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const stale = await receiver.prepareEpochKey(staleEpochId, staleKey);
    const remote = new YjsKeychain();
    remote.merge(receiver.history());
    await remote.add();
    receiver.prepareMerge(remote.history()).commit();

    expect(() => stale.claimCommit()).toThrow(
      'Keychain changed while epoch key was staged',
    );
    expect(receiver.getKey(staleEpochId)).toBeUndefined();
  });

  test('epoch claims reject a revision-changing direct merge', async () => {
    const receiver = new YjsKeychain();
    await receiver.add();
    const stagedEpochId = crypto.getRandomValues(new Uint8Array(32));
    const stagedKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const staged = await receiver.prepareEpochKey(stagedEpochId, stagedKey);
    const remote = new YjsKeychain();
    remote.merge(receiver.history());
    await remote.add();

    receiver.merge(remote.history());

    expect(() => staged.claimCommit()).toThrow(
      'Keychain changed while epoch key was staged',
    );
    expect(receiver.getKey(stagedEpochId)).toBeUndefined();
  });

  test('epoch claim finalization leaves unrelated historical keys uncached', async () => {
    const source = new YjsKeychain();
    const [historicalEpochId] = await source.add();
    const receiver = new YjsKeychain();
    receiver.merge(source.history());
    const stagedEpochId = crypto.getRandomValues(new Uint8Array(32));
    const stagedKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const staged = await receiver.prepareEpochKey(stagedEpochId, stagedKey);

    staged.claimCommit().finalize();

    expect(receiver.getKey(historicalEpochId)).toBeUndefined();
    expect(receiver.getKey(stagedEpochId)).toBe(stagedKey);
  });

  test.each([
    ['another typed-array kind', new Uint16Array(16)],
    [
      'a Uint8Array lookalike',
      {
        byteLength: 32,
        length: 32,
        [Symbol.toStringTag]: 'Uint8Array',
      },
    ],
  ])('prepareEpochKey() rejects %s', async (_label, epochId) => {
    const keychain = new YjsKeychain();
    const historyBefore = new Uint8Array(keychain.history());
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );

    await expect(
      keychain.prepareEpochKey(epochId as unknown as Uint8Array, key),
    ).rejects.toThrow(/Epoch ID/);
    expect(keychain.history()).toEqual(historyBefore);
    expect(await keychain.keys()).toHaveLength(0);
  });

  test('prepareEpochKey() rejects SharedArrayBuffer-backed bytes', async () => {
    if (typeof SharedArrayBuffer === 'undefined') return;
    const keychain = new YjsKeychain();
    const historyBefore = new Uint8Array(keychain.history());
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );

    await expect(
      keychain.prepareEpochKey(
        new Uint8Array(new SharedArrayBuffer(32)),
        key,
      ),
    ).rejects.toThrow('Epoch ID has an invalid length or backing buffer');
    expect(keychain.history()).toEqual(historyBefore);
    expect(await keychain.keys()).toHaveLength(0);
  });

  test('prepareEpochKey() commits its private bytes after returned changes are mutated', async () => {
    const keychain = new YjsKeychain();
    const epochId = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const prepared = await keychain.prepareEpochKey(epochId, key);

    prepared.changes.fill(0);
    prepared.commit();

    const keys = await keychain.keys();
    expect(keys).toHaveLength(1);
    expect(keys[0][0]).toEqual(epochId);
    expect(keychain.getKey(epochId)).toBe(key);
  });

  test('prepareEpochKey() exposes an exact replay-safe current projection', async () => {
    const keychain = new YjsKeychain();
    const firstId = crypto.getRandomValues(new Uint8Array(32));
    const firstKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const first = await keychain.prepareEpochKey(firstId, firstKey);
    expect(first.currentKeyChange).toBeDefined();
    const receiver = new YjsKeychain();
    receiver.merge(first.currentKeyChange!);
    receiver.merge(first.currentKeyChange!);
    expect((await receiver.keys()).map(([id]) => id)).toEqual([firstId]);
    first.commit();

    const nextKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const nextId = crypto.getRandomValues(new Uint8Array(32));
    const next = await keychain.prepareEpochKey(nextId, nextKey);
    expect(next.currentKeyChange).toBeDefined();
    const narrowReceiver = new YjsKeychain();
    narrowReceiver.merge(next.currentKeyChange!);
    narrowReceiver.merge(next.currentKeyChange!);
    expect((await narrowReceiver.keys()).map(([id]) => id)).toEqual([nextId]);
  });

  test('prepareMerge() commits its private bytes after returned changes are mutated', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const receiver = new YjsKeychain();
    const prepared = receiver.prepareMerge(source.history());

    prepared.changes.fill(0);
    prepared.commit();

    const keys = await receiver.keys();
    expect(keys).toHaveLength(1);
    expect(keys[0][0]).toEqual(epochId);
  });

  test('prepareMerge() rejects non-canonical entries before live state or cache mutation', async () => {
    const validKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const serialized = await serializeKey(validKey);
    const invalidEntries: unknown[] = [
      ['aa'.repeat(16), serialized],
      ['AB'.repeat(32), serialized],
      ['ab'.repeat(32), 'not-a-key'],
      ['ab'.repeat(32), `${'A'.repeat(42)}B=`],
      ['ab'.repeat(32), serialized, 'extra'],
      ['ab'.repeat(32), 7],
    ];

    for (const entry of invalidEntries) {
      const receiver = new YjsKeychain();
      expect(() =>
        receiver.prepareMerge(yjsKeychainUpdate([entry])),
      ).toThrow(/Invalid (keychain entry|serialized keychain key)/);
      expect(await receiver.keys()).toHaveLength(0);
      expect(receiver.getKey(new Uint8Array(32))).toBeUndefined();
    }
  });

  test('prepareMerge() rejects duplicate IDs before they can poison cached key material', async () => {
    const firstKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const secondKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const id = new Uint8Array(32).fill(5);
    const idHex = Array.from(id, (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('');
    const firstSerialized = await serializeKey(firstKey);
    const secondSerialized = await serializeKey(secondKey);
    const receiver = new YjsKeychain();

    expect(() =>
      receiver.prepareMerge(
        yjsKeychainUpdate([
          [idHex, firstSerialized],
          [idHex, secondSerialized],
        ]),
      ),
    ).toThrow('Duplicate keychain key ID');
    expect(await receiver.keys()).toHaveLength(0);
    expect(receiver.getKey(id)).toBeUndefined();
  });

  test('prepareMerge() rejects delete, rewrite, and reorder attempts', async () => {
    const firstKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const secondKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const firstEntry: [string, string] = [
      '11'.repeat(32),
      await serializeKey(firstKey),
    ];
    const secondEntry: [string, string] = [
      '22'.repeat(32),
      await serializeKey(secondKey),
    ];

    const deleted = new Doc();
    deleted.getArray<[string, string]>('keys').push([firstEntry, secondEntry]);
    deleted.getArray('keys').delete(0, 1);
    expect(() =>
      new YjsKeychain().prepareMerge(encodeStateAsUpdateV2(deleted)),
    ).toThrow('Keychain history must not contain deletions');

    const rewritten = new Doc();
    rewritten.getArray<[string, string]>('keys').push([firstEntry]);
    rewritten.getArray('keys').delete(0, 1);
    rewritten.getArray<[string, string]>('keys').push([secondEntry]);
    expect(() =>
      new YjsKeychain().prepareMerge(encodeStateAsUpdateV2(rewritten)),
    ).toThrow('Keychain history must not contain deletions');

    const source = new Doc();
    source.getArray<[string, string]>('keys').push([firstEntry]);
    const receiver = new YjsKeychain();
    receiver.merge(encodeStateAsUpdateV2(source));
    const beforeInsert = encodeStateVector(source);
    source.getArray<[string, string]>('keys').insert(0, [secondEntry]);
    const reorder = encodeStateAsUpdateV2(source, beforeInsert);
    expect(() => receiver.prepareMerge(reorder)).toThrow(
      /unrelated operation|append without rewriting entries/,
    );
    expect((await receiver.keys()).map(([id]) => id)).toEqual([
      new Uint8Array(32).fill(0x11),
    ]);
  });

  test('prepareMerge() rejects unrelated and dependency-incomplete Yjs operations', async () => {
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const entry: [string, string] = [
      '33'.repeat(32),
      await serializeKey(key),
    ];
    const unrelated = new Doc();
    unrelated.getMap<unknown>('other').set('hidden', entry);
    expect(() =>
      new YjsKeychain().prepareMerge(encodeStateAsUpdateV2(unrelated)),
    ).toThrow('Keychain history contains an unrelated operation');

    const dependent = new Doc();
    dependent.getArray<[string, string]>('keys').push([entry]);
    const beforeSecond = encodeStateVector(dependent);
    dependent.getArray<[string, string]>('keys').push([
      ['44'.repeat(32), await serializeKey(key)],
    ]);
    const missingPredecessor = encodeStateAsUpdateV2(dependent, beforeSecond);
    expect(() =>
      new YjsKeychain().prepareMerge(missingPredecessor),
    ).toThrow('Keychain history has unresolved update dependencies');

    const concurrentLeft = new Doc();
    const concurrentRight = new Doc();
    concurrentLeft.getArray<[string, string]>('keys').push([entry]);
    concurrentRight.getArray<[string, string]>('keys').push([
      ['55'.repeat(32), await serializeKey(key)],
    ]);
    const concurrent = new Doc();
    applyUpdateV2(concurrent, encodeStateAsUpdateV2(concurrentLeft));
    applyUpdateV2(concurrent, encodeStateAsUpdateV2(concurrentRight));
    expect(() =>
      new YjsKeychain().prepareMerge(encodeStateAsUpdateV2(concurrent)),
    ).toThrow('Keychain history contains an unrelated operation');
  });

  test('delete-only updates reject and replay-only commits invalidate older staging', async () => {
    const keychain = new YjsKeychain();
    await keychain.add();
    const nextId = new Uint8Array(32).fill(9);
    const nextKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const stagedEpoch = await keychain.prepareEpochKey(nextId, nextKey);

    const replica = new Doc();
    applyUpdateV2(replica, keychain.history());
    const beforeDelete = encodeStateVector(replica);
    replica.getArray('keys').delete(0, 1);
    expect(encodeStateVector(replica)).toEqual(beforeDelete);
    const deletionOnly = encodeStateAsUpdateV2(replica, beforeDelete);
    expect(() => keychain.prepareMerge(deletionOnly)).toThrow(
      'Keychain history must not contain deletions',
    );

    const replay = keychain.prepareMerge(keychain.history());
    replay.commit();
    expect(() => stagedEpoch.commit()).toThrow(
      'Keychain changed while epoch key was staged',
    );
  });

  test('history projections reject tombstoned historical key material', async () => {
    const { serialized } = await testDocumentKey(0x71);
    const tombstoned = new Doc();
    tombstoned.getArray<[string, string]>('keys').push([
      ['11'.repeat(32), serialized],
    ]);
    tombstoned.getArray('keys').delete(0, 1);
    tombstoned.getArray<[string, string]>('keys').push([
      ['22'.repeat(32), serialized],
    ]);
    const compromised = new YjsKeychain();
    Object.defineProperty(compromised, '_keychain', {
      value: tombstoned,
      writable: true,
    });

    expect(() => compromised.history()).toThrow(
      'Keychain history must not contain deletions',
    );
    await expect(compromised.stateCommitment()).rejects.toThrow(
      'Keychain history must not contain deletions',
    );
    await expect(compromised.currentKeyChange()).rejects.toThrow(
      'Keychain history must not contain deletions',
    );
    await expect(
      compromised.historySince(new Uint8Array(32).fill(0x22)),
    ).rejects.toThrow('Keychain history must not contain deletions');
    await expect(compromised.keys()).rejects.toThrow(
      'Keychain history must not contain deletions',
    );
  });

  test('prepareMerge() hydrates detached staged keys and transfers them only on commit', async () => {
    const source = new YjsKeychain();
    const [firstId] = await source.add();
    const [currentId] = await source.add();
    const receiver = new YjsKeychain();
    const prepared = receiver.prepareMerge(source.history());

    expect(prepared.currentKeyId).toEqual(currentId);
    prepared.keyIds[0].fill(0xff);
    prepared.currentKeyId!.fill(0xee);
    expect(await prepared.stateCommitment!()).toEqual(
      await source.stateCommitment(),
    );
    const hydrated = await prepared.hydrateKeys();
    expect(hydrated.map(([id]) => id)).toEqual([firstId, currentId]);
    expect(prepared.getKey(firstId)).toBe(hydrated[0][1]);
    expect(prepared.getKey(currentId)).toBe(hydrated[1][1]);
    expect(await receiver.keys()).toHaveLength(0);
    expect(receiver.getKey(currentId)).toBeUndefined();

    const historyBefore = receiver.history();
    const claim = prepared.claimCommit();
    expect(receiver.history()).toEqual(historyBefore);
    expect(receiver.getKey(firstId)).toBeUndefined();
    expect(receiver.getKey(currentId)).toBeUndefined();
    expect(() => prepared.claimCommit()).toThrow(
      /already committed or claimed/,
    );
    expect(() => prepared.commit()).toThrow(/already committed or claimed/);
    const cache = (
      receiver as unknown as {
        _keyCache: {
          _setMapEntry(key: string, value: CryptoKey): void;
        };
      }
    )._keyCache;
    const setMapEntry = jest
      .spyOn(cache, '_setMapEntry')
      .mockImplementation(() => {
        throw new Error('Merge finalization must not perform Map work');
      });
    try {
      expect(claim.finalize()).toBeUndefined();
      expect(claim.finalize()).toBeUndefined();
      expect(setMapEntry).not.toHaveBeenCalled();
    } finally {
      setMapEntry.mockRestore();
    }
    expect(receiver.getKey(firstId)).toBe(hydrated[0][1]);
    expect(receiver.getKey(currentId)).toBe(hydrated[1][1]);
    expect((await receiver.current())[0]).toEqual(currentId);
    expect(await receiver.stateCommitment()).toEqual(
      await source.stateCommitment(),
    );
  });

  test('merge commit ignores an accessor replacing the returned claim method', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const receiver = new YjsKeychain();
    const prepared = receiver.prepareMerge(source.history());
    const hydratedKey = (await prepared.hydrateKeys())[0][1];
    const replacement = jest.fn(() => {
      throw new Error('replaceable merge claim was invoked');
    });
    Object.defineProperty(prepared, 'claimCommit', {
      get: replacement,
    });

    expect(() => prepared.commit()).not.toThrow();

    expect(replacement).not.toHaveBeenCalled();
    expect((await receiver.current())[0]).toEqual(epochId);
    expect(receiver.getKey(epochId)).toBe(hydratedKey);
  });

  test('merge claim rejects in-flight and post-claim hydration', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const receiver = new YjsKeychain();
    const prepared = receiver.prepareMerge(source.history());
    const firstHydration = prepared.hydrateKeys();
    const concurrentHydration = prepared.hydrateKeys();

    expect(() => prepared.claimCommit()).toThrow(
      'key hydration is in progress',
    );
    const [first, concurrent] = await Promise.all([
      firstHydration,
      concurrentHydration,
    ]);
    expect(concurrent[0][1]).toBe(first[0][1]);

    const claim = prepared.claimCommit();
    await expect(prepared.hydrateKeys()).rejects.toThrow(
      /already committed or claimed/,
    );
    claim.finalize();

    expect(receiver.getKey(epochId)).toBe(first[0][1]);
  });

  test('a failed merge hydration can be claimed without keys or retried', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const importSpy = jest
      .spyOn(crypto.subtle, 'importKey')
      .mockRejectedValueOnce(new Error('import failed'));

    try {
      const unhydratedReceiver = new YjsKeychain();
      const unhydrated = unhydratedReceiver.prepareMerge(source.history());
      await expect(unhydrated.hydrateKeys()).rejects.toThrow('import failed');
      unhydrated.claimCommit().finalize();
      expect(unhydratedReceiver.getKey(epochId)).toBeUndefined();
      expect((await unhydratedReceiver.current())[0]).toEqual(epochId);

      importSpy.mockRejectedValueOnce(new Error('import failed again'));
      const retriedReceiver = new YjsKeychain();
      const retried = retriedReceiver.prepareMerge(source.history());
      await expect(retried.hydrateKeys()).rejects.toThrow(
        'import failed again',
      );
      const [[retriedId, retriedKey]] = await retried.hydrateKeys();
      expect(retriedId).toEqual(epochId);
      retried.claimCommit().finalize();

      expect(retriedReceiver.getKey(epochId)).toBe(retriedKey);
    } finally {
      importSpy.mockRestore();
    }
  });

  test('an abandoned merge claim permits replay without exposing its hydrated keys', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const receiver = new YjsKeychain();
    const abandoned = receiver.prepareMerge(source.history());
    const abandonedKey = (await abandoned.hydrateKeys())[0][1];

    abandoned.claimCommit();
    expect(receiver.getKey(epochId)).toBeUndefined();
    expect(await receiver.keys()).toHaveLength(0);

    const replay = receiver.prepareMerge(source.history());
    const replayKey = (await replay.hydrateKeys())[0][1];
    replay.claimCommit().finalize();

    expect(replayKey).not.toBe(abandonedKey);
    expect(receiver.getKey(epochId)).toBe(replayKey);
    expect((await receiver.current())[0]).toEqual(epochId);
  });

  test('merge claim preparation failure leaves staged state retryable', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const receiver = new YjsKeychain();
    const prepared = receiver.prepareMerge(source.history());
    const hydratedKey = (await prepared.hydrateKeys())[0][1];
    const historyBefore = receiver.history();
    const cache = (
      receiver as unknown as {
        _keyCache: {
          prepareSetMany(entries: ReadonlyMap<string, CryptoKey>): () => void;
        };
      }
    )._keyCache;
    const prepareSetMany = jest
      .spyOn(cache, 'prepareSetMany')
      .mockImplementationOnce(() => {
        throw new Error('cache batch preparation failed');
      });

    expect(() => prepared.claimCommit()).toThrow(
      'cache batch preparation failed',
    );
    expect(receiver.history()).toEqual(historyBefore);
    expect(receiver.getKey(epochId)).toBeUndefined();

    prepareSetMany.mockRestore();
    prepared.claimCommit().finalize();
    expect(receiver.getKey(epochId)).toBe(hydratedKey);
  });

  test('merge claims reject replay revision changes and same-revision base replacement', async () => {
    const source = new YjsKeychain();
    const [epochId] = await source.add();
    const receiver = new YjsKeychain();
    const staleRevision = receiver.prepareMerge(source.history());

    receiver.prepareMerge(receiver.history()).claimCommit().finalize();

    expect(() => staleRevision.claimCommit()).toThrow(
      'Keychain changed while merge was staged',
    );

    const replaced = new YjsKeychain();
    const staleIdentity = replaced.prepareMerge(source.history());
    await staleIdentity.hydrateKeys();
    const replacement = new Doc();
    applyUpdateV2(replacement, replaced.history());
    Object.defineProperty(replaced, '_keychain', {
      value: replacement,
      writable: true,
    });

    expect(() => staleIdentity.claimCommit()).toThrow(
      'Keychain changed while merge was staged',
    );
    expect(replaced.getKey(epochId)).toBeUndefined();
  });

  test('prepareMerge() accepts cross-realm bytes and rejects shared backing', async () => {
    const source = new YjsKeychain();
    const [id] = await source.add();
    const history = source.history();
    const crossRealm = runInNewContext(
      `new Uint8Array([${Array.from(history).join(',')}])`,
    ) as Uint8Array;
    expect(crossRealm).not.toBeInstanceOf(Uint8Array);
    const receiver = new YjsKeychain();
    receiver.prepareMerge(crossRealm).commit();
    expect((await receiver.keys()).map(([keyID]) => keyID)).toEqual([id]);

    if (typeof SharedArrayBuffer !== 'undefined') {
      const shared = new Uint8Array(new SharedArrayBuffer(history.byteLength));
      shared.set(history);
      expect(() => new YjsKeychain().prepareMerge(shared)).toThrow(
        'Yjs keychain change has an invalid length or backing buffer',
      );
    }
  });

  test('merge coalesces independently authored identical histories and rejects material conflicts', async () => {
    const epochId = new Uint8Array(32).fill(0x44);
    const epochKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const left = new YjsKeychain();
    const right = new YjsKeychain();
    await left.addEpochKey(epochId, epochKey);
    await right.addEpochKey(epochId, epochKey);
    const originalLeftHistory = left.history();
    const originalRightHistory = right.history();
    expect(originalLeftHistory).toEqual(originalRightHistory);
    expect(await left.stateCommitment()).toEqual(
      await right.stateCommitment(),
    );
    left.merge(originalRightHistory);
    right.merge(originalLeftHistory);
    expect(await left.keys()).toHaveLength(1);
    expect(await right.keys()).toHaveLength(1);
    expect(left.history()).toEqual(right.history());
    const nextId = new Uint8Array(32).fill(0x55);
    await right.addEpochKey(nextId, epochKey);

    left.merge(right.history());
    expect((await left.keys()).map(([id]) => id)).toEqual([epochId, nextId]);

    const conflicting = new YjsKeychain();
    const conflictingKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    await conflicting.addEpochKey(epochId, conflictingKey);
    expect(() => left.prepareMerge(conflicting.history())).toThrow(
      /Duplicate keychain key ID|append/,
    );
    expect((await left.keys()).map(([id]) => id)).toEqual([epochId, nextId]);
  });

  test('requires full history after independently authored epoch operations diverge', async () => {
    const founder = new YjsKeychain();
    await founder.add();
    const sender = new YjsKeychain();
    const receiver = new YjsKeychain();
    sender.merge(founder.history());
    receiver.merge(founder.history());
    const epochId = new Uint8Array(32).fill(0x66);
    const epochKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    await sender.addEpochKey(epochId, epochKey);
    await receiver.addEpochKey(epochId, epochKey);
    expect(sender.history()).not.toEqual(receiver.history());
    expect(await sender.stateCommitment()).toEqual(
      await receiver.stateCommitment(),
    );
    const [, , incremental] = await sender.add();

    expect(() => receiver.prepareMerge(incremental)).toThrow(
      'Keychain history has unresolved update dependencies',
    );
    receiver.merge(sender.history());
    expect(await receiver.keys()).toHaveLength(3);
  });

  test('context-gated standalone append rejects rollback and binds predecessor and new ID', async () => {
    const keyA = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const keyB = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const keyC = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const idA = new Uint8Array(32).fill(0xa1);
    const idB = new Uint8Array(32).fill(0xb2);
    const idC = new Uint8Array(32).fill(0xc3);
    const receiver = new YjsKeychain();
    await receiver.addEpochKey(idA, keyA);
    const projectionSource = new YjsKeychain();
    const stagedB = await projectionSource.prepareEpochKey(idB, keyB);
    const projectionB = stagedB.currentKeyChange!;

    expect(() => receiver.prepareMerge(projectionB)).toThrow(
      'Standalone keychain history is not an append-only view',
    );
    expect(() =>
      (receiver.prepareMerge as (...args: unknown[]) => unknown)(projectionB, {
        expectedPreviousKeyId: idA,
        expectedNewKeyId: idB,
      }),
    ).toThrow('Standalone keychain history is not an append-only view');
    expect(() =>
      receiver.prepareAppend(projectionB, {
        expectedPreviousKeyId: idC,
        expectedNewKeyId: idB,
      }),
    ).toThrow('Keychain append predecessor does not match current key');
    expect(() =>
      receiver.prepareAppend(projectionB, {
        expectedPreviousKeyId: idA,
        expectedNewKeyId: idC,
      }),
    ).toThrow('Keychain projection does not match expected new key');
    expect(() =>
      receiver.prepareAppend(projectionB, {
        expectedPreviousKeyId: new Uint8Array(31),
        expectedNewKeyId: idB,
      }),
    ).toThrow('Key ID has an invalid length or backing buffer');
    expect(() =>
      receiver.prepareAppend(projectionB, {
        expectedPreviousKeyId: {
          byteLength: 32,
          buffer: new ArrayBuffer(32),
        } as Uint8Array,
        expectedNewKeyId: idB,
      }),
    ).toThrow('Key ID must be a genuine Uint8Array');

    const stale = receiver.prepareAppend(projectionB, {
      expectedPreviousKeyId: idA,
      expectedNewKeyId: idB,
    });
    receiver.prepareMerge(receiver.history()).commit();
    expect(() => stale.commit()).toThrow(
      'Keychain changed while merge was staged',
    );

    const previousIntent = runInNewContext(
      `new Uint8Array(32).fill(${idA[0]})`,
    ) as Uint8Array;
    const newIntent = runInNewContext(
      `new Uint8Array(32).fill(${idB[0]})`,
    ) as Uint8Array;
    expect(previousIntent).not.toBeInstanceOf(Uint8Array);
    expect(newIntent).not.toBeInstanceOf(Uint8Array);
    const valid = receiver.prepareAppend(projectionB, {
      expectedPreviousKeyId: previousIntent,
      expectedNewKeyId: newIntent,
    });
    const appendCommitment = await valid.stateCommitment!();
    previousIntent.fill(0);
    newIntent.fill(0);
    valid.claimCommit().finalize();
    expect((await receiver.keys()).map(([id]) => id)).toEqual([idA, idB]);
    expect(await receiver.stateCommitment()).toEqual(appendCommitment);

    receiver.prepareMerge(projectionB).commit();
    const replayedCommitment = await receiver.stateCommitment();
    const replay = receiver.prepareAppend(projectionB, {
      expectedPreviousKeyId: idA,
      expectedNewKeyId: idB,
    });
    expect(replay.keyIds).toEqual([idA, idB]);
    expect(replay.currentKeyId).toEqual(idB);
    expect(await replay.stateCommitment!()).toEqual(replayedCommitment);
    replay.commit();
    expect((await receiver.keys()).map(([id]) => id)).toEqual([idA, idB]);

    const conflictingB = await new YjsKeychain().prepareEpochKey(idB, keyC);
    expect(() =>
      receiver.prepareAppend(conflictingB.currentKeyChange!, {
        expectedPreviousKeyId: idA,
        expectedNewKeyId: idB,
      }),
    ).toThrow('Keychain append replay does not match live history');

    const stagedC = await new YjsKeychain().prepareEpochKey(idC, keyC);
    receiver
      .prepareAppend(stagedC.currentKeyChange!, {
        expectedPreviousKeyId: idB,
        expectedNewKeyId: idC,
      })
      .commit();
    expect(() =>
      receiver.prepareAppend(projectionB, {
        expectedPreviousKeyId: idA,
        expectedNewKeyId: idB,
      }),
    ).toThrow('Keychain append predecessor does not match current key');
    expect((await receiver.current())[0]).toEqual(idC);
  });

  test('enforces the keychain epoch limit before over-limit mutations', async () => {
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const serialized = await serializeKey(key);
    const entries: [string, string][] = Array.from(
      { length: MAX_KEYCHAIN_EPOCHS },
      (_, index) => [index.toString(16).padStart(64, '0'), serialized],
    );
    const source = new Doc();
    source.getArray<[string, string]>('keys').push(entries);
    const receiver = new YjsKeychain();
    const atLimit = receiver.prepareMerge(encodeStateAsUpdateV2(source));
    expect(atLimit.keyIds).toHaveLength(MAX_KEYCHAIN_EPOCHS);
    atLimit.commit();
    const before = receiver.history();

    const beforeOverflow = encodeStateVector(source);
    source.getArray<[string, string]>('keys').push([
      [MAX_KEYCHAIN_EPOCHS.toString(16).padStart(64, '0'), serialized],
    ]);
    expect(() =>
      receiver.prepareMerge(encodeStateAsUpdateV2(source, beforeOverflow)),
    ).toThrow('Keychain exceeds the supported epoch limit');
    await expect(
      receiver.addEpochKey(new Uint8Array(32).fill(0xff), key),
    ).rejects.toThrow('Keychain exceeds the supported epoch limit');
    await expect(receiver.prepareKey()).rejects.toThrow(
      'Keychain exceeds the supported epoch limit',
    );
    const previousId = new Uint8Array(32);
    const overflowId = new Uint8Array(32);
    new DataView(previousId.buffer).setUint32(
      28,
      MAX_KEYCHAIN_EPOCHS - 1,
    );
    new DataView(overflowId.buffer).setUint32(28, MAX_KEYCHAIN_EPOCHS);
    const overflowProjection = await new YjsKeychain().prepareEpochKey(
      overflowId,
      key,
    );
    expect(() =>
      receiver.prepareAppend(overflowProjection.currentKeyChange!, {
        expectedPreviousKeyId: previousId,
        expectedNewKeyId: overflowId,
      }),
    ).toThrow('Keychain exceeds the supported epoch limit');
    expect(receiver.history()).toEqual(before);
  });

  test('addEpochKey() output merges into a fresh keychain and getKey() works there too', async () => {
    // Models the surviving-reader case: writer installs the new
    // key via addEpochKey on their local keychain AND propagates
    // the keychain CRDT changes to peers. After a peer merges the
    // change, `getKey()` for the same 32-byte epoch ID must succeed
    // -- this is what unblocks post-rotation decrypt on the
    // surviving-reader side.
    const sender = new YjsKeychain();
    const epochId = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const changes = await sender.addEpochKey(epochId, key);

    const receiver = new YjsKeychain();
    receiver.merge(changes);

    // Touch keys() so the deserialized AES-GCM key is imported and
    // cached -- getKey() is a pure cache lookup (see jsdoc).
    const receiverKeys = await receiver.keys();
    expect(receiverKeys).toHaveLength(1);
    expect(Array.from(receiverKeys[0][0])).toEqual(Array.from(epochId));

    const retrieved = receiver.getKey(epochId);
    expect(retrieved).toBeDefined();

    // Same raw key material on both sides: this is the BeeKEM-rotation
    // invariant the test is here to defend.
    const rawSender = new Uint8Array(
      await crypto.subtle.exportKey('raw', key),
    );
    const rawReceiver = new Uint8Array(
      await crypto.subtle.exportKey('raw', retrieved!),
    );
    expect(rawReceiver).toEqual(rawSender);
  });

  // Replicates PeerborneDocument._keychainChangesForVisibility so the
  // per-visibility-mode behaviour can be exercised without standing up a
  // full document + libp2p stack. Production code lives in
  // PeerborneDocument (peerborne-document.ts) -- if you change the
  // visibility semantics there, mirror the change here.
  async function keychainChangesForVisibility(
    kc: YjsKeychain,
    visibility: 'full_history' | 'since_invited' | 'current_only',
    invitationEpoch: Uint8Array | undefined,
  ): Promise<Uint8Array> {
    switch (visibility) {
      case 'full_history':
        return kc.history();
      case 'since_invited':
        // When the local boundary is unknown (founding member),
        // default to `current_only` rather than full history. Mirrors
        // the production fallback in
        // `PeerborneDocument._keychainChangesForVisibility`.
        if (!invitationEpoch) return await kc.currentKeyChange();
        return await kc.historySince(invitationEpoch);
      case 'current_only':
      default:
        return await kc.currentKeyChange();
    }
  }

  test('since_invited visibility rejects a suffix the provider cannot export replay-safely', async () => {
    const sender = new YjsKeychain();
    const [id1] = await sender.add();
    const [id2] = await sender.add();
    const [id3] = await sender.add();

    // Simulate the receiver having been invited at id2.
    const invitationEpoch = id2;
    await expect(
      keychainChangesForVisibility(sender, 'since_invited', invitationEpoch),
    ).rejects.toThrow(
      'Yjs cannot export this keychain suffix replay-safely',
    );
    void id1;
    void id3;
  });

  test('since_invited visibility exports only the current key when invitation epoch is unset', async () => {
    const sender = new YjsKeychain();
    await sender.add();
    const [currentID, currentKey] = await sender.add();
    const receiver = new YjsKeychain();

    receiver.merge(
      await keychainChangesForVisibility(sender, 'since_invited', undefined),
    );

    const keys = await receiver.keys();
    expect(keys.map(([keyID]) => keyID)).toEqual([currentID]);
    await expect(crypto.subtle.exportKey('raw', keys[0][1])).resolves.toEqual(
      await crypto.subtle.exportKey('raw', currentKey),
    );
  });

  test('current_only visibility exports only the current key', async () => {
    const sender = new YjsKeychain();
    await sender.add();
    const [currentID, currentKey] = await sender.add();
    const receiver = new YjsKeychain();

    receiver.merge(
      await keychainChangesForVisibility(sender, 'current_only', undefined),
    );

    const keys = await receiver.keys();
    expect(keys.map(([keyID]) => keyID)).toEqual([currentID]);
    await expect(crypto.subtle.exportKey('raw', keys[0][1])).resolves.toEqual(
      await crypto.subtle.exportKey('raw', currentKey),
    );
  });

  test('full_history visibility returns all keys', async () => {
    const sender = new YjsKeychain();
    const [id1] = await sender.add();
    const [id2] = await sender.add();
    const [id3] = await sender.add();
    const changes = await keychainChangesForVisibility(
      sender,
      'full_history',
      undefined,
    );
    const receiver = new YjsKeychain();
    receiver.merge(changes);
    const ids = (await receiver.keys()).map(([id]) => Array.from(id));
    expect(ids).toHaveLength(3);
    expect(ids).toContainEqual(Array.from(id1));
    expect(ids).toContainEqual(Array.from(id2));
    expect(ids).toContainEqual(Array.from(id3));
  });
});

describe('YjsJSONSerializer', () => {
  const SHALLOW_HISTORY_NODE_COUNT = 4_096;

  function nestedTree(depth: number): CRDTChangeNode<Uint8Array> {
    const root: CRDTChangeNode<Uint8Array> = { kind: 'document' };
    let cursor = root;
    for (let index = 1; index < depth; index++) {
      const child: CRDTChangeNode<Uint8Array> = { kind: 'document' };
      cursor.children = { [`cid-${index}`]: child };
      cursor = child;
    }
    return root;
  }

  function shallowTree(nodeCount: number): CRDTChangeNode<Uint8Array> {
    const root: CRDTChangeNode<Uint8Array> = { kind: 'document' };
    const children: Record<string, CRDTChangeNode<Uint8Array>> = {};
    for (let index = 1; index < nodeCount; index++) {
      children[`cid-${index}`] = { kind: 'document' };
    }
    root.children = children;
    return root;
  }

  test('serializeChanges/deserializeChanges are identity (passthrough)', () => {
    const serializer = new YjsJSONSerializer();
    const data = new Uint8Array([10, 20, 30, 40]);
    expect(serializer.serializeChanges(data)).toBe(data);
    expect(serializer.deserializeChanges(data)).toBe(data);
  });

  test('serializeSyncMessage/deserializeSyncMessage round-trip with Merkle DAG', () => {
    const serializer = new YjsJSONSerializer();
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'test-doc-123',
      changeId: 'cid-abc',
      changes: {
        kind: 'document' as const,
        change: new Uint8Array([100, 101, 102]),
        children: {
          'child-hash-1': {
            kind: 'writer' as const,
            change: new Uint8Array([200, 201]),
          },
        },
      },
      keychainChanges: new Uint8Array([50, 51, 52]),
    };

    const serialized = serializer.serializeSyncMessage(message);
    expect(serialized).toBeInstanceOf(Uint8Array);

    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.documentId).toBe('test-doc-123');
    expect(deserialized.changeId).toBe('cid-abc');
    expect(deserialized.changes).toBeDefined();
    expect(deserialized.changes!.kind).toBe('document');
    expect(deserialized.changes!.change).toEqual(new Uint8Array([100, 101, 102]));
    expect(deserialized.changes!.children).toBeDefined();
    const children = deserialized.changes!.children as {
      [hash: string]: { kind: string; change?: Uint8Array };
    };
    expect(children['child-hash-1'].kind).toBe('writer');
    expect(children['child-hash-1'].change).toEqual(new Uint8Array([200, 201]));
    expect(deserialized.keychainChanges).toEqual(new Uint8Array([50, 51, 52]));
  });

  test('round-trips the maximum accepted nesting without overflowing JSON serialization', () => {
    const serializer = new YjsJSONSerializer();
    const genericSerialize = jest.spyOn(serializer, 'serialize');
    const wire = serializer.serializeSyncMessage({ signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'maximum-depth',
      changes: nestedTree(MAX_MERKLE_DAG_DEPTH),
    });
    const restored = serializer.deserializeSyncMessage(wire);

    expect(serializer.serializeSyncMessage(restored)).toEqual(wire);
    expect(genericSerialize).not.toHaveBeenCalled();
    genericSerialize.mockRestore();
    expect(() =>
      serializer.serializeSyncMessage({ signatureContext: 'ordinary-sync-v1' as const,
        documentId: 'over-maximum-depth',
        changes: nestedTree(MAX_MERKLE_DAG_DEPTH + 1),
      }),
    ).toThrow(/maximum depth/);
  });

  test('round-trips 4096 shallow history nodes with stable wire bytes', () => {
    const serializer = new YjsJSONSerializer();
    const wire = serializer.serializeSyncMessage({ signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'wide-history',
      changes: shallowTree(SHALLOW_HISTORY_NODE_COUNT),
    });
    const restored = serializer.deserializeSyncMessage(wire);

    expect(serializer.serializeSyncMessage(restored)).toEqual(wire);
    expect(
      Object.keys(
        restored.changes!.children as Record<
          string,
          CRDTChangeNode<Uint8Array>
        >,
      ),
    ).toHaveLength(SHALLOW_HISTORY_NODE_COUNT - 1);
  });

  test('encodes the current sync-message wire bytes', () => {
    const serializer = new YjsJSONSerializer();
    const wire = serializer.serializeSyncMessage({ signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'wire-format',
      changes: {
        kind: 'document',
        change: new Uint8Array([1, 2]),
        children: { cid: { kind: 'writer' } },
      },
    });

    expect(new TextDecoder().decode(wire)).toBe(
      '{"signatureContext":"ordinary-sync-v1","documentId":"wire-format","changes":{"kind":"document","change":"AQI=","children":{"cid":{"kind":"writer"}}}}',
    );
  });

  test('preserves signed V4 full-load bytes across deserialize and reserialize', () => {
    const serializer = new YjsJSONSerializer();
    // Mirror the intended V4 response construction order: signature already
    // has an insertion slot from the cached sync message, while
    // keychainChanges is appended after the V4 challenge.
    const message: any = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: '/signed-load',
      changeId: 'ROOT',
      changes: {
        kind: 'document' as const,
        change: new Uint8Array([1]),
        children: {
          PARENT: { kind: 'writer' as const, change: new Uint8Array([2]) },
        },
      },
      signature: undefined,
    };
    message.tips = ['ROOT'];
    message.loadSecurityState = {
      version: 1 as const,
      controlHead: new Uint8Array(32),
      groupId: 'group',
      epoch: 1n,
      treeHash: new Uint8Array(32),
      confirmedTranscriptHash: new Uint8Array(32),
    };
    message.loadChallenge = new Uint8Array(32);
    message.keychainChanges = new Uint8Array([3]);

    const { signature: _unsigned, ...signedPayload } = message;
    const expectedSignedBytes = serializer.serializeSyncMessage(signedPayload);
    message.signature = 'signature';
    const decoded = serializer.deserializeSyncMessage(
      serializer.serializeSyncMessage(message),
    );
    const { signature: _received, ...verificationPayload } = decoded;
    const detachedVerificationPayload =
      snapshotDeepEnumerableData(verificationPayload);

    expect(
      serializer.serializeSyncMessage(detachedVerificationPayload),
    ).toEqual(expectedSignedBytes);
  });

  test('serializeSyncMessage/deserializeSyncMessage preserves welcomeEpochId for BeeKEM Welcome', () => {
    const serializer = new YjsJSONSerializer();
    const epochId = new Uint8Array(32);
    for (let i = 0; i < epochId.length; i++) epochId[i] = i * 7;
    const message = { signatureContext: 'beekem-welcome-v2' as const,
      documentId: 'welcome-doc',
      welcomeEpochId: epochId,
      keychainChanges: new Uint8Array([1, 2, 3]),
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.welcomeEpochId).toEqual(epochId);
    expect(deserialized.keychainChanges).toEqual(new Uint8Array([1, 2, 3]));
  });

  test('deserializeSyncMessage omits welcomeEpochId when absent on wire', () => {
    const serializer = new YjsJSONSerializer();
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'no-welcome-doc',
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.welcomeEpochId).toBeUndefined();
  });

  test('serializeSyncMessage/deserializeSyncMessage preserves welcomeRecipient', () => {
    const serializer = new YjsJSONSerializer();
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'welcome-doc',
      welcomeRecipient: 'recipient-serialized-pubkey-base64',
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.welcomeRecipient).toBe(
      'recipient-serialized-pubkey-base64',
    );
  });

  test('deserializeSyncMessage omits welcomeRecipient when absent on wire', () => {
    const serializer = new YjsJSONSerializer();
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'no-welcome-doc',
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.welcomeRecipient).toBeUndefined();
  });

  test('serializeSyncMessage/deserializeSyncMessage preserves welcomeRecipientKemPublicKey', () => {
    const serializer = new YjsJSONSerializer();
    const kemPub = new Uint8Array(65);
    for (let i = 0; i < kemPub.length; i++) kemPub[i] = (i * 11) & 0xff;
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'welcome-doc',
      welcomeRecipientKemPublicKey: kemPub,
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.welcomeRecipientKemPublicKey).toEqual(kemPub);
  });

  test('serializeSyncMessage/deserializeSyncMessage preserves eciesSealed', () => {
    const serializer = new YjsJSONSerializer();
    const sealed = new Uint8Array(200);
    for (let i = 0; i < sealed.length; i++) sealed[i] = (i * 13) & 0xff;
    const message = { signatureContext: 'beekem-welcome-v2' as const,
      documentId: 'welcome-doc',
      eciesSealed: sealed,
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.eciesSealed).toEqual(sealed);
  });

  test('serializeSyncMessage/deserializeSyncMessage preserves all current PathUpdate fields', () => {
    const serializer = new YjsJSONSerializer();
    const pathUpdate = {
      version: 2 as const,
      generation: 7,
      parentTreeHash: 'AQID',
      numLeaves: 2,
      senderLeafIndex: 0,
      senderLeafPublicKey: 'AAAA',
      nodes: [{
        nodeIndex: 1,
        publicKey: 'AQID',
        encryptedPathKeyBundles: [
          { recipientNodeIndex: 2, ciphertext: 'BwgJ' },
        ],
      }],
      treeNodePublicKeys: [
        { nodeIndex: 0, publicKey: 'AAAA' },
        { nodeIndex: 1, publicKey: 'AQID' },
        { nodeIndex: 2, publicKey: 'CgsM' },
      ],
      treeHash: 'DQ4P',
    };
    const wire = serializer.serializeSyncMessage({ signatureContext: 'beekem-path-update-v2' as const,
      documentId: 'pathupdate-v2-doc',
      pathUpdate,
    });
    expect(serializer.deserializeSyncMessage(wire).pathUpdate).toEqual(
      pathUpdate,
    );
  });

  test('deserializeSyncMessage omits pathUpdate when absent on wire', () => {
    const serializer = new YjsJSONSerializer();
    const message = { signatureContext: 'ordinary-sync-v1' as const, documentId: 'no-pathupdate-doc' };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.pathUpdate).toBeUndefined();
  });

  test('serializeSyncMessage/deserializeSyncMessage preserves pathUpdateEpochId', () => {
    const serializer = new YjsJSONSerializer();
    const epochId = new Uint8Array(32);
    for (let i = 0; i < epochId.length; i++) epochId[i] = (i * 3) & 0xff;
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'pathupdate-doc',
      pathUpdateEpochId: epochId,
    };
    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.pathUpdateEpochId).toEqual(epochId);
  });

  test('deserializeSyncMessage rejects non-object pathUpdate', () => {
    const serializer = new YjsJSONSerializer();
    // Construct the wire payload directly so we can violate type safety.
    const wire = new TextEncoder().encode(
      JSON.stringify({ signatureContext: 'beekem-path-update-v2' as const, documentId: 'doc', pathUpdate: 'oops' }),
    );
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(/pathUpdate/);
  });

  test('deserializeSyncMessage rejects null pathUpdate', () => {
    const serializer = new YjsJSONSerializer();
    const wire = new TextEncoder().encode(
      JSON.stringify({ signatureContext: 'beekem-path-update-v2' as const, documentId: 'doc', pathUpdate: null }),
    );
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(/pathUpdate/);
  });

  test('deserializeSyncMessage rejects non-string pathUpdateEpochId', () => {
    const serializer = new YjsJSONSerializer();
    const wire = new TextEncoder().encode(
      JSON.stringify({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', pathUpdateEpochId: 42 }),
    );
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /pathUpdateEpochId/,
    );
  });

  test('deserializeSyncMessage rejects a change-node "keyID"', () => {
    const serializer = new YjsJSONSerializer();
    const wire = new TextEncoder().encode(
      JSON.stringify({
        signatureContext: 'ordinary-sync-v1' as const,
        documentId: 'doc',
        changeId: 'ROOT',
        changes: { kind: 'document', keyID: 'epoch-7', change: 'AQ==' },
      }),
    );
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /"keyID" is not a change-node field/,
    );
  });

  test('serializeSyncMessage handles message without optional fields', () => {
    const serializer = new YjsJSONSerializer();
    const message = { signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'minimal-doc',
    };

    const serialized = serializer.serializeSyncMessage(message);
    const deserialized = serializer.deserializeSyncMessage(serialized);
    expect(deserialized.documentId).toBe('minimal-doc');
    expect(deserialized.changes).toBeUndefined();
    expect(deserialized.keychainChanges).toBeUndefined();
  });

  // Build a sync-message Uint8Array wire payload directly from a JS object,
  // bypassing `serializeSyncMessage`'s type-safety so we can test that
  // `deserializeSyncMessage` rejects every defined-but-malformed shape of
  // `changes` rather than silently passing the falsy value through.
  function buildWire(obj: unknown): Uint8Array {
    return new TextEncoder().encode(JSON.stringify(obj));
  }

  test('deserializeSyncMessage rejects "changes: null" (validation bypass regression)', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', changes: null });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /expected a plain object.*got null/,
    );
  });

  test('deserializeSyncMessage rejects "changes: 0"', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', changes: 0 });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /expected a plain object.*got number/,
    );
  });

  test('deserializeSyncMessage rejects "changes: \\"\\"" (empty string)', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', changes: '' });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /expected a plain object.*got string/,
    );
  });

  test('deserializeSyncMessage accepts omitted "changes" field', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc' });
    const deserialized = serializer.deserializeSyncMessage(wire);
    expect(deserialized.changes).toBeUndefined();
  });

  // Regression: prior to validating `documentId`, a malformed peer payload
  // missing the field (or sending a non-string value) would propagate
  // `documentId: undefined`/non-string downstream and violate the required
  // field contract of `CRDTSyncMessage`. The fix rejects the payload with a
  // descriptive error attributable back to the peer.
  test('deserializeSyncMessage rejects payload missing documentId', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ changeId: 'c1' });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'documentId' must be a string.*got undefined/,
    );
  });

  test('deserializeSyncMessage rejects payload with non-string documentId (number)', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 42 });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'documentId' must be a string.*got number/,
    );
  });

  test('deserializeSyncMessage rejects payload with null documentId', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: null });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'documentId' must be a string.*got null/,
    );
  });

  test('deserializeSyncMessage rejects payload with object documentId', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: { id: 'doc' } });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'documentId' must be a string.*got object/,
    );
  });

  test('deserializeSyncMessage rejects non-string changeId', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', changeId: 7 });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'changeId' must be a string when present.*got number/,
    );
  });

  test('deserializeSyncMessage rejects non-string signature', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', signature: 7 });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'signature' must be a string when present.*got number/,
    );
  });

  test('deserializeSyncMessage preserves an exact signature context', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({
      documentId: 'doc',
      signatureContext: 'invitation-bootstrap-v1',
    });
    expect(serializer.deserializeSyncMessage(wire).signatureContext).toBe(
      'invitation-bootstrap-v1',
    );
  });

  test.each([7, 'load-response-v4 ', 'LOAD-RESPONSE-V4'])(
    'deserializeSyncMessage rejects noncanonical signature context %#',
    (signatureContext) => {
      const serializer = new YjsJSONSerializer();
      const wire = buildWire({ documentId: 'doc', signatureContext });
      expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
        /signatureContext.*supported exact tag/,
      );
    },
  );

  test('deserializeSyncMessage rejects non-string keychainChanges', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', keychainChanges: [1, 2, 3] });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'keychainChanges' must be a string when present.*got array/,
    );
  });

  test('deserializeSyncMessage rejects non-canonical base64 in binary fields', () => {
    const serializer = new YjsJSONSerializer();
    for (const payload of [
      { signatureContext: 'ordinary-sync-v1', documentId: 'doc', eciesSealed: 'AB==' },
      { signatureContext: 'ordinary-sync-v1', documentId: 'doc', keychainChanges: 'AB==' },
      {
        signatureContext: 'ordinary-sync-v1',
        documentId: 'doc',
        snapshot: { state: 'AA==', lastChangeNodeCID: 'cid', compactedCount: 1, signature: 'AB==', timestamp: 1 },
      },
    ]) {
      const wire = buildWire(payload);
      expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
        /Invalid sync message.*canonical base64/,
      );
    }
  });

  test('reserializes snapshot fields verbatim so the signature covers an injected publicKey', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({
      signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'doc',
      snapshot: {
        state: 'AQ==',
        lastChangeNodeCID: 'cid',
        compactedCount: 1,
        signature: 'Ag==',
        publicKey: 'injected',
        timestamp: 1,
      },
    });
    expect(
      serializer.serializeSyncMessage(serializer.deserializeSyncMessage(wire)),
    ).toEqual(wire);
  });

  test('deserializeSyncMessage rejects array snapshot', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', snapshot: [1, 2, 3] });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'snapshot' must be an object when present.*got array/,
    );
  });

  // Regression: a truthy guard (`if (raw.snapshot)`) silently dropped
  // defined-but-falsy snapshot values rather than rejecting the malformed
  // payload. The fix routes any non-`undefined` value through the validator
  // so peers can't bypass it by sending `snapshot: null/0/""`.
  test('deserializeSyncMessage rejects "snapshot: null" (validation bypass regression)', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', snapshot: null });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'snapshot' must be an object when present.*got null/,
    );
  });

  test('deserializeSyncMessage rejects "snapshot: 0"', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', snapshot: 0 });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'snapshot' must be an object when present.*got number/,
    );
  });

  test('deserializeSyncMessage rejects "snapshot: \\"\\"" (empty string)', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc', snapshot: '' });
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*'snapshot' must be an object when present.*got string/,
    );
  });

  test('deserializeSyncMessage accepts omitted "snapshot" field', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const, documentId: 'doc' });
    const deserialized = serializer.deserializeSyncMessage(wire);
    expect(deserialized.snapshot).toBeUndefined();
  });

  // Regression: prior to the upfront object guard, top-level non-object
  // payloads (null/array/primitive) threw a bare `TypeError: Cannot read
  // properties of null` instead of a descriptive error. Mirrors the
  // equivalent automerge guard.
  test('deserializeSyncMessage rejects a top-level JSON null payload', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire(null);
    expect(() => serializer.deserializeSyncMessage(wire)).not.toThrow(
      TypeError,
    );
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*expected a plain object.*got null/,
    );
  });

  test('deserializeSyncMessage rejects a top-level JSON array payload', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire([1, 2, 3]);
    expect(() => serializer.deserializeSyncMessage(wire)).toThrow(
      /Invalid sync message.*expected a plain object.*got array/,
    );
  });

  // Regression: prior to building the returned object explicitly, the
  // deserializer spread `...deserialized` straight onto the result. A
  // malicious peer could append junk keys and they would leak through to
  // downstream consumers. The fix only propagates fields declared on
  // `CRDTSyncMessage`.
  test('deserializeSyncMessage strips peer-supplied junk keys', () => {
    const serializer = new YjsJSONSerializer();
    const wire = buildWire({ signatureContext: 'ordinary-sync-v1' as const,
      documentId: 'doc',
      changeId: 'cid',
      somethingExtra: 'evil',
      anotherJunkField: { nested: true },
      __evilNonProtoKey: 'still-junk',
    });
    const deserialized = serializer.deserializeSyncMessage(wire);
    expect(deserialized.documentId).toBe('doc');
    expect(deserialized.changeId).toBe('cid');
    expect((deserialized as Record<string, unknown>).somethingExtra).toBeUndefined();
    expect((deserialized as Record<string, unknown>).anotherJunkField).toBeUndefined();
    expect((deserialized as Record<string, unknown>).__evilNonProtoKey).toBeUndefined();
  });
});

describe('YjsProvider pending changes', () => {
  test('reports pending structs and deletions until their dependencies arrive', () => {
    const provider = new YjsProvider();
    const alice = provider.newDocument();
    const [, insert] = provider.localChange(alice, 'insert', (doc) => {
      doc.getArray('items').insert(0, ['a', 'b']);
    });
    const [, append] = provider.localChange(alice, 'append', (doc) => {
      doc.getArray('items').insert(2, ['c']);
    });
    const [, remove] = provider.localChange(alice, 'remove', (doc) => {
      doc.getArray('items').delete(0, 1);
    });
    const bob = provider.newDocument();
    expect(provider.hasPendingChanges(bob)).toBe(false);
    provider.remoteChange(bob, append);
    expect(provider.hasPendingChanges(bob)).toBe(true);
    provider.remoteChange(bob, insert);
    expect(provider.hasPendingChanges(bob)).toBe(false);
    const carol = provider.newDocument();
    provider.remoteChange(carol, remove);
    expect(provider.hasPendingChanges(carol)).toBe(true);
    provider.remoteChange(carol, insert);
    provider.remoteChange(carol, append);
    expect(provider.hasPendingChanges(carol)).toBe(false);
    expect(carol.getArray('items').toJSON()).toEqual(['b', 'c']);
  });

  test('hasIntegrated() is false while structs or deletions wait for dependencies, and rejects malformed updates', () => {
    const provider = new YjsProvider();
    const alice = provider.newDocument();
    const [, insert] = provider.localChange(alice, 'insert', (doc) => {
      doc.getArray('items').insert(0, ['a', 'b']);
    });
    const [, append] = provider.localChange(alice, 'append', (doc) => {
      doc.getArray('items').insert(2, ['c']);
    });
    const [, remove] = provider.localChange(alice, 'remove', (doc) => {
      doc.getArray('items').delete(0, 1);
    });

    const bob = provider.newDocument();
    provider.remoteChange(bob, append);
    expect(provider.hasIntegrated(bob, append)).toBe(false);
    expect(provider.hasIntegrated(bob, append)).toBe(false);
    provider.remoteChange(bob, insert);
    expect(provider.hasIntegrated(bob, insert)).toBe(true);
    expect(provider.hasIntegrated(bob, append)).toBe(true);

    const carol = provider.newDocument();
    provider.remoteChange(carol, remove);
    expect(provider.hasIntegrated(carol, remove)).toBe(false);
    provider.remoteChange(carol, insert);
    expect(provider.hasIntegrated(carol, insert)).toBe(true);
    expect(provider.hasIntegrated(carol, remove)).toBe(true);

    for (const malformed of [
      new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff]),
      new Uint8Array([1]),
      new TextEncoder().encode('not an update'),
    ])
      expect(provider.hasIntegrated(bob, malformed)).toBe(false);
  });

  test('getSnapshot(), getHistory(), and getChangesSinceSnapshot() omit pending structs and deletions', () => {
    const provider = new YjsProvider();
    const alice = provider.newDocument();
    const [, base] = provider.localChange(alice, 'base', (doc) => {
      doc.getText('t').insert(0, 'hello world '.repeat(200));
    });
    const [, missing] = provider.localChange(alice, 'missing', (doc) => {
      doc.getArray('items').insert(0, ['a', 'b']);
    });
    const [, dependent] = provider.localChange(alice, 'dependent', (doc) => {
      doc.getArray('items').insert(2, ['c']);
    });
    const [, remove] = provider.localChange(alice, 'remove', (doc) => {
      doc.getArray('items').delete(0, 1);
    });

    const queued = provider.newDocument();
    provider.remoteChange(queued, base);
    const baseSnapshot = provider.getSnapshot(queued);
    provider.remoteChange(queued, dependent);
    provider.remoteChange(queued, remove);
    expect(provider.hasPendingChanges(queued)).toBe(true);

    const fromSnapshot = provider.remoteChange(
      provider.newDocument(),
      provider.getSnapshot(queued),
    );
    expect(provider.hasPendingChanges(fromSnapshot)).toBe(false);
    expect(fromSnapshot.getText('t').toString()).toBe(queued.getText('t').toString());

    const fromHistory = provider.remoteChange(
      provider.newDocument(),
      provider.getHistory(queued),
    );
    expect(provider.hasPendingChanges(fromHistory)).toBe(false);

    const since = provider.getChangesSinceSnapshot(queued, baseSnapshot);
    expect(since).toBeDefined();
    const fromSince = provider.remoteChange(
      provider.remoteChange(provider.newDocument(), baseSnapshot),
      since!,
    );
    expect(provider.hasPendingChanges(fromSince)).toBe(false);

    const deletedDoc = provider.remoteChange(
      provider.remoteChange(provider.newDocument(), base),
      missing,
    );
    const liveDoc = provider.remoteChange(
      provider.remoteChange(provider.newDocument(), base),
      missing,
    );
    provider.remoteChange(deletedDoc, remove);
    expect(
      provider.getChangesSinceSnapshot(
        liveDoc,
        provider.getSnapshot(deletedDoc),
      ),
    ).toBe(undefined);
  });
});

describe('YjsProvider versions', () => {
  test('a version is covered only by a document that holds its insertions and deletions', () => {
    const provider = new YjsProvider();
    const alice = provider.newDocument();
    const [, insert] = provider.localChange(alice, 'insert', (doc) => {
      doc.getArray('items').insert(0, ['a', 'b', 'c']);
    });
    const bob = provider.newDocument();
    provider.remoteChange(bob, insert);
    expect(provider.coversVersion(bob, provider.encodeVersion(alice))).toBe(
      true,
    );

    const [, remove] = provider.localChange(alice, 'remove', (doc) => {
      doc.getArray('items').delete(1, 1);
    });
    const deleted = provider.encodeVersion(alice);
    expect(encodeStateVector(alice)).toEqual(encodeStateVector(bob));
    expect(provider.coversVersion(bob, deleted)).toBe(false);
    provider.remoteChange(bob, remove);
    expect(provider.coversVersion(bob, deleted)).toBe(true);

    const [, own] = provider.localChange(bob, 'own', (doc) => {
      doc.getArray('items').delete(0, 2);
      doc.getMap('root').set('bob', 1);
    });
    expect(provider.coversVersion(bob, deleted)).toBe(true);
    expect(provider.coversVersion(alice, provider.encodeVersion(bob))).toBe(
      false,
    );
    provider.remoteChange(alice, own);
    expect(provider.coversVersion(alice, provider.encodeVersion(bob))).toBe(
      true,
    );

    const restarted = new Doc();
    provider.remoteChange(restarted, provider.getSnapshot(alice));
    restarted.getMap('root').set('restarted', 1);
    expect(
      provider.coversVersion(alice, provider.encodeVersion(restarted)),
    ).toBe(false);
  });

  test('a malformed version is not covered, and an empty one always is', () => {
    const provider = new YjsProvider();
    const document = provider.newDocument();
    for (const version of [
      new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff]),
      new Uint8Array([1]),
      new TextEncoder().encode('not a version'),
    ])
      expect(provider.coversVersion(document, version)).toBe(false);
    expect(
      provider.coversVersion(document, provider.encodeVersion(document)),
    ).toBe(true);
    expect(provider.coversVersion(document, new Uint8Array([0, 0]))).toBe(true);
  });
});

describe('YjsProvider pending isolation, delete-set bounds, and ACL clientID preservation', () => {
  test('localChange does not fold unblocked remote pendingStructs into the returned local update', () => {
    const provider = new YjsProvider();
    const author = provider.newDocument();
    author.clientID = 1001;
    const remote = provider.newDocument();
    remote.clientID = 2002;

    // Author creates item 0; remote depends on author item 0 and creates item 0.
    const authorClone = provider.newDocument();
    authorClone.clientID = 1001;
    const [, firstLocal] = provider.localChange(authorClone, 'first', (doc) => {
      doc.getText('t').insert(0, 'A');
    });
    provider.remoteChange(remote, firstLocal);
    const [, remoteDependent] = provider.localChange(remote, 'remote', (doc) => {
      doc.getText('t').insert(1, 'B');
    });

    // Receive remoteDependent out of order on `author` BEFORE `author` creates its own clock 0.
    provider.remoteChange(author, remoteDependent);
    expect(provider.hasPendingChanges(author)).toBe(true);

    // Local change on `author` satisfies remoteDependent's dependency (client 1001 clock 0),
    // so remoteDependent integrates into `author`, but the returned local update must ONLY
    // contain client 1001's structs (never client 2002's structs).
    const [, localUpdate] = provider.localChange(author, 'local', (doc) => {
      doc.getText('t').insert(0, 'A');
    });
    expect(provider.hasPendingChanges(author)).toBe(false);
    expect(author.getText('t').toString()).toBe('AB');

    const localClients = new Set(
      decodeUpdateV2(localUpdate).structs.map((s) => s.id.client),
    );
    expect(localClients).toEqual(new Set([1001]));
  });

  test('remoteChange and session reject updates with oversized DeleteSet ranges', () => {
    const encoder = new UpdateEncoderV2();
    // 0 struct clients
    encoding.writeVarUint(encoder.restEncoder, 0);
    // 1 delete-set client (client 1, 1 range: clock 0, len 64 MiB + 1)
    encoding.writeVarUint(encoder.restEncoder, 1);
    encoder.resetDsCurVal();
    encoding.writeVarUint(encoder.restEncoder, 1);
    encoding.writeVarUint(encoder.restEncoder, 1);
    encoder.writeDsClock(0);
    encoder.writeDsLen(64 * 1024 * 1024 + 1);
    const oversized = encoder.toUint8Array();

    const provider = new YjsProvider();
    const doc = provider.newDocument();
    expect(() => provider.remoteChange(doc, oversized)).toThrow(RangeError);

    const session = provider.createDocumentSession(doc);
    try {
      expect(() => session.prepareRemote(oversized)).toThrow(RangeError);
      expect(() => session.prepareSnapshot!(oversized)).toThrow(RangeError);
    } finally {
      session.close();
    }
  });

  test('YjsACL.merge preserves bound clientID when incoming update carries a colliding clientID', async () => {
    const acl = new YjsACL();
    const boundActor = '424242';
    acl.actorBinding.setLocalActor(boundActor);

    // Craft a valid ACL update authored with the exact same colliding clientID 424242.
    const peerAcl = new YjsACL();
    peerAcl.actorBinding.setLocalActor(boundActor);
    const collidingUpdate = await peerAcl.add(key1);

    expect(acl.merge(collidingUpdate)).toBe(true);

    // Subsequent local ACL mutation must still be authored by boundActor.
    const nextUpdate = await acl.add(key2);
    expect(acl.actorBinding.changeActors(nextUpdate)).toEqual(
      new Set([boundActor]),
    );
  });

  test('remoteChange and session reject updates whose struct clock+length overflows MAX_SAFE_INTEGER', () => {
    const encoder = new UpdateEncoderV2();
    // 1 struct client with 1 GC struct at clock MAX_SAFE_INTEGER - 2, length 10
    encoding.writeVarUint(encoder.restEncoder, 1);
    encoding.writeVarUint(encoder.restEncoder, 1);
    encoder.writeClient(7);
    encoding.writeVarUint(encoder.restEncoder, Number.MAX_SAFE_INTEGER - 2);
    encoder.writeInfo(0); // GC struct
    encoder.writeLen(10);
    // 0 delete-set clients
    encoding.writeVarUint(encoder.restEncoder, 0);
    const overflowing = encoder.toUint8Array();

    const provider = new YjsProvider();
    const doc = provider.newDocument();
    expect(() => provider.remoteChange(doc, overflowing)).toThrow(RangeError);
    expect(() => provider.getSnapshot(doc)).not.toThrow();

    const session = provider.createDocumentSession(doc);
    try {
      expect(() => session.prepareRemote(overflowing)).toThrow(RangeError);
      expect(() => session.prepareSnapshot!(overflowing)).toThrow(RangeError);
    } finally {
      session.close();
    }
  });
});
