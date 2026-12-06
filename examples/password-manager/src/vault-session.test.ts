import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { VaultSession } from './vault-session';
import type { VaultStore, BrowserIdentity } from './vault-store';
import type { YjsPeerborne } from './utils';

const PATH = '/peerborne/test/passwords/bank';

class StubDocument {
  retired = false;
  closed = false;
  restored = 0;
  exportFailure: Error | undefined;
  private readonly listeners = new Map<string, () => void>();
  constructor(readonly documentPath: string) {}
  async setKemKeyPair(): Promise<void> {}
  async restorePlaintextCheckpoint(): Promise<void> {
    this.restored++;
  }
  async open(): Promise<void> {}
  async close(): Promise<void> {
    this.closed = true;
  }
  subscribe(id: string, listener: () => void): void {
    this.listeners.set(id, listener);
  }
  unsubscribe(id: string): void {
    this.listeners.delete(id);
  }
  notify(): void {
    for (const listener of this.listeners.values()) listener();
  }
  async exportPlaintextCheckpoint() {
    if (this.exportFailure) throw this.exportFailure;
    return { payload: new Uint8Array(1), signature: new Uint8Array(1) };
  }
}

function fixture() {
  const documents: StubDocument[] = [];
  const peerborne = {
    doc(path: string) {
      const doc = new StubDocument(path);
      documents.push(doc);
      return doc;
    },
  } as unknown as YjsPeerborne;
  const store = {
    owner: 'owner',
    listVaults: async () => [],
    load: async () => ({
      checkpoint: {
        payload: new Uint8Array(1),
        signature: new Uint8Array(1),
      },
      revision: 1,
      isVault: false,
    }),
    save: async (
      _path: string,
      _vault: boolean,
      _checkpoint: unknown,
      revision: number,
    ) => revision + 1,
  } as unknown as VaultStore;
  const identity = { kem: {} } as unknown as BrowserIdentity;
  return {
    session: new VaultSession(peerborne, identity, store),
    documents,
  };
}

const indeterminate = () =>
  new Error(
    `Document ${PATH} has indeterminate authorization state; discard this document instance before continuing`,
  );

test('an operation that retires the document reopens it, whatever its error says', async () => {
  const { session, documents } = fixture();
  await session.open(PATH, 'open');
  const [first] = documents;

  await assert.rejects(
    session.mutate(PATH, async () => {
      first.retired = true;
      throw indeterminate();
    }),
    /indeterminate authorization state/u,
  );

  assert.equal(first.closed, true);
  assert.equal(documents.length, 2);
  assert.equal(documents[1].restored, 1);
  assert.equal(session.generation(PATH), 1);
  assert.equal(session.canRetry, false);
  assert.equal(
    session.error,
    'An edit could not be saved and was discarded. The vault shows its last saved state.',
  );
});

test('a save that fails on a retired document reopens it instead of reporting a failed write', async () => {
  const { session, documents } = fixture();
  await session.open(PATH, 'open');
  const [first] = documents;

  first.retired = true;
  first.exportFailure = indeterminate();
  first.notify();
  for (let turn = 0; turn < 20 && documents.length < 2; turn++) await delay(5);

  assert.equal(documents.length, 2);
  assert.equal(documents[1].restored, 1);
  assert.equal(session.generation(PATH), 1);
  assert.equal(session.canRetry, false);
});

test('an operation that fails on a live document keeps it open', async () => {
  const { session, documents } = fixture();
  await session.open(PATH, 'open');

  await assert.rejects(
    session.mutate(PATH, async () => {
      throw new Error(
        'Document /elsewhere was retired after an oversized edit',
      );
    }),
    /was retired/u,
  );

  assert.equal(documents.length, 1);
  assert.equal(documents[0].closed, false);
  assert.equal(session.generation(PATH), 0);
});
