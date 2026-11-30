import assert from 'node:assert/strict';
import test from 'node:test';
import { Base64 } from 'js-base64';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import { documentCheckpointCommitment } from '@peerborne/core';
import {
  A,
  assembleCheckpoint,
  checkpointLayout,
  documentFixture,
  signingIdentity,
  syntheticText,
} from '../../../verification/fixtures.mjs';

const FORMER_LIMIT = 16 * 1024 * 1024;
const VALUE_BYTES = 768 * 1024;
const VALUES = 10;
const storageKey = () =>
  crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);

function set(adapter, key, value) {
  return adapter === 'automerge'
    ? (doc) => {
        doc[key] = new A.ImmutableString(value);
      }
    : (doc) => doc.getMap('root').set(key, value);
}

function get(fixture, adapter, key) {
  const value =
    adapter === 'automerge'
      ? fixture.document.document[key]
      : fixture.document.document.getMap('root').get(key);
  return value === undefined ? undefined : String(value);
}

function stateBytes(fixture) {
  const state = fixture.provider.getSnapshot(fixture.document.document);
  return Array.isArray(state)
    ? state.reduce((sum, part) => sum + part.length, 0)
    : state.length;
}

async function options(adapter, path) {
  return {
    adapter,
    path,
    identity: await signingIdentity(),
    blockstore: new MemoryBlockstore(),
    datastore: new MemoryDatastore(),
  };
}

for (const adapter of ['automerge', 'yjs', 'loro']) {
  test(`${adapter}: a document the former checkpoint format could not hold restores`, async () => {
    const config = await options(adapter, `/large-checkpoint/${adapter}`);
    const writer = await documentFixture(config);
    for (let index = 0; index < VALUES; index++)
      await writer.document.change(
        set(adapter, `v${index}`, syntheticText(VALUE_BYTES, index + 1)),
      );
    await writer.document.snapshot();
    await writer.document.change(set(adapter, 'after', 'after the snapshot'));
    const state = stateBytes(writer);
    const plaintext = await writer.document.exportPlaintextCheckpoint();
    const { header } = checkpointLayout(plaintext.payload);
    assert.equal(header.documentForm, 'since-snapshot');
    assert.ok(
      state * 2.65 > FORMER_LIMIT,
      `${state} bytes of state fit the former format`,
    );
    assert.ok(
      plaintext.payload.length < state * 1.2 + 2 * 1024 * 1024,
      `${plaintext.payload.length}-byte checkpoint for ${state} bytes of state`,
    );
    plaintext.payload.fill(0);
    const key = await storageKey();
    const sealed = await writer.document.exportEncryptedCheckpoint(key);
    const pin = await documentCheckpointCommitment(sealed);
    await writer.close();

    const restored = await documentFixture({ ...config, open: false });
    await restored.document.restoreEncryptedCheckpoint(sealed, key, pin);
    await restored.document.open();
    for (let index = 0; index < VALUES; index++)
      assert.equal(
        get(restored, adapter, `v${index}`),
        syntheticText(VALUE_BYTES, index + 1),
      );
    assert.equal(get(restored, adapter, 'after'), 'after the snapshot');
    await restored.document.change(set(adapter, 'reopened', 'edited'));
    const again = await restored.document.exportPlaintextCheckpoint();
    await restored.close();

    const reopened = await documentFixture({ ...config, open: false });
    await reopened.document.restorePlaintextCheckpoint(again);
    await reopened.document.open();
    assert.equal(get(reopened, adapter, 'reopened'), 'edited');
    assert.equal(
      get(reopened, adapter, `v${VALUES - 1}`),
      syntheticText(VALUE_BYTES, VALUES),
    );
    await reopened.close();
  });

  test(`${adapter}: a document without a snapshot checkpoints its full state once`, async () => {
    const config = await options(adapter, `/full-checkpoint/${adapter}`);
    const writer = await documentFixture(config);
    await writer.document.change(set(adapter, 'value', 'only change'));
    assert.equal(writer.document.latestSnapshot, undefined);
    const checkpoint = await writer.document.exportPlaintextCheckpoint();
    const { header, sections } = checkpointLayout(checkpoint.payload);
    assert.equal(
      header.documentForm,
      adapter === 'automerge' ? 'snapshot' : 'history',
    );
    assert.equal(header.snapshot, null);
    assert.equal(sections[8].length, 0);
    await writer.close();
    const restored = await documentFixture({ ...config, open: false });
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    assert.equal(get(restored, adapter, 'value'), 'only change');
    await restored.document.change(set(adapter, 'value', 'next change'));
    assert.equal(get(restored, adapter, 'value'), 'next change');
    await restored.close();
  });

  test(`${adapter}: a tampered, malformed or replayed checkpoint is refused and leaves the instance fresh`, async () => {
    const config = await options(adapter, `/tampered-checkpoint/${adapter}`);
    const writer = await documentFixture(config);
    await writer.document.change(
      set(adapter, 'filler', syntheticText(8192, 1)),
    );
    await writer.document.change(set(adapter, 'value', 'first'));
    await writer.document.snapshot();
    await writer.document.change(set(adapter, 'value', 'second'));
    const older = await writer.document.exportPlaintextCheckpoint();
    await writer.document.change(set(adapter, 'value', 'third'));
    const checkpoint = await writer.document.exportPlaintextCheckpoint();
    const pin = await documentCheckpointCommitment(checkpoint);
    await writer.close();

    const candidate = await documentFixture({ ...config, open: false });
    const restore = (payload, signature = checkpoint.signature) =>
      candidate.document.restorePlaintextCheckpoint({ payload, signature });
    const signed = async (payload) =>
      restore(
        payload,
        await candidate.auth.sign(payload, config.identity.privateKey),
      );
    const layout = checkpointLayout(checkpoint.payload);
    assert.equal(layout.header.documentForm, 'since-snapshot');

    const { length } = checkpoint.payload;
    for (const index of [0, 40, length >> 1, length - 1]) {
      const altered = checkpoint.payload.slice();
      altered[index] ^= 1;
      await assert.rejects(restore(altered), /authentication failed/);
    }
    await assert.rejects(
      restore(checkpoint.payload.subarray(0, length - 1)),
      /authentication failed/,
    );

    const refused = [
      [checkpoint.payload.slice(0, length - 1), /Invalid document checkpoint/],
      [
        new Uint8Array([...checkpoint.payload, 0]),
        /Invalid document checkpoint/,
      ],
      [
        assembleCheckpoint({
          ...layout,
          header: { ...layout.header, snapshot: null },
          sections: [...layout.sections.slice(0, 8), new Uint8Array(0)],
        }),
        /Invalid checkpoint snapshot/,
      ],
      [
        assembleCheckpoint({
          ...layout,
          header: { ...layout.header, documentPath: '/another' },
        }),
        /another document or identity/,
      ],
      [
        assembleCheckpoint({
          ...layout,
          sections: [
            ...layout.sections.slice(0, 8),
            new Uint8Array([1, 0xde, 0xad, 0xbe, 0xef]),
          ],
        }),
        /./,
      ],
      [
        assembleCheckpoint({
          ...layout,
          sections: [new Uint8Array([4]), ...layout.sections.slice(1)],
        }),
        /Invalid document checkpoint/,
      ],
      [
        assembleCheckpoint({
          ...layout,
          header: { ...layout.header, hashes: [] },
        }),
        /no document history/,
      ],
    ];
    if (adapter !== 'automerge') {
      const message = JSON.parse(new TextDecoder().decode(layout.sections[7]));
      message.snapshot = {
        state: Base64.fromUint8Array(layout.sections[8].subarray(1)),
        lastChangeNodeCID: layout.header.snapshot.lastChangeNodeCID,
        compactedCount: layout.header.snapshot.compactedCount,
        signature: layout.header.snapshot.signature,
        timestamp: layout.header.snapshot.timestamp,
      };
      refused.push([
        assembleCheckpoint({
          ...layout,
          sections: layout.sections.map((section, index) =>
            index === 7
              ? new TextEncoder().encode(JSON.stringify(message))
              : section,
          ),
        }),
        /Invalid checkpoint change root/,
      ]);
    }
    for (const [payload, error] of refused)
      await assert.rejects(signed(payload), error);
    assert.equal(candidate.document.historySize(), 0);

    await assert.rejects(
      candidate.document.restorePlaintextCheckpoint(older, pin),
      /commitment mismatch/,
    );
    await candidate.document.restorePlaintextCheckpoint(checkpoint, pin);
    await candidate.document.open();
    assert.equal(get(candidate, adapter, 'value'), 'third');
    await assert.rejects(
      candidate.document.restorePlaintextCheckpoint(checkpoint),
      /requires a fresh document/,
    );
    await candidate.close();

    const replayed = await documentFixture({ ...config, open: false });
    await replayed.document.restorePlaintextCheckpoint(older);
    assert.equal(get(replayed, adapter, 'value'), 'second');
    await replayed.close();
  });
}
