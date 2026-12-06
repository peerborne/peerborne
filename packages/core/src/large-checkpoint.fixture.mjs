import assert from 'node:assert/strict';
import test from 'node:test';
import { Base64 } from 'js-base64';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import {
  DocumentCheckpointLimitError,
  MAX_DOCUMENT_CHECKPOINT_BYTES,
  documentCheckpointCommitment,
} from '@peerborne/core';
import {
  A,
  assembleCheckpoint,
  checkpointLayout,
  documentFixture,
  replicaOf,
  signedMessage,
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

function listItems(section) {
  const view = new DataView(section.buffer, section.byteOffset);
  const items = [];
  let offset = 5;
  for (let index = 0; index < view.getUint32(1); index++) {
    const length = view.getUint32(offset);
    items.push(section.subarray(offset + 4, offset + 4 + length));
    offset += 4 + length;
  }
  return items;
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
          sections: [
            ...layout.sections.slice(0, 8),
            new Uint8Array(0),
            ...layout.sections.slice(9),
          ],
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
            ...layout.sections.slice(9),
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
    {
      const message = JSON.parse(new TextDecoder().decode(layout.sections[7]));
      const snapshotState = layout.sections[8];
      message.snapshot = {
        state:
          snapshotState[0] === 2
            ? listItems(snapshotState).map((item) =>
                Base64.fromUint8Array(item),
              )
            : Base64.fromUint8Array(snapshotState.subarray(1)),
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

for (const adapter of ['automerge', 'yjs']) {
  test(`${adapter}: a document with many changes after its snapshot checkpoints its full state beside the snapshot`, async () => {
    const config = await options(adapter, `/stale-snapshot/${adapter}`);
    const writer = await documentFixture(config);
    await writer.document.change(
      set(adapter, 'filler', syntheticText(8192, 1)),
    );
    await writer.document.snapshot();
    const bulk = syntheticText(64 * 1024, 2);
    await writer.document.change(set(adapter, 'bulk', bulk));
    const checkpoint = await writer.document.exportPlaintextCheckpoint();
    const { header, sections } = checkpointLayout(checkpoint.payload);
    assert.equal(
      header.documentForm,
      adapter === 'automerge' ? 'snapshot' : 'history',
    );
    assert.notEqual(header.snapshot, null);
    assert.ok(sections[8].length > 0);
    await writer.close();

    const restored = await documentFixture({ ...config, open: false });
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    assert.equal(get(restored, adapter, 'filler'), syntheticText(8192, 1));
    assert.equal(get(restored, adapter, 'bulk'), bulk);
    await restored.document.change(set(adapter, 'after', 'restored'));
    assert.equal(get(restored, adapter, 'after'), 'restored');
    await restored.close();
  });
}

for (const adapter of ['automerge', 'yjs', 'loro']) {
  test(`${adapter}: a provider without the checkpoint members checkpoints its history`, async () => {
    const config = await options(adapter, `/plain-provider/${adapter}`);
    const plain = (fixture) => {
      fixture.provider.compactSnapshots = undefined;
      fixture.provider.getChangesSinceSnapshot = undefined;
      return fixture;
    };
    const writer = plain(await documentFixture(config));
    await writer.document.change(set(adapter, 'value', 'first'));
    await writer.document.snapshot();
    await writer.document.change(set(adapter, 'value', 'second'));
    const checkpoint = await writer.document.exportPlaintextCheckpoint();
    const { header } = checkpointLayout(checkpoint.payload);
    assert.equal(header.documentForm, 'history');
    assert.notEqual(header.snapshot, null);
    await writer.close();

    const restored = plain(await documentFixture({ ...config, open: false }));
    await restored.document.restorePlaintextCheckpoint(checkpoint);
    await restored.document.open();
    assert.equal(get(restored, adapter, 'value'), 'second');
    await restored.close();
  });
}

test('a local change does not wait for a checkpoint signature, and exports resolve in capture order', async () => {
  const config = await options('yjs', '/signing-checkpoint');
  const writer = await documentFixture(config);
  await writer.document.change(set('yjs', 'value', 'first'));
  const magic = new TextEncoder().encode(
    'peerborne/local-document-checkpoint/',
  );
  const sign = writer.auth.sign.bind(writer.auth);
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let entered;
  const held = new Promise((resolve) => (entered = resolve));
  let checkpoints = 0;
  writer.auth.sign = async (bytes, key) => {
    if (
      magic.every((byte, index) => bytes[index] === byte) &&
      checkpoints++ === 0
    ) {
      entered();
      await gate;
    }
    return sign(bytes, key);
  };
  const resolved = [];
  const first = writer.document.exportPlaintextCheckpoint().then((value) => {
    resolved.push('first');
    return value;
  });
  await held;
  await writer.document.change(set('yjs', 'value', 'second'));
  const key = await storageKey();
  const second = writer.document
    .exportEncryptedCheckpoint(key)
    .then((value) => {
      resolved.push('second');
      return value;
    });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(resolved, []);
  release();
  const [plaintext, sealed] = await Promise.all([first, second]);
  assert.deepEqual(resolved, ['first', 'second']);
  await writer.close();

  const earlier = await documentFixture({ ...config, open: false });
  await earlier.document.restorePlaintextCheckpoint(plaintext);
  assert.equal(get(earlier, 'yjs', 'value'), 'first');
  await earlier.close();
  const later = await documentFixture({ ...config, open: false });
  await later.document.restoreEncryptedCheckpoint(sealed, key);
  assert.equal(get(later, 'yjs', 'value'), 'second');
  await later.close();
});

test('yjs: a checkpoint stores the history when the provider cannot apply snapshots or encode the changes since one', async () => {
  const config = await options('yjs', '/fallback-checkpoint');
  const fallback = (fixture) => {
    fixture.provider.compactSnapshots = true;
    fixture.provider.getChangesSinceSnapshot = () => {
      throw new Error('Unreadable snapshot');
    };
    return fixture;
  };
  const writer = fallback(await documentFixture(config));
  await writer.document.change(set('yjs', 'value', 'first'));
  await writer.document.snapshot();
  await writer.document.change(set('yjs', 'value', 'second'));
  const checkpoint = await writer.document.exportPlaintextCheckpoint();
  assert.equal(
    checkpointLayout(checkpoint.payload).header.documentForm,
    'history',
  );
  await writer.close();

  const restored = fallback(await documentFixture({ ...config, open: false }));
  await restored.document.restorePlaintextCheckpoint(checkpoint);
  assert.equal(get(restored, 'yjs', 'value'), 'second');
  await restored.close();
});

test('yjs: an export over the limit throws DocumentCheckpointLimitError and the document keeps working', async () => {
  const config = await options('yjs', '/over-limit-checkpoint');
  const writer = await documentFixture(config);
  await writer.document.change(set('yjs', 'value', 'saved'));
  const saved = await writer.document.exportPlaintextCheckpoint();
  const valueBytes = 1024 * 1024;
  for (
    let index = 0;
    index * valueBytes <= MAX_DOCUMENT_CHECKPOINT_BYTES;
    index++
  )
    await writer.document.change(
      set('yjs', `v${index}`, syntheticText(valueBytes, index + 1)),
    );
  const overLimit = (error) =>
    error instanceof DocumentCheckpointLimitError &&
    error.limit === MAX_DOCUMENT_CHECKPOINT_BYTES &&
    error.byteLength > MAX_DOCUMENT_CHECKPOINT_BYTES;
  await assert.rejects(writer.document.exportPlaintextCheckpoint(), overLimit);
  await assert.rejects(
    writer.document.exportEncryptedCheckpoint(await storageKey()),
    overLimit,
  );
  await writer.document.change(set('yjs', 'value', 'edited'));
  assert.equal(get(writer, 'yjs', 'value'), 'edited');
  await writer.close();

  const restored = await documentFixture({ ...config, open: false });
  await restored.document.restorePlaintextCheckpoint(saved);
  assert.equal(get(restored, 'yjs', 'value'), 'saved');
  await restored.close();
});

test('yjs: a writer-signed snapshot whose boundary is not a CID is refused on receipt, and the replica still checkpoints', async () => {
  const config = await options('yjs', '/snapshot-boundary');
  const writer = await documentFixture(config);
  await writer.document.change(set('yjs', 'value', 'one'));
  const replica = await replicaOf(writer, 2);
  await writer.document.change(set('yjs', 'value', 'two'));
  const snapshot = await writer.document.snapshot();
  const { changeId, changes } = writer.document._lastSyncMessage;
  const signSnapshot = (lastChangeNodeCID) =>
    writer.auth.sign(
      writer.document._buildSnapshotSignPayload(
        writer.serializer.serializeChanges(snapshot.state),
        lastChangeNodeCID,
        snapshot.timestamp,
        snapshot.compactedCount,
        snapshot.includes,
      ),
      config.identity.privateKey,
    );
  const warnings = [];
  const warn = console.warn;
  console.warn = (...args) => warnings.push(args.join(' '));
  try {
    for (const lastChangeNodeCID of ['not-a-cid', changeId.toUpperCase()]) {
      const malformed = {
        ...snapshot,
        lastChangeNodeCID,
        signature: await signSnapshot(lastChangeNodeCID),
      };
      await replica.document.sync(
        await signedMessage(writer, { changeId, changes, snapshot: malformed }),
      );
      assert.equal(replica.document.latestSnapshot, undefined);
    }
  } finally {
    console.warn = warn;
  }
  assert.equal(
    warnings.filter((line) => line.includes('malformed snapshot fields'))
      .length,
    2,
  );
  assert.equal(get(replica, 'yjs', 'value'), 'two');
  const checkpoint = await replica.document.exportPlaintextCheckpoint();
  assert.equal(checkpointLayout(checkpoint.payload).header.snapshot, null);

  await replica.document.sync(
    await signedMessage(writer, { changeId, changes, snapshot }),
  );
  assert.equal(replica.document.latestSnapshot?.lastChangeNodeCID, changeId);
  const adopted = await replica.document.exportPlaintextCheckpoint();
  assert.equal(
    checkpointLayout(adopted.payload).header.snapshot.lastChangeNodeCID,
    changeId,
  );
  await writer.close();
  await replica.close();

  const restored = await documentFixture({ ...config, index: 3, open: false });
  await restored.document.restorePlaintextCheckpoint(checkpoint);
  assert.equal(get(restored, 'yjs', 'value'), 'two');
  await restored.close();
});
