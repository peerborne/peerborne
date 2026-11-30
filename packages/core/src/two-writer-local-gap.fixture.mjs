import assert from 'node:assert/strict';
import test from 'node:test';
import {
  documentFixture,
  linkLoads,
  project,
  publishedMessage,
  signingIdentity,
} from '../../../verification/fixtures.mjs';

for (const method of ['log', 'info', 'debug', 'warn', 'error'])
  console[method] = () => {};

const compaction = { pruneAfterSnapshot: true, keepRecentNodes: 1 };

const set = (fixture, adapter, key, value) =>
  fixture.document.change(
    adapter === 'automerge'
      ? (doc) => {
          doc[key] = value;
        }
      : (doc) => doc.getMap('root').set(key, value),
  );

const contents = (fixture) =>
  typeof fixture.document.document.getMap === 'function'
    ? fixture.document.document.getMap('root').toJSON()
    : project(fixture);

const pending = (fixture) =>
  fixture.document._crdtProvider.hasPendingChanges?.(
    fixture.document._document,
  ) === true;

/** A founder and an editor, each the other's only other writer. */
async function founded(t, adapter, roles = ['editor']) {
  const fixtures = [];
  t.after(() =>
    Promise.all(fixtures.map((fixture) => fixture.close().catch(() => {}))),
  );
  const path = `/two-writer-local-gap/${adapter}`;
  const founder = await documentFixture({
    adapter,
    index: 1,
    path,
    compaction,
  });
  fixtures.push(founder);
  const identities = await Promise.all(roles.map(() => signingIdentity()));
  for (const [index, role] of roles.entries()) {
    await founder.document._readers.add(identities[index].publicKey);
    if (role === 'editor')
      await founder.document._writers.add(identities[index].publicKey);
  }
  await set(founder, adapter, 'base', 0);
  const members = [];
  for (const [index, identity] of identities.entries()) {
    const member = await documentFixture({
      adapter,
      index: index + 2,
      identity,
      path,
      open: false,
    });
    fixtures.push(member);
    member.document._writers.merge(founder.document._writers.current());
    member.document._readers.merge(founder.document._readers.current());
    member.document._keychain.merge(founder.document._keychain.history());
    await member.document._keychain.keys();
    assert.equal(
      await member.document.sync(await publishedMessage(founder)),
      true,
    );
    await member.document.open();
    members.push(member);
  }
  return { founder, members };
}

// The member misses more changes than the founder's pruned tree keeps, so the
// founder's next frame leaves it waiting for history only a load can supply.
async function missHistory(adapter, founder, ...members) {
  for (let i = 0; i < 6; i++) await set(founder, adapter, `missed${i}`, i);
  await founder.document.snapshot();
  await set(founder, adapter, 'next', 1);
  for (const member of members) {
    await member.document.sync(await publishedMessage(founder));
    assert.notDeepEqual(contents(member), contents(founder));
  }
}

const catchUpLoad = (fixture) =>
  fixture.document._loadAuthenticated(undefined, undefined, undefined, true);

const state = (fixture) => ({
  contents: contents(fixture),
  hashes: [...fixture.document._hashes].sort(),
  waiting: [...(fixture.document._waiting?.entries.keys() ?? [])].sort(),
});

for (const adapter of ['automerge', 'yjs']) {
  test(`${adapter}: an editor's catch-up load on local evidence loads from its only other writer`, async (t) => {
    const {
      founder,
      members: [editor],
    } = await founded(t, adapter);
    await missHistory(adapter, founder, editor);
    linkLoads(editor, founder);

    await assert.rejects(editor.document.load(), {
      name: 'LoadQuorumFailedError',
    });
    assert.equal(await catchUpLoad(editor), true);
    assert.deepEqual(contents(editor), contents(founder));
    assert.equal(pending(editor), false);
  });

  test(`${adapter}: a reader's catch-up load beside two writers keeps the quorum`, async (t) => {
    const {
      founder,
      members: [editor, reader],
    } = await founded(t, adapter, ['editor', 'reader']);
    await missHistory(adapter, founder, reader);
    linkLoads(reader, founder);

    await assert.rejects(catchUpLoad(reader), {
      name: 'LoadQuorumFailedError',
    });
    assert.notDeepEqual(contents(reader), contents(founder));
    assert.ok(editor);
  });

  test(`${adapter}: an editor's catch-up load answered only by a reader is refused`, async (t) => {
    const {
      founder,
      members: [editor, reader],
    } = await founded(t, adapter, ['editor', 'reader']);
    for (let i = 0; i < 6; i++) {
      await set(founder, adapter, `missed${i}`, i);
      await reader.document.sync(await publishedMessage(founder));
    }
    await founder.document.snapshot();
    await set(founder, adapter, 'next', 1);
    for (const member of [reader, editor])
      await member.document.sync(await publishedMessage(founder));
    assert.deepEqual(contents(reader), contents(founder));
    const before = state(editor);
    linkLoads(editor, reader);

    await assert.rejects(catchUpLoad(editor), {
      name: 'LoadQuorumFailedError',
    });
    assert.deepEqual(state(editor), before);
  });

  test(`${adapter}: an editor's catch-up load beside two other writers keeps the quorum`, async (t) => {
    const {
      founder,
      members: [editor, other],
    } = await founded(t, adapter, ['editor', 'editor']);
    await missHistory(adapter, founder, editor);
    linkLoads(editor, founder);

    await assert.rejects(catchUpLoad(editor), {
      name: 'LoadQuorumFailedError',
    });
    assert.ok(other);
  });

  test(`${adapter}: an explicit loadQuorumQ of 2 keeps the quorum for an editor's catch-up load`, async (t) => {
    const {
      founder,
      members: [editor],
    } = await founded(t, adapter);
    await missHistory(adapter, founder, editor);
    linkLoads(editor, founder);
    editor.document.swarm._config = {
      ...editor.document.swarm._config,
      loadQuorumQ: 2,
    };

    await assert.rejects(catchUpLoad(editor), {
      name: 'LoadQuorumFailedError',
    });
  });

  test(`${adapter}: an editor's catch-up load fails while a writer change is in progress`, async (t) => {
    const {
      founder,
      members: [editor],
    } = await founded(t, adapter);
    await missHistory(adapter, founder, editor);
    linkLoads(editor, founder);
    const before = state(editor);
    editor.document._writerMutationsInFlight = 1;

    await assert.rejects(catchUpLoad(editor));
    editor.document._writerMutationsInFlight = 0;
    assert.deepEqual(state(editor), before);
  });

  test(`${adapter}: an editor's catch-up load fails without changing state when the writer ACL changes while the founder answers`, async (t) => {
    const {
      founder,
      members: [editor],
    } = await founded(t, adapter);
    await missHistory(adapter, founder, editor);
    linkLoads(editor, founder);
    const before = state(editor);
    for (const name of [
      'handleLoadRequestData',
      'handleSnapshotLoadRequestData',
    ]) {
      const handle = founder.document[name].bind(founder.document);
      founder.document[name] = async (...args) => {
        editor.document._writerKeysVersion++;
        return handle(...args);
      };
    }

    await assert.rejects(catchUpLoad(editor));
    assert.deepEqual(state(editor), before);
  });

  test(`${adapter}: an editor's catch-up load fails without changing state when the served snapshot does not verify`, async (t) => {
    const {
      founder,
      members: [editor],
    } = await founded(t, adapter);
    await missHistory(adapter, founder, editor);
    linkLoads(editor, founder);
    const before = state(editor);
    editor.document._verifySnapshotSignature = async () => false;

    await assert.rejects(catchUpLoad(editor), {
      name: 'LoadQuorumFailedError',
    });
    assert.deepEqual(state(editor), before);
  });
}
