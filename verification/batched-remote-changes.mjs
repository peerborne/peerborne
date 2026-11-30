import { A } from './fixtures.mjs';

/** Make `count` changes on `fixture` and return the frames it published. */
export async function edits(fixture, count, edit) {
  const frames = [];
  fixture.setPublish(async (_topic, bytes) => {
    frames.push({ frame: bytes.slice() });
  });
  for (let index = 0; index < count; index++)
    await fixture.document.change(edit(index));
  return frames;
}

/** The sync message a delivery carries, as `fixture` receives it. */
export async function decode(fixture, delivery) {
  if (delivery.message !== undefined)
    return fixture.serializer.deserializeSyncMessage(
      fixture.serializer.serializeSyncMessage(delivery.message),
    );
  return fixture.serializer.deserializeSyncMessage(
    await fixture.document._decryptGossipFrame(delivery.frame),
  );
}

/**
 * Pass each decrypted delivery to `_syncGossipMessage()`, where GossipSub
 * ingress hands a frame to the state queue. With `together`, every frame is
 * queued before the first is applied, as in a burst; otherwise each is
 * applied before the next is queued, and `after` runs after each. A delivery
 * may state the frame size the receiver measured.
 */
export async function receive(fixture, deliveries, together, after) {
  const entries = [];
  for (const delivery of deliveries) {
    const message = await decode(fixture, delivery);
    entries.push({
      message,
      frameBytes:
        delivery.frameBytes ??
        fixture.serializer.serializeSyncMessage(message).byteLength,
      frame: delivery.frame,
    });
  }
  const apply = ({ message, frameBytes, frame }) =>
    fixture.document
      ._syncGossipMessage(message, () => true, frameBytes, frame)
      .then(
        (applied) => ({ applied }),
        (error) => ({ error: error.name }),
      );
  if (together) return Promise.all(entries.map(apply));
  const results = [];
  for (const [index, entry] of entries.entries()) {
    results.push(await apply(entry));
    after?.(index);
  }
  return results;
}

/** Record each remote update notification and the text it observed. */
export function subscribe(fixture) {
  const seen = [];
  fixture.document.subscribe(
    'batched-remote-changes',
    (document, _readers, _writers, hashes) => {
      seen.push({ hashes: [...hashes], text: A.toJS(document).text });
    },
    'remote',
  );
  return seen;
}

/** Count the provider's batched and single remote applications. */
export function watch(fixture) {
  const calls = { batches: [], single: 0 };
  const { provider } = fixture;
  const batch = provider.remoteChangeBatch.bind(provider);
  provider.remoteChangeBatch = (document, frames) => {
    const result = batch(document, frames);
    calls.batches.push(result?.[1]);
    return result;
  };
  const single = provider.remoteChange.bind(provider);
  provider.remoteChange = (document, changes) => {
    calls.single++;
    return single(document, changes);
  };
  return calls;
}

/** Everything a remote frame can change on a replica. */
export function outcome(fixture, seen) {
  const { document } = fixture;
  return {
    json: A.toJS(document.document),
    heads: A.getHeads(document.document).sort(),
    buffered: A.getMissingDeps(document.document, []).sort(),
    hashes: [...document._hashes].sort(),
    referenced: [...document._referencedAncestors].sort(),
    tips: document._recentTips.map(({ cid }) => cid),
    waiting: [...(document._waiting?.entries.keys() ?? [])],
    refused: [...(document._refusedChanges ?? [])],
    missing: [...(document._missingChanges ?? [])],
    held: [...(document._heldFrames?.keys() ?? [])],
    served: document._lastSyncMessage?.changeId,
    counts: [document._documentChangeCount, document._changesSinceSnapshot],
    snapshot: document._latestSnapshot?.lastChangeNodeCID,
    notified: seen.map(({ hashes }) => hashes),
  };
}
