import { LoroDoc, VersionVector, decodeImportBlobMeta } from 'loro-crdt';
import { PartialLocalChangeError, type CRDTProvider } from '@peerborne/core';
import { loroActorBinding } from './actor-binding.js';
import {
  HeldUpdates,
  MAX_TRAPPED_UPDATES,
  MAX_WAITING_BYTES,
  MAX_WAITING_UPDATES,
  covers,
  expectMode,
  held,
  integrable,
  rangeOf,
} from './held-updates.js';
import { release, validateImport } from './validate-operations.js';

export type LoroChange = (document: LoroDoc) => void;

const waitingUpdates = new WeakMap<LoroDoc, HeldUpdates>();
const trappedUpdates = new WeakMap<LoroDoc, HeldUpdates>();

/**
 * Experimental document provider. Snapshots retain history so offline replicas
 * can merge without introducing a shallow-history compatibility boundary.
 * ACL, keychain and wire serializers are supplied independently by the caller.
 *
 * Remote updates and snapshots are untrusted even when authenticated, because
 * Loro's checksum is not a MAC. An update waits outside the document until its
 * dependencies arrive, and is then validated on a fork with the updates it
 * releases before any of them reach the document. Validation reads the whole
 * document, so it costs O(document) per integrated remote update.
 */
export class LoroProvider implements CRDTProvider<
  LoroDoc,
  Uint8Array,
  LoroChange
> {
  readonly actorBinding = loroActorBinding;

  newDocument(): LoroDoc {
    return new LoroDoc();
  }

  localChange(
    document: LoroDoc,
    message: string,
    change: LoroChange,
  ): [LoroDoc, Uint8Array] {
    const from = document.oplogVersion();
    try {
      change(document);
    } catch (error) {
      document.commit({ message });
      if (from.compare(document.oplogVersion()) === 0) throw error;
      throw new PartialLocalChangeError(
        error,
        document,
        document.export({ mode: 'update', from }),
      );
    }
    document.commit({ message });
    return [document, document.export({ mode: 'update', from })];
  }

  remoteChange(document: LoroDoc, changes: Uint8Array): LoroDoc {
    const range = expectMode(changes, 'update');
    if (covers(document.oplogVersion().toJSON(), range)) return document;
    const trapped = held(trappedUpdates, document, MAX_TRAPPED_UPDATES);
    if (trapped.find(changes) !== undefined) {
      throw new Error('Loro update trapped Loro when it was validated before');
    }
    if (trapped.size >= MAX_TRAPPED_UPDATES) {
      throw new Error(
        'Loro document is retired after remote updates trapped Loro; reopen it',
      );
    }
    const waiting = held(
      waitingUpdates,
      document,
      MAX_WAITING_UPDATES,
      MAX_WAITING_BYTES,
    );
    if (waiting.find(changes) !== undefined) return document;
    const ready = integrable(document, [...waiting.values(), changes]);
    if (!ready.includes(changes)) {
      waiting.add(changes);
      return document;
    }
    const validate = (updates: readonly Uint8Array[]): void => {
      try {
        validateImport(document, updates);
      } catch (error) {
        if (updates.length === 1 && error instanceof WebAssembly.RuntimeError) {
          trapped.add(updates[0]!);
        }
        throw error;
      }
    };
    let valid = true;
    try {
      validate(ready);
    } catch (error) {
      if (ready.length === 1) {
        throw error;
      }
      valid = false;
    }
    if (valid) {
      document.importBatch(ready);
      for (const update of ready) waiting.delete(update);
      return document;
    }

    let changesIntegrated = false;
    const discarded = new Set<Uint8Array>();
    for (;;) {
      let progressed = false;
      if (!changesIntegrated && integrable(document, [changes]).length > 0) {
        validate([changes]);
        document.importBatch([changes]);
        waiting.delete(changes);
        changesIntegrated = true;
        progressed = true;
      }
      for (const update of [...waiting.values()]) {
        if (discarded.has(update) || integrable(document, [update]).length === 0) {
          continue;
        }
        try {
          validate([update]);
          document.importBatch([update]);
          waiting.delete(update);
          progressed = true;
        } catch {
          waiting.delete(update);
          discarded.add(update);
        }
      }
      if (!progressed) break;
    }
    if (!changesIntegrated && waiting.find(changes) === undefined) {
      waiting.add(changes);
    }
    return document;
  }

  hasIntegrated(document: LoroDoc, changes: Uint8Array): boolean {
    return covers(document.oplogVersion().toJSON(), rangeOf(changes));
  }

  hasDiscarded(document: LoroDoc, changes: Uint8Array): boolean {
    return (
      !this.hasIntegrated(document, changes) &&
      waitingUpdates.get(document)?.find(changes) === undefined
    );
  }

  hasPendingChanges(document: LoroDoc): boolean {
    return (waitingUpdates.get(document)?.size ?? 0) > 0;
  }

  getHistory(document: LoroDoc): Uint8Array {
    return document.export({ mode: 'update' });
  }

  getSnapshot(document: LoroDoc): Uint8Array {
    return document.export({ mode: 'snapshot' });
  }

  encodeVersion(document: LoroDoc): Uint8Array {
    return document.oplogVersion().encode();
  }

  coversVersion(document: LoroDoc, version: Uint8Array): boolean {
    try {
      const order = document
        .oplogVersion()
        .compare(VersionVector.decode(version));
      return order !== undefined && order >= 0;
    } catch {
      return false;
    }
  }

  getChangesSinceSnapshot(
    document: LoroDoc,
    snapshot: Uint8Array,
  ): Uint8Array | undefined {
    let meta: ReturnType<typeof decodeImportBlobMeta>;
    try {
      meta = decodeImportBlobMeta(snapshot, false);
    } catch {
      return undefined;
    }
    if (meta.mode !== 'snapshot') return undefined;
    const version = document.oplogVersion().toJSON();
    for (const [peer, counter] of meta.partialEndVersionVector.toJSON())
      if ((version.get(peer) ?? 0) < counter) return undefined;
    const changes = document.export({
      mode: 'update',
      from: meta.partialEndVersionVector,
    });
    return changes.byteLength < snapshot.byteLength ? changes : undefined;
  }

  applySnapshot(document: LoroDoc, snapshot: Uint8Array): LoroDoc {
    expectMode(snapshot, 'snapshot');
    const meta = decodeImportBlobMeta(snapshot, false);
    const trapped = held(trappedUpdates, document, MAX_TRAPPED_UPDATES);
    if (trapped.find(snapshot) !== undefined) {
      throw new Error('Loro snapshot trapped Loro when it was validated before');
    }
    if (trapped.size >= MAX_TRAPPED_UPDATES) {
      throw new Error(
        'Loro document is retired after remote updates trapped Loro; reopen it',
      );
    }
    const source = new LoroDoc();
    try {
      try {
        source.import(snapshot);
      } catch (error) {
        if (error instanceof WebAssembly.RuntimeError) {
          trapped.add(snapshot);
        }
        throw error;
      }
      if (source.isShallow()) {
        throw new Error('Expected a Loro snapshot with its full history');
      }
      const declared = meta.partialEndVersionVector.toJSON();
      const actual = source.oplogVersion().toJSON();
      if (actual.size !== declared.size) {
        throw new Error('Loro snapshot contains undeclared peer operations');
      }
      for (const [peer, counter] of actual) {
        if (declared.get(peer) !== counter) {
          throw new Error('Loro snapshot contains undeclared peer operations');
        }
      }
      return this.remoteChange(
        document,
        source.export({ mode: 'update', from: document.oplogVersion() }),
      );
    } finally {
      release(source);
    }
  }
}
