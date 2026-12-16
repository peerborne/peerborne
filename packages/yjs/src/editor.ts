import { Doc, applyUpdateV2, encodeStateVector } from 'yjs';
import { encodeIntegratedStateAsUpdateV2 } from './integrated-update.js';

export interface YjsEditorSource<PublicKey = unknown> {
  readonly document: Doc;
  change(change: (document: Doc) => void, message?: string): Promise<unknown>;
  subscribe(
    id: string,
    handler: (
      document: Doc,
      readers: PublicKey[],
      writers: PublicKey[],
      hashes: string[],
    ) => void,
    originFilter?: 'all' | 'local' | 'remote',
  ): void;
  unsubscribe(id: string): void;
  /** A fresh actor bound to the source's signer, for the editor mirror. */
  reserveActor(): Promise<string | undefined>;
  /** Release an actor from `reserveActor()` once the mirror is discarded. */
  releaseActor(actor: string): void;
}

export interface YjsEditorBridge {
  /** Bind the editor to this private mirror, never directly to source.document. */
  readonly document: Doc;
  /** Wait for queued writes; rejects on the first failed Peerborne mutation. */
  flush(): Promise<void>;
  /** Detach listeners, finish queued writes, then destroy the editor mirror. */
  destroy(): Promise<void>;
}

let nextBridge = 0;

/**
 * Bind an editor to an already-open Peerborne document. Local mirror updates
 * enter source.change() before mutating the authoritative document, preserving
 * delta capture, authorization, encryption and publication. The mirror writes
 * under an actor the source reserves for its signer. Remote updates do not
 * echo. After a write failure, recreate the bridge from authoritative state.
 * Presence/awareness transport is not provided.
 *
 * Coordinated `YjsProvider` sessions validate `Y.Map`, `Y.Array`, and `Y.Text`
 * shared roots; editors that bind `Y.XmlFragment` (such as Tiptap) require
 * uncoordinated `PeerborneDocument` mode unless mapped onto those root types.
 */
export async function createYjsEditorBridge<PublicKey>(
  source: YjsEditorSource<PublicKey>,
  options: { onError?: (error: unknown) => void; message?: string } = {},
): Promise<YjsEditorBridge> {
  const actor = await source.reserveActor();
  const document = new Doc();
  if (actor !== undefined) document.clientID = Number(actor);
  const origin = {};
  const id = `peerborne-editor-${nextBridge++}`;
  let pending = Promise.resolve();
  let failed = false;
  let failure: unknown;
  let destroying: Promise<void> | undefined;
  let actorReleased = false;
  const releaseActorOnce = () => {
    if (actorReleased || actor === undefined) return;
    actorReleased = true;
    source.releaseActor(actor);
  };

  const receive = () => {
    if (failed || destroying !== undefined) return;
    applyUpdateV2(
      document,
      encodeIntegratedStateAsUpdateV2(
        source.document,
        encodeStateVector(document),
      ),
      origin,
    );
  };

  const send = (update: Uint8Array, updateOrigin: unknown) => {
    if (updateOrigin === origin || failed || destroying !== undefined) return;
    const bytes = new Uint8Array(update);
    pending = pending
      .then(async () => {
        if (failed) throw failure;
        await source.change((current) => {
          applyUpdateV2(current, bytes, origin);
        }, options.message ?? 'Editor change');
      })
      .catch((error: unknown) => {
        if (!failed) {
          failed = true;
          failure = error;
          document.off('updateV2', send);
          source.unsubscribe(id);
          releaseActorOnce();
          options.onError?.(error);
        }
        throw error;
      });
    void pending.catch(() => {});
  };

  try {
    source.subscribe(id, receive);
    receive();
    document.on('updateV2', send);
  } catch (error) {
    source.unsubscribe(id);
    document.off('updateV2', send);
    releaseActorOnce();
    document.destroy();
    throw error;
  }

  return {
    document,
    flush: () => pending,
    destroy() {
      if (!destroying) {
        source.unsubscribe(id);
        document.off('updateV2', send);
        destroying = pending.finally(() => {
          releaseActorOnce();
          document.destroy();
        });
      }
      return destroying;
    },
  };
}
