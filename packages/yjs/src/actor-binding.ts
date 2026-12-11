import {
  CRDTActorBinding,
  attachCRDTActorPrefix,
  detachCRDTActorPrefix,
} from '@peerborne/core';
import { Doc, Skip, decodeUpdateV2 } from 'yjs';

export function updateClients(update: Uint8Array): ReadonlySet<string> {
  const clients = new Set<string>();
  for (const struct of decodeUpdateV2(update).structs)
    if (!(struct instanceof Skip)) clients.add(String(struct.id.client));
  return clients;
}

export function yjsActorFromDigest(digest: Uint8Array): string {
  let clientID = digest[0]! & 0x1f;
  for (let index = 1; index < 7; index++)
    clientID = clientID * 256 + digest[index]!;
  return String(clientID);
}

export const yjsActorBinding: CRDTActorBinding<Doc, Uint8Array> = {
  actorFromDigest: yjsActorFromDigest,
  localActor: (document) => String(document.clientID),
  setLocalActor(document, actor) {
    document.clientID = Number(actor);
    return document;
  },
  changeActors: updateClients,
  stateActors: updateClients,
  attach: attachCRDTActorPrefix,
  detach: detachCRDTActorPrefix,
};
