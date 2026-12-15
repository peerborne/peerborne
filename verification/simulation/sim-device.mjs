import * as A from '@automerge/automerge';
import * as Y from 'yjs';
import { createHeliaLight } from 'helia';
import { MemoryBlockstore } from 'blockstore-core/memory';
import { MemoryDatastore } from 'datastore-core/memory';
import { Peerborne, SubtleCrypto } from '@peerborne/core';
import { SimLibp2p, simBlockBroker, simPeerId } from './net.mjs';
import { digest, errorText, sortKeys, stack } from './sim-support.mjs';

export class Device {
  constructor(sim, { name, index, identity, kem, adapter, role }) {
    this.sim = sim;
    this.name = name;
    this.index = index;
    this.identity = identity;
    this.kem = kem;
    this.adapter = adapter;
    this.role = role;
    this.blockstore = new MemoryBlockstore();
    this.datastore = new MemoryDatastore();
    this.saved = undefined;
    this.savedEdits = new Set();
    this.incarnation = 0;
    this.active = true;
    this.persistChain = Promise.resolve();
    this.persistOnUpdate = false;
    this.busy = false;
    this.crashing = false;
    this.inflight = new Set();
  }

  async boot() {
    const { peerId, privateKey } = await simPeerId(this.index);
    this.incarnation++;
    const libp2p = new SimLibp2p(this.sim.net, {
      peerId,
      privateKey,
      name: this.name,
      incarnation: this.incarnation,
      blockstore: this.blockstore,
    });
    const helia = createHeliaLight({
      blockstore: this.blockstore,
      datastore: this.datastore,
      blockBrokers: [simBlockBroker(libp2p)],
    });
    helia.libp2p = libp2p;
    const cancelReprovide = helia.routing.cancelReprovide.bind(helia.routing);
    helia.routing.cancelReprovide = async (key, options) => {
      try {
        await cancelReprovide(key, options);
      } catch (error) {
        if (error?.name !== 'NoContentRoutersError') throw error;
      }
    };
    const [provider, serializer, acl, keychain] = stack(this.adapter);
    const swarm = new Peerborne(
      this.identity.privateKey,
      this.identity.publicKey,
      provider,
      serializer,
      serializer,
      serializer,
      new SubtleCrypto(),
      acl,
      keychain,
    );
    const config = this.sim.swarmConfig(this);
    swarm._heliaNode = helia;
    swarm._openedStores = [];
    swarm._config = Object.freeze({
      ...config,
      ...(config.compaction && {
        compaction: Object.freeze({ ...config.compaction }),
      }),
      ...(config.antiEntropy && {
        antiEntropy: Object.freeze({ ...config.antiEntropy }),
      }),
    });
    swarm._loadTrustPolicy = Object.freeze({
      resolveTrustedDocumentWriters: config.resolveTrustedDocumentWriters,
      resolveLoadSecurityCommitments: config.resolveLoadSecurityCommitments,
      validateDocumentPath: config.validateDocumentPath,
      beekemForkStore: config.beekemForkStore,
    });
    swarm._sharedHandlersRegistration = undefined;
    swarm._networkStats = undefined;
    libp2p.addEventListener('peer:connect', (event) => {
      const id = event.detail.toString();
      swarm._peerIds.push(id);
      for (const [, handler] of swarm._peerConnectHandlers) handler(id, event);
    });
    libp2p.addEventListener('peer:disconnect', (event) => {
      const id = event.detail.toString();
      const at = swarm._peerIds.indexOf(id);
      if (at >= 0) swarm._peerIds.splice(at, 1);
      for (const [, handler] of swarm._peerDisconnectHandlers)
        handler(id, event);
    });
    swarm._peerId = peerId;
    const processJoin = swarm._processInvitationJoin.bind(swarm);
    swarm._processInvitationJoin = async (...args) => {
      try {
        return await processJoin(...args);
      } catch (error) {
        this.sim.lastJoinRefusal = errorText(error);
        this.sim.note(
          `${this.name} refused invitation join: ${errorText(error).slice(0, 200)}`,
        );
        throw error;
      }
    };
    await swarm._registerSharedProtocolHandlers();
    this.swarm = swarm;
    this.libp2p = libp2p;
    this.helia = helia;
    this.sim.net.attach(libp2p);
    return swarm;
  }

  newDoc() {
    const doc = this.swarm.doc(this.sim.path);
    if (this.adapter === 'yjs') doc.document.getMap('root');
    return doc;
  }

  attach(doc) {
    this.doc = doc;
    doc.subscribe('sim', () => {
      if (this.doc !== doc || !this.persistOnUpdate || this.updateQueued)
        return;
      this.updateQueued = true;
      void this.persistChain
        .then(() => {
          this.updateQueued = false;
          return this.persist();
        })
        .catch(() => {});
    });
  }

  state(doc = this.doc) {
    if (!doc) return undefined;
    try {
      return doc.document;
    } catch {
      return doc._document;
    }
  }

  get(key) {
    const document = this.state();
    if (!document) return undefined;
    if (this.adapter === 'yjs') return document.getMap('root').get(key);
    return document[key];
  }

  keys(doc) {
    const document = this.state(doc);
    if (!document) return [];
    if (this.adapter === 'yjs') return [...document.getMap('root').keys()];
    return Object.keys(document);
  }

  set(key, value) {
    if (this.adapter === 'yjs')
      return this.doc.change((draft) => draft.getMap('root').set(key, value));
    return this.doc.change((draft) => {
      draft[key] = value;
    });
  }

  stateBytes() {
    const document = this.state();
    if (!document) return 0;
    return this.adapter === 'yjs'
      ? Y.encodeStateAsUpdate(document).byteLength
      : A.save(document).byteLength;
  }

  heads() {
    const document = this.state();
    if (!document) return [];
    if (this.adapter === 'yjs') return [digest(Y.encodeStateVector(document))];
    return [...A.getHeads(document)].sort();
  }

  projection() {
    const document = this.state();
    if (!document) return { json: 'none', heads: [] };
    const value =
      this.adapter === 'yjs'
        ? document.getMap('root').toJSON()
        : JSON.parse(JSON.stringify(document));
    return {
      json: digest(JSON.stringify(sortKeys(value))),
      heads: this.heads(),
    };
  }

  persist(kind = this.sim.rand() < 0.5 ? 'plaintext' : 'encrypted') {
    const doc = this.doc;
    const run = this.persistChain.then(async () => {
      if (!doc || this.doc !== doc || doc.retired) return;
      const edits = new Set(this.keys().filter((key) => key.startsWith('e_')));
      if (kind === 'encrypted') {
        this.storageKey ??= await crypto.subtle.generateKey(
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt'],
        );
        const sealed = await doc.exportEncryptedCheckpoint(this.storageKey);
        this.saved = { kind, sealed };
      } else {
        const checkpoint = await doc.exportPlaintextCheckpoint();
        this.saved = {
          kind,
          checkpoint: {
            payload: checkpoint.payload.slice(),
            signature: checkpoint.signature.slice(),
          },
        };
      }
      this.savedEdits = edits;
    });
    this.persistChain = run.catch(() => {});
    return run;
  }

  async restore(doc) {
    if (this.saved.kind === 'encrypted')
      await doc.restoreEncryptedCheckpoint(this.saved.sealed, this.storageKey);
    else
      await doc.restorePlaintextCheckpoint({
        payload: this.saved.checkpoint.payload.slice(),
        signature: this.saved.checkpoint.signature.slice(),
      });
  }

  async stop({ crash = false } = {}) {
    const doc = this.doc;
    if (crash) this.sim.net.detach(this.libp2p);
    if (!crash) await this.persistChain;
    this.doc = undefined;
    if (doc) await doc.close().catch(() => {});
    await this.libp2p?.stop();
  }
}

