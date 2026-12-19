import {
  ACLActorUnavailableError,
  type ACL,
  type ACLActorBinding,
} from './acl.js';
import {
  requireDeserializePublicKey,
  requireSerializePublicKey,
  type AuthProvider,
} from './auth-provider.js';
import type { ChangesSerializer } from './changes-serializer.js';
import type { BoundedChangeTreeEntry } from './change-tree-walk.js';
import {
  CRDTActorBindingError,
  CRDTActorBindings,
  MAX_CRDT_ACTOR_BINDINGS,
  aclChangeAuthorPayload,
  crdtActorRegistrationPayload,
  crdtChangeAuthorPayload,
  createCRDTActorNonce,
  decodeCRDTActorManifest,
  decodeCRDTChangeAuthor,
  deriveACLActorDigest,
  deriveCRDTActorDigest,
  encodeCRDTActorManifest,
  encodeCRDTChangeAuthor,
  sameCRDTActorRegistration,
  type CRDTActorBinding,
  type CRDTSignedActorRegistration,
} from './crdt-actor-binding.js';
import {
  crdtDocumentChangeNode,
  crdtReaderChangeNode,
  crdtWriterChangeNode,
  type CRDTChangeNodeKind,
} from './crdt-change-node.js';
import type { CRDTProvider } from './crdt-provider.js';
import { awaitLoadWork } from './document-prepared-commit.js';
import type { HeldACLKind } from './held-acl-changes.js';
import { equalBytes } from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';

const CRDT_AUTHOR_VERIFICATION_CONCURRENCY = 16;
const MAX_RESERVED_CRDT_ACTORS = 64;

export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  map: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const index = next++;
      results[index] = await map(items[index]!);
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, worker),
  );
  return results;
}

export type AdmittedACLOutcome<ChangesType> =
  | { readonly changes: ChangesType; readonly signer: string }
  | { readonly refusal: unknown };

export interface DocumentActorAuthorshipHost<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly documentPath: string;
  readonly _coordinated?: unknown;
  readonly _userKey: PrivateKey;
  readonly _userPublicKey: PublicKey;
  readonly _crdtProvider: CRDTProvider<DocType, ChangesType, ChangeFnType>;
  readonly _authProvider: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly _changesSerializer: ChangesSerializer<ChangesType>;
  _document: DocType;
  _readers: ACL<ChangesType, PublicKey>;
  _writers: ACL<ChangesType, PublicKey>;
  _hashes: Set<string>;
  _writerKeysVersion: number;
  _actorBindings: CRDTActorBindings;
  _localActor?: { actor: string; registration: CRDTSignedActorRegistration };
  _localSigner?: Promise<string>;
  readonly _reservedActors: Map<string, CRDTSignedActorRegistration>;
  readonly _changeAuthorKeys: Map<string, Promise<PublicKey>>;
  readonly _verifiedRegistrations: Set<string>;
  _aclActorBindings?: Record<HeldACLKind, CRDTActorBindings>;
  _aclActors?: Map<
    HeldACLKind,
    {
      acl: ACL<ChangesType, PublicKey>;
      actor: string;
      registration: CRDTSignedActorRegistration;
    }
  >;
  _admittedACL?: WeakMap<object, AdmittedACLOutcome<ChangesType>>;
  _writerAuthorities?: {
    version: number;
    authorities: Promise<ReadonlySet<string>>;
  };
  _isSigningEnabled(): boolean;
  _getWriterKeys(): Promise<ReadonlyArray<PublicKey>>;
  _actorBinding(): CRDTActorBinding<DocType, ChangesType> | undefined;
  _localSignerAuthority(): Promise<string>;
  _newLocalActor(
    binding: CRDTActorBinding<DocType, ChangesType>,
  ): Promise<{ actor: string; registration: CRDTSignedActorRegistration }>;
  _currentWriterAuthorities(): Promise<ReadonlySet<string>>;
  _recordBindings(
    entries: readonly (readonly [string, CRDTSignedActorRegistration])[],
    bindings?: CRDTActorBindings,
  ): Promise<void>;
  _changeAuthorKey(signer: string): Promise<PublicKey>;
  _verifyRegistration(
    actor: string,
    registration: CRDTSignedActorRegistration,
    bindings?: CRDTActorBindings,
  ): Promise<void>;
  _verifyAuthoredChange(changes: ChangesType): Promise<{
    readonly changes: ChangesType;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }>;
  _aclOf(kind: HeldACLKind): ACL<ChangesType, PublicKey>;
  _aclActorBinding(
    acl: ACL<ChangesType, PublicKey> | undefined,
  ): ACLActorBinding<ChangesType> | undefined;
  _aclBindings(kind: HeldACLKind): CRDTActorBindings;
  _bindACLActor(kind: HeldACLKind, fresh?: boolean): Promise<void>;
  _verifyACLChange(
    kind: HeldACLKind,
    acl: ACL<ChangesType, PublicKey>,
    changes: ChangesType,
  ): Promise<{
    readonly changes: ChangesType;
    readonly signer: string;
    readonly binding?: readonly [string, CRDTSignedActorRegistration];
  }>;
  _admittedACLOutcome(
    changes: ChangesType,
  ): AdmittedACLOutcome<ChangesType> | undefined;
  _rememberACLAdmission(
    changes: ChangesType,
    outcome: AdmittedACLOutcome<ChangesType>,
  ): void;
  _deriveActorBindings(
    binding: CRDTActorBinding<DocType, ChangesType>,
    registrations: readonly CRDTSignedActorRegistration[],
  ): Promise<(readonly [string, CRDTSignedActorRegistration])[]>;
}

export function getDocumentActorBinding<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): CRDTActorBinding<DocType, ChangesType> | undefined {
  return doc._coordinated ? undefined : doc._crdtProvider?.actorBinding;
}

export function getLocalSignerAuthority<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): Promise<string> {
  return (doc._localSigner ??= requireSerializePublicKey(
    doc._authProvider,
    'CRDT actor binding',
  )(doc._userPublicKey));
}

export async function prepareDocumentLocalActor<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): Promise<void> {
  const binding = doc._actorBinding();
  if (
    binding === undefined ||
    (doc._localActor !== undefined &&
      binding.localActor(doc._document) === doc._localActor.actor)
  )
    return;
  doc._localActor = await doc._newLocalActor(binding);
}

export async function createNewDocumentLocalActor<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  binding: CRDTActorBinding<DocType, ChangesType>,
): Promise<{ actor: string; registration: CRDTSignedActorRegistration }> {
  const registration = {
    signer: await doc._localSignerAuthority(),
    nonce: createCRDTActorNonce(),
  };
  const registrationSignature = doc._isSigningEnabled()
    ? await doc._authProvider.sign(
        crdtActorRegistrationPayload(doc.documentPath, registration),
        doc._userKey,
      )
    : new Uint8Array(0);
  return {
    actor: binding.actorFromDigest(
      await deriveCRDTActorDigest(doc.documentPath, registration),
    ),
    registration: { ...registration, registrationSignature },
  };
}

export async function reserveDocumentActor<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): Promise<string | undefined> {
  const binding = doc._actorBinding();
  if (binding === undefined) return undefined;
  if (doc._reservedActors.size >= MAX_RESERVED_CRDT_ACTORS)
    throw new CRDTActorBindingError(
      `Release one of ${MAX_RESERVED_CRDT_ACTORS} reserved actors before reserving another`,
    );
  const { actor, registration } = await doc._newLocalActor(binding);
  doc._reservedActors.set(actor, registration);
  return actor;
}

export async function authorDocumentLocalChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  changes: ChangesType,
): Promise<ChangesType> {
  const binding = doc._actorBinding();
  if (binding === undefined) return changes;
  const local = doc._localActor;
  if (local === undefined)
    throw new CRDTActorBindingError('No local actor is prepared');
  const actors = [...binding.changeActors(changes)];
  const registrationOf = (actor: string) =>
    actor === local.actor
      ? local.registration
      : doc._reservedActors.get(actor);
  const actor = actors[0] ?? local.actor;
  const registration = registrationOf(actor);
  if (
    registration === undefined ||
    actors.some((other) => registrationOf(other) !== registration)
  )
    throw new CRDTActorBindingError(
      'A local change may only add operations under one of its own actors',
    );
  const signature = doc._isSigningEnabled()
    ? await doc._authProvider.sign(
        crdtChangeAuthorPayload(
          doc.documentPath,
          registration,
          doc._changesSerializer.serializeChanges(changes),
        ),
        doc._userKey,
      )
    : new Uint8Array(0);
  if (actors.length > 0) await doc._recordBindings([[actor, registration]]);
  return binding.attach(
    changes,
    encodeCRDTChangeAuthor({ ...registration, signature }),
  );
}

export function getCurrentWriterAuthorities<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
): Promise<ReadonlySet<string>> {
  const version = doc._writerKeysVersion;
  if (
    doc._writerAuthorities === undefined ||
    doc._writerAuthorities.version !== version
  ) {
    const authorities = Promise.resolve()
      .then(() => doc._getWriterKeys())
      .then((keys) =>
        Promise.all(
          keys.map(
            requireSerializePublicKey(doc._authProvider, 'CRDT actor binding'),
          ),
        ),
      )
      .then((serialized) => new Set(serialized) as ReadonlySet<string>)
      .catch(() => new Set<string>() as ReadonlySet<string>);
    doc._writerAuthorities = { version, authorities };
  }
  return doc._writerAuthorities.authorities;
}

export async function recordDocumentActorBindings<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  entries: readonly (readonly [string, CRDTSignedActorRegistration])[],
  bindings: CRDTActorBindings = doc._actorBindings,
): Promise<void> {
  if (entries.length === 0) return;
  bindings.record(entries, await doc._currentWriterAuthorities());
}

export function getChangeAuthorKey<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  signer: string,
): Promise<PublicKey> {
  let key = doc._changeAuthorKeys.get(signer);
  if (key === undefined) {
    key = (async () => {
      let deserialized: PublicKey;
      let canonical: string;
      try {
        deserialized = await requireDeserializePublicKey(
          doc._authProvider,
          'CRDT actor binding',
        )(signer);
        canonical = await requireSerializePublicKey(
          doc._authProvider,
          'CRDT actor binding',
        )(deserialized);
      } catch {
        throw new CRDTActorBindingError('Invalid change signer');
      }
      if (canonical !== signer)
        throw new CRDTActorBindingError('Noncanonical change signer');
      return deserialized;
    })();
    if (doc._changeAuthorKeys.size >= 256)
      doc._changeAuthorKeys.delete(doc._changeAuthorKeys.keys().next().value!);
    doc._changeAuthorKeys.set(signer, key);
    key.catch(() => {
      if (doc._changeAuthorKeys.get(signer) === key)
        doc._changeAuthorKeys.delete(signer);
    });
  }
  return key;
}

export async function verifyDocumentActorRegistration<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  actor: string,
  registration: CRDTSignedActorRegistration,
  bindings: CRDTActorBindings = doc._actorBindings,
): Promise<void> {
  const known = bindings.get(actor);
  if (known !== undefined) {
    if (
      sameCRDTActorRegistration(known, registration) &&
      (!doc._isSigningEnabled() ||
        equalBytes(known.registrationSignature, registration.registrationSignature))
    ) {
      return;
    }
    if (!sameCRDTActorRegistration(known, registration)) {
      bindings.check([[actor, registration]]);
    }
  }
  if (!doc._isSigningEnabled()) return;
  const key = [
    registration.signer,
    bytesToHex(registration.nonce),
    bytesToHex(registration.registrationSignature),
  ].join('\0');
  if (doc._verifiedRegistrations.has(key)) {
    doc._verifiedRegistrations.delete(key);
    doc._verifiedRegistrations.add(key);
    return;
  }
  if (
    (await doc._authProvider.verify(
      crdtActorRegistrationPayload(doc.documentPath, registration),
      await doc._changeAuthorKey(registration.signer),
      registration.registrationSignature,
    )) !== true
  )
    throw new CRDTActorBindingError('Invalid actor registration signature');
  doc._verifiedRegistrations.add(key);
  if (doc._verifiedRegistrations.size > MAX_CRDT_ACTOR_BINDINGS)
    doc._verifiedRegistrations.delete(
      doc._verifiedRegistrations.values().next().value!,
    );
}

export async function verifyDocumentAuthoredChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  changes: ChangesType,
): Promise<{
  readonly changes: ChangesType;
  readonly binding?: readonly [string, CRDTSignedActorRegistration];
}> {
  const binding = doc._actorBinding()!;
  const [prefix, bare] = binding.detach(changes);
  const author = decodeCRDTChangeAuthor(prefix);
  const actors = binding.changeActors(bare);
  const actor = binding.actorFromDigest(
    await deriveCRDTActorDigest(doc.documentPath, author),
  );
  if ([...actors].some((changed) => changed !== actor))
    throw new CRDTActorBindingError(
      'A change adds operations under an actor its signer does not own',
    );
  if (
    doc._isSigningEnabled() &&
    (await doc._authProvider.verify(
      crdtChangeAuthorPayload(
        doc.documentPath,
        author,
        doc._changesSerializer.serializeChanges(bare),
      ),
      await doc._changeAuthorKey(author.signer),
      author.signature,
    )) !== true
  )
    throw new CRDTActorBindingError('Invalid change author signature');
  if (actors.size === 0) return { changes: bare };
  const registration = {
    signer: author.signer,
    nonce: author.nonce,
    registrationSignature: author.registrationSignature,
  };
  await doc._verifyRegistration(actor, registration);
  return { changes: bare, binding: [actor, registration] };
}

export async function admitDocumentAuthoredChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  changes: ChangesType,
): Promise<ChangesType> {
  if (doc._actorBinding() === undefined) return changes;
  const verified = await doc._verifyAuthoredChange(changes);
  if (verified.binding) await doc._recordBindings([verified.binding]);
  return verified.changes;
}

export async function admitDocumentAuthoredChanges<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  rootId: string | undefined,
  entries: readonly [string, CRDTChangeNodeKind, ChangesType | undefined][],
  signal?: AbortSignal,
): Promise<
  | {
      readonly admitted: ReadonlyMap<string, ChangesType>;
      readonly rejected: ReadonlySet<string>;
    }
  | undefined
> {
  if (doc._actorBinding() === undefined) return undefined;
  const documentEntries = entries.filter(
    (entry): entry is [string, CRDTChangeNodeKind, ChangesType] =>
      entry[1] === crdtDocumentChangeNode && entry[2] !== undefined,
  );
  const outcomes = await awaitLoadWork(
    mapWithConcurrency(
      documentEntries,
      CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
      async ([, , changes]) => {
        try {
          return {
            ok: true as const,
            verified: await doc._verifyAuthoredChange(changes),
          };
        } catch (error) {
          return { ok: false as const, error };
        }
      },
    ),
    signal,
  );
  const admitted = new Map<string, ChangesType>();
  const rejected = new Set<string>();
  const preferred = await awaitLoadWork(
    doc._currentWriterAuthorities(),
    signal,
  );
  documentEntries.forEach(([hash], index) => {
    const outcome = outcomes[index]!;
    try {
      if (!outcome.ok) throw outcome.error;
      if (outcome.verified.binding)
        doc._actorBindings.record([outcome.verified.binding], preferred);
      admitted.set(hash, outcome.verified.changes);
    } catch (error) {
      if (hash === rootId || !(error instanceof CRDTActorBindingError))
        throw error;
      rejected.add(hash);
    }
  });
  if (rejected.size > 0)
    console.warn(
      `Skipped ${rejected.size} relayed change(s) in ${doc.documentPath} that failed actor binding`,
    );
  return { admitted, rejected };
}

export function getDocumentACLBindings<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
): CRDTActorBindings {
  doc._aclActorBindings ??= {
    [crdtWriterChangeNode]: new CRDTActorBindings(),
    [crdtReaderChangeNode]: new CRDTActorBindings(),
  };
  return doc._aclActorBindings[kind];
}

export async function bindDocumentACLActor<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
  fresh = false,
): Promise<void> {
  const acl = doc._aclOf(kind);
  const binding = doc._aclActorBinding(acl);
  if (binding === undefined) return;
  doc._aclActors ??= new Map();
  const current = doc._aclActors.get(kind);
  if (!fresh && current?.acl === acl) return;
  const registration = {
    signer: await doc._localSignerAuthority(),
    nonce: createCRDTActorNonce(),
  };
  const registrationSignature = doc._isSigningEnabled()
    ? await doc._authProvider.sign(
        crdtActorRegistrationPayload(doc.documentPath, registration),
        doc._userKey,
      )
    : new Uint8Array(0);
  const actor = binding.actorFromDigest(
    await deriveACLActorDigest(doc.documentPath, kind, registration),
  );
  binding.setLocalActor(actor);
  doc._aclActors.set(kind, {
    acl,
    actor,
    registration: { ...registration, registrationSignature },
  });
}

export async function stageDocumentACLChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
  T,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
  stage: () => Promise<T>,
): Promise<T> {
  await doc._bindACLActor(kind);
  try {
    return await stage();
  } catch (error) {
    if (!(error instanceof ACLActorUnavailableError)) throw error;
    await doc._bindACLActor(kind, true);
    return stage();
  }
}

export async function authorDocumentACLChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
  changes: ChangesType,
): Promise<ChangesType> {
  const acl = doc._aclOf(kind);
  const binding = doc._aclActorBinding(acl);
  if (binding === undefined) return changes;
  const local = doc._aclActors?.get(kind);
  if (local === undefined || local.acl !== acl)
    throw new CRDTActorBindingError('No local ACL actor is bound');
  const actors = binding.changeActors(changes);
  if ([...actors].some((actor) => actor !== local.actor))
    throw new CRDTActorBindingError(
      'A local ACL change may only add operations under its own actor',
    );
  const signature = doc._isSigningEnabled()
    ? await doc._authProvider.sign(
        aclChangeAuthorPayload(
          doc.documentPath,
          kind,
          local.registration,
          doc._changesSerializer.serializeChanges(changes),
        ),
        doc._userKey,
      )
    : new Uint8Array(0);
  if (actors.size > 0)
    await doc._recordBindings(
      [[local.actor, local.registration]],
      doc._aclBindings(kind),
    );
  return binding.attach(
    changes,
    encodeCRDTChangeAuthor({ ...local.registration, signature }),
  );
}

export async function verifyDocumentACLChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
  acl: ACL<ChangesType, PublicKey>,
  changes: ChangesType,
): Promise<{
  readonly changes: ChangesType;
  readonly signer: string;
  readonly binding?: readonly [string, CRDTSignedActorRegistration];
}> {
  const binding = doc._aclActorBinding(acl)!;
  const [prefix, bare] = binding.detach(changes);
  const author = decodeCRDTChangeAuthor(prefix);
  const actors = binding.changeActors(bare);
  const actor = binding.actorFromDigest(
    await deriveACLActorDigest(doc.documentPath, kind, author),
  );
  if ([...actors].some((changed) => changed !== actor))
    throw new CRDTActorBindingError(
      'An ACL change adds operations under an actor its signer does not own',
    );
  if (
    doc._isSigningEnabled() &&
    (await doc._authProvider.verify(
      aclChangeAuthorPayload(
        doc.documentPath,
        kind,
        author,
        doc._changesSerializer.serializeChanges(bare),
      ),
      await doc._changeAuthorKey(author.signer),
      author.signature,
    )) !== true
  )
    throw new CRDTActorBindingError('Invalid ACL change author signature');
  if (actors.size === 0) return { changes: bare, signer: author.signer };
  const registration = {
    signer: author.signer,
    nonce: author.nonce,
    registrationSignature: author.registrationSignature,
  };
  await doc._verifyRegistration(actor, registration, doc._aclBindings(kind));
  return {
    changes: bare,
    signer: author.signer,
    binding: [actor, registration],
  };
}

export async function admitDocumentACLChange<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
  changes: ChangesType,
): Promise<{ readonly changes: ChangesType; readonly signer: string }> {
  const cached = doc._admittedACLOutcome(changes);
  if (cached !== undefined) {
    if ('refusal' in cached) throw cached.refusal;
    return cached;
  }
  let verified: Awaited<ReturnType<typeof doc._verifyACLChange>>;
  try {
    verified = await doc._verifyACLChange(kind, doc._aclOf(kind), changes);
  } catch (error) {
    if (error instanceof CRDTActorBindingError)
      doc._rememberACLAdmission(changes, { refusal: error });
    throw error;
  }
  if (verified.binding)
    await doc._recordBindings([verified.binding], doc._aclBindings(kind));
  const admitted = { changes: verified.changes, signer: verified.signer };
  doc._rememberACLAdmission(changes, admitted);
  return admitted;
}

export function getAdmittedACLOutcome<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  changes: ChangesType,
): AdmittedACLOutcome<ChangesType> | undefined {
  return (typeof changes === 'object' && changes !== null) ||
    typeof changes === 'function'
    ? doc._admittedACL?.get(changes as object)
    : undefined;
}

export function rememberDocumentACLAdmission<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  changes: ChangesType,
  outcome: AdmittedACLOutcome<ChangesType>,
): void {
  if (
    (typeof changes === 'object' && changes !== null) ||
    typeof changes === 'function'
  )
    (doc._admittedACL ??= new WeakMap()).set(changes as object, outcome);
}

export async function admitDocumentACLEntries<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  rootId: string | undefined,
  entries: readonly BoundedChangeTreeEntry<ChangesType>[],
  signal?: AbortSignal,
): Promise<void> {
  if (
    doc._aclActorBinding(doc._writers) === undefined &&
    doc._aclActorBinding(doc._readers) === undefined
  )
    return;
  const pending = entries.filter(
    (
      entry,
    ): entry is BoundedChangeTreeEntry<ChangesType> & {
      readonly nodeId: string;
      readonly kind: HeldACLKind;
      readonly change: ChangesType;
    } =>
      entry.nodeId !== undefined &&
      entry.change !== undefined &&
      (entry.kind === crdtWriterChangeNode ||
        entry.kind === crdtReaderChangeNode) &&
      doc._aclActorBinding(doc._aclOf(entry.kind)) !== undefined &&
      !doc._hashes.has(entry.nodeId),
  );
  const outcomes = await awaitLoadWork(
    mapWithConcurrency(
      pending,
      CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
      async ({ kind, change }) => {
        try {
          return {
            ok: true as const,
            verified: await doc._verifyACLChange(
              kind,
              doc._aclOf(kind),
              change,
            ),
          };
        } catch (error) {
          return { ok: false as const, error };
        }
      },
    ),
    signal,
  );
  let refused = 0;
  const preferred = await awaitLoadWork(
    doc._currentWriterAuthorities(),
    signal,
  );
  pending.forEach(({ nodeId, kind, change }, index) => {
    const outcome = outcomes[index]!;
    try {
      if (!outcome.ok) throw outcome.error;
      if (outcome.verified.binding)
        doc._aclBindings(kind).record([outcome.verified.binding], preferred);
      doc._rememberACLAdmission(change, {
        changes: outcome.verified.changes,
        signer: outcome.verified.signer,
      });
    } catch (error) {
      if (nodeId === rootId || !(error instanceof CRDTActorBindingError))
        throw error;
      doc._rememberACLAdmission(change, { refusal: error });
      refused++;
    }
  });
  if (refused > 0)
    console.warn(
      `Skipped ${refused} relayed ACL change(s) in ${doc.documentPath} that failed actor binding`,
    );
}

export async function verifyDocumentSnapshotActors<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  state: ChangesType,
): Promise<{
  readonly state: ChangesType;
  readonly bindings: readonly (readonly [
    string,
    CRDTSignedActorRegistration,
  ])[];
}> {
  const binding = doc._actorBinding()!;
  const [prefix, bare] = binding.detach(state);
  const bindings = await doc._deriveActorBindings(
    binding,
    decodeCRDTActorManifest(prefix),
  );
  const actors = binding.stateActors(bare);
  if (bindings.some(([actor]) => !actors.has(actor)))
    throw new CRDTActorBindingError(
      'Snapshot actor manifest names an actor outside its state',
    );
  await mapWithConcurrency(
    bindings,
    CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
    ([actor, registration]) => doc._verifyRegistration(actor, registration),
  );
  doc._actorBindings.check(bindings);
  return { state: bare, bindings };
}

export async function deriveDocumentActorBindings<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  binding: CRDTActorBinding<DocType, ChangesType>,
  registrations: readonly CRDTSignedActorRegistration[],
): Promise<(readonly [string, CRDTSignedActorRegistration])[]> {
  const actors = await mapWithConcurrency(
    registrations,
    CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
    async (registration) =>
      binding.actorFromDigest(
        await deriveCRDTActorDigest(doc.documentPath, registration),
      ),
  );
  if (new Set(actors).size !== actors.length)
    throw new CRDTActorBindingError('Actor manifest repeats an actor');
  return registrations.map((registration, index) => [
    actors[index]!,
    registration,
  ]);
}

export async function restoreDocumentACLActorBindings<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  kind: HeldACLKind,
  acl: ACL<ChangesType, PublicKey>,
  encoded: Uint8Array,
): Promise<CRDTActorBindings> {
  const registrations = decodeCRDTActorManifest(new Uint8Array(encoded));
  const bindings = new CRDTActorBindings();
  if (registrations.length === 0) return bindings;
  const binding = doc._aclActorBinding(acl);
  if (binding === undefined)
    throw new CRDTActorBindingError(
      'Checkpoint carries ACL actor bindings this ACL cannot check',
    );
  const actors = await mapWithConcurrency(
    registrations,
    CRDT_AUTHOR_VERIFICATION_CONCURRENCY,
    async (registration) =>
      binding.actorFromDigest(
        await deriveACLActorDigest(doc.documentPath, kind, registration),
      ),
  );
  if (new Set(actors).size !== actors.length)
    throw new CRDTActorBindingError('ACL actor manifest repeats an actor');
  bindings.record(
    registrations.map((registration, index) => [actors[index]!, registration]),
  );
  return bindings;
}

export function attachDocumentSnapshotActors<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  state: ChangesType,
): ChangesType {
  const binding = doc._actorBinding();
  if (binding === undefined) return state;
  return binding.attach(
    state,
    encodeCRDTActorManifest(
      doc._actorBindings.registrations(binding.stateActors(state)),
    ),
  );
}

export function bareDocumentSnapshotState<
  DocType,
  ChangesType,
  ChangeFnType,
  PrivateKey,
  PublicKey,
  DocumentKey,
>(
  doc: DocumentActorAuthorshipHost<
    DocType,
    ChangesType,
    ChangeFnType,
    PrivateKey,
    PublicKey,
    DocumentKey
  >,
  state: ChangesType,
): ChangesType {
  const binding = doc._actorBinding();
  if (binding === undefined) return state;
  try {
    return binding.detach(state)[1];
  } catch {
    return state;
  }
}
