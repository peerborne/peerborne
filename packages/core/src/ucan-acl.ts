import { isWellFormedUtf16 } from './internal/canonical-encoding.js';
import { readDataProperty } from './internal/native-promise-observation.js';
import {
  ACLBackingAdmissionGuard,
  cloneCacheableListingIdentity,
} from './internal/acl-backing-guard.js';
import {
  ACL,
  ACLOperationInProgressError,
  PreparedACLChange,
} from './acl.js';
import { ACLProvider } from './acl-provider.js';
import { createUCAN, deserializeUCAN } from './ucan.js';
import {
  DocumentCapability,
  capabilityImplies,
  findUnauthorizedCapability,
} from './capabilities.js';
import { LRUCache } from './lru-cache.js';
import {
  copyOptionalEpochId,
  copyUCANEntry,
  type UCANACLEntry,
} from './ucan-acl-entry.js';

export type { UCANACLEntry } from './ucan-acl-entry.js';

const MAX_STABLE_READ_ATTEMPTS = 3;
const MAX_CACHED_LISTING_IDENTITIES = 128;
const wrappedBackingAcls = new WeakSet<object>();
const MAX_CACHED_IDENTITY_ENCODING_LENGTH = 8 * 1024;
/** Hard limit that keeps one backing listing's identity-codec fanout bounded. */
export const MAX_UCAN_ACL_LISTING_IDENTITIES = 4096;

const arrayIsArray = Array.isArray;
const objectHasOwnProperty = Object.prototype.hasOwnProperty;
const reflectApply = Reflect.apply;
const reflectGet = Reflect.get;

interface CachedListingIdentity<PublicKey> {
  readonly backingRevision: object;
  readonly template: PublicKey;
}

/**
 * UCAN-based ACL with fine-grained capability support.
 *
 * Capability metadata and local revocation tombstones are process-local; only
 * membership in the backing ACL is replicated. Capability checks therefore
 * require current backing membership first, so a remote removal takes effect
 * locally even while a stale metadata entry remains cached. Because generic
 * backing changes do not identify affected users, a remote merge never clears
 * a local tombstone: a remotely re-added identity is denied every capability
 * until an explicit local `add` or `grant`. Membership queries without a
 * capability report the replicated backing membership instead, so the
 * re-added identity is visible there and callers can remove it again. A
 * removal observed only through a remote merge cannot create such a
 * tombstone, so this wrapper does not provide distributed strong-removal
 * semantics by itself.
 *
 * The generic ACL contract exposes one opaque mutable state and does not
 * promise key-isolated commits, so overlapping calls could derive changes
 * from the same document-wide baseline. All asynchronous backing operations
 * are therefore single-flight, and each backing ACL instance may be wrapped by
 * at most one `UCANACL` so that admission state is never split across
 * independent wrappers. Checks, listings, entry lookups, mutations, and
 * the synchronous `current()` snapshot reject with a retryable conflict while
 * another public operation is unresolved, rather than risk observing partially
 * changed backing state or deadlocking on deferred backing-to-wrapper
 * recursion. External orchestration may wait for that conflict to settle and
 * retry. Backing ACL implementations and identity codecs must instead
 * propagate it because they may own the operation that must settle. Direct
 * synchronous backing-to-wrapper recursion is also rejected. Any rejected
 * local opaque mutation poisons the instance because the generic ACL contract
 * does not identify which memberships may already have changed. A rejected
 * remote merge does not, so malformed remote input cannot disable the ACL.
 *
 * A backing commit claim consumed by this wrapper must be a plain record whose
 * immediate prototype is `Object.prototype` or `null`. Class instances are
 * rejected so a custom constructor or Promise species hook cannot disguise an
 * asynchronous claim as a synchronous record. A claim record must not have a
 * `then` property, even a non-callable one: any visible `then` is rejected as
 * asynchronous, so a native Promise that shadows its `then` cannot pass as a
 * claim. `Promise.prototype` is allowed only through inspection so a safe
 * rejection handler can be attached before the asynchronous result is
 * rejected; a Promise is never accepted as a claim.
 * Promises with unsafe constructor/species hooks cannot be safely observed and
 * may still produce an unhandled rejection; backing providers must not return
 * asynchronous values from synchronous operations.
 * Backing `current()` returns an opaque generic `ChangesType` value. Its
 * synchronous contract is mandatory: runtime checks detect ordinary native
 * Promises and visible thenables, but JavaScript exposes no hook-free Promise
 * brand predicate for an object with deliberately forged prototype and
 * constructor state.
 *
 * The identity serializer must be canonical and collision-free for the
 * provider's identity domain, and must capture caller-owned state before its
 * first asynchronous suspension. The deserializer must return an identity
 * with the same canonical encoding; object and function identities must also
 * be fully detached from the caller's value. Listing caches retain only
 * bounded, private canonical templates for one backing revision, and every
 * identity returned to a caller is freshly detached. Backing listings above
 * {@link MAX_UCAN_ACL_LISTING_IDENTITIES} fail before identity codecs start,
 * so sparse or proxied arrays cannot schedule unbounded snapshot work, and
 * listings with holes are rejected instead of serializing a missing entry.
 */
export class UCANACL<ChangesType, PublicKey>
  implements ACL<ChangesType, PublicKey>
{
  private _entries: Map<string, UCANACLEntry> = new Map();
  private _revokedKeys: Set<string> = new Set();
  private readonly _guard = new ACLBackingAdmissionGuard();

  private get _backingOperationsInFlight(): number {
    return this._guard.backingOperationsInFlight;
  }

  private set _backingOperationsInFlight(count: number) {
    this._guard.backingOperationsInFlight = count;
  }

  get actorBinding() {
    return this._backing.actorBinding;
  }

  private readonly _listingIdentityCache = new LRUCache<
    string,
    CachedListingIdentity<PublicKey>
  >(MAX_CACHED_LISTING_IDENTITIES);

  // Private backing ACL so membership checks cannot bypass the wrapper's
  // capability and local-revocation gates.
  constructor(
    private readonly _backing: ACL<ChangesType, PublicKey>,
    private readonly _serializePublicKey: (key: PublicKey) => Promise<string>,
    private readonly _deserializePublicKey: (
      serialized: string,
    ) => Promise<PublicKey>,
  ) {
    if (typeof _serializePublicKey !== 'function') {
      throw new TypeError('UCAN ACL requires a public-key serializer');
    }
    if (typeof _deserializePublicKey !== 'function') {
      throw new TypeError('UCAN ACL requires a public-key deserializer');
    }
    if (wrappedBackingAcls.has(_backing)) {
      throw new Error(
        'Backing ACL is already wrapped by another UCAN ACL; each backing ACL instance requires exclusive admission state',
      );
    }
    wrappedBackingAcls.add(_backing);
  }

  /** Bind metadata and backing membership to one canonical identity. */
  private async _snapshotPublicKey(
    publicKey: PublicKey,
    operation: string,
  ): Promise<{ publicKey: PublicKey; keyBase64: string }> {
    const keyBase64 = await this._canonicalPublicKey(publicKey, operation);
    const stablePublicKey = await this._deserializeStablePublicKey(
      publicKey,
      keyBase64,
      operation,
    );
    if ((await this._serializePublicKey(stablePublicKey)) !== keyBase64) {
      throw new Error(
        `${operation} rejected a non-canonical public-key round trip`,
      );
    }
    return { publicKey: stablePublicKey, keyBase64 };
  }

  private async _canonicalPublicKey(
    publicKey: PublicKey,
    operation: string,
  ): Promise<string> {
    const keyBase64 = await this._serializePublicKey(publicKey);
    if (typeof keyBase64 !== 'string' || keyBase64.length === 0) {
      throw new TypeError(
        `${operation} requires a non-empty canonical public-key encoding`,
      );
    }
    if (!isWellFormedUtf16(keyBase64)) {
      throw new TypeError(
        `${operation} canonical public-key encoding must be well-formed UTF-16`,
      );
    }
    return keyBase64;
  }

  private async _deserializeStablePublicKey(
    publicKey: PublicKey,
    keyBase64: string,
    operation: string,
  ): Promise<PublicKey> {
    const mutableIdentity =
      (typeof publicKey === 'object' && publicKey !== null) ||
      typeof publicKey === 'function';
    const stablePublicKey = await this._deserializePublicKey(keyBase64);
    if (mutableIdentity && stablePublicKey === publicKey) {
      throw new Error(
        `${operation} requires the public-key deserializer to return a detached identity`,
      );
    }
    return stablePublicKey;
  }

  private async _snapshotListedPublicKey(
    publicKey: PublicKey,
    operation: string,
    backingRevision: object,
  ): Promise<{ publicKey: PublicKey; keyBase64: string }> {
    const keyBase64 = await this._canonicalPublicKey(publicKey, operation);
    const cacheableEncoding =
      keyBase64.length <= MAX_CACHED_IDENTITY_ENCODING_LENGTH;
    if (cacheableEncoding) {
      const cached = this._listingIdentityCache.get(keyBase64);
      if (cached?.backingRevision === backingRevision) {
        const clone = cloneCacheableListingIdentity(cached.template);
        if (clone !== undefined) return { publicKey: clone, keyBase64 };
      }
    }

    const stablePublicKey = await this._deserializeStablePublicKey(
      publicKey,
      keyBase64,
      operation,
    );
    if (cacheableEncoding) {
      const template = cloneCacheableListingIdentity(stablePublicKey);
      const validationIdentity =
        template === undefined
          ? undefined
          : cloneCacheableListingIdentity(template);
      const returnedIdentity =
        template === undefined
          ? undefined
          : cloneCacheableListingIdentity(template);
      if (
        template !== undefined &&
        validationIdentity !== undefined &&
        returnedIdentity !== undefined
      ) {
        let validationEncoding: string | undefined;
        try {
          validationEncoding = await this._serializePublicKey(
            validationIdentity,
          );
        } catch {
          // A structurally cloneable identity can still rely on representation
          // details that the bounded clone intentionally does not preserve.
        }
        if (validationEncoding === keyBase64) {
          if (this._guard.backingRevision === backingRevision) {
            this._listingIdentityCache.set(keyBase64, {
              backingRevision,
              template,
            });
          }
          return { publicKey: returnedIdentity, keyBase64 };
        }
      }
    }

    if ((await this._serializePublicKey(stablePublicKey)) !== keyBase64) {
      throw new Error(
        `${operation} rejected a non-canonical public-key round trip`,
      );
    }
    return { publicKey: stablePublicKey, keyBase64 };
  }

  /** Reserve the complete identity-codec and membership-mutation lifetime. */
  private _startMembershipMutation<T>(
    publicKey: PublicKey,
    operationName: string,
    operation: (snapshot: {
      publicKey: PublicKey;
      keyBase64: string;
    }) => Promise<T>,
    captureInputs?: () => void,
  ): Promise<T> {
    this._guard.assertPublicOperationAvailable(operationName);
    const finishPublicOperation = this._guard.beginPublicOperation();

    const mutation = (async () => {
      captureInputs?.();
      const snapshot = await this._snapshotPublicKey(publicKey, operationName);
      this._guard.assertHealthy(operationName);
      return operation(snapshot);
    })();
    return mutation.finally(() => {
      finishPublicOperation();
    });
  }

  private _backingPrepareAdd(): ACL<ChangesType, PublicKey>['prepareAdd'] {
    return this._guard.runBackingInspection(
      'Backing ACL addition preparation lookup',
      () => {
        const property = readDataProperty(
          this._backing,
          'prepareAdd',
          'Backing ACL prepareAdd',
        );
        const prepareAdd = property.value;
        if (typeof prepareAdd !== 'function') {
          throw new TypeError('Backing ACL prepareAdd must be a function');
        }
        return prepareAdd as ACL<ChangesType, PublicKey>['prepareAdd'];
      },
    );
  }

  private _backingPrepareRemove(): ACL<
    ChangesType,
    PublicKey
  >['prepareRemove'] {
    return this._guard.runBackingInspection(
      'Backing ACL preparation lookup',
      () => {
        const property = readDataProperty(
          this._backing,
          'prepareRemove',
          'Backing ACL prepareRemove',
        );
        const prepareRemove = property.value;
        if (typeof prepareRemove !== 'function') {
          throw new TypeError('Backing ACL prepareRemove must be a function');
        }
        return prepareRemove as ACL<ChangesType, PublicKey>['prepareRemove'];
      },
    );
  }

  private _isLocallyAuthorized(
    keyBase64: string,
    capability?: string,
  ): boolean {
    if (capability === undefined) {
      return true;
    }
    const nowSeconds = Date.now() / 1000;
    const visited = new Set<string>();
    let current = keyBase64;
    for (;;) {
      if (visited.has(current)) {
        return false;
      }
      visited.add(current);
      if (this._revokedKeys.has(current)) {
        return false;
      }
      const entry = this._entries.get(current);
      if (entry === undefined) {
        return true;
      }
      if (entry.revoked) {
        return false;
      }
      if (
        entry.ucan.expiration !== null &&
        (typeof entry.ucan.expiration !== 'number' ||
          !Number.isFinite(entry.ucan.expiration) ||
          nowSeconds > entry.ucan.expiration)
      ) {
        return false;
      }
      if (
        entry.ucan.notBefore !== null &&
        (typeof entry.ucan.notBefore !== 'number' ||
          !Number.isFinite(entry.ucan.notBefore) ||
          nowSeconds < entry.ucan.notBefore)
      ) {
        return false;
      }
      if (
        !entry.capabilities.some((held) => capabilityImplies(held, capability))
      ) {
        return false;
      }
      if (entry.grantedBy === current) {
        return false;
      }
      current = entry.grantedBy;
    }
  }

  async add(publicKey: PublicKey): Promise<ChangesType> {
    return this._startMembershipMutation(
      publicKey,
      'ACL addition',
      async (snapshot) => {
        const prepared = await this._prepareBackingAddition(
          snapshot.publicKey,
          snapshot.keyBase64,
          this._backingPrepareAdd(),
          true,
        );
        prepared.commit();
        return prepared.changes;
      },
    );
  }

  async prepareAdd(
    publicKey: PublicKey,
  ): Promise<PreparedACLChange<ChangesType>> {
    return this._startMembershipMutation(
      publicKey,
      'Prepared ACL addition',
      async (snapshot) =>
        this._prepareBackingAddition(
          snapshot.publicKey,
          snapshot.keyBase64,
          this._backingPrepareAdd(),
        ),
    );
  }

  private async _prepareBackingAddition(
    publicKey: PublicKey,
    keyBase64: string,
    prepareAdd: ACL<ChangesType, PublicKey>['prepareAdd'],
    allowActiveMutation = false,
  ): Promise<PreparedACLChange<ChangesType>> {
    this._guard.assertBackingOperationAvailable('Prepared ACL addition');
    const prepared = await this._guard.runBackingPreparation(() =>
      reflectApply(prepareAdd, this._backing, [publicKey]),
    );
    const captured = this._guard.captureBackingPreparedChange<ChangesType>(
      prepared,
      'addition',
    );
    const backingRevision = this._guard.backingRevision;
    this._guard.assertBackingOperationAvailable('Prepared ACL addition');
    if (this._guard.backingRevision !== backingRevision) {
      throw new Error(
        'Prepared ACL addition became stale after backing ACL changed',
      );
    }
    const backingClaimCommit = captured.claimCommit;
    let state: 'prepared' | 'claimed' | 'finalizing' | 'committed' | 'failed' =
      'prepared';
    const claimCommit = () => {
      this._guard.assertHealthy('Prepared ACL addition');
      if (state !== 'prepared') {
        throw new Error(
          'Prepared ACL addition was already committed or claimed',
        );
      }
      if (!allowActiveMutation) {
        this._guard.assertPublicOperationAvailable(
          'Prepared ACL addition claim',
        );
      }
      if (this._guard.backingRevision !== backingRevision) {
        throw new Error(
          'Prepared ACL addition became stale after backing ACL changed',
        );
      }

      const committedRevokedKeys = new Set(this._revokedKeys);
      committedRevokedKeys.delete(keyBase64);
      const committedEntries = new Map(this._entries);
      committedEntries.delete(keyBase64);
      const committedBackingRevision = {};
      const finalizeBacking = this._guard.runBackingClaim(
        backingClaimCommit,
        'addition',
      );
      state = 'claimed';
      return {
        finalize: () => {
          if (state === 'committed') return;
          if (state !== 'claimed') {
            throw new Error('Prepared ACL addition claim cannot be finalized');
          }
          state = 'finalizing';
          try {
            this._guard.runBackingClaimFinalizer(finalizeBacking);
          } catch (error) {
            this._guard.setBackingRevision(committedBackingRevision);
            state = 'failed';
            throw error;
          }
          this._revokedKeys = committedRevokedKeys;
          this._entries = committedEntries;
          this._guard.setBackingRevision(committedBackingRevision);
          state = 'committed';
        },
      };
    };
    return {
      changes: captured.changes,
      claimCommit,
      commit: () => claimCommit().finalize(),
    };
  }

  async remove(publicKey: PublicKey): Promise<ChangesType> {
    return this._startMembershipMutation(
      publicKey,
      'ACL removal',
      (snapshot) => this._removeSnapshot(snapshot),
    );
  }

  private async _removeSnapshot(snapshot: {
    publicKey: PublicKey;
    keyBase64: string;
  }): Promise<ChangesType> {
    const prepared = await this._prepareBackingRemoval(
      snapshot.publicKey,
      snapshot.keyBase64,
      this._backingPrepareRemove(),
      true,
    );
    prepared.commit();
    return prepared.changes;
  }

  async prepareRemove(
    publicKey: PublicKey,
  ): Promise<PreparedACLChange<ChangesType>> {
    return this._startMembershipMutation(
      publicKey,
      'Prepared ACL removal',
      async (snapshot) =>
        this._prepareBackingRemoval(
          snapshot.publicKey,
          snapshot.keyBase64,
          this._backingPrepareRemove(),
        ),
    );
  }

  private async _prepareBackingRemoval(
    publicKey: PublicKey,
    keyBase64: string,
    prepareRemove: ACL<ChangesType, PublicKey>['prepareRemove'],
    allowActiveMutation = false,
  ): Promise<PreparedACLChange<ChangesType>> {
    this._guard.assertBackingOperationAvailable('Prepared ACL removal');
    const prepared = await this._guard.runBackingPreparation(() =>
      reflectApply(prepareRemove, this._backing, [publicKey]),
    );
    const captured = this._guard.captureBackingPreparedChange<ChangesType>(
      prepared,
      'removal',
    );
    const backingRevision = this._guard.backingRevision;
    this._guard.assertBackingOperationAvailable('Prepared ACL removal');
    if (this._guard.backingRevision !== backingRevision) {
      throw new Error(
        'Prepared ACL removal became stale after backing ACL changed',
      );
    }
    const backingClaimCommit = captured.claimCommit;
    let state: 'prepared' | 'claimed' | 'finalizing' | 'committed' | 'failed' =
      'prepared';
    const claimCommit = () => {
      this._guard.assertHealthy('Prepared ACL removal');
      if (state !== 'prepared') {
        throw new Error(
          'Prepared ACL removal was already committed or claimed',
        );
      }
      if (!allowActiveMutation) {
        this._guard.assertPublicOperationAvailable(
          'Prepared ACL removal claim',
        );
      }
      if (this._guard.backingRevision !== backingRevision) {
        throw new Error(
          'Prepared ACL removal became stale after backing ACL changed',
        );
      }

      const committedRevokedKeys = new Set(this._revokedKeys);
      const committedEntries = new Map(this._entries);
      const revokeQueue: string[] = [keyBase64];
      while (revokeQueue.length > 0) {
        const target = revokeQueue.pop()!;
        committedRevokedKeys.add(target);
        committedEntries.delete(target);
        for (const [delegateKey, entry] of committedEntries) {
          if (
            (entry.grantedBy === target || entry.ucan.issuer === target) &&
            !committedRevokedKeys.has(delegateKey)
          ) {
            revokeQueue.push(delegateKey);
          }
        }
      }
      const committedBackingRevision = {};
      const finalizeBacking = this._guard.runBackingClaim(
        backingClaimCommit,
        'removal',
      );
      state = 'claimed';
      return {
        finalize: () => {
          if (state === 'committed') return;
          if (state !== 'claimed') {
            throw new Error('Prepared ACL removal claim cannot be finalized');
          }
          state = 'finalizing';
          try {
            this._guard.runBackingClaimFinalizer(finalizeBacking);
          } catch (error) {
            this._guard.setBackingRevision(committedBackingRevision);
            state = 'failed';
            throw error;
          }
          this._revokedKeys = committedRevokedKeys;
          this._entries = committedEntries;
          this._guard.setBackingRevision(committedBackingRevision);
          state = 'committed';
        },
      };
    };
    return {
      changes: captured.changes,
      claimCommit,
      commit: () => claimCommit().finalize(),
    };
  }

  current(): ChangesType {
    this._guard.assertPublicOperationAvailable('ACL current-state read');
    return this._guard.invokeSynchronousBacking(
      () => this._backing.current(),
      'Backing ACL current-state read',
    );
  }

  merge(changes: ChangesType): boolean | void {
    this._guard.assertPublicOperationAvailable('ACL merge');
    const finishBackingOperation = this._guard.beginBackingOperation();
    try {
      return this._guard.invokeSynchronousBacking(
        () => this._backing.merge(changes),
        'Backing ACL merge',
        'change-report',
      );
    } catch (error) {
      if (error instanceof ACLOperationInProgressError) {
        throw new Error(
          'Backing ACL merge reported a retry conflict after invocation',
        );
      }
      throw error;
    } finally {
      this._guard.markBackingMutation();
      finishBackingOperation();
    }
  }

  async check(publicKey: PublicKey, capability?: string): Promise<boolean> {
    if (
      capability !== undefined &&
      (typeof capability !== 'string' || capability.length === 0)
    ) {
      throw new TypeError(
        'capability must be a non-empty string when provided',
      );
    }
    return this._guard.runPublicOperation('ACL check', async () => {
      const snapshot = await this._snapshotPublicKey(publicKey, 'ACL check');
      for (let attempt = 0; attempt < MAX_STABLE_READ_ATTEMPTS; attempt++) {
        const backingRevision = this._guard.backingRevision;
        const isMember =
          (await this._guard.runBackingRead(() =>
            this._backing.check(snapshot.publicKey),
          )) === true;
        this._guard.assertBackingOperationAvailable('ACL check');
        if (this._guard.backingRevision !== backingRevision) continue;
        return (
          isMember &&
          this._isLocallyAuthorized(snapshot.keyBase64, capability)
        );
      }
      throw new Error(
        `ACL check remained stale after ${MAX_STABLE_READ_ATTEMPTS} attempts`,
      );
    });
  }

  async users(capability?: string): Promise<PublicKey[]> {
    if (
      capability !== undefined &&
      (typeof capability !== 'string' || capability.length === 0)
    ) {
      throw new TypeError(
        'capability must be a non-empty string when provided',
      );
    }
    return this._guard.runPublicOperation('ACL listing', async () => {
      for (let attempt = 0; attempt < MAX_STABLE_READ_ATTEMPTS; attempt++) {
        const backingRevision = this._guard.backingRevision;
        const allUsers = await this._guard.runBackingRead(() =>
          this._backing.users(),
        );
        const snapshotTasks: Array<
          Promise<{ publicKey: PublicKey; keyBase64: string }>
        > = [];
        let enumerationFailed = false;
        let enumerationError: unknown;
        try {
          const isArray = reflectApply(arrayIsArray, Array, [
            allUsers,
          ]) as boolean;
          const length = isArray ? reflectGet(allUsers, 'length') : undefined;
          if (
            !isArray ||
            !Number.isSafeInteger(length) ||
            (length as number) < 0
          ) {
            throw new TypeError(
              'Backing ACL listing must return a stable array',
            );
          }
          if ((length as number) > MAX_UCAN_ACL_LISTING_IDENTITIES) {
            throw new RangeError(
              `Backing ACL listing exceeds ${MAX_UCAN_ACL_LISTING_IDENTITIES} identities`,
            );
          }
          for (let index = 0; index < (length as number); index++) {
            const property = String(index);
            if (!reflectApply(objectHasOwnProperty, allUsers, [property])) {
              throw new TypeError('Backing ACL listing must not contain holes');
            }
            const user = reflectGet(allUsers, property) as PublicKey;
            snapshotTasks.push(
              this._snapshotListedPublicKey(
                user,
                'ACL listing',
                backingRevision,
              ),
            );
          }
        } catch (error) {
          enumerationFailed = true;
          enumerationError = error;
        }
        const snapshotResults = await Promise.allSettled(snapshotTasks);
        if (enumerationFailed) throw enumerationError;
        const snapshots = snapshotResults.map((result) => {
          if (result.status === 'rejected') throw result.reason;
          return result.value;
        });
        this._guard.assertBackingOperationAvailable('ACL listing');
        if (this._guard.backingRevision !== backingRevision) continue;
        return snapshots
          .filter(({ keyBase64 }) =>
            this._isLocallyAuthorized(keyBase64, capability),
          )
          .map(({ publicKey }) => publicKey);
      }
      throw new Error(
        `ACL listing remained stale after ${MAX_STABLE_READ_ATTEMPTS} attempts`,
      );
    });
  }

  /**
   * Grant a capability to a user via UCAN delegation.
   */
  async grant(
    publicKey: PublicKey,
    capability: DocumentCapability,
    documentId: string,
    issuerPrivateKey: CryptoKey,
    issuerPublicKeyBase64: string,
    proofs: string[] = [],
    epochId?: Uint8Array,
  ): Promise<ChangesType> {
    let stableProofs!: string[];
    let stableEpochId: Uint8Array | undefined;
    return this._startMembershipMutation(
      publicKey,
      'Capability grant',
      async (snapshot) => {
        if (
          this._revokedKeys.has(issuerPublicKeyBase64) ||
          !this._isLocallyAuthorized(issuerPublicKeyBase64, capability)
        ) {
          throw new Error(
            'UCAN issuer is not authorized to grant this capability',
          );
        }
        if (
          stableProofs.length > 0 &&
          typeof deserializeUCAN === 'function'
        ) {
          const nowSeconds = Date.now() / 1000;
          const parentCapabilities: Array<{
            resource: string;
            ability: string;
          }> = [];
          for (const proofStr of stableProofs) {
            const proof = deserializeUCAN(proofStr);
            if (proof.audience !== issuerPublicKeyBase64) {
              throw new Error(
                'UCAN proof audience does not match grant issuer',
              );
            }
            if (this._revokedKeys.has(proof.issuer)) {
              throw new Error('UCAN proof issuer has been revoked');
            }
            if (proof.expiration !== null && nowSeconds > proof.expiration) {
              throw new Error('UCAN proof has expired');
            }
            if (proof.notBefore !== null && nowSeconds < proof.notBefore) {
              throw new Error('UCAN proof is not yet valid');
            }
            parentCapabilities.push(...proof.capabilities);
          }
          if (
            findUnauthorizedCapability(
              [{ resource: documentId, ability: capability }],
              parentCapabilities,
            ) !== -1
          ) {
            throw new Error(
              'UCAN grant capability is not authorized by proof',
            );
          }
        }
        const ucan = await createUCAN(
          issuerPrivateKey,
          issuerPublicKeyBase64,
          snapshot.keyBase64,
          [{ resource: documentId, ability: capability }],
          stableProofs,
        );
        const entry = copyUCANEntry({
          publicKeyBase64: snapshot.keyBase64,
          ucan,
          capabilities: [capability],
          grantedBy: issuerPublicKeyBase64,
          epochId: stableEpochId,
          revoked: false,
        });
        const changes = await this._guard.runBackingMutation(() =>
          this._backing.add(snapshot.publicKey),
        );
        this._revokedKeys.delete(snapshot.keyBase64);
        this._entries.set(snapshot.keyBase64, entry);
        return changes;
      },
      () => {
        stableEpochId = copyOptionalEpochId(epochId);
        stableProofs = [...proofs];
      },
    );
  }

  /**
   * Revoke a user's access. This invalidates their UCAN and all downstream delegations.
   */
  async revoke(publicKey: PublicKey): Promise<ChangesType> {
    return this.remove(publicKey);
  }

  /**
   * Get the ACL entry for a specific user.
   */
  async getEntry(publicKey: PublicKey): Promise<UCANACLEntry | undefined> {
    return this._guard.runPublicOperation('ACL entry lookup', async () => {
      const snapshot = await this._snapshotPublicKey(
        publicKey,
        'ACL entry lookup',
      );
      this._guard.assertBackingOperationAvailable('ACL entry lookup');
      const entry = this._entries.get(snapshot.keyBase64);
      return entry && copyUCANEntry(entry);
    });
  }
}

/**
 * Provider for UCAN-based ACLs. The codec has the same canonical,
 * collision-free, synchronous-capture and detached-deserialization contract
 * described by {@link UCANACL}.
 */
export class UCANACLProvider<ChangesType, PublicKey>
  implements ACLProvider<ChangesType, PublicKey>
{
  private readonly _initializedBackings = new WeakSet<object>();

  constructor(
    private readonly _backingAclProvider: ACLProvider<ChangesType, PublicKey>,
    private readonly _serializePublicKey: (key: PublicKey) => Promise<string>,
    private readonly _deserializePublicKey: (
      serialized: string,
    ) => Promise<PublicKey>,
  ) {
    if (typeof _serializePublicKey !== 'function') {
      throw new TypeError('UCAN ACL provider requires a public-key serializer');
    }
    if (typeof _deserializePublicKey !== 'function') {
      throw new TypeError(
        'UCAN ACL provider requires a public-key deserializer',
      );
    }
  }

  get initialInvitationCapacityProfile(): unknown {
    return (
      this._backingAclProvider as { initialInvitationCapacityProfile?: unknown }
    ).initialInvitationCapacityProfile;
  }

  initialize(): UCANACL<ChangesType, PublicKey> {
    const backingAcl = this._backingAclProvider.initialize();
    if (this._initializedBackings.has(backingAcl)) {
      throw new Error(
        'Backing ACL provider returned a shared instance; initialize() must return isolated ACL state',
      );
    }
    this._initializedBackings.add(backingAcl);
    return new UCANACL(
      backingAcl,
      this._serializePublicKey,
      this._deserializePublicKey,
    );
  }
}
