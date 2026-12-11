import { ACLOperationInProgressError } from '../acl.js';
import { snapshotDeepEnumerableData } from './data-snapshot.js';
import {
  canSafelyObserveNativePromise,
  observeInvalidNativePromiseReturn,
  observeNativePromiseSettlement,
  readDataProperty,
} from './native-promise-observation.js';

const CACHED_IDENTITY_SNAPSHOT_LIMITS = {
  maxDepth: 8,
  maxObjects: 16,
  maxProperties: 64,
  maxArrayLength: 64,
  maxValueBytes: 8 * 1024,
} as const;

const objectGetPrototypeOf = Object.getPrototypeOf;
const nativeObjectPrototype = Object.prototype;
const reflectApply = Reflect.apply;
const emptyBackingArguments: never[] = [];
const nativePromisePrototype = Promise.prototype;

export interface CapturedBackingFinalizer {
  readonly receiver: object;
  readonly method: (...args: never[]) => unknown;
}

export function cloneCacheableListingIdentity<PublicKey>(
  publicKey: PublicKey,
): PublicKey | undefined {
  // Callable identities require the codec to reconstruct them on each read.
  if (typeof publicKey === 'function') return undefined;
  let clone: PublicKey;
  try {
    clone = snapshotDeepEnumerableData(
      publicKey,
      'ACL listing identity',
      CACHED_IDENTITY_SNAPSHOT_LIMITS,
    );
    const sourceIsObject = typeof publicKey === 'object' && publicKey !== null;
    if (
      sourceIsObject &&
      (clone === publicKey ||
        reflectApply(objectGetPrototypeOf, Object, [clone]) !==
          reflectApply(objectGetPrototypeOf, Object, [publicKey]))
    ) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return clone;
}

/**
 * Single-flight admission, reentry, synchronous-return contract enforcement,
 * and prepared-claim lifecycle guard for wrappers over opaque backing ACLs.
 */
export class ACLBackingAdmissionGuard {
  private _backingRevision: object = {};
  private _publicOperationsInFlight = 0;
  private _backingOperationsInFlight = 0;
  private _backingInvocationDepth = 0;
  private _backingReentryAttempts = 0;
  private readonly _backingOperationSettlements = new Set<Promise<void>>();
  private readonly _publicOperationSettlements = new Set<Promise<void>>();
  private readonly _issuedOperationConflicts = new WeakSet<
    ACLOperationInProgressError
  >();
  private _backingStateUncertain = false;
  private _backingSyncContractViolated = false;

  get backingRevision(): object {
    return this._backingRevision;
  }

  get backingOperationsInFlight(): number {
    return this._backingOperationsInFlight;
  }

  set backingOperationsInFlight(count: number) {
    this._backingOperationsInFlight = count;
  }

  setBackingRevision(revision: object): void {
    this._backingRevision = revision;
  }

  markBackingMutation(): void {
    this._backingRevision = {};
  }

  assertHealthy(operation: string): void {
    if (this._backingInvocationDepth !== 0) {
      this._backingReentryAttempts++;
      throw new Error(
        `${operation} cannot reenter the UCAN ACL from a backing ACL operation`,
      );
    }
    if (this._backingSyncContractViolated) {
      throw new Error(
        `${operation} is unavailable because the backing ACL violated a synchronous operation contract`,
      );
    }
    if (this._backingStateUncertain) {
      throw new Error(
        `${operation} is unavailable because a failed ACL backing mutation may have ` +
          'partially changed backing membership',
      );
    }
  }

  /** Reject direct backing-to-wrapper recursion at its synchronous boundary. */
  invokeBacking<T>(operation: () => T): T {
    this._backingInvocationDepth++;
    try {
      return operation();
    } finally {
      this._backingInvocationDepth--;
    }
  }

  invokeSynchronousBacking<T>(
    operation: () => T,
    operationName: string,
    resultPolicy: 'opaque' | 'plain-claim' | 'change-report' = 'opaque',
  ): T {
    return this.invokeBacking(() => {
      const result = operation();
      const discardsResult = resultPolicy === 'change-report';
      if (
        discardsResult &&
        typeof result !== 'object' &&
        typeof result !== 'function'
      ) {
        return (typeof result === 'boolean' ? result : undefined) as T;
      }

      const requirePlainClaimResult = resultPolicy === 'plain-claim';
      let hasThenProperty = false;
      let then: unknown;
      let isNativePromise = false;
      if (
        (typeof result === 'object' && result !== null) ||
        typeof result === 'function'
      ) {
        let plainClaimPrototype: object | null | undefined;
        if (requirePlainClaimResult) {
          try {
            plainClaimPrototype = reflectApply(objectGetPrototypeOf, Object, [
              result,
            ]) as object | null;
          } catch {
            this._backingSyncContractViolated = true;
            throw new TypeError(
              `${operationName} returned an invalid claim record`,
            );
          }
          if (
            plainClaimPrototype !== null &&
            plainClaimPrototype !== nativeObjectPrototype &&
            plainClaimPrototype !== nativePromisePrototype
          ) {
            this._backingSyncContractViolated = true;
            throw new TypeError(
              `${operationName} returned an invalid asynchronous result: expected a plain claim record`,
            );
          }
        }
        try {
          const thenProperty = readDataProperty(
            result,
            'then',
            `${operationName} result then`,
          );
          hasThenProperty = thenProperty.found;
          then = thenProperty.value;
        } catch {
          this._backingSyncContractViolated = true;
          observeInvalidNativePromiseReturn(
            result,
            `${operationName} result`,
          );
          throw new TypeError(
            `${operationName} returned an invalid asynchronous result`,
          );
        }
        let observationIsSafe = false;
        try {
          observationIsSafe = canSafelyObserveNativePromise(
            result,
            `${operationName} result`,
          );
        } catch {
          this._backingSyncContractViolated = true;
          observeInvalidNativePromiseReturn(
            result,
            `${operationName} result`,
          );
          throw new TypeError(
            `${operationName} returned an invalid asynchronous result`,
          );
        }
        if (requirePlainClaimResult && !hasThenProperty && !observationIsSafe) {
          this._backingSyncContractViolated = true;
          observeInvalidNativePromiseReturn(
            result,
            `${operationName} result`,
          );
          throw new TypeError(
            `${operationName} returned an invalid asynchronous result`,
          );
        }
        if (observationIsSafe) {
          isNativePromise = observeNativePromiseSettlement(result);
        }
        if (
          requirePlainClaimResult &&
          !isNativePromise &&
          plainClaimPrototype === nativePromisePrototype
        ) {
          this._backingSyncContractViolated = true;
          throw new TypeError(
            `${operationName} returned an invalid asynchronous result: expected a plain claim record`,
          );
        }
      }
      if (
        isNativePromise ||
        (requirePlainClaimResult
          ? hasThenProperty
          : typeof then === 'function')
      ) {
        this._backingSyncContractViolated = true;
        if (
          !isNativePromise &&
          ((typeof result === 'object' && result !== null) ||
            typeof result === 'function')
        ) {
          observeInvalidNativePromiseReturn(
            result,
            `${operationName} result`,
          );
        }
        throw new TypeError(`${operationName} must complete synchronously`);
      }
      return discardsResult ? (undefined as T) : result;
    });
  }

  beginBackingOperation(): () => void {
    let settle!: () => void;
    const settlement = new Promise<void>((resolve) => {
      settle = resolve;
    });
    this._backingOperationSettlements.add(settlement);
    this._backingOperationsInFlight++;
    return () => {
      this._backingOperationsInFlight--;
      this._backingOperationSettlements.delete(settlement);
      settle();
    };
  }

  beginPublicOperation(): () => void {
    let settle!: () => void;
    const settlement = new Promise<void>((resolve) => {
      settle = resolve;
    });
    this._publicOperationSettlements.add(settlement);
    this._publicOperationsInFlight++;
    return () => {
      this._publicOperationsInFlight--;
      this._publicOperationSettlements.delete(settlement);
      settle();
    };
  }

  async runPublicOperation<T>(
    operationName: string,
    operation: () => Promise<T>,
  ): Promise<T> {
    this.assertPublicOperationAvailable(operationName);
    const finishPublicOperation = this.beginPublicOperation();
    try {
      return await operation();
    } finally {
      finishPublicOperation();
    }
  }

  private _operationConflict(
    operation: string,
    settlements: Iterable<Promise<void>>,
  ): ACLOperationInProgressError {
    const conflict = new ACLOperationInProgressError(
      operation,
      Promise.all([...settlements]).then(() => undefined),
    );
    this._issuedOperationConflicts.add(conflict);
    return conflict;
  }

  private _isForeignOperationConflict(
    error: unknown,
  ): error is ACLOperationInProgressError {
    return (
      error instanceof ACLOperationInProgressError &&
      !this._issuedOperationConflicts.has(error)
    );
  }

  assertBackingOperationAvailable(operation: string): void {
    this.assertHealthy(operation);
    if (this._backingOperationsInFlight !== 0) {
      throw this._operationConflict(
        operation,
        this._backingOperationSettlements,
      );
    }
  }

  assertPublicOperationAvailable(operation: string): void {
    this.assertHealthy(operation);
    const settlements = [
      ...this._publicOperationSettlements,
      ...this._backingOperationSettlements,
    ];
    if (
      this._publicOperationsInFlight !== 0 ||
      this._backingOperationsInFlight !== 0
    ) {
      throw this._operationConflict(operation, settlements);
    }
  }

  async runBackingMutation<T>(operation: () => Promise<T>): Promise<T> {
    this.assertBackingOperationAvailable('ACL backing mutation');
    const finishBackingOperation = this.beginBackingOperation();
    try {
      return await this.invokeBacking(operation);
    } catch (error) {
      this._backingStateUncertain = true;
      if (error instanceof ACLOperationInProgressError) {
        throw new Error(
          'Backing ACL mutation reported a retry conflict after invocation; backing state is uncertain',
        );
      }
      throw error;
    } finally {
      this.markBackingMutation();
      finishBackingOperation();
    }
  }

  async runBackingRead<T>(operation: () => Promise<T>): Promise<T> {
    this.assertBackingOperationAvailable('ACL backing read');
    const finishBackingOperation = this.beginBackingOperation();
    try {
      return await this.invokeBacking(operation);
    } catch (error) {
      if (
        error instanceof ACLOperationInProgressError &&
        !this._isForeignOperationConflict(error)
      ) {
        throw new Error(
          'Backing ACL read cannot reenter this UCAN ACL while its read is unresolved',
        );
      }
      throw error;
    } finally {
      finishBackingOperation();
    }
  }

  async runBackingPreparation<T>(operation: () => Promise<T>): Promise<T> {
    this.assertBackingOperationAvailable('ACL backing preparation');
    const finishBackingOperation = this.beginBackingOperation();
    try {
      return await this.invokeBacking(operation);
    } catch (error) {
      if (
        error instanceof ACLOperationInProgressError &&
        !this._isForeignOperationConflict(error)
      ) {
        throw new Error(
          'Backing ACL preparation cannot reenter this UCAN ACL while its preparation is unresolved',
        );
      }
      throw error;
    } finally {
      this.markBackingMutation();
      finishBackingOperation();
    }
  }

  runBackingInspection<T>(operationName: string, operation: () => T): T {
    this.assertBackingOperationAvailable(operationName);
    const finishBackingOperation = this.beginBackingOperation();
    try {
      return this.invokeBacking(operation);
    } catch (error) {
      this._backingStateUncertain = true;
      if (error instanceof ACLOperationInProgressError) {
        throw new Error(
          `${operationName} reported a retry conflict after invocation; backing state is uncertain`,
        );
      }
      throw error;
    } finally {
      this.markBackingMutation();
      finishBackingOperation();
    }
  }

  captureBackingPreparedChange<ChangesType>(
    prepared: unknown,
    changeName: 'addition' | 'removal',
  ): {
    readonly changes: ChangesType;
    readonly claimCommit: () => unknown;
  } {
    const preparedName = `prepared-${changeName}`;
    return this.runBackingInspection(
      `Backing ACL ${preparedName} capture`,
      () => {
        if (
          (typeof prepared !== 'object' || prepared === null) &&
          typeof prepared !== 'function'
        ) {
          throw new TypeError(
            `Backing ACL prepared ${changeName} must be an object or function`,
          );
        }
        const changesProperty = readDataProperty(
          prepared,
          'changes',
          `Backing ACL ${preparedName} changes`,
        );
        if (!changesProperty.found) {
          throw new TypeError(
            `Backing ACL prepared ${changeName} must provide changes`,
          );
        }
        const commitProperty = readDataProperty(
          prepared,
          'commit',
          `Backing ACL ${preparedName} commit`,
        );
        if (
          !commitProperty.found ||
          typeof commitProperty.value !== 'function'
        ) {
          throw new TypeError(
            `Backing ACL prepared ${changeName} must provide a commit function`,
          );
        }
        const claimProperty = readDataProperty(
          prepared,
          'claimCommit',
          `Backing ACL ${preparedName} claimCommit`,
        );
        const claimCommit = claimProperty.value;
        if (!claimProperty.found || typeof claimCommit !== 'function') {
          throw new TypeError(
            `Backing ACL prepared ${changeName} must provide a claimCommit function`,
          );
        }
        return {
          changes: changesProperty.value as ChangesType,
          claimCommit: () => reflectApply(claimCommit, prepared, []),
        };
      },
    );
  }

  runBackingClaim(
    operation: () => unknown,
    changeName: 'addition' | 'removal',
  ): CapturedBackingFinalizer {
    const operationName = `Backing ACL ${changeName} commit claim`;
    this.assertBackingOperationAvailable(operationName);
    const finishBackingOperation = this.beginBackingOperation();
    const reentryAttempts = this._backingReentryAttempts;
    let rotateBackingRevision = true;
    try {
      let claim: unknown;
      try {
        claim = this.invokeSynchronousBacking(
          operation,
          operationName,
          'plain-claim',
        );
      } catch (error) {
        const foreignConflict = this._isForeignOperationConflict(error);
        if (
          foreignConflict &&
          this._backingReentryAttempts === reentryAttempts &&
          !this._backingSyncContractViolated
        ) {
          rotateBackingRevision = false;
        }
        if (
          this._backingReentryAttempts !== reentryAttempts ||
          this._backingSyncContractViolated ||
          (error instanceof ACLOperationInProgressError && !foreignConflict)
        ) {
          this._backingStateUncertain = true;
          if (error instanceof ACLOperationInProgressError) {
            throw new Error(
              `${operationName} reported a retry conflict after invocation; backing state is uncertain`,
            );
          }
        }
        throw error;
      }
      if (this._backingReentryAttempts !== reentryAttempts) {
        this._backingStateUncertain = true;
        throw new Error(
          `${operationName} attempted to reenter the UCAN ACL; backing state is uncertain`,
        );
      }

      try {
        const finalize = this.invokeBacking(() => {
          if (
            (typeof claim !== 'object' || claim === null) &&
            typeof claim !== 'function'
          ) {
            throw new TypeError(
              `Backing ACL ${changeName} commit claim must be an object`,
            );
          }
          const finalizeProperty = readDataProperty(
            claim,
            'finalize',
            `Backing ACL ${changeName} commit claim finalizer`,
          );
          const capturedFinalize = finalizeProperty.value;
          if (
            !finalizeProperty.found ||
            typeof capturedFinalize !== 'function'
          ) {
            throw new TypeError(
              `Backing ACL ${changeName} commit claim must provide a finalize function`,
            );
          }
          return {
            receiver: claim,
            method: capturedFinalize as (...args: never[]) => unknown,
          };
        });
        if (this._backingReentryAttempts !== reentryAttempts) {
          throw new Error(
            `${operationName} attempted to reenter the UCAN ACL; backing state is uncertain`,
          );
        }
        return finalize;
      } catch (error) {
        this._backingStateUncertain = true;
        if (error instanceof ACLOperationInProgressError) {
          throw new Error(
            `${operationName} reported a retry conflict after returning a claim; backing state is uncertain`,
          );
        }
        throw error;
      }
    } finally {
      if (rotateBackingRevision) this.markBackingMutation();
      finishBackingOperation();
    }
  }

  runBackingClaimFinalizer(finalizer: CapturedBackingFinalizer): void {
    const reentryAttempts = this._backingReentryAttempts;
    try {
      if (this._backingInvocationDepth !== 0) {
        this._backingReentryAttempts++;
        throw new Error(
          'Backing ACL commit claim finalizer cannot reenter the UCAN ACL from a backing ACL operation',
        );
      }
      this._backingInvocationDepth++;
      let result: unknown;
      try {
        result = reflectApply(
          finalizer.method,
          finalizer.receiver,
          emptyBackingArguments,
        );
      } finally {
        this._backingInvocationDepth--;
      }
      if (result !== undefined) {
        this._backingSyncContractViolated = true;
        if (
          (typeof result === 'object' && result !== null) ||
          typeof result === 'function'
        ) {
          observeInvalidNativePromiseReturn(
            result,
            'Backing ACL commit claim finalizer result',
          );
        }
        throw new TypeError(
          'Backing ACL commit claim finalizer must complete synchronously without a return value',
        );
      }
      if (this._backingReentryAttempts !== reentryAttempts) {
        throw new Error(
          'Backing ACL commit claim finalizer attempted to reenter the UCAN ACL',
        );
      }
    } catch (error) {
      this._backingStateUncertain = true;
      if (error instanceof ACLOperationInProgressError) {
        throw new Error(
          'Backing ACL commit claim finalizer reported a retry conflict; backing state is uncertain',
        );
      }
      throw error;
    }
  }
}
