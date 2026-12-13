import { DocumentBlockReadLimitError } from './document-block-reader.js';
import {
  ACLOperationInProgressError,
  retryACLConflict,
} from './acl.js';
import { EPOCH_ID_LENGTH } from './epoch.js';
import { MAX_KEYCHAIN_EPOCHS } from './keychain.js';
import type { BeeKEMWelcomeV2 } from './beekem/types.js';
import type { CRDTSnapshotNode } from './snapshot-node.js';
import type { CRDTSyncMessage } from './crdt-sync-message.js';
import {
  copyUnsharedUint8Array,
  equalBytes,
} from './internal/bytes.js';
import { bytesToHex } from './internal/hex.js';
import {
  canSafelyObserveNativePromise,
  observeInvalidNativePromiseReturn,
  observeNativePromiseSettlement,
  readDataProperty,
} from './internal/native-promise-observation.js';

export function throwIfLoadAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  throw signal.reason instanceof Error
    ? signal.reason
    : new Error('Document load was aborted');
}

export async function awaitLoadWork<T>(
  work: T | PromiseLike<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (!signal) return await work;
  let onAbort!: () => void;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => {
      try {
        throwIfLoadAborted(signal);
      } catch (error) {
        reject(error);
      }
    };
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    return await Promise.race([work, aborted]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

export async function retryLoadACLConflict<T>(
  operation: () => T | PromiseLike<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (!signal) return retryACLConflict(operation);
  for (;;) {
    throwIfLoadAborted(signal);
    try {
      return await awaitLoadWork(operation(), signal);
    } catch (error) {
      throwIfLoadAborted(signal);
      if (!(error instanceof ACLOperationInProgressError)) throw error;
      await awaitLoadWork(error.waitForSettlement(), signal);
    }
  }
}

export interface DocumentChangeFetchBudget {
  readonly maxBytes: number;
  consumedBytes: number;
}

export function consumeDocumentChangeFetchBytes(
  budget: DocumentChangeFetchBudget,
  byteLength: number,
): void {
  const nextTotal = budget.consumedBytes + byteLength;
  if (!Number.isSafeInteger(nextTotal) || nextTotal > budget.maxBytes) {
    throw new DocumentBlockReadLimitError(
      'Missing change block byte budget exceeded',
    );
  }
  budget.consumedBytes = nextTotal;
}

const documentReflectApply = Reflect.apply;
const documentGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const documentGetPrototypeOf = Object.getPrototypeOf;
const documentObjectConstructor = Object;
const documentObjectPrototype = Object.prototype;
const emptyCommitArguments: never[] = [];
const documentPromisePrototype = Promise.prototype;

export interface CapturedDataMethod {
  readonly receiver: object;
  readonly method: (...args: unknown[]) => unknown;
}

export interface CapturedCommitFinalizer {
  readonly receiver: object;
  readonly finalize: (...args: unknown[]) => unknown;
}

export interface CapturedPreparedKeychainMerge {
  readonly keyIds: readonly Uint8Array[];
  readonly currentKeyId: Uint8Array;
  readonly hydrateKeys: CapturedDataMethod;
  readonly getKey: CapturedDataMethod;
  readonly claimCommit: CapturedDataMethod;
}

export type BeeKEMWelcomeApplicationOutcome = 'applied' | 'terminal' | 'retry';

export function preparedDataProperty(
  value: unknown,
  property: PropertyKey,
  label: string,
): { readonly found: boolean; readonly value?: unknown } {
  if (
    (typeof value !== 'object' || value === null) &&
    typeof value !== 'function'
  ) {
    throw new TypeError(`${label} must be provided by an object`);
  }
  return readDataProperty(value as object, property, label);
}

export function capturePreparedDataMethod(
  value: unknown,
  property: PropertyKey,
  label: string,
): CapturedDataMethod {
  const captured = preparedDataProperty(value, property, label);
  if (!captured.found || typeof captured.value !== 'function') {
    throw new TypeError(`${label} must be a function`);
  }
  return {
    receiver: value as object,
    method: captured.value as (...args: unknown[]) => unknown,
  };
}

export function boundedPreparedArrayLength(
  value: unknown,
  minimumLength: number,
  maximumLength: number,
  label: string,
): number {
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be an array`);
  }
  const lengthDescriptor = documentReflectApply(
    documentGetOwnPropertyDescriptor,
    documentObjectConstructor,
    [value, 'length'],
  ) as PropertyDescriptor | undefined;
  if (
    lengthDescriptor === undefined ||
    !('value' in lengthDescriptor) ||
    !Number.isSafeInteger(lengthDescriptor.value) ||
    lengthDescriptor.value < minimumLength ||
    lengthDescriptor.value > maximumLength
  ) {
    throw new TypeError(`${label} has an invalid length`);
  }
  return lengthDescriptor.value as number;
}

export function preparedArrayDataEntry(
  value: readonly unknown[],
  index: number,
  label: string,
): unknown {
  const descriptor = documentReflectApply(
    documentGetOwnPropertyDescriptor,
    documentObjectConstructor,
    [value, String(index)],
  ) as PropertyDescriptor | undefined;
  if (descriptor === undefined || !('value' in descriptor)) {
    throw new TypeError(`${label} must be a data property`);
  }
  return descriptor.value;
}

export function capturePreparedKeychainMerge(
  prepared: unknown,
): CapturedPreparedKeychainMerge {
  const hydrateKeys = capturePreparedDataMethod(
    prepared,
    'hydrateKeys',
    'Prepared Welcome keychain hydrateKeys',
  );
  const getKey = capturePreparedDataMethod(
    prepared,
    'getKey',
    'Prepared Welcome keychain getKey',
  );
  const claimCommit = capturePreparedDataMethod(
    prepared,
    'claimCommit',
    'Prepared Welcome keychain claimCommit',
  );
  const currentKeyIdProperty = preparedDataProperty(
    prepared,
    'currentKeyId',
    'Prepared Welcome keychain currentKeyId',
  );
  if (!currentKeyIdProperty.found) {
    throw new TypeError(
      'Prepared Welcome keychain must provide currentKeyId',
    );
  }
  const currentKeyId = copyUnsharedUint8Array(
    currentKeyIdProperty.value,
    EPOCH_ID_LENGTH,
    EPOCH_ID_LENGTH,
    'Prepared Welcome keychain currentKeyId',
  );
  const keyIdsProperty = preparedDataProperty(
    prepared,
    'keyIds',
    'Prepared Welcome keychain keyIds',
  );
  if (!keyIdsProperty.found) {
    throw new TypeError('Prepared Welcome keychain must provide keyIds');
  }
  const keyCount = boundedPreparedArrayLength(
    keyIdsProperty.value,
    1,
    MAX_KEYCHAIN_EPOCHS,
    'Prepared Welcome keychain keyIds',
  );
  const rawKeyIds = keyIdsProperty.value as readonly unknown[];
  const keyIds: Uint8Array[] = [];
  const seenKeyIds = new Set<string>();
  for (let index = 0; index < keyCount; index++) {
    const keyId = copyUnsharedUint8Array(
      preparedArrayDataEntry(
        rawKeyIds,
        index,
        `Prepared Welcome keychain keyIds[${index}]`,
      ),
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
      `Prepared Welcome keychain keyIds[${index}]`,
    );
    const encodedKeyId = bytesToHex(keyId);
    if (seenKeyIds.has(encodedKeyId)) {
      throw new TypeError('Prepared Welcome keychain has duplicate key IDs');
    }
    seenKeyIds.add(encodedKeyId);
    keyIds.push(keyId);
  }
  if (!equalBytes(currentKeyId, keyIds[keyIds.length - 1])) {
    throw new TypeError(
      'Prepared Welcome keychain currentKeyId must be its final key ID',
    );
  }
  return { keyIds, currentKeyId, hydrateKeys, getKey, claimCommit };
}

export function hasCompleteHydratedKeychain(
  hydrated: unknown,
  keyIds: readonly Uint8Array[],
): boolean {
  const entryCount = boundedPreparedArrayLength(
    hydrated,
    1,
    MAX_KEYCHAIN_EPOCHS,
    'Prepared Welcome hydrated keys',
  );
  if (entryCount !== keyIds.length) return false;
  const entries = hydrated as readonly unknown[];
  for (let index = 0; index < entryCount; index++) {
    const entry = preparedArrayDataEntry(
      entries,
      index,
      `Prepared Welcome hydrated keys[${index}]`,
    );
    boundedPreparedArrayLength(
      entry,
      2,
      2,
      `Prepared Welcome hydrated keys[${index}]`,
    );
    const hydratedKeyId = copyUnsharedUint8Array(
      preparedArrayDataEntry(
        entry as readonly unknown[],
        0,
        `Prepared Welcome hydrated keys[${index}][0]`,
      ),
      EPOCH_ID_LENGTH,
      EPOCH_ID_LENGTH,
      `Prepared Welcome hydrated keys[${index}][0]`,
    );
    const key = preparedArrayDataEntry(
      entry as readonly unknown[],
      1,
      `Prepared Welcome hydrated keys[${index}][1]`,
    );
    if (key === undefined || !equalBytes(hydratedKeyId, keyIds[index])) {
      return false;
    }
  }
  return true;
}

export function invokePreparedCommitClaim(
  claimCommit: CapturedDataMethod,
  label: string,
): CapturedCommitFinalizer {
  const claim = documentReflectApply(
    claimCommit.method,
    claimCommit.receiver,
    emptyCommitArguments,
  );
  if (
    (typeof claim !== 'object' || claim === null) &&
    typeof claim !== 'function'
  ) {
    throw new TypeError(`${label} returned an invalid claim record`);
  }
  let claimPrototype: object | null;
  try {
    claimPrototype = documentReflectApply(
      documentGetPrototypeOf,
      documentObjectConstructor,
      [claim],
    ) as object | null;
  } catch {
    throw new TypeError(`${label} returned an invalid claim record`);
  }
  if (
    claimPrototype !== null &&
    claimPrototype !== documentObjectPrototype &&
    claimPrototype !== documentPromisePrototype
  ) {
    throw new TypeError(
      `${label} returned an invalid asynchronous result: expected a plain claim record`,
    );
  }
  let thenProperty: { readonly found: boolean; readonly value?: unknown };
  try {
    thenProperty = preparedDataProperty(claim, 'then', `${label} result then`);
  } catch {
    observeInvalidNativePromiseReturn(claim, `${label} result`);
    throw new TypeError(`${label} returned an invalid asynchronous result`);
  }
  let observationIsSafe = false;
  try {
    observationIsSafe = canSafelyObserveNativePromise(
      claim as object,
      `${label} result`,
    );
  } catch {
    observeInvalidNativePromiseReturn(claim, `${label} result`);
    throw new TypeError(`${label} returned an invalid asynchronous result`);
  }
  if (!thenProperty.found && !observationIsSafe) {
    observeInvalidNativePromiseReturn(claim, `${label} result`);
    throw new TypeError(`${label} returned an invalid asynchronous result`);
  }
  const isNativePromise = observationIsSafe
    ? observeNativePromiseSettlement(claim)
    : false;
  if (thenProperty.found || isNativePromise) {
    throw new TypeError(`${label} must complete synchronously`);
  }
  if (claimPrototype === documentPromisePrototype) {
    throw new TypeError(
      `${label} returned an invalid asynchronous result: expected a plain claim record`,
    );
  }
  const capturedFinalize = preparedDataProperty(
    claim,
    'finalize',
    `${label} finalizer`,
  );
  if (
    !capturedFinalize.found ||
    typeof capturedFinalize.value !== 'function'
  ) {
    throw new TypeError(`${label} returned an invalid finalizer`);
  }
  return {
    receiver: claim,
    finalize: capturedFinalize.value as (...args: unknown[]) => unknown,
  };
}

export function finalizePreparedCommitClaim(
  claim: CapturedCommitFinalizer,
  label: string,
): void {
  const result = documentReflectApply(
    claim.finalize,
    claim.receiver,
    emptyCommitArguments,
  );
  if (result !== undefined) {
    if (
      (typeof result === 'object' && result !== null) ||
      typeof result === 'function'
    ) {
      observeInvalidNativePromiseReturn(result, `${label} finalizer result`);
    }
    throw new TypeError(`${label} finalizer must return undefined`);
  }
}

export interface InvitationBootstrapCapacityPlan<ChangesType> {
  readonly keychainChanges: ChangesType;
  readonly snapshot?: CRDTSnapshotNode<ChangesType>;
  readonly serializedBootstrapBaselineBytes: number;
  readonly welcomeWithoutBeeKEMBytes: number;
}

export interface PostPublishCommit {
  /** User-facing operation name used when reporting a handler failure. */
  readonly operation: string;
  /** Synchronous commit for state whose change was just published. */
  readonly commit: () => void;
}

export interface CapturedPreparedReaderChange<ChangesType> {
  readonly changes: ChangesType;
  readonly claimCommit: CapturedDataMethod;
}

export interface CapturedPreparedWriterChange<ChangesType> {
  readonly changes: ChangesType;
  readonly commit: CapturedDataMethod;
}

export interface LoadResponseState<ChangesType> {
  readonly message?: CRDTSyncMessage<ChangesType>;
  readonly snapshot?: CRDTSnapshotNode<ChangesType>;
  readonly hashes: readonly string[];
  readonly covered?: ReadonlySet<string>;
}

export interface PreparedBeeKEMReaderRegistration {
  readonly welcome: BeeKEMWelcomeV2;
  readonly install?: () => void;
}

export function snapshotReaderKemPublicKey(value: Uint8Array): Uint8Array {
  return copyUnsharedUint8Array(
    value,
    0,
    Number.MAX_SAFE_INTEGER,
    'readerKemPublicKey',
  );
}

export function copyBeeKEMWelcome(welcome: BeeKEMWelcomeV2): BeeKEMWelcomeV2 {
  const copy: BeeKEMWelcomeV2 = {
    version: 2,
    generation: welcome.generation,
    numLeaves: welcome.numLeaves,
    leafIndex: welcome.leafIndex,
    pathKeys: welcome.pathKeys.map((node) => ({
      nodeIndex: node.nodeIndex,
      publicKey: new Uint8Array(node.publicKey),
      encryptedPrivateKey: new Uint8Array(node.encryptedPrivateKey),
    })),
    treeNodePublicKeys: welcome.treeNodePublicKeys.map((node) => ({
      nodeIndex: node.nodeIndex,
      publicKey:
        node.publicKey === null ? null : new Uint8Array(node.publicKey),
    })),
    treeHash: new Uint8Array(welcome.treeHash),
  };
  return copy;
}
