import type { Change as BinaryChange } from '@automerge/automerge';
import {
  EncodedChangesJSONSerializer,
  INITIAL_INVITATION_CAPACITY_PROFILE,
  describeValue,
} from '@peerborne/core';
import { Base64 } from 'js-base64';

function serializeBinaryChanges(changes: BinaryChange[]): string[] {
  return changes.map((c: Uint8Array) => Base64.fromUint8Array(c));
}

function deserializeBinaryChanges(changes: unknown[]): BinaryChange[] {
  return changes.map((c) => {
    if (typeof c !== 'string') {
      throw new Error('Invalid serialized changes: expected string[]');
    }
    return Base64.toUint8Array(c);
  }) as BinaryChange[];
}

export class AutomergeJSONSerializer extends EncodedChangesJSONSerializer<
  BinaryChange[],
  string[]
> {
  readonly initialInvitationCapacityProfile =
    INITIAL_INVITATION_CAPACITY_PROFILE;

  override serializeChanges(changes: BinaryChange[]): Uint8Array {
    return this.encode(this.serialize(serializeBinaryChanges(changes)));
  }

  override deserializeChanges(changes: Uint8Array): BinaryChange[] {
    const raw = this.deserialize(this.decode(changes));
    if (!Array.isArray(raw)) {
      throw new Error('Invalid serialized changes: expected string[]');
    }
    return deserializeBinaryChanges(raw as string[]);
  }

  protected override encodeChangesForWire(changes: BinaryChange[]): string[] {
    return serializeBinaryChanges(changes);
  }

  protected override decodeChangesLeafFromWire(wire: string[]): BinaryChange[] {
    if (!Array.isArray(wire)) {
      throw new Error('Invalid serialized changes: expected string[]');
    }
    return wire.map((entry) =>
      this.decodeCanonicalBase64(entry, 'changes'),
    ) as BinaryChange[];
  }

  protected override encodeSnapshotStateForWire(state: unknown): unknown {
    return Array.isArray(state)
      ? state.map((c: Uint8Array) => Base64.fromUint8Array(c))
      : state;
  }

  protected override decodeSyncChangesFieldFromWire(
    raw: unknown,
    fieldLabel: 'snapshot.state' | 'keychainChanges',
  ): BinaryChange[] {
    if (!Array.isArray(raw)) {
      throw new Error(
        `Invalid sync message: '${fieldLabel}' must be an array when present (got ${describeValue(
          raw,
        )})`,
      );
    }
    return raw.map((entry) =>
      this.decodeCanonicalBase64(entry, fieldLabel),
    ) as BinaryChange[];
  }
}
