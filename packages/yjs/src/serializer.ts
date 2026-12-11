import { EncodedChangesJSONSerializer, describeValue } from '@peerborne/core';
import { Base64 } from 'js-base64';

export class YjsJSONSerializer extends EncodedChangesJSONSerializer<
  Uint8Array,
  string
> {
  override serializeChanges(changes: Uint8Array): Uint8Array {
    return changes;
  }

  override deserializeChanges(changes: Uint8Array): Uint8Array {
    return changes;
  }

  protected override encodeChangesForWire(changes: Uint8Array): string {
    return Base64.fromUint8Array(changes);
  }

  protected override decodeChangesLeafFromWire(wire: string): Uint8Array {
    return Base64.toUint8Array(wire);
  }

  protected override encodeSnapshotStateForWire(state: unknown): unknown {
    return state instanceof Uint8Array ? Base64.fromUint8Array(state) : state;
  }

  protected override decodeSyncChangesFieldFromWire(
    raw: unknown,
    fieldLabel: 'snapshot.state' | 'keychainChanges',
  ): Uint8Array {
    if (typeof raw !== 'string') {
      throw new Error(
        `Invalid sync message: '${fieldLabel}' must be a string when present (got ${describeValue(
          raw,
        )})`,
      );
    }
    return Base64.toUint8Array(raw);
  }
}
