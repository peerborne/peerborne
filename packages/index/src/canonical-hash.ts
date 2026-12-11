import { isRecord, sha256Hex } from './encoding.js';
import {
  MAX_STRING_LENGTH,
  physicalIndexesFor,
  resolvedGeneration,
  resolvedInvalidValuePolicy,
} from './schema-validation.js';
import { IndexDefinition, QueryAst } from './types.js';

function canonicalize(value: unknown): unknown {
  if (value === undefined) return null;
  if (value instanceof Date) return { $date: value.toISOString() };
  if (Array.isArray(value)) return value.map(canonicalize);
  if (isRecord(value)) {
    const result: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) result[key] = canonicalize(value[key]);
    }
    return result;
  }
  return value;
}

export function canonicalJsonString(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

export function canonicalIndexDefinitionString(definition: IndexDefinition): string {
  return canonicalJsonString({
    version: definition.version,
    name: definition.name,
    collectionPrefix: definition.collectionPrefix,
    fields: definition.fields.map((field) => ({
      path: field.path,
      type: field.type,
      required: field.required ?? false,
      ...(field.type === 'string' ? { maxStringLength: field.maxStringLength ?? MAX_STRING_LENGTH } : {}),
    })),
    indexes: physicalIndexesFor(definition),
    generation: resolvedGeneration(definition),
    invalidValuePolicy: resolvedInvalidValuePolicy(definition),
  });
}

export function canonicalQueryString(query: QueryAst): string {
  return canonicalJsonString({ ...query, after: undefined });
}

export async function hashIndexDefinition(definition: IndexDefinition): Promise<string> {
  return sha256Hex(new TextEncoder().encode(canonicalIndexDefinitionString(definition)));
}

export async function hashQuery(query: QueryAst): Promise<string> {
  return sha256Hex(new TextEncoder().encode(canonicalQueryString(query)));
}
