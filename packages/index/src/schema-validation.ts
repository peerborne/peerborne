import { hasSafeIndexFieldPathSegments } from './field-path.js';
import { isRecord } from './encoding.js';
import { IndexDefinition, IndexKeyDefinition } from './types.js';

export const MAX_FIELD_PATH_LENGTH = 512;
export const MAX_COLLECTION_PREFIX_LENGTH = 4096;
export const MAX_STRING_LENGTH = 16_384;
const NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export class InvalidIndexSchemaError extends TypeError {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidIndexSchemaError';
  }
}

export type ValidationErrorConstructor = new (message: string) => Error;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function validateFieldPath(
  value: unknown,
  label: string,
  ErrorType: ValidationErrorConstructor,
): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_FIELD_PATH_LENGTH ||
      value.startsWith('__peerborne_internal_') ||
      /[\u0000-\u001f]/.test(value) ||
      !hasSafeIndexFieldPathSegments(value.split('.'))) {
    throw new ErrorType(`${label} is invalid`);
  }
}

export function requireDenseOwnArray(
  value: readonly unknown[],
  label: string,
  ErrorType: ValidationErrorConstructor,
): void {
  for (let index = 0; index < value.length; index++) {
    if (!Object.prototype.hasOwnProperty.call(value, index)) {
      throw new ErrorType(`${label} must be a dense array of own elements`);
    }
  }
}

export function rejectUnknownObjectKeys(
  value: object,
  allowed: Set<string>,
  label: string,
  ErrorType: ValidationErrorConstructor,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new ErrorType(`unknown ${label} property: ${key}`);
  }
}

export function rejectInheritedKeys(
  value: object,
  allowed: Set<string>,
  label: string,
  ErrorType: ValidationErrorConstructor,
): void {
  for (const key of allowed) {
    if (key in value && !Object.prototype.hasOwnProperty.call(value, key)) {
      throw new ErrorType(`inherited ${label} property: ${key}`);
    }
  }
}

export function requireOwnKeys(
  value: object,
  required: string[],
  label: string,
  ErrorType: ValidationErrorConstructor,
): void {
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) {
      throw new ErrorType(`missing ${label} property: ${key}`);
    }
  }
}

function validateName(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || !NAME_PATTERN.test(value)) {
    throw new InvalidIndexSchemaError(`${label} must match ${NAME_PATTERN}`);
  }
}

function validateCollectionPrefix(value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > MAX_COLLECTION_PREFIX_LENGTH || /[\u0000-\u001f]/.test(value)) {
    throw new InvalidIndexSchemaError(
      `collectionPrefix must contain 1-${MAX_COLLECTION_PREFIX_LENGTH} non-control characters`,
    );
  }
}

export function validateIndexDefinition(definition: IndexDefinition): IndexDefinition {
  if (!isRecord(definition)) throw new InvalidIndexSchemaError('index definition must be an object');
  if (definition.version !== 2) throw new InvalidIndexSchemaError('index version must be 2');
  if (!isPlainRecord(definition)) {
    throw new InvalidIndexSchemaError('version 2 index definition must be a plain object');
  }
  requireOwnKeys(
    definition,
    ['version', 'name', 'collectionPrefix', 'fields'],
    'index definition',
    InvalidIndexSchemaError,
  );
  const definitionKeys = new Set([
    'version', 'name', 'collectionPrefix', 'fields', 'indexes', 'generation',
    'storageMode', 'invalidValuePolicy',
  ]);
  rejectUnknownObjectKeys(definition, definitionKeys, 'index definition', InvalidIndexSchemaError);
  rejectInheritedKeys(
    definition,
    definitionKeys,
    'index definition',
    InvalidIndexSchemaError,
  );
  validateName(definition.name, 'index name');
  if (definition.name.startsWith('__peerborne_internal_')) {
    throw new InvalidIndexSchemaError('index name uses a reserved prefix');
  }
  validateCollectionPrefix(definition.collectionPrefix);
  if (!Array.isArray(definition.fields) || definition.fields.length === 0 || definition.fields.length > 64) {
    throw new InvalidIndexSchemaError('fields must contain 1-64 definitions');
  }
  requireDenseOwnArray(definition.fields, 'fields', InvalidIndexSchemaError);

  const fieldPaths = new Set<string>();
  const fields = definition.fields.map((field) => {
    if (!isPlainRecord(field)) {
      throw new InvalidIndexSchemaError('field definitions must be plain objects');
    }
    requireOwnKeys(field, ['path', 'type'], 'field definition', InvalidIndexSchemaError);
    const fieldKeys = new Set(['path', 'type', 'required', 'maxStringLength']);
    rejectUnknownObjectKeys(field, fieldKeys, 'field definition', InvalidIndexSchemaError);
    rejectInheritedKeys(
      field,
      fieldKeys,
      'field definition',
      InvalidIndexSchemaError,
    );
    validateFieldPath(field.path, 'field path', InvalidIndexSchemaError);
    if (fieldPaths.has(field.path)) throw new InvalidIndexSchemaError(`duplicate field path: ${field.path}`);
    fieldPaths.add(field.path);
    if (!['string', 'number', 'date', 'boolean'].includes(field.type)) {
      throw new InvalidIndexSchemaError(`unsupported type for ${field.path}`);
    }
    if (field.required !== undefined && typeof field.required !== 'boolean') {
      throw new InvalidIndexSchemaError(`required must be boolean for ${field.path}`);
    }
    if (field.maxStringLength !== undefined &&
        (!Number.isSafeInteger(field.maxStringLength) || field.maxStringLength < 1 ||
         field.maxStringLength > 1_000_000 || field.type !== 'string')) {
      throw new InvalidIndexSchemaError(`invalid maxStringLength for ${field.path}`);
    }
    return { ...field };
  });
  for (const path of fieldPaths) {
    for (const otherPath of fieldPaths) {
      if (otherPath.startsWith(`${path}.`)) {
        throw new InvalidIndexSchemaError(
          `field paths must not overlap: ${path} and ${otherPath}`,
        );
      }
    }
  }

  let indexes: IndexKeyDefinition[] | undefined;
  if (definition.indexes !== undefined) {
    if (!Array.isArray(definition.indexes) || definition.indexes.length === 0 || definition.indexes.length > 64) {
      throw new InvalidIndexSchemaError('indexes must contain 1-64 definitions');
    }
    requireDenseOwnArray(definition.indexes, 'indexes', InvalidIndexSchemaError);
    const names = new Set<string>();
    indexes = definition.indexes.map((index) => {
      if (!isPlainRecord(index)) {
        throw new InvalidIndexSchemaError('physical index definitions must be plain objects');
      }
      requireOwnKeys(index, ['name', 'fields'], 'physical index definition', InvalidIndexSchemaError);
      rejectUnknownObjectKeys(
        index,
        new Set(['name', 'fields']),
        'physical index definition',
        InvalidIndexSchemaError,
      );
      validateName(index.name, 'physical index name');
      if (names.has(index.name)) throw new InvalidIndexSchemaError(`duplicate physical index: ${index.name}`);
      names.add(index.name);
      if (!Array.isArray(index.fields) || index.fields.length === 0 || index.fields.length > 8) {
        throw new InvalidIndexSchemaError(`physical index ${index.name} must contain 1-8 fields`);
      }
      requireDenseOwnArray(
        index.fields,
        `physical index ${index.name} fields`,
        InvalidIndexSchemaError,
      );
      const seen = new Set<string>();
      for (const path of index.fields) {
        validateFieldPath(path, 'physical index field', InvalidIndexSchemaError);
        if (!fieldPaths.has(path)) throw new InvalidIndexSchemaError(`unknown field ${path} in ${index.name}`);
        if (!fields.find((field) => field.path === path)!.required) {
          throw new InvalidIndexSchemaError(
            `physical index ${index.name} requires field ${path} to be required`,
          );
        }
        if (seen.has(path)) throw new InvalidIndexSchemaError(`duplicate field ${path} in ${index.name}`);
        seen.add(path);
      }
      return { name: index.name, fields: [...index.fields] };
    });
  }

  if (definition.generation !== undefined) validateName(definition.generation, 'generation');
  if (definition.storageMode !== undefined &&
      definition.storageMode !== 'memory' && definition.storageMode !== 'cleartext-local') {
    throw new InvalidIndexSchemaError('storageMode must be memory or cleartext-local');
  }
  if (definition.invalidValuePolicy !== undefined &&
      definition.invalidValuePolicy !== 'skip-document' && definition.invalidValuePolicy !== 'reject') {
    throw new InvalidIndexSchemaError('invalidValuePolicy must be skip-document or reject');
  }

  return {
    ...definition,
    version: 2,
    fields,
    ...(indexes ? { indexes } : {}),
  };
}

export function physicalIndexesFor(definition: IndexDefinition): IndexKeyDefinition[] {
  if (definition.indexes?.length) {
    return definition.indexes.map((index) => ({
      name: index.name,
      fields: [...index.fields],
    }));
  }
  return definition.fields
    .filter((field) => field.required)
    .map((field) => ({ name: `by_${field.path}`, fields: [field.path] }));
}

export function resolvedStorageMode(definition: IndexDefinition): 'memory' | 'cleartext-local' {
  return definition.storageMode ?? 'memory';
}

export function resolvedInvalidValuePolicy(definition: IndexDefinition): 'skip-document' | 'reject' {
  return definition.invalidValuePolicy ?? 'skip-document';
}

export function resolvedGeneration(definition: IndexDefinition): string {
  return definition.generation ?? 'default';
}
