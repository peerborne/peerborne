import { compareCodeUnits, compareFiniteNumbers } from './query-order.js';
import { extractField } from './field-extractor.js';
import { FieldProjection } from './field-projection.js';
import { MAX_STRING_LENGTH } from './schema-validation.js';
import {
  IndexDefinition,
  IndexFieldDefinition,
  IndexScalar,
  InvalidIndexedValueReason,
  QueryExpression,
} from './types.js';

export type ProjectedIndexedFieldsResult =
  | { fields: Record<string, unknown>; invalid?: undefined }
  | { fields?: undefined; invalid: { fieldPath: string; reason: InvalidIndexedValueReason } };

export function invalidIndexedValueReason(
  value: unknown,
  field: IndexFieldDefinition,
): InvalidIndexedValueReason | undefined {
  if (value === undefined || value === null) return field.required ? 'missing-required' : undefined;
  if (normalizeIndexScalar(value, field) === undefined) return 'wrong-type';
  if (field.type === 'string' &&
      (value as string).length > (field.maxStringLength ?? MAX_STRING_LENGTH)) {
    return 'value-too-large';
  }
  return undefined;
}

const ISO_DATE_ONLY_RE = /^(\d{4}|[+-]\d{6})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_UTC_OR_OFFSET_RE =
  /^(\d{4}|[+-]\d{6})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(?:Z|([+-])(\d{2}):(\d{2}))$/;

function parseStrictIsoDate(value: string): number | undefined {
  const dateOnly = ISO_DATE_ONLY_RE.exec(value);
  const dateTime = dateOnly ? null : ISO_DATETIME_UTC_OR_OFFSET_RE.exec(value);
  const match = dateOnly ?? dateTime;
  if (!match) return undefined;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return undefined;
  const calendarCheck = new Date(Date.UTC(0, 0, 1));
  calendarCheck.setUTCFullYear(year, month - 1, day);
  if (
    calendarCheck.getUTCFullYear() !== year ||
    calendarCheck.getUTCMonth() !== month - 1 ||
    calendarCheck.getUTCDate() !== day
  ) {
    return undefined;
  }
  if (dateTime) {
    const hour = Number(dateTime[4]);
    const minute = Number(dateTime[5]);
    const second = dateTime[6] === undefined ? 0 : Number(dateTime[6]);
    if (hour > 23 || minute > 59 || second > 59) return undefined;
    if (dateTime[7] !== undefined) {
      const offsetHours = Number(dateTime[8]);
      const offsetMinutes = Number(dateTime[9]);
      if (offsetHours > 23 || offsetMinutes > 59) return undefined;
    }
  }
  const time = Date.parse(value);
  return Number.isFinite(time) ? time : undefined;
}

export function normalizeIndexScalar(
  value: unknown,
  field: IndexFieldDefinition,
): IndexScalar | undefined {
  switch (field.type) {
    case 'string':
      return typeof value === 'string' ? value : undefined;
    case 'number':
      return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
    case 'boolean':
      return typeof value === 'boolean' ? value : undefined;
    case 'date': {
      if (value instanceof Date) {
        const time = value.getTime();
        return Number.isFinite(time) ? time : undefined;
      }
      if (typeof value === 'string') {
        return parseStrictIsoDate(value);
      }
      return undefined;
    }
  }
}

export function evaluateQueryExpression(
  fields: Record<string, unknown>,
  expression: QueryExpression | undefined,
  definition: IndexDefinition,
): boolean {
  if (!expression) return true;
  if (expression.kind === 'and') {
    return expression.expressions.every((child) => evaluateQueryExpression(fields, child, definition));
  }
  if (expression.kind === 'or') {
    return expression.expressions.some((child) => evaluateQueryExpression(fields, child, definition));
  }
  const field = definition.fields.find((candidate) => candidate.path === expression.path)!;
  const raw = extractField(fields, expression.path);
  const value = normalizeIndexScalar(raw, field);
  if (expression.operator === 'contains') {
    return typeof raw === 'string' && typeof expression.value === 'string' && raw.includes(expression.value);
  }
  if (expression.operator === 'prefix') {
    return typeof raw === 'string' && typeof expression.value === 'string' && raw.startsWith(expression.value);
  }
  if (expression.operator === 'in') {
    return Array.isArray(expression.value) && expression.value.some((candidate) =>
      compareIndexScalars(value, normalizeIndexScalar(candidate, field)) === 0);
  }
  const expected = normalizeIndexScalar(expression.value, field);
  if (expression.operator === 'neq') return compareIndexScalars(value, expected) !== 0;
  if (value === undefined || expected === undefined) return false;
  const comparison = compareIndexScalars(value, expected);
  switch (expression.operator) {
    case 'eq': return comparison === 0;
    case 'gt': return comparison > 0;
    case 'gte': return comparison >= 0;
    case 'lt': return comparison < 0;
    case 'lte': return comparison <= 0;
    default: return false;
  }
}

export function compareIndexScalars(a: IndexScalar | undefined, b: IndexScalar | undefined): number {
  if (a === b) return 0;
  if (a === undefined) return -1;
  if (b === undefined) return 1;
  if (typeof a === 'number' && typeof b === 'number') return compareFiniteNumbers(a, b);
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b);
  return compareCodeUnits(String(a), String(b));
}

export function projectFields(fields: Record<string, unknown>, select?: string[]): Record<string, unknown> {
  if (!select) return structuredClone(fields);
  const projection = new FieldProjection();
  for (const path of select) projection.set(path, extractField(fields, path));
  return projection.fields;
}

export function projectIndexedDocumentFields(
  snapshot: Record<string, unknown>,
  definition: IndexDefinition,
): ProjectedIndexedFieldsResult {
  const projection = new FieldProjection();
  for (const field of definition.fields) {
    const value = extractField(snapshot, field.path);
    const reason = invalidIndexedValueReason(value, field);
    if (reason) {
      return { invalid: { fieldPath: field.path, reason } };
    }
    projection.set(field.path, value);
  }
  return { fields: projection.fields };
}
