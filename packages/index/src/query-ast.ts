import {
  FilterOperator,
  IndexDefinition,
  IndexFieldDefinition,
  QueryAst,
  QueryExpression,
} from './types.js';
import {
  isPlainRecord,
  rejectInheritedKeys,
  rejectUnknownObjectKeys,
  requireDenseOwnArray,
  requireOwnKeys,
  validateFieldPath,
} from './schema-validation.js';
import { invalidIndexedValueReason, normalizeIndexScalar } from './query-evaluator.js';

export { compareCodeUnits } from './query-order.js';
export {
  InvalidIndexSchemaError,
  validateIndexDefinition,
  physicalIndexesFor,
  resolvedStorageMode,
  resolvedInvalidValuePolicy,
  resolvedGeneration,
} from './schema-validation.js';
export {
  invalidIndexedValueReason,
  normalizeIndexScalar,
  evaluateQueryExpression,
  compareIndexScalars,
  projectFields,
  projectIndexedDocumentFields,
} from './query-evaluator.js';
export {
  canonicalJsonString,
  canonicalIndexDefinitionString,
  canonicalQueryString,
  hashIndexDefinition,
  hashQuery,
} from './canonical-hash.js';

const MAX_QUERY_DEPTH = 16;
const MAX_QUERY_NODES = 128;
const MAX_IN_VALUES = 256;
const MAX_FIRST = 10_000;
const MAX_SORT_FIELDS = 8;
const MAX_SELECT_FIELDS = 64;

export class InvalidQueryError extends TypeError {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidQueryError';
  }
}

export function validateQueryAst(query: QueryAst, definition: IndexDefinition): QueryAst {
  if (!isPlainRecord(query) || query.version !== 2) {
    throw new InvalidQueryError('query must be a plain version 2 object');
  }
  requireOwnKeys(query, ['version'], 'query', InvalidQueryError);
  const allowed = new Set([
    'version', 'indexName', 'collectionPrefix', 'where', 'orderBy', 'first', 'after',
    'select', 'count', 'allowScan', 'consistency',
  ]);
  rejectUnknownObjectKeys(query, allowed, 'query', InvalidQueryError);
  rejectInheritedKeys(query, allowed, 'query', InvalidQueryError);
  if (query.indexName !== undefined && query.indexName !== definition.name) {
    throw new InvalidQueryError(`query targets unknown index: ${query.indexName}`);
  }
  if (query.collectionPrefix !== undefined && query.collectionPrefix !== definition.collectionPrefix) {
    throw new InvalidQueryError('query collectionPrefix does not match the index');
  }
  const fields = new Map(definition.fields.map((field) => [field.path, field]));
  const counter = { value: 0 };
  const where = query.where === undefined ? undefined : validateExpression(query.where, fields, 1, counter);
  let orderBy: QueryAst['orderBy'];
  if (query.orderBy !== undefined) {
    if (!Array.isArray(query.orderBy) || query.orderBy.length > MAX_SORT_FIELDS) {
      throw new InvalidQueryError(`orderBy must contain at most ${MAX_SORT_FIELDS} sort fields`);
    }
    requireDenseOwnArray(query.orderBy, 'orderBy', InvalidQueryError);
    orderBy = query.orderBy.map((clause) => {
      if (!isPlainRecord(clause)) throw new InvalidQueryError('sort clauses must be plain objects');
      requireOwnKeys(clause, ['path', 'direction'], 'sort clause', InvalidQueryError);
      rejectUnknownObjectKeys(clause, new Set(['path', 'direction']), 'sort clause', InvalidQueryError);
      validateFieldPath(clause.path, 'sort path', InvalidQueryError);
      if (!fields.has(clause.path)) throw new InvalidQueryError(`sort field is not indexed: ${clause.path}`);
      if (clause.direction !== 'asc' && clause.direction !== 'desc') {
        throw new InvalidQueryError('sort direction must be asc or desc');
      }
      return { path: clause.path, direction: clause.direction };
    });
  }
  if (query.first !== undefined &&
      (!Number.isSafeInteger(query.first) || query.first < 0 || query.first > MAX_FIRST)) {
    throw new InvalidQueryError(`first must be an integer from 0-${MAX_FIRST}`);
  }
  if (query.after !== undefined &&
      (typeof query.after !== 'string' || query.after.length === 0 || query.after.length > 32_768)) {
    throw new InvalidQueryError('after must be a bounded cursor string');
  }
  let select: string[] | undefined;
  if (query.select !== undefined) {
    if (!Array.isArray(query.select) || query.select.length > MAX_SELECT_FIELDS) {
      throw new InvalidQueryError('select must contain at most 64 fields');
    }
    requireDenseOwnArray(query.select, 'select', InvalidQueryError);
    const seen = new Set<string>();
    select = query.select.map((path) => {
      validateFieldPath(path, 'select path', InvalidQueryError);
      if (!fields.has(path)) throw new InvalidQueryError(`selected field is not indexed: ${path}`);
      if (seen.has(path)) throw new InvalidQueryError(`duplicate selected field: ${path}`);
      seen.add(path);
      return path;
    });
  }
  if (query.count !== undefined && query.count !== 'exact' && query.count !== 'none') {
    throw new InvalidQueryError('count must be exact or none');
  }
  if (query.allowScan !== undefined && typeof query.allowScan !== 'boolean') {
    throw new InvalidQueryError('allowScan must be boolean');
  }
  if (query.consistency !== undefined && query.consistency !== 'eventual' && query.consistency !== 'indexed') {
    throw new InvalidQueryError('consistency must be eventual or indexed');
  }
  return {
    ...query,
    ...(where ? { where } : {}),
    ...(orderBy ? { orderBy } : {}),
    ...(select ? { select } : {}),
  };
}

function validateExpression(
  expression: QueryExpression,
  fields: Map<string, IndexFieldDefinition>,
  depth: number,
  counter: { value: number },
): QueryExpression {
  if (!isPlainRecord(expression)) {
    throw new InvalidQueryError('query expressions must be plain objects');
  }
  if (depth > MAX_QUERY_DEPTH || ++counter.value > MAX_QUERY_NODES) {
    throw new InvalidQueryError('query expression exceeds complexity limits');
  }
  if (expression.kind === 'and' || expression.kind === 'or') {
    requireOwnKeys(
      expression,
      ['kind', 'expressions'],
      `${expression.kind} expression`,
      InvalidQueryError,
    );
    rejectUnknownObjectKeys(
      expression,
      new Set(['kind', 'expressions']),
      `${expression.kind} expression`,
      InvalidQueryError,
    );
    if (!Array.isArray(expression.expressions) || expression.expressions.length === 0) {
      throw new InvalidQueryError(`${expression.kind} expressions cannot be empty`);
    }
    requireDenseOwnArray(
      expression.expressions,
      `${expression.kind} expressions`,
      InvalidQueryError,
    );
    return {
      kind: expression.kind,
      expressions: expression.expressions.map((child) => validateExpression(child, fields, depth + 1, counter)),
    };
  }
  if (expression.kind !== 'field') throw new InvalidQueryError('unknown query expression kind');
  requireOwnKeys(
    expression,
    ['kind', 'path', 'operator', 'value'],
    'field expression',
    InvalidQueryError,
  );
  rejectUnknownObjectKeys(
    expression,
    new Set(['kind', 'path', 'operator', 'value']),
    'field expression',
    InvalidQueryError,
  );
  validateFieldPath(expression.path, 'query field path', InvalidQueryError);
  const field = fields.get(expression.path);
  if (!field) throw new InvalidQueryError(`query field is not indexed: ${expression.path}`);
  const operators: FilterOperator[] = ['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'prefix', 'in', 'contains'];
  if (!operators.includes(expression.operator)) throw new InvalidQueryError('unknown filter operator');
  if ((expression.operator === 'prefix' || expression.operator === 'contains') && field.type !== 'string') {
    throw new InvalidQueryError(`${expression.operator} requires a string field`);
  }
  if (expression.operator === 'in') {
    if (!Array.isArray(expression.value) || expression.value.length === 0 ||
        expression.value.length > MAX_IN_VALUES) {
      throw new InvalidQueryError(`in requires 1-${MAX_IN_VALUES} values`);
    }
    requireDenseOwnArray(expression.value, 'in values', InvalidQueryError);
    for (const value of expression.value) validateFilterValue(value, field);
  } else {
    validateFilterValue(expression.value, field);
  }
  return {
    ...expression,
    value: expression.operator === 'in'
      ? (expression.value as unknown[]).map((value) => normalizeQueryValue(value, field))
      : normalizeQueryValue(expression.value, field),
  };
}

function validateFilterValue(value: unknown, field: IndexFieldDefinition): void {
  const reason = invalidIndexedValueReason(value, { ...field, required: true });
  if (reason) throw new InvalidQueryError(`invalid ${field.type} value for ${field.path}`);
}

function normalizeQueryValue(value: unknown, field: IndexFieldDefinition): unknown {
  if (field.type !== 'date') return value;
  const timestamp = normalizeIndexScalar(value, field);
  return new Date(timestamp as number).toISOString();
}
