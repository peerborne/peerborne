import { useEffect, useMemo, useState } from 'react';
import { IndexManager } from './index-manager.js';
import {
  canonicalIndexDefinitionString,
  canonicalJsonString,
  resolvedStorageMode,
  validateIndexDefinition,
} from './query-ast.js';
import { IndexDefinition, QueryAst, QueryAstResult } from './types.js';

const managerDefinitionQueues = new WeakMap<
  IndexManager<unknown>,
  Map<string, Promise<void>>
>();

function enqueueManagerIndexOp(
  manager: IndexManager<unknown>,
  indexName: string,
  operation: () => Promise<void>,
): Promise<void> {
  let byName = managerDefinitionQueues.get(manager);
  if (!byName) {
    byName = new Map();
    managerDefinitionQueues.set(manager, byName);
  }
  const previous = byName.get(indexName) ?? Promise.resolve();
  const next = previous.then(operation, operation);
  const settled = next.then(() => undefined, () => undefined);
  byName.set(indexName, settled);
  void settled.then(() => {
    if (byName?.get(indexName) === settled) {
      byName.delete(indexName);
    }
  });
  return next;
}

function serializeIndexDefinitionKey(definition: IndexDefinition): string {
  try {
    const normalized = validateIndexDefinition(definition);
    return `${canonicalIndexDefinitionString(normalized)}:${resolvedStorageMode(normalized)}`;
  } catch {
    return canonicalJsonString(definition);
  }
}

/**
 * React hook that subscribes to live index query results.
 * Re-runs the query when the result set changes and when options change.
 *
 * @param manager The IndexManager to query against.
 * @param options Current query AST (predicate, ordering, cursor, and projection).
 * @returns The current result, or undefined while the initial query is pending.
 */
export function useIndexQuery(
  manager: IndexManager<unknown>,
  options: QueryAst,
): QueryAstResult<Record<string, unknown>> | undefined {
  const [result, setResult] = useState<QueryAstResult<Record<string, unknown>>>();

  const serializedOptions = useMemo(() => canonicalJsonString(options), [options]);

  useEffect(() => {
    setResult(undefined);
    const unsub = manager.subscribe(options, (newResult) => {
      setResult(newResult);
    });

    return unsub;
    // Re-subscribe when serialized options change
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [manager, serializedOptions]);

  return result;
}

/**
 * React hook that defines indexes on mount and removes them on unmount.
 * Returns `true` once all index definitions have been registered.
 *
 * @param manager The IndexManager to define indexes on.
 * @param definitions Array of index definitions to register.
 * @returns Whether all indexes have been defined.
 */
export function useDefineIndexes(
  manager: IndexManager<unknown>,
  definitions: IndexDefinition[],
): boolean {
  const [ready, setReady] = useState(false);
  const serializedDefs = useMemo(
    () => definitions.map(serializeIndexDefinitionKey).join('|'),
    [definitions],
  );

  useEffect(() => {
    const names: string[] = [];
    let cancelled = false;
    setReady(false);

    (async () => {
      let allSucceeded = true;
      for (const def of definitions) {
        if (cancelled) return;
        try {
          await enqueueManagerIndexOp(manager, def.name, async () => {
            if (cancelled) return;
            names.push(def.name);
            try {
              await manager.defineIndex(def);
            } catch (err) {
              const idx = names.lastIndexOf(def.name);
              if (idx !== -1) names.splice(idx, 1);
              throw err;
            }
          });
        } catch (err) {
          allSucceeded = false;
          console.warn(`useDefineIndexes: failed to define index "${def.name}"`, err);
        }
      }
      if (!cancelled && allSucceeded) {
        setReady(true);
      }
    })();

    return () => {
      cancelled = true;
      for (const name of names) {
        void enqueueManagerIndexOp(manager, name, async () => {
          await manager.removeIndex(name);
        }).catch((err) => {
          console.warn(`useDefineIndexes: failed to remove index "${name}"`, err);
        });
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [manager, serializedDefs]);

  return ready;
}
