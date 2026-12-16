/**
 * @jest-environment jsdom
 */
import { afterEach, describe, expect, test } from '@jest/globals';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { IndexManager } from './index-manager.js';
import { useDefineIndexes, useIndexQuery } from './react.js';
import { IndexDefinition, QueryAst, QueryAstResult } from './types.js';

type Listener = (result: QueryAstResult<Record<string, unknown>> | undefined) => void;

function fakeManager() {
  const subscriptions: Array<{ options: QueryAst; listener: Listener; active: boolean }> = [];
  const manager = {
    subscribe(options: QueryAst, listener: Listener) {
      const subscription = { options, listener, active: true };
      subscriptions.push(subscription);
      return () => {
        subscription.active = false;
      };
    },
  } as unknown as IndexManager<unknown>;
  return { manager, subscriptions };
}

function resultWithCount(value: number): QueryAstResult<Record<string, unknown>> {
  return {
    documents: [],
    count: { kind: 'verified', value },
    pageInfo: { hasMore: false },
    coverage: { level: 'local-tracked', partial: false, reasons: [] },
  } as unknown as QueryAstResult<Record<string, unknown>>;
}

const allItems: QueryAst = { version: 2, count: 'exact', allowScan: true, indexName: 'items' };

describe('useIndexQuery', () => {
  afterEach(() => {
    cleanup();
  });

  test('returns undefined until the subscription emits and then the result', () => {
    const { manager, subscriptions } = fakeManager();
    const { result } = renderHook(() => useIndexQuery(manager, allItems));

    expect(result.current).toBeUndefined();
    expect(subscriptions).toHaveLength(1);

    const emitted = resultWithCount(2);
    act(() => subscriptions[0].listener(emitted));

    expect(result.current).toBe(emitted);
  });

  test('returns undefined again when the target index is removed', () => {
    const { manager, subscriptions } = fakeManager();
    const { result } = renderHook(() => useIndexQuery(manager, allItems));
    act(() => subscriptions[0].listener(resultWithCount(2)));

    act(() => subscriptions[0].listener(undefined));

    expect(result.current).toBeUndefined();
  });

  test('drops the previous result and resubscribes when the query changes', () => {
    const { manager, subscriptions } = fakeManager();
    const { result, rerender } = renderHook(
      ({ options }) => useIndexQuery(manager, options),
      { initialProps: { options: allItems } },
    );
    act(() => subscriptions[0].listener(resultWithCount(2)));

    const filtered: QueryAst = {
      ...allItems,
      where: { kind: 'field', path: 'priority', operator: 'gte', value: 5 },
    };
    rerender({ options: filtered });

    expect(result.current).toBeUndefined();
    expect(subscriptions).toHaveLength(2);
    expect(subscriptions[0].active).toBe(false);
    expect(subscriptions[1].options).toEqual(filtered);

    const emitted = resultWithCount(1);
    act(() => subscriptions[1].listener(emitted));
    expect(result.current).toBe(emitted);
  });

  test('keeps the subscription when rerendered with an equal query', () => {
    const { manager, subscriptions } = fakeManager();
    const { result, rerender } = renderHook(
      ({ options }) => useIndexQuery(manager, options),
      { initialProps: { options: allItems } },
    );
    const emitted = resultWithCount(2);
    act(() => subscriptions[0].listener(emitted));

    rerender({ options: { ...allItems } });

    expect(subscriptions).toHaveLength(1);
    expect(result.current).toBe(emitted);
  });

  test('keeps the subscription when rerendered with an equal query in different key order', () => {
    const { manager, subscriptions } = fakeManager();
    const { result, rerender } = renderHook(
      ({ options }) => useIndexQuery(manager, options),
      { initialProps: { options: allItems } },
    );
    const emitted = resultWithCount(2);
    act(() => subscriptions[0].listener(emitted));

    rerender({
      options: {
        indexName: 'items',
        allowScan: true,
        count: 'exact',
        version: 2,
      },
    });

    expect(subscriptions).toHaveLength(1);
    expect(result.current).toBe(emitted);
  });

  test('unsubscribes on unmount', () => {
    const { manager, subscriptions } = fakeManager();
    const { unmount } = renderHook(() => useIndexQuery(manager, allItems));

    unmount();

    expect(subscriptions[0].active).toBe(false);
  });
});

describe('useDefineIndexes', () => {
  afterEach(() => {
    cleanup();
  });

  test('defines indexes on mount, redefines when fields change under the same name, and removes on unmount', async () => {
    const definitions = new Map<string, IndexDefinition>();
    const events: string[] = [];
    const manager = {
      async defineIndex(definition: IndexDefinition) {
        events.push(`define:${definition.name}:${definition.generation ?? 'default'}`);
        definitions.set(definition.name, definition);
      },
      async removeIndex(name: string) {
        events.push(`remove:${name}`);
        definitions.delete(name);
      },
    } as unknown as IndexManager<unknown>;
    const v1: IndexDefinition = {
      version: 2,
      name: 'items',
      collectionPrefix: '/items/',
      fields: [{ path: 'title', type: 'string' }],
    };
    const v2: IndexDefinition = {
      version: 2,
      name: 'items',
      collectionPrefix: '/items/',
      fields: [
        { path: 'title', type: 'string' },
        { path: 'priority', type: 'number' },
      ],
      generation: 'v2',
    };

    const { result, rerender, unmount } = renderHook(
      ({ defs }) => useDefineIndexes(manager, defs),
      { initialProps: { defs: [v1] } },
    );

    await waitFor(() => expect(result.current).toBe(true));
    expect(definitions.get('items')).toEqual(v1);

    rerender({ defs: [v2] });

    await waitFor(() => {
      expect(result.current).toBe(true);
      expect(definitions.get('items')).toEqual(v2);
    });
    expect(events).toEqual(['define:items:default', 'remove:items', 'define:items:v2']);

    unmount();
    await waitFor(() => expect(definitions.size).toBe(0));
    expect(events).toEqual(['define:items:default', 'remove:items', 'define:items:v2', 'remove:items']);
  });

  test('removes an index when unmounted while defineIndex is still in flight', async () => {
    const definitions = new Map<string, IndexDefinition>();
    let resolveDefine!: () => void;
    const defineStarted = new Promise<void>((resolve) => {
      resolveDefine = resolve;
    });
    let releaseDefine!: () => void;
    const defineGate = new Promise<void>((resolve) => {
      releaseDefine = resolve;
    });
    const manager = {
      async defineIndex(definition: IndexDefinition) {
        resolveDefine();
        await defineGate;
        definitions.set(definition.name, definition);
      },
      async removeIndex(name: string) {
        definitions.delete(name);
      },
    } as unknown as IndexManager<unknown>;
    const def: IndexDefinition = {
      version: 2,
      name: 'inflight',
      collectionPrefix: '/inflight/',
      fields: [{ path: 'title', type: 'string' }],
    };

    const { unmount } = renderHook(() => useDefineIndexes(manager, [def]));
    await defineStarted;
    unmount();
    releaseDefine();

    await waitFor(() => expect(definitions.size).toBe(0));
  });

  test('defineIndex notifies index subscribers when initialization completes', async () => {
    const manager = new IndexManager<Record<string, unknown>>(
      new MemoryIndexStorage(),
      (doc) => doc,
    );
    const listener = jest.fn();
    const unsubscribe = manager.subscribe(listener);
    await manager.defineIndex({
      version: 2,
      name: 'notified',
      collectionPrefix: '/notified/',
      fields: [{ path: 'title', type: 'string' }],
    });
    expect(listener).toHaveBeenCalledTimes(1);
    unsubscribe();
  });
});
