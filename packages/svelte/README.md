# `@peerborne/svelte`

Version 0.1.0 is alpha software, not production-ready. Packages ship one ESM build, with native CommonJS `require()` interoperability on Node.js 26.13.1 or newer.

Svelte readable bindings over `@peerborne/store`. The binding uses only `readable` from `svelte/store` and supports
Svelte 4 and 5. The example below uses Svelte 5 runes.

```svelte
<script>
  import { peerborneReadable } from '@peerborne/svelte';
  let { store } = $props();
  const snapshot = $derived(peerborneReadable(store));
</script>

<p>{$snapshot.status}</p>
```

The readable retains the shared document while browser subscribers exist and
releases it after the final unsubscribe. Reading the store during server
rendering returns the idle snapshot without starting a node or document. Make
mutations through the original `store.change` and await its promise.

For SvelteKit, create browser sessions in `onMount` and release them on teardown.
This repository tests readable behavior on the server and a compiled Svelte
browser example; a complete SvelteKit application is not an acceptance target
yet.

See the [framework guide](https://peerborne.io/cookbook/framework-integrations/)
and [runnable component](https://github.com/peerborne/peerborne/blob/main/examples/integrations/src/App.svelte). MIT
licensed; not production-ready.
