import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import { apiReferenceOutput } from './lib/api-reference.mjs';

export const onRequest = defineRouteMiddleware(({ locals }) => {
  const route = locals.starlightRoute;
  if (!route.id.startsWith(`${apiReferenceOutput}/`)) return;

  route.head.push({
    tag: 'meta',
    attrs: { name: 'robots', content: 'noindex' },
  });
});
