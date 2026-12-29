import '../../test-fixtures/isolatedDb.js';
import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { oauthRoutes } from './oauth.js';
import { isPublicApiRoute } from '../../desktop.js';

describe('oauth route registration', () => {
  const apps: Array<Awaited<ReturnType<typeof Fastify>>> = [];

  afterEach(async () => {
    await Promise.all(apps.splice(0).map((app) => app.close()));
  });

  it('registers oauth routes on a Fastify instance at runtime', async () => {
    const app = Fastify();
    apps.push(app);
    await app.register(oauthRoutes);

    await app.register((await import('./adminHttp.js')).adminHttpRoutes);
    await app.ready();
    expect(app.hasRoute({ method: 'GET', url: '/api/oauth/providers' })).toBe(true);
    expect(app.hasRoute({ method: 'GET', url: '/api/oauth/callback/:provider' })).toBe(true);
    for (const [method, url] of [
      ['POST', 'providers/codex/start'], ['POST', 'sessions/state/commit-identity'], ['POST', 'sessions/state/manual-callback'],
      ['POST', 'connections/1/rebind'], ['PATCH', 'connections/1/proxy'], ['POST', 'connections/1/quota/refresh'],
      ['POST', 'connections/quota/refresh-batch'], ['POST', 'import'], ['POST', 'route-units'],
      ['PATCH', 'route-units/1'], ['DELETE', 'route-units/1'],
    ] as const) {
      expect((await app.inject({ method, url: '/api/oauth/' + url })).statusCode).toBe(404);
    }
    for (const url of ['sessions/provider-state', 'connections?view=management']) {
      expect((await app.inject('/api/oauth/' + url)).statusCode).toBe(400);
    }
    expect((await app.inject({ method: 'DELETE', url: '/api/oauth/connections/1' })).statusCode).toBe(400);
  });

  it('treats oauth callback route as a public desktop API route', () => {
    expect(isPublicApiRoute('/api/oauth/callback/codex')).toBe(true);
    expect(isPublicApiRoute('/api/oauth/callback/claude')).toBe(true);
    expect(isPublicApiRoute('/api/oauth/providers')).toBe(false);
  });
});
