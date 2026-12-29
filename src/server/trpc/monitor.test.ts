import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');

describe('monitor routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const { registerAdminRpc } = await import('./index.js');

    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.settings).run();
  });

  it('rejects malformed monitor config payloads at the route boundary', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/monitor.save',
      payload: {
        ldohCookie: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data).toMatchObject({
      code: 'BAD_REQUEST',
    });
  });

  it('accepts null monitor cookie payloads and clears the stored cookie', async () => {
    const saveResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/monitor.save',
      payload: {
        ldohCookie: 'ld_auth_session=abcdefghijklmnopqrstuvwxyz',
      },
    });
    expect(saveResponse.statusCode).toBe(200);

    const clearResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/monitor.save',
      payload: {
        ldohCookie: null,
      },
    });

    expect(clearResponse.statusCode).toBe(200);
    expect(clearResponse.json().result.data).toMatchObject({
      ldohCookieConfigured: false,
    });

    const saved = await db.select().from(schema.settings)
      .where(eq(schema.settings.key, 'monitor_ldoh_cookie'))
      .get();
    expect(saved?.value).toBe('""');
  });

  it('returns masked configuration and the expiry of the HttpOnly monitor session', async () => {
    const secret = 'abcdefghijklmnopqrstuvwxyz';
    await app.inject({
      method: 'POST',
      url: '/api/trpc/monitor.save',
      payload: { ldohCookie: secret },
    });
    const config = await app.inject({ method: 'GET', url: '/api/trpc/monitor.settings' });
    expect(config.json().result.data).toEqual({ ldohCookieConfigured: true, ldohCookieMasked: 'abcdef****wxyz' });
    expect(config.body).not.toContain(secret);

    const startedAt = Date.now();
    const session = await app.inject({ method: 'POST', url: '/api/trpc/monitor.session', payload: {} });
    expect(session.headers['set-cookie']).toContain('HttpOnly; SameSite=Lax; Max-Age=7200');
    expect(session.statusCode).toBe(200);
    const expiresAt = Date.parse(session.json().result.data.expiresAt);
    expect(expiresAt).toBeGreaterThanOrEqual(startedAt + 7200_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + 7200_000);
    for (let i = 1; i < 10; ++i) {
      expect((await app.inject({ method: 'POST', url: '/api/trpc/monitor.session', payload: {} })).statusCode).toBe(200);
    }
    const limited = await app.inject({ method: 'POST', url: '/api/trpc/monitor.session', payload: {} });
    expect(limited.statusCode).toBe(429);
    expect(limited.headers['set-cookie']).toBeUndefined();
  });

});
