import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('monitor routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./monitor.js');

    app = await createRouteApp(routesModule.monitorRoutes);
  });

  beforeEach(async () => {
    await db.delete(schema.settings).run();
  });

  it('rejects malformed monitor config payloads at the route boundary', async () => {
    const response = await app.inject({
      method: 'PUT',
      url: '/api/monitor/config',
      payload: {
        ldohCookie: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({
      success: false,
      message: 'Invalid ldohCookie. Expected string or null.',
    });
  });

  it('accepts null monitor cookie payloads and clears the stored cookie', async () => {
    const saveResponse = await app.inject({
      method: 'PUT',
      url: '/api/monitor/config',
      payload: {
        ldohCookie: 'ld_auth_session=abcdefghijklmnopqrstuvwxyz',
      },
    });
    expect(saveResponse.statusCode).toBe(200);

    const clearResponse = await app.inject({
      method: 'PUT',
      url: '/api/monitor/config',
      payload: {
        ldohCookie: null,
      },
    });

    expect(clearResponse.statusCode).toBe(200);
    expect(clearResponse.json()).toMatchObject({
      success: true,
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
      method: 'PUT',
      url: '/api/monitor/config',
      payload: { ldohCookie: secret },
    });
    const config = await app.inject({ method: 'GET', url: '/api/monitor/config' });
    expect(config.json()).toEqual({ ldohCookieConfigured: true, ldohCookieMasked: 'abcdef****wxyz' });
    expect(config.body).not.toContain(secret);

    const startedAt = Date.now();
    const session = await app.inject({ method: 'POST', url: '/api/monitor/session' });
    expect(session.headers['set-cookie']).toContain('HttpOnly; SameSite=Lax; Max-Age=7200');
    expect(session.json()).toMatchObject({ success: true });
    const expiresAt = Date.parse(session.json<{ expiresAt: string }>().expiresAt);
    expect(expiresAt).toBeGreaterThanOrEqual(startedAt + 7200_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + 7200_000);
  });

});
