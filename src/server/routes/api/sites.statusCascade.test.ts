import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('sites status cascade', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    app = await createRouteApp(async server => {
      await server.register((await import('./adminHttp.js')).adminHttpRoutes);
      await server.register((await import('../../trpc/index.js')).registerAdminRpc);
    });
  });

  beforeEach(async () => {
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('配置补丁保留连接开关，普通站点显式批量启停仍联动连接', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'status-site',
      url: 'https://status-site.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'status-user',
      accessToken: 'access-token',
      status: 'active',
    }).returning().get();

    const manuallyDisabled = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'paused', accessToken: 'unused', status: 'disabled',
    }).returning().get();
    for (const status of ['disabled', 'active'] as const) {
      const patch = await app.inject({
        method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', status },
      });
      expect(patch.json()).toEqual({ id: site.id, status });
      expect(await db.select().from(schema.accounts).orderBy(schema.accounts.id).all()).toEqual([account, manuallyDisabled]);
    }
    const batch = (action: 'disable' | 'enable') => app.inject({
      method: 'POST', url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [site.id], action },
    });
    expect((await batch('disable')).statusCode).toBe(200);
    const disabledAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(disabledAccount?.status).toBe('disabled');

    expect((await batch('enable')).statusCode).toBe(200);
    const enabledAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(enabledAccount?.status).toBe('active');
  });
});
