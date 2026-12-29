import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq, sql } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('sites batch routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('enables system proxy for selected sites and reports failures', async () => {
    await db.insert(schema.sites).values([
      {
        id: 1,
        name: 'site-1',
        url: 'https://site-1.example.com',
        platform: 'new-api',
        useSystemProxy: false,
      },
      {
        id: 2,
        name: 'site-2',
        url: 'https://site-2.example.com',
        platform: 'new-api',
        useSystemProxy: false,
      },
    ]).run();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/sites.batch',
      payload: {
        scope: 'ordinary',
        ids: [1, 2, 1, 999],
        action: 'enableSystemProxy',
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data;
    expect(body.items).toMatchObject([{ id: 1, write: 'updated' }, { id: 2, write: 'updated' }, { id: 999, write: 'failed' }]);
    expect(body.summary).toMatchObject({ total: 3, updated: 2, failed: 1 });
    const rows = await db.select().from(schema.sites).all();
    expect(rows.every((row) => row.useSystemProxy === true)).toBe(true);
  });

  it('rolls back a status change when the related account update fails', async () => {
    const id = 3;
    await db.insert(schema.sites).values({ id, name: 'rollback-site', url: 'https://rollback-site.example.test', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values({ siteId: id, accessToken: '', status: 'active' }).run();
    await db.run(sql`CREATE TRIGGER reject_account_disable BEFORE UPDATE OF status ON accounts
      WHEN NEW.status = 'disabled' BEGIN SELECT RAISE(ABORT, 'account update rejected'); END`);
    try {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [id], action: 'disable' } });
      expect(response.json().result.data.items).toMatchObject([{ id, write: 'failed', reason: '批量操作失败' }]);
      expect(response.body).not.toContain('account update rejected');
      expect((await app.inject(`/api/sites/${id}`)).json()).toMatchObject({ status: 'active' });
      expect(await db.select({ status: schema.accounts.status }).from(schema.accounts).where(eq(schema.accounts.siteId, id)).get())
        .toEqual({ status: 'active' });
    } finally {
      await db.run(sql`DROP TRIGGER reject_account_disable`);
    }
    const retry = await app.inject({ method: 'POST', url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [id], action: 'disable' } });
    expect(retry.json().result.data.items).toMatchObject([{ id, write: 'updated' }]);
    expect((await app.inject(`/api/sites/${id}`)).json()).toMatchObject({ status: 'disabled' });
    expect(await db.select({ status: schema.accounts.status }).from(schema.accounts).where(eq(schema.accounts.siteId, id)).get())
      .toEqual({ status: 'disabled' });
  });

  it('rejects invalid sites batch action', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/sites.batch',
      payload: {
        scope: 'ordinary',
        ids: [1],
        action: 'nope',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('rejects non-number site ids at the route boundary', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/sites.batch',
      payload: {
        scope: 'ordinary',
        ids: ['1'],
        action: 'enable',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('删除站点和批量删除站点后会移除没有通道的路由', async () => {
    const seedSiteWithRoute = async (name: string, model: string) => {
      const site = await db.insert(schema.sites).values({
        name,
        url: `https://${name}.example.test`,
        platform: 'new-api',
      }).returning().get();
      const account = await db.insert(schema.accounts).values({
        siteId: site.id,
        accessToken: '',
        apiToken: 'sk-test',
        status: 'active',
        extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
      }).returning().get();
      await db.insert(schema.modelAvailability).values({
        accountId: account.id,
        modelName: model,
        available: true,
      }).run();
      const route = await db.insert(schema.tokenRoutes).values({
        modelPattern: model,
        enabled: true,
      }).returning().get();
      await db.insert(schema.routeChannels).values({
        routeId: route.id,
        accountId: account.id,
        tokenId: null,
        priority: 0,
        weight: 10,
        enabled: true,
      }).run();
      return { site, route };
    };

    const single = await seedSiteWithRoute('single-del', 'model-single');
    const delResp = await app.inject({ method: 'POST', url: '/api/trpc/sites.remove', payload: { id: single.site.id } });
    expect(delResp.statusCode).toBe(200);
    expect(await db.select().from(schema.tokenRoutes).all()).toEqual([]);

    const batchOne = await seedSiteWithRoute('batch-del', 'model-batch');
    const batchResp = await app.inject({
      method: 'POST',
      url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [batchOne.site.id], action: 'delete' },
    });
    expect(batchResp.statusCode).toBe(200);
    expect(await db.select().from(schema.tokenRoutes).all()).toEqual([]);
  });
});
