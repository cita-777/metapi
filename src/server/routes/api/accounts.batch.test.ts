import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq, sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { refreshBalanceMock } = vi.hoisted(() => ({
  refreshBalanceMock: vi.fn(),
}));

vi.mock('../../services/balanceService.js', () => ({
  refreshBalance: refreshBalanceMock,
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts batch routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let routes: typeof import('../../services/routeRefreshWorkflow.js');

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
    routes = await import('../../services/routeRefreshWorkflow.js');
  });

  afterEach(() => { vi.restoreAllMocks(); });

  beforeEach(async () => {
    refreshBalanceMock.mockReset();
    refreshBalanceMock.mockImplementation(async (id: number) => {
      if (id === 999) return null;
      return { id, balance: 12.5 };
    });
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();

    await db.insert(schema.sites).values({
      id: 1,
      name: 'site-1',
      url: 'https://site-1.example.com',
      platform: 'new-api',
    }).run();

    await db.insert(schema.accounts).values([
      {
        id: 1,
        siteId: 1,
        username: 'alpha',
        accessToken: 'session-alpha',
        status: 'active',
      },
      {
        id: 2,
        siteId: 1,
        username: 'beta',
        accessToken: 'session-beta',
        status: 'active',
      },
    ]).run();
  });

  async function batch(action: string, ids: number[]) {
    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.batch', payload: { ids, action },
    });
    expect(response.statusCode).toBe(200);
    return response.json().result.data;
  }

  it.each(['enable', 'disable'])('批量 %s 后重建失败，重试只同步路由，不重复写入状态', async (action) => {
    const enable = action === 'enable';
    await db.update(schema.accounts).set({
      status: enable ? 'disabled' : 'active', accessToken: '', apiToken: 'mock-key',
    }).where(eq(schema.accounts.id, 1)).run();
    await db.insert(schema.modelAvailability).values({ accountId: 1, modelName: 'mock-model', available: true }).run();
    await routes.rebuildRoutesOnly();
    const channels = () => db.select({ accountId: schema.routeChannels.accountId }).from(schema.routeChannels).all();
    const rebuild = vi.spyOn(routes, 'rebuildRoutesBestEffort').mockResolvedValueOnce(false);

    expect((await batch(action, [1])).items).toMatchObject([{ id: 1, write: 'updated', sync: 'failed' }]);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, 1)).get())
      .toMatchObject({ status: enable ? 'active' : 'disabled' });
    expect(await channels()).toEqual(enable ? [] : [{ accountId: 1 }]);

    await db.run(sql`CREATE TEMP TRIGGER reject_status_write BEFORE UPDATE OF status ON accounts
      BEGIN SELECT RAISE(ABORT, 'unexpected status write'); END`);
    try {
      const retry = await batch(action, [1]);
      expect(retry.items).toEqual([{ id: 1, write: 'unchanged', sync: 'succeeded' }]);
      expect(await channels()).toEqual(enable ? [{ accountId: 1 }] : []);
      expect(rebuild).toHaveBeenCalledTimes(2);
    } finally {
      await db.run(sql`DROP TRIGGER reject_status_write`);
    }
  });

  it('混合批量只重建一次，已处于目标状态的连接也收到同步结果，失败项不参与', async () => {
    await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, 1)).run();
    const rebuild = vi.spyOn(routes, 'rebuildRoutesBestEffort').mockResolvedValueOnce(false);
    const result = await batch('enable', [1, 2, 999]);
    expect(result.items).toMatchObject([
      { id: 1, write: 'updated', sync: 'failed', syncReason: '资源已保存，路由重建失败' },
      { id: 2, write: 'unchanged', sync: 'failed', syncReason: '资源已保存，路由重建失败' },
      { id: 999, write: 'failed', sync: 'notRequired' },
    ]);
    expect(result.summary).toMatchObject({ updated: 1, unchanged: 1, failed: 1, syncFailed: 2, syncNotRequired: 1 });
    expect(rebuild).toHaveBeenCalledOnce();
  });

  it('启用过期连接被拒绝，整批失败时不重建路由', async () => {
    await db.update(schema.accounts).set({ status: 'expired' }).where(eq(schema.accounts.id, 1)).run();
    const rebuild = vi.spyOn(routes, 'rebuildRoutesBestEffort');
    expect((await batch('enable', [1])).items).toMatchObject([
      { id: 1, write: 'failed', reason: '凭据已失效，请先更新凭据', sync: 'notRequired' },
    ]);
    expect(rebuild).not.toHaveBeenCalled();
  });

  it('refreshes balance for selected accounts and reports failures', async () => {
    const rebuild = vi.spyOn(routes, 'rebuildRoutesBestEffort');
    const result = await batch('refreshBalance', [1, 2, 999]);
    expect(result.items).toMatchObject([
      { id: 1, write: 'updated' }, { id: 2, write: 'updated' }, { id: 999, write: 'failed' },
    ]);
    expect(result.summary.syncNotRequired).toBe(3);
    expect(rebuild).not.toHaveBeenCalled();
    expect(refreshBalanceMock).toHaveBeenCalledTimes(3);
  });

  it('rejects invalid accounts batch action', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.batch',
      payload: {
        ids: [1],
        action: 'nope',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('rejects batch payloads whose ids include non-number values', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.batch',
      payload: {
        ids: [1, '2'],
        action: 'enable',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });
});
