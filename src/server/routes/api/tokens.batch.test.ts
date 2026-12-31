import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('逐项路由和通道命令', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let seedId = 0;

  const nextId = () => {
    seedId += 1;
    return seedId;
  };

  const seedChannel = async (options: { priority: number; weight: number; manualOverride?: boolean }) => {
    const id = nextId();
    const site = await db.insert(schema.sites).values({
      name: `site-${id}`,
      url: `https://example.com/${id}`,
      platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: `access-token-${id}`,
      apiToken: `api-token-${id}`,
    }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: `gpt-4o-${id}`,
      enabled: true,
    }).returning().get();

    return await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      priority: options.priority,
      weight: options.weight,
      manualOverride: options.manualOverride ?? false,
    }).returning().get();
  };

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('../../trpc/index.js');

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  const send = (name: string, payload: object) =>
    app.inject({ method: 'POST', url: '/api/trpc/routes.' + name, payload });

  it.each([{}, { updates: [] }, { updates: [{ id: '1', priority: 1 }] },
    { updates: [{ id: 1, priority: null }] }, { updates: [{ id: 1, priority: 1.5 }] },
    { updates: [{ id: 1, enabled: false, extra: true }] },
  ])('拒绝无效通道更新 %j', async payload => {
    expect((await send('updateChannels', payload)).statusCode).toBe(400);
  });

  it('批量排序只改确认的通道，重复 ID 保留首个配置，保留权重', async () => {
    const a = await seedChannel({ priority: 9, weight: 17 });
    const b = await seedChannel({ priority: 8, weight: 23 });
    const response = await send('updateChannels', { updates: [
      { id: a.id, priority: 3 }, { id: b.id, priority: 0 }, { id: a.id, priority: 7 },
      { id: b.id + 10, priority: 2 },
    ] });
    expect(response.json().result.data.result.items).toMatchObject([
      { id: a.id, write: 'updated' }, { id: b.id, write: 'updated' },
      { id: b.id + 10, write: 'failed', reason: 'channelNotFound' },
    ]);
    const rows = await db.select().from(schema.routeChannels).orderBy(schema.routeChannels.id).all();
    expect(rows).toMatchObject([
      { id: a.id, priority: 3, weight: 17, manualOverride: true },
      { id: b.id, priority: 0, weight: 23, manualOverride: true },
    ]);
  });

  it('拒绝非法或超过 500 个不同 ID 的请求，整批不写入。合法混合批次按输入顺序确认', async () => {
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'a', enabled: true }).returning().get();
    const other = await db.insert(schema.tokenRoutes).values({ modelPattern: 'b', enabled: false }).returning().get();
    const ids = Array.from({ length: 501 }, (_, i) => route.id + i);
    for (const selection of [[], ids, [route.id, '1'], [0], [-1], [2.1], [Number.MAX_SAFE_INTEGER + 1]]) {
      expect((await send('setEnabled', { ids: selection, enabled: false })).statusCode).toBe(400);
    }
    expect((await send('decisions', { routeIds: ids })).statusCode).toBe(400);
    expect((await send('retrySync', { ids })).statusCode).toBe(400);
    expect((await send('updateChannels', { updates: ids.map(id => ({ id, enabled: false })) })).statusCode).toBe(400);
    expect(await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, route.id)).get())
      .toMatchObject({ enabled: true });
    const response = await send('setEnabled', { ids: [route.id, ...ids.slice(0, 500)], enabled: false });
    expect(response.json().result.data.result.summary).toMatchObject({ total: 500, updated: 1, unchanged: 1, failed: 498 });
    expect(response.json().result.data.result.items.slice(0, 3)).toEqual([
      { id: route.id, write: 'updated', sync: 'notRequired' },
      { id: other.id, write: 'unchanged', sync: 'notRequired' },
      { id: route.id + 2, write: 'failed', reason: 'routeNotFound', sync: 'notRequired' },
    ]);
    expect((await send('setEnabled', { ids: [route.id], enabled: true })).json().result.data.result.summary.updated).toBe(1);
  });

  it('通过管理入口校验匹配表达式，版本不一致时保留当前规则', async () => {
    const match = await app.inject({ method: 'POST', url: '/api/trpc/routes.matchModels',
      headers: { 'content-type': 'application/json' }, payload: JSON.stringify('re:[') });
    expect(match.json().result.data).toEqual({ matches: [], error: '无效或不支持的正则表达式' });
    const { id } = await db.insert(schema.tokenRoutes).values({ modelPattern: 'a' }).returning().get();
    const stale = { id, expectedUpdatedAt: '2020-01-01 00:00:00' };
    for (const response of [await send('update', { ...stale, modelPattern: 'b' }), await send('remove', stale)]) {
      expect(response.json().result.data.result.items).toEqual([{ id, write: 'failed', reason: 'routeChanged', sync: 'notRequired' }]);
    }
    expect(await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, id)).get())
      .toMatchObject({ modelPattern: 'a' });
  });

  it('拒绝已退役的等待参数和批量动作别名', async () => {
    expect((await send('rebuild', { wait: true })).statusCode).toBe(400);
    expect((await send('setEnabled', { ids: [1], action: 'enable' })).statusCode).toBe(400);
  });
});
