import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach } from 'vitest';

type DbModule = typeof import('../../db/index.js');

describe('stats proxy logs routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('../../trpc/index.js');

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.downstreamApiKeys).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  // usage.page 不包含快照截止时刻，避免 SQLite 默认时间与整秒查询重合。
  const createdAt = '2026-01-01 00:00:00';
  const page = (payload: object) => app.inject({ method: 'POST', url: '/api/trpc/usage.page', payload });
  const detail = (id: number) => app.inject({
    method: 'GET', url: '/api/trpc/usage.detail', query: { input: JSON.stringify({ id }) },
  });

  it('分离协议证据与原始报错，搜索不匹配隐藏的派发元信息', async () => {
    const errorMessage = '[downstream:/v1/responses] [upstream:/v1/messages] [usage:upstream]';
    const row = await db.insert(schema.proxyLogs).values({
      createdAt, modelRequested: 'observed-model', status: 'success',
      errorMessage: `[wire:1|responses|http|completed|/v1/messages,http,|/v1/messages,sse,body] ${errorMessage}`,
    }).returning().get();
    for (const response of [await page({}), await detail(row.id)]) {
      expect(response.statusCode).toBe(200);
      const body = response.json().result.data;
      expect(body.items?.[0] ?? body).toMatchObject({
        id: row.id, errorMessage, usageSource: 'upstream',
        protocol: {
          downstreamProtocol: 'responses', upstreamProtocol: 'messages', converted: true,
          dispatchCount: 2, retryReasons: ['body'], streamEndReason: 'completed',
        },
      });
    }
    for (const [search, count] of [['completed', 0], ['responses', 1], ['observed-model', 1]]) {
      const response = await page({ search });
      expect(response.json().result.data).toMatchObject({ total: count, summary: { totalCount: count } });
    }
  });

  it('无通道的失败也计入汇总，未知用量与真实零费用分开，历史凭据不出现在详情或筛选选项中', async () => {
    const [missing, zero] = await db.insert(schema.proxyLogs).values([
      { createdAt, modelRequested: 'missing', status: 'failed', httpStatus: 503, errorMessage: '[usage:unknown] Bearer fixture-secret',
        clientFamily: 'codex', totalTokens: null, promptTokens: null, completionTokens: null, estimatedCost: null },
      { createdAt, modelRequested: 'free', status: 'success', totalTokens: 0, estimatedCost: 0, clientFamily: 'Bearer fixture-secret' },
    ]).returning().all();
    const response = await page({});
    expect(response.json().result.data.summary).toMatchObject({
      totalCount: 2, failedCount: 1, successCount: 1, knownCostUsd: 0, knownTokens: 0,
      estimatedCost: null, totalTokens: null, unknownCostCount: 1, unknownTokenCount: 1,
    });
    await db.insert(schema.proxyLogs).values({ createdAt, modelRequested: 'other', status: 'success', clientFamily: 'generic' }).run();
    const clients = await app.inject({ method: 'GET', url: '/api/trpc/usage.clients' });
    expect(clients.json().result.data).toEqual([{ key: 'codex', label: 'Codex' }]);
    const record = await detail(missing.id);
    expect(record.json().result.data).toMatchObject({
      id: missing.id, accountId: null, siteId: null, siteName: null, username: null, accessType: 'unknown',
      channelId: null, status: 'failed', httpStatus: 503, totalTokens: null, estimatedCost: null, usageSource: 'unknown',
    });
    expect((await detail(zero.id)).json().result.data.estimatedCost).toBe(0);
    for (const result of [response, record, clients]) expect(result.body).not.toContain('fixture-secret');
  });

  it('列表不含计费明细，详情只交付已知的美元项目', async () => {
    const row = await db.insert(schema.proxyLogs).values({
      createdAt, status: 'success', estimatedCost: 0.25,
      billingDetails: JSON.stringify({ usage: { totalTokens: 20 }, breakdown: { totalCost: 0.25 }, key: 'fixture-secret' }),
    }).returning().get();
    expect((await page({})).json().result.data.items[0]).not.toHaveProperty('billingDetails');
    const response = await detail(row.id);
    expect(response.json().result.data.billingDetails).toMatchObject({ usage: { totalTokens: 20 }, breakdown: { totalCost: 0.25 } });
    expect(response.body).not.toContain('fixture-secret');
    expect((await detail(row.id + 1)).statusCode).toBe(404);
  });
});
