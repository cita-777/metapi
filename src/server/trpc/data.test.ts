import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { createAdminAuthHook } from '../middleware/apiPath.js';
import { isPublicApiRoute } from '../desktop.js';
import { spaFallback } from '../middleware/spaFallback.js';
import { responseCompressionHook } from '../middleware/responseCompression.js';
import { resetRequestRateLimitStore } from '../middleware/requestRateLimit.js';

const headers = { authorization: 'Bearer fixture-admin' };
let app: FastifyInstance;
let database: typeof import('../db/index.js');

beforeAll(async () => {
  database = await migrateTestDb();
  const { config } = await import('../config.js');
  config.authToken = 'fixture-admin';
  const { authMiddleware } = await import('../middleware/auth.js');
  app = await createRouteApp();
  app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
  app.addHook('onSend', responseCompressionHook);
  await app.register((await import('./index.js')).registerAdminRpc);
  app.setNotFoundHandler(spaFallback);
});
afterEach(() => { vi.restoreAllMocks(); resetRequestRateLimitStore(); });

const invoke = (procedure: string, payload: object) =>
  app.inject({ method: 'POST', url: '/api/trpc/' + procedure, payload, headers });

it('旧地址均不再提供管理操作或返回 SPA', async () => {
  const paths = {
    GET: [
      'events', 'events/count', 'site-announcements', 'site-announcements/1', 'models/marketplace', 'models/token-candidates',
      ...['dashboard', 'resource-counts', 'dashboard-resources', 'routing-insights', 'proxy-logs', 'proxy-logs/export',
        'proxy-logs/1', 'proxy-debug/traces', 'proxy-debug/traces/1', 'site-distribution', 'site-trend', 'model-by-site']
        .map(name => 'stats/' + name),
    ],
    POST: ['search', 'site-announcements/sync', 'models/check/1',
      ...['events', 'site-announcements'].flatMap(kind => ['read-batch', '1/read', 'read-all'].map(action => kind + '/' + action))],
    DELETE: ['events', 'site-announcements'],
  } as const;
  for (const method of ['GET', 'POST', 'DELETE'] as const) {
    for (const path of paths[method]) {
      const response = await app.inject({ method, url: '/api/' + path, headers });
      expect(response.statusCode, path).toBe(404);
      expect(response.json()).toEqual({ error: '接口不存在' });
    }
  }
});

it('查询、汇总和流式 CSV 固定同一个截止点、时区与美元金额，写入和导出都受鉴权保护', async () => {
  for (const procedure of ['usage.page', 'usage.export', 'messages.clear', 'catalog.refresh', 'search']) {
    const rejected = await app.inject({ method: 'POST', url: '/api/trpc/' + procedure, payload: {} });
    expect(rejected.statusCode).toBe(401);
  }
  vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-11-03T00:00:00Z'));
  const { db, schema } = database;
  const row = { createdAt: '2026-11-01 08:30:00', modelRequested: 'demo', estimatedCost: 0.0000001, status: 'success' };
  await db.insert(schema.proxyLogs).values([row, { ...row, createdAt: '2026-11-01 09:30:00', estimatedCost: null }]).run();
  const response = await invoke('usage.page', { timezone: 'America/Los_Angeles', to: '2026-11-02T00:00:00Z', limit: 1, search: 'demo' });
  expect(response.statusCode).toBe(200);
  const page = response.json().result.data;
  expect(page.summary).toMatchObject({ currency: 'USD', estimatedCost: null, knownCostUsd: 1e-7, unknownCostCount: 1 });
  await db.insert(schema.proxyLogs).values(row).run();
  const { snapshot } = page;
  expect((await invoke('usage.summary', snapshot)).json().result.data.summary).toEqual(page.summary);
  const last = (await invoke('usage.page', { ...snapshot, offset: 1, limit: 1 })).json().result.data;
  expect(last.total).toBe(2);
  expect(last.items[0].id).toBeLessThan(page.items[0].id);
  const rejected = await invoke('usage.export', { ...snapshot, limit: 1 });
  expect(rejected.statusCode).toBe(422);
  expect(rejected.json().error.data.reason).toBe('EXPORT_REJECTED');
  const csv = await invoke('usage.export', snapshot);
  expect(csv.statusCode, csv.body).toBe(200);
  expect(csv.headers['content-type'], csv.body).toContain('text/csv');
  expect(csv.headers['x-export-count']).toBe('2');
  expect(csv.headers['x-export-maximum-id']).toBe(String(snapshot.maxId));
  expect(csv.headers['x-export-timezone']).toBe(snapshot.timezone);
  expect(csv.headers['x-export-to']).toBe(snapshot.to);
  expect(csv.body.trim().split('\r\n')).toHaveLength(3);
  expect(csv.body).toContain('01:30:00-07:00');
  expect(csv.body).toContain('01:30:00-08:00');
  expect(csv.body).toContain('"1e-7"');
});

it('仪表盘按接入范围返回实际聚合，模型凭据不会出现在样本或图表中', async () => {
  const { db, schema } = database;
  await db.delete(schema.proxyLogs).run();
  const modelRequested = 'sk-abcdefghijklmnopqrstuvwx';
  const createdAt = new Date(Date.now() - 60_000).toISOString().slice(0, 19).replace('T', ' ');
  await db.insert(schema.proxyLogs).values({
    createdAt, modelRequested, status: 'failed', accessTypeSnapshot: 'oauth', estimatedCost: 1.234,
  }).run();
  for (const scope of ['all', 'account', 'oauth']) {
    const response = await app.inject({
      method: 'GET', url: '/api/trpc/dashboard.routing', headers, query: { input: JSON.stringify({ scope }) },
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.body).not.toContain(modelRequested);
    const result = response.json().result.data;
    expect(result.scope).toBe(scope);
    expect(result.aggregates.totals.recentCount).toBe(scope === 'account' ? 0 : 1);
    expect(result.samples).toEqual([]);
  }
});

it('站点趋势按天合并脱敏后同名的消费和调用，重复读取同一快照不会多计', async () => {
  const snapshots = await import('../services/siteStatsSnapshotService.js');
  vi.spyOn(snapshots, 'getSiteStatsSnapshot').mockResolvedValue({
    cacheStatus: 'hit', generatedAt: '2026-11-03T00:00:00Z',
    payload: {
      distribution: [], sites: [],
      trend: [
        { date: '2026-11-01', sites: {
          'sk-abcdef': { spend: 0.3, calls: 2 },
          'sk-ghijkl': { spend: 0.000001, calls: 3 },
          '普通站点': { spend: 1.25, calls: 4 },
        } },
        { date: '2026-11-02', sites: { 'sk-abcdef': { spend: 0.2, calls: 1 } } },
      ],
    },
  });
  const read = () => app.inject({
    method: 'GET', url: '/api/trpc/dashboard.sites', headers, query: { input: JSON.stringify({ days: 2 }) },
  });
  const response = await read();
  expect(response.statusCode, response.body).toBe(200);
  expect(response.body).not.toMatch(/sk-abcdef|sk-ghijkl/);
  expect(response.json().result.data.trend).toEqual([
    { date: '2026-11-01', sites: {
      '[redacted]': { spend: 0.300001, calls: 5 },
      '普通站点': { spend: 1.25, calls: 4 },
    } },
    { date: '2026-11-02', sites: { '[redacted]': { spend: 0.2, calls: 1 } } },
  ]);
  expect((await read()).json().result.data).toEqual(response.json().result.data);
});

it('拒绝旧投影、越界及无效输入，错误不回显文本', async () => {
  for (const input of [{ view: 'query' }, { summaryScope: 'filtered' }, { export: true }, { limit: 101 }, { timezone: 'bad' }]) {
    const response = await invoke('usage.page', { ...input, search: 'secret-input' });
    expect(response.statusCode).toBe(400);
    expect(response.body).not.toContain('secret-input');
  }
  expect((await invoke('messages.read', { kind: 'events', ids: Array(501).fill(1) })).statusCode).toBe(400);
});

it('逐项确认已读，读写后全局未读数与筛选无关', async () => {
  const { db, schema } = database;
  await db.insert(schema.events).values([{ id: 20, type: 'test', title: 'A' }, { id: 21, type: 'test', title: 'B' }]).run();
  const mark = () => invoke('messages.read', { kind: 'events', ids: [20, 88, 20] });
  expect((await mark()).json().result.data).toEqual({
    affected: 1, globalUnread: 1, items: [{ id: 20, status: 'marked' }, { id: 88, status: 'missing' }],
  });
  expect((await mark()).json().result.data.items[0].status).toBe('alreadyRead');
  expect((await invoke('messages.events', { read: true, offset: 100 })).json().result.data)
    .toMatchObject({ total: 1, items: [], globalUnread: 1 });
  expect((await invoke('messages.readAll', { kind: 'events' })).json().result.data.globalUnread).toBe(0);
});

it('准备导出时管理令牌变更，不发送 CSV 并关闭读取器', async () => {
  const { config } = await import('../config.js');
  const logs = await import('../services/proxyLogQueryService.js');
  const prepare = logs.prepareUsageLogExport;
  const close = vi.fn();
  vi.spyOn(logs, 'prepareUsageLogExport').mockImplementationOnce(async (input, signal) => {
    const file = await prepare(input, signal);
    const finish = file.csv.return.bind(file.csv);
    vi.spyOn(file.csv, 'return').mockImplementation(async () => {
      close();
      return finish(undefined);
    });
    config.authToken = 'fixture-rotated';
    return file;
  });
  try {
    const denied = await invoke('usage.export', { maxId: 0 });
    expect(denied.statusCode).toBe(403);
    expect(denied.headers['x-export-count']).toBeUndefined();
    expect(close).toHaveBeenCalledOnce();
  } finally {
    config.authToken = 'fixture-admin';
  }
});

it('客户端读到首块后断开，传输层中止读取并关闭生成器', async () => {
  const logs = await import('../services/proxyLogQueryService.js');
  const prepare = logs.prepareUsageLogExport;
  const closed = Promise.withResolvers<void>();
  const aborted = Promise.withResolvers<void>();
  vi.spyOn(logs, 'prepareUsageLogExport').mockImplementationOnce(async (input, signal) => {
    const file = await prepare(input, signal);
    signal!.addEventListener('abort', () => aborted.resolve(), { once: true });
    async function* slowReader() {
      try {
        yield (await file.csv.next()).value!;
        await aborted.promise;
      } finally {
        await file.csv.return(undefined);
        closed.resolve();
      }
    }
    return { ...file, csv: slowReader() };
  });
  vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-11-03T00:00:00Z'));
  const origin = await app.listen({ host: '127.0.0.1', port: 0 });
  const controller = new AbortController();
  try {
    const response = await fetch(origin + '/api/trpc/usage.export', {
      method: 'POST', headers: { ...headers, 'content-type': 'application/json', 'accept-encoding': 'gzip' },
      body: JSON.stringify({ to: '2026-11-02T00:00:00Z', from: '2026-11-01T00:00:00Z' }), signal: controller.signal,
    });
    expect(response.status).toBe(200);
    expect(response.headers.has('content-encoding')).toBe(false);
    const first = await response.body!.getReader().read();
    expect(new TextDecoder().decode(first.value)).toContain('estimatedCost');
    controller.abort();
    await closed.promise;
    expect((await invoke('usage.page', {})).statusCode).toBe(200);
  } finally {
    controller.abort();
  }
});
