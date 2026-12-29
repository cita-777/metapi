import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';

const notify = vi.fn();
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));
vi.mock('./platforms/index.js', () => ({
  getAdapter: () => ({
    getSiteAnnouncements: async () => [{ sourceKey: 'notice:1', title: 'Notice', content: 'News', level: 'info' }],
  }),
}));

let app: FastifyInstance;
let database: typeof import('../db/index.js');

beforeAll(async () => {
  database = await migrateTestDb();
  app = await createRouteApp(
    (await import('../routes/api/events.js')).eventsRoutes,
    (await import('../routes/api/stats.js')).statsRoutes,
    (await import('../routes/api/search.js')).searchRoutes,
    (await import('../routes/api/siteAnnouncements.js')).siteAnnouncementsRoutes,
    (await import('../routes/api/tasks.js')).taskRoutes,
  );
});

beforeEach(async () => {
  const { db, schema: s } = database;
  for (const table of [s.events, s.proxyLogs, s.sites]) await db.delete(table).run();
  await db.insert(s.sites).values({ id: 1, name: 'Test', platform: 'new-api', url: 'https://site.invalid' }).run();
});

it('旧事件查询允许空时间段并保留分页和全局未读数，新查询拒绝空区间', async () => {
  const { db, schema: s } = database;
  await db.insert(s.events).values({ type: 'status', title: 'Notice', read: false }).run();
  const { listEvents } = await import('./messageRecordService.js');
  const from = '2026-01-01T00:00:00Z';
  for (const to of [from, '2025-12-31T16:00:00-08:00', '2025-12-31T00:00:00Z']) {
    const response = await app.inject({
      method: 'GET', url: '/api/events', query: { view: 'query', from, to, limit: '7', offset: '3' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ items: [], total: 0, globalUnread: 1, limit: 7, offset: 3 });
    expect(() => listEvents({ from, to })).toThrow();
  }
});

it('旧日志查询对未来起点返回完整空页，新查询仍报告范围错误', async () => {
  const { db, schema: s } = database;
  await db.insert(s.proxyLogs).values({ status: 'success', totalTokens: 10, estimatedCost: 1 }).run();
  const from = '2099-01-01T00:00:00Z';
  const response = await app.inject({
    method: 'GET', url: '/api/stats/proxy-logs', query: { summaryScope: 'filtered', from, limit: '7' },
  });
  expect(response.statusCode).toBe(200);
  expect(response.json()).toMatchObject({
    items: [], total: 0, export: { limit: 7, returned: 0, complete: true },
    summary: { totalCount: 0, totalTokens: 0, tokenSamples: 0, estimatedCost: 0, costSamples: 0 },
  });
  const { queryUsageLogs } = await import('./proxyLogQueryService.js');
  await expect(queryUsageLogs({ from })).rejects.toMatchObject({ code: 'INVALID_RANGE' });
});

it('超出主键范围的日志和公告按缺失处理', async () => {
  for (const url of ['/api/stats/proxy-logs/3000000000?view=insights', '/api/site-announcements/3000000000']) {
    expect((await app.inject({ method: 'GET', url })).statusCode).toBe(404);
  }
  const page = await app.inject({ method: 'GET', url: '/api/site-announcements?view=query&siteId=3000000000' });
  expect(page.statusCode).toBe(200);
  expect(page.json()).toMatchObject({ items: [], total: 0 });
});

it.each(['令牌', '直连'])('%s模型快捷入口跳过连续多页疑似密钥，保留 sk- 开头的合法名称', async source => {
  const { db, schema: s } = database;
  const names = [
    ...Array.from({ length: 512 }, (_, i) => 'sk-' + String(i).padStart(24, '0')),
    'sk-model-v1', 'session_token=sk-private', 'sk-proj-0123456789abcdef012345', 'sk-vision-model-instruct-v2',
    'sk-or-v1-' + 'a123'.repeat(8), 'sk-prefix-eyJheader.payload.signature',
  ];
  if (source === '令牌') {
    await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: 'fixture' }).run();
    await db.insert(s.accountTokens).values({ id: 1, accountId: 1, name: 'primary', token: 'fixture' }).run();
    await db.insert(s.tokenModelAvailability).values(names.map(modelName => ({ tokenId: 1, modelName, available: true }))).run();
  } else {
    await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: '', apiToken: 'fixture' }).run();
    await db.insert(s.modelAvailability).values(names.map(modelName => ({ accountId: 1, modelName, available: true }))).run();
  }
  const response = await app.inject({ method: 'POST', url: '/api/search', payload: { query: 'sk-', limit: 6 } });
  expect(response.statusCode).toBe(200);
  const counts = { accountCount: 1, tokenCount: source === '令牌' ? 1 : 0, siteCount: 1 };
  expect(response.json().models).toEqual([{ name: 'sk-model-v1', ...counts }]);
  const { queryGlobalSearch } = await import('./globalSearchService.js');
  const { models } = await queryGlobalSearch({ query: 'sk-' });
  expect(models).toEqual([{ name: 'sk-model-v1', ...counts }, { name: 'sk-vision-model-instruct-v2', ...counts }]);
  expect((await queryGlobalSearch({ query: 'sk-000', limit: 6 })).models).toEqual([]);
});

it('旧任务保留公告和事件写入结果，另行提示外部投递失败', async () => {
  notify.mockResolvedValue({ succeeded: 1, failed: 1, channels: [{ error: 'private-error' }] });
  const queued = await app.inject({ method: 'POST', url: '/api/site-announcements/sync', payload: { siteId: 1 } });
  const { taskId } = queued.json();
  const { waitForBackgroundTaskCompletion } = await import('./backgroundTaskService.js');
  await waitForBackgroundTaskCompletion(taskId);
  const response = await app.inject({ method: 'GET', url: '/api/tasks/' + taskId });
  expect(response.json().task).toMatchObject({
    status: 'succeeded',
    result: {
      inserted: 1, events: 1, failed: 0, notificationFailures: 1,
      summary: { failed: 1 }, warning: expect.stringContaining('通知'),
    },
  });
  expect(response.body).not.toContain('private-error');
  expect(notify).toHaveBeenCalledTimes(1);
});
