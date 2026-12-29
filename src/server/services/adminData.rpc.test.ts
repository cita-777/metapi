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
  app = await createRouteApp((await import('../trpc/index.js')).registerAdminRpc);
});

beforeEach(async () => {
  const { db, schema: s } = database;
  for (const table of [s.events, s.proxyLogs, s.sites]) await db.delete(table).run();
  await db.insert(s.sites).values({ id: 1, name: 'Test', platform: 'new-api', url: 'https://site.invalid' }).run();
});

it('拒绝空时间段、未来起点和溢出的记录编号', async () => {
  const from = '2026-01-01T00:00:00Z';
  for (const to of [from, '2025-12-31T16:00:00-08:00', '2025-12-31T00:00:00Z']) {
    const response = await app.inject({ method: 'POST', url: '/api/trpc/messages.events', payload: { from, to } });
    expect(response.statusCode).toBe(400);
  }
  const response = await app.inject({ method: 'POST', url: '/api/trpc/usage.page', payload: { from: '2099-01-01T00:00:00Z' } });
  expect(response.statusCode).toBe(422);
  expect(response.json().error.data.reason).toBe('INVALID_RANGE');
  for (const name of ['usage.detail', 'messages.announcement']) {
    const invalid = await app.inject({ method: 'GET', url: '/api/trpc/' + name, query: { input: JSON.stringify({ id: 3000000000 }) } });
    expect(invalid.statusCode).toBe(400);
  }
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
  const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'sk-', limit: 6 } });
  expect(response.statusCode).toBe(200);
  const counts = { accountCount: 1, tokenCount: source === '令牌' ? 1 : 0, siteCount: 1 };
  expect(response.json().result.data.models).toEqual([{ name: 'sk-model-v1', ...counts }]);
  const { queryGlobalSearch } = await import('./globalSearchService.js');
  const { models } = await queryGlobalSearch({ query: 'sk-' });
  expect(models).toEqual([{ name: 'sk-model-v1', ...counts }, { name: 'sk-vision-model-instruct-v2', ...counts }]);
  expect((await queryGlobalSearch({ query: 'sk-000', limit: 6 })).models).toEqual([]);
});

it('任务保留公告和事件写入结果，另行提示外部投递失败', async () => {
  notify.mockResolvedValue({ succeeded: 1, failed: 1, channels: [{ error: 'private-error' }] });
  const queued = await app.inject({ method: 'POST', url: '/api/trpc/messages.sync', payload: { siteId: 1 } });
  const { taskId } = queued.json().result.data;
  const { waitForBackgroundTaskCompletion } = await import('./backgroundTaskService.js');
  const task = await waitForBackgroundTaskCompletion(taskId);
  expect(task).toMatchObject({
    status: 'succeeded', warning: expect.stringContaining('通知'),
    result: {
      inserted: 1, events: 1, failed: 0, notificationFailures: 1,
      unread: { announcements: 1, events: 2 }, warning: expect.stringContaining('通知'),
    },
  });
  expect(JSON.stringify(task)).not.toContain('private-error');
  expect(notify).toHaveBeenCalledTimes(1);
});

it('目标站点已移除时任务以警告完成，不报告已同步', async () => {
  const queued = await app.inject({ method: 'POST', url: '/api/trpc/messages.sync', payload: { siteId: 99 } });
  const { waitForBackgroundTaskCompletion } = await import('./backgroundTaskService.js');
  const task = await waitForBackgroundTaskCompletion(queued.json().result.data.taskId);
  expect(task).toMatchObject({
    status: 'succeeded', warning: '没有可同步公告的站点',
    result: { scannedSites: 0, inserted: 0, warning: '没有可同步公告的站点' },
  });
});
