import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { isPublicApiRoute } from '../../desktop.js';
import { createAdminAuthHook } from '../../middleware/apiPath.js';
import { checkinTaskResultSchema, listCheckinLogsPageSchema } from '../../../shared/checkinAdminContracts.js';

const adapter = vi.hoisted(() => ({ checkin: vi.fn(), supportsCheckin: true }));
const apply = vi.hoisted(() => vi.fn());
vi.mock('../../services/platforms/index.js', () => ({ getAdapter: () => adapter }));
vi.mock('../../services/notifyService.js', () => ({ sendNotification: vi.fn() }));
vi.mock('../../services/balanceService.js', () => ({ refreshBalance: vi.fn() }));
vi.mock('../../services/checkinScheduler.js', () => ({
  updateCheckinSchedule: apply, updateBalanceRefreshCron: vi.fn(), updateLogCleanupSettings: vi.fn(),
}));

const headers = { authorization: 'Bearer fixture-admin' };
const trigger = '/api/trpc/checkin.trigger';
const schedule = '/api/trpc/settings.save';
const logs = '/api/checkin/logs';
let database: Awaited<ReturnType<typeof migrateTestDb>>;
let app: Awaited<ReturnType<typeof createRouteApp>>;
let tasks: typeof import('../../services/backgroundTaskService.js');
const post = (url: string, payload: object) => app.inject({ method: 'POST', url, headers, payload });

beforeAll(async () => {
  database = await migrateTestDb();
  tasks = await import('../../services/backgroundTaskService.js');
  const { config } = await import('../../config.js');
  config.authToken = 'fixture-admin';
  const { authMiddleware } = await import('../../middleware/auth.js');
  app = await createRouteApp();
  app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
  await app.register((await import('./adminHttp.js')).adminHttpRoutes);
  await app.register((await import('../../trpc/index.js')).registerAdminRpc);
});

beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.settings).run();
  await db.delete(schema.checkinLogs).run();
  await db.delete(schema.events).run();
  await db.delete(schema.sites).run();
  await db.insert(schema.sites).values({ id: 1, name: 'Panel', url: 'http://127.0.0.1', platform: 'new-api' }).run();
  await db.insert(schema.accounts).values({ id: 7, siteId: 1, accessToken: 'fixture-session', apiToken: 'sk-fixture-key' }).run();
});
afterEach(() => {
  tasks.__resetBackgroundTasksForTests();
  vi.clearAllMocks();
});

describe('管理端签到', () => {
  it('鉴权覆盖命令与历史，旧写路径与重复的内部查询均不可用', async () => {
    for (const url of [trigger, schedule, logs]) {
      const method = url === logs ? 'GET' : 'POST';
      expect((await app.inject({ method, url })).statusCode).toBe(401);
      expect((await app.inject({ method, url, headers: { authorization: 'Bearer wrong' } })).statusCode).toBe(403);
    }
    for (const url of ['/api/checkin/trigger', '/api/checkin/trigger/7', '/api/checkin/schedule']) {
      expect((await app.inject({ url, headers, method: url.endsWith('schedule') ? 'PUT' : 'POST' })).statusCode).toBe(404);
    }
    expect((await post('/api/trpc/checkin.saveSchedule', { mode: 'interval', intervalHours: 2 })).statusCode).toBe(404);
    expect((await app.inject({ url: '/api/trpc/checkin.listLogs', headers })).statusCode).toBe(404);
    const target = { logId: 10, accountId: 7, identityRevision: 1 };
    for (const payload of [
      { accountId: '7' }, { accountIds: [] }, { accountIds: Array(501).fill(7) }, { extra: 'credential-marker' },
      { retryTargets: [] }, { retryTargets: [{ accountId: 7, logId: 10 }] }, { accountId: 7, retryTargets: [target] },
      { retryTargets: [target, { ...target, logId: 11 }] }, { retryTargets: [target, { ...target, accountId: 8 }] },
      { retryTargets: Array.from({ length: 501 }, (_, i) => ({ logId: i + 1, accountId: i + 1, identityRevision: 1 })) },
    ]) {
      const response = await post(trigger, payload);
      expect(response.statusCode).toBe(400);
      expect(response.body).not.toMatch(/credential-marker|stack/);
    }
    expect(tasks.listBackgroundTasks()).toHaveLength(0);
    expect(adapter.checkin).not.toHaveBeenCalled();
  });

  it('全量、单账号与指定范围重叠只领取一次，重连与读取历史仅观察脱敏结果', async () => {
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    adapter.checkin.mockImplementationOnce(async () => {
      started.resolve();
      await release.promise;
      return { success: true, message: 'ok fixture-session sk-fixture-key', reward: '0.5' };
    });
    const first = await post(trigger, {});
    expect(first.statusCode).toBe(200);
    const { taskId } = first.json().result.data;
    expect(taskId.length).toBeGreaterThan(10);
    expect(first.json().result.data).toEqual({ taskId, reused: false });
    await started.promise;
    const one = await post(trigger, { accountId: 7 });
    const selected = await post(trigger, { accountIds: [7, 7] });
    const again = await post(trigger, {});
    release.resolve();
    expect(again.json().result.data).toEqual({ taskId, reused: true });
    for (const id of [taskId, one.json().result.data.taskId, selected.json().result.data.taskId]) {
      const task = await tasks.waitForBackgroundTaskCompletion(id);
      expect(task?.status).toBe('succeeded');
      expect(checkinTaskResultSchema.parse(task?.result)).toEqual({
        summary: { total: 1, success: 1, skipped: 0, failed: 0 },
        results: [{ accountId: 7, status: 'success', message: '签到成功' }],
      });
    }
    for (const sinceRevision of [0, 2]) {
      const stream = await app.inject({ headers: { ...headers, accept: 'text/event-stream' },
        url: '/api/trpc/tasks.watch?input=' + encodeURIComponent(JSON.stringify({ taskId, sinceRevision })) });
      expect(stream.body).toContain('"status":"succeeded"');
      expect(stream.body).not.toMatch(/fixture-session|sk-fixture-key|dedupeKey|identityKey/);
      const history = await app.inject({ url: logs, headers });
      expect(history.headers['cache-control']).toBe('no-store');
      expect(listCheckinLogsPageSchema.parse(history.json())).toMatchObject({
        limit: 30, offset: 0, total: 1, items: [{ accountId: 7, balanceReward: 0.5, reward: '0.5' }],
      });
      expect(history.body).not.toMatch(/fixture-session|sk-fixture-key|accessToken|identitySnapshot/);
    }
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0);
  });

  it('非法筛选统一返回 400，不回显查询参数', async () => {
    for (const query of [
      'limit=1&limit=2', 'limit=1.0', 'offset=-0', 'accountId=0', 'siteId=2e1', 'includeDetached=TRUE',
      'view=query', 'unknown=credential-marker', 'status=active', 'q=' + 'x'.repeat(201),
      'from=2026-01-01T00:00:00', 'from=2026-01-01T00:00:00.0001Z&to=2026-01-01T00:00:00Z',
    ]) {
      const response = await app.inject({ url: logs + '?' + query, headers });
      expect(response.statusCode, query).toBe(400);
      expect(response.json()).toEqual({ code: 'BAD_REQUEST', message: '请求参数无效（HTTP 400）' });
    }
    expect(adapter.checkin).not.toHaveBeenCalled();
  });

  it('排程不接受旧载荷或时区覆盖，区分已生效与已保存待应用', async () => {
    const cron = { checkinScheduleMode: 'cron', checkinCron: '0 8 * * *' };
    for (const invalid of [
      { cron: cron.checkinCron }, { ...cron, timeZone: 'UTC' }, { ...cron, checkinCron: 'bad cron' },
      { checkinScheduleMode: 'interval', checkinIntervalHours: 1.5 },
    ]) {
      expect((await post(schedule, invalid)).statusCode).toBe(400);
    }
    expect(apply).not.toHaveBeenCalled();
    const read = async () => (await app.inject({ url: '/api/trpc/settings.read', headers })).json().result.data;
    const serverTimeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    expect((await post(schedule, { checkinEnabled: false })).statusCode).toBe(200);
    expect((await post(schedule, cron)).json().result.data).toMatchObject({
      success: true, persistedFields: Object.keys(cron), application: { state: 'applied' },
    });
    expect(await read()).toMatchObject({ ...cron, serverTimeZone });
    expect(apply).toHaveBeenCalledWith(expect.objectContaining({ mode: 'cron', cronExpr: cron.checkinCron }));
    apply.mockImplementationOnce(() => { throw new Error('scheduler-marker'); });
    const interval = { checkinScheduleMode: 'interval', checkinIntervalHours: 13 };
    const saved = await post(schedule, interval);
    expect(saved.statusCode).toBe(200);
    expect(saved.json().result.data).toMatchObject({
      success: false, persistedFields: Object.keys(interval), application: { state: 'pending', pendingFields: Object.keys(interval) },
    });
    expect(saved.body).not.toContain('scheduler-marker');
    expect(await read()).toMatchObject({ ...interval, serverTimeZone, pendingFields: Object.keys(interval) });
    expect((await post('/api/trpc/settings.applyPending', {})).json().result.data.success).toBe(true);
    expect(apply).toHaveBeenLastCalledWith(expect.objectContaining({ mode: 'interval', intervalHours: 13 }));
    expect(await read()).toMatchObject({ ...interval, checkinEnabled: false, pendingFields: [] });
    expect(adapter.checkin).not.toHaveBeenCalled();
  });
});
