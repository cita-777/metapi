import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  checkinTaskResultSchema, listCheckinLogsPageSchema, listCheckinLogsQuerySchema,
} from '../../shared/checkinAdminContracts.js';

const adapter = vi.hoisted(() => ({ checkin: vi.fn(), supportsCheckin: true }));
const updateSchedule = vi.hoisted(() => vi.fn());
vi.mock('./platforms/index.js', () => ({ getAdapter: () => adapter }));
vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));
vi.mock('./balanceService.js', () => ({ refreshBalance: vi.fn() }));
vi.mock('./checkinScheduler.js', () => ({
  updateCheckinSchedule: updateSchedule, updateBalanceRefreshCron: vi.fn(), updateLogCleanupSettings: vi.fn(),
}));

let database: typeof import('../db/index.js');
let commands: typeof import('./checkinAdminService.js');
let tasks: typeof import('./backgroundTaskService.js');
let listCheckinLogs: typeof import('./checkinLogQueryService.js').listCheckinLogs;
beforeAll(async () => {
  database = await migrateTestDb();
  tasks = await import('./backgroundTaskService.js');
  commands = await import('./checkinAdminService.js');
  ({ listCheckinLogs } = await import('./checkinLogQueryService.js'));
});
beforeEach(async () => {
  const { db, schema } = database;
  adapter.checkin.mockReset();
  updateSchedule.mockReset();
  await db.delete(schema.events).run();
  await db.delete(schema.settings).run();
  await db.delete(schema.checkinLogs).run();
  await db.delete(schema.sites).run();
  await db.insert(schema.sites).values({ id: 4, name: 'Current', url: 'https://panel.example.test', platform: 'new-api' }).run();
  await db.insert(schema.accounts).values({ id: 7, siteId: 4, username: 'current', accessToken: 'session-fixture' }).run();
});
afterEach(() => { tasks.__resetBackgroundTasksForTests(); });

async function terminal(id: string) {
  await vi.waitFor(() => expect(tasks.getBackgroundTask(id)?.finishedAt).toBeTruthy());
  const task = tasks.getBackgroundTask(id);
  expect(task?.status).toBe('succeeded');
  return checkinTaskResultSchema.parse(task?.result);
}

describe('签到执行与观察', () => {
  it('全量和单账号复用各自任务，重叠的实际领取只有一次，反复查看任务和历史不重发', async () => {
    let reply!: (value: { success: boolean; message: string; reward: string }) => void;
    const pending = new Promise((resolve) => { reply = resolve; });
    adapter.checkin.mockReturnValue(pending);
    const all = commands.triggerAdminCheckin({});
    expect(commands.triggerAdminCheckin({})).toEqual({ ...all, reused: true });
    await vi.waitFor(() => expect(adapter.checkin).toHaveBeenCalledOnce());
    const single = commands.triggerAdminCheckin({ accountId: 7 });
    expect(commands.triggerAdminCheckin({ accountId: 7 })).toEqual({ ...single, reused: true });
    expect((await listCheckinLogs()).total).toBe(0);
    expect(tasks.getBackgroundTask(single.taskId)?.status).toBe('running');
    reply({ success: true, message: 'ok', reward: '1.75' });
    const receipt = await terminal(single.taskId);
    expect(receipt).toEqual(await terminal(all.taskId));
    expect(receipt.summary).toEqual({ total: 1, success: 1, skipped: 0, failed: 0 });
    for (let i = 0; i < 2; i++) {
      expect((await listCheckinLogs()).items).toMatchObject([{ accountId: 7, balanceReward: 1.75 }]);
      expect(tasks.getBackgroundTask(single.taskId)?.result).toEqual(receipt);
    }
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect(tasks.listBackgroundTasks()).toHaveLength(2);
  });

  it('排序去重批次，区分成功、跳过、失败，自动签到已关闭或已停用的连接不参与批次', async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values([
      { id: 8, siteId: 4, accessToken: 'session-8' },
      { id: 9, siteId: 4, accessToken: 'session-9' },
      { id: 10, siteId: 4, accessToken: 'session-10', checkinEnabled: false },
      { id: 11, siteId: 4, accessToken: 'session-11', status: 'disabled' },
    ]).run();
    adapter.checkin.mockResolvedValueOnce({ success: true, message: 'ok' })
      .mockResolvedValueOnce({ success: false, message: '站点未开启签到' })
      .mockResolvedValueOnce({ success: false, message: 'upstream busy' });
    const batch = commands.triggerAdminCheckin({ accountIds: [9, 8, 7, 11, 10, 7] });
    expect(commands.triggerAdminCheckin({ accountIds: [7, 8, 9, 10, 11] })).toEqual({ ...batch, reused: true });
    const receipt = await terminal(batch.taskId);
    expect(receipt.summary).toEqual({ total: 3, success: 1, skipped: 1, failed: 1 });
    expect(receipt.results.map(({ status }) => status)).toEqual(['success', 'skipped', 'failed']);
    const disabled = await terminal(commands.triggerAdminCheckin({ accountId: 11 }).taskId);
    expect(disabled.results).toMatchObject([{ accountId: 11, status: 'skipped' }]);
    expect(adapter.checkin).toHaveBeenCalledTimes(3);
    expect((await listCheckinLogs()).summary).toEqual({ success: 1, skipped: 1, failed: 1 });
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, 10)).get()).toMatchObject({ checkinEnabled: false });
  });

  it('回执里回显的会话和默认密钥不进入任务、日志、事件和健康状态', async () => {
    const { db, schema } = database;
    const key = 'sk-echo-fixture';
    await db.update(schema.accounts).set({ apiToken: key }).run();
    adapter.checkin.mockResolvedValueOnce({ success: false, message: 'failure session-fixture ' + key });
    const started = commands.triggerAdminCheckin({ accountId: 7 });
    expect((await terminal(started.taskId)).summary.failed).toBe(1);
    const output = JSON.stringify([
      tasks.getBackgroundTask(started.taskId), await listCheckinLogs(), await db.select().from(schema.events).all(),
      await db.select({ extraConfig: schema.accounts.extraConfig }).from(schema.accounts).all(),
    ]);
    expect(output).not.toContain('session-fixture');
    expect(output).not.toContain(key);
  });

  it('非法范围不会创建任务，适配器抛错不会泄漏凭据或自动重试', async () => {
    for (const input of [{ accountId: 0 }, { accountIds: [] }, { accountIds: Array(501).fill(1) }, { accountId: 7, accountIds: [7] }]) {
      expect(() => commands.triggerAdminCheckin(input)).toThrow();
    }
    expect(tasks.listBackgroundTasks()).toHaveLength(0);
    adapter.checkin.mockRejectedValueOnce(new Error('session-fixture'));
    const receipt = commands.triggerAdminCheckin({ accountId: 7 });
    await vi.waitFor(() => expect(tasks.getBackgroundTask(receipt.taskId)?.status).toBe('failed'));
    expect(JSON.stringify(tasks.getBackgroundTask(receipt.taskId))).not.toContain('session-fixture');
    expect((await listCheckinLogs()).total).toBe(0);
    expect(adapter.checkin).toHaveBeenCalledOnce();
  });

  it('排程校验在落库前完成，使用服务端时区，不修改签到选择，持久化和生效分开回执', async () => {
    const { db, schema } = database;
    const ip = '127.0.0.1';
    for (const input of [
      {}, { mode: 'other' }, { mode: 'cron', cron: 'no cron' }, { mode: 'cron', cron: '0 8 * * *', timeZone: 'UTC' },
      ...[0, 1.5, 25, '2'].map((intervalHours) => ({ mode: 'interval', intervalHours })),
    ]) {
      await expect(commands.saveAdminCheckinSchedule(input, ip)).rejects.toMatchObject({ statusCode: 400 });
    }
    expect(await db.select().from(schema.settings).all()).toEqual([]);
    expect(updateSchedule).not.toHaveBeenCalled();
    const cron = { mode: 'cron', cron: '0 9 * * *' };
    const saved = await commands.saveAdminCheckinSchedule(cron, ip);
    expect(saved).toEqual({ ...cron, serverTimeZone: Intl.DateTimeFormat().resolvedOptions().timeZone, committed: true, application: 'applied' });
    updateSchedule.mockImplementationOnce(() => { throw new Error('schedule error'); });
    const interval = { mode: 'interval', intervalHours: 23 };
    expect(await commands.saveAdminCheckinSchedule(interval, ip)).toMatchObject({ ...interval, committed: true, application: 'pending' });
    const rows = await db.select().from(schema.settings).all();
    expect(Object.fromEntries(rows.map((row: { key: string; value: string }) => [row.key, JSON.parse(row.value)]))).toEqual({
      checkin_cron: cron.cron, checkin_schedule_mode: 'interval', checkin_interval_hours: 23,
    });
    expect(adapter.checkin).not.toHaveBeenCalled();
  });
});

describe('L01 签到历史', () => {
  const snapshot = (id: number, revision = 1) => JSON.stringify({
    version: 1, accountId: id, accountName: `at-claim-${id}`, siteId: 4, siteName: 'Previous',
    platform: 'new-api', accountIdentityRevision: revision, credentialType: 'session', accessToken: 'snapshot-secret',
  });
  beforeEach(async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 8, siteId: 4, username: 'later removed', accessToken: 'previous-session' }).run();
    const account = { accountId: 7, identitySnapshot: snapshot(7) };
    await db.insert(schema.checkinLogs).values([
      { ...account, id: 1, status: 'success', message: '奖励 1.25', createdAt: '2026-01-01 00:00:00' },
      { ...account, id: 2, status: 'skipped', message: '站点已禁用', createdAt: '2026-01-01 00:00:01' },
      { ...account, id: 3, status: 'success', reward: '500', rewardKind: 'points', verificationState: 'not_applicable', createdAt: '2026-01-01 00:00:02' },
      { ...account, id: 4, status: 'success', reward: '10', rewardKind: 'balance', verificationState: 'unverified',
        presetId: 'sub2api-qingxiang-streak', createdAt: '2026-01-01 00:00:02' },
      { ...account, id: 5, status: 'failed', message: 'network timeout 503', createdAt: '2026-01-01 00:00:03' },
      { accountId: 8, id: 6, identitySnapshot: snapshot(8), status: 'failed', message: 'disconnected', createdAt: '2026-01-01 00:00:04' },
    ]).run();
    // 与移除平台时保留原站历史的处理一致。普通级联删除不产生这条记录。
    await db.update(schema.checkinLogs).set({ accountId: null }).where(eq(schema.checkinLogs.accountId, 8)).run();
    await db.delete(schema.accounts).where(eq(schema.accounts.id, 8)).run();
  });

  it('默认在分页、汇总、重试前排除已移除账号，显式包含时保留原快照且永不重试', async () => {
    const page = await listCheckinLogs({ limit: '1' });
    expect(page).toMatchObject({
      total: 5, limit: 1, offset: 0, summary: { success: 3, failed: 1, skipped: 1 },
      items: [{ id: 5, accountId: 7, accountName: 'at-claim-7', canRetry: true }], retryAccountIds: [7],
    });
    const history = await listCheckinLogs({ includeDetached: '1', limit: '1' });
    expect(history).toMatchObject({
      total: 6, summary: { success: 3, failed: 2, skipped: 1 }, retryAccountIds: [7],
      items: [{ id: 6, accountId: null, accountName: 'at-claim-8', siteName: 'Previous', canRetry: false }],
    });
    expect(await listCheckinLogs({ includeDetached: true, limit: 1 })).toEqual(history);
    expect(await listCheckinLogs({ includeDetached: 'true', limit: 1 })).toEqual(history);
    expect(await listCheckinLogs({ includeDetached: 'false', limit: 1 })).toEqual(page);
    expect((await listCheckinLogs({ includeDetached: true, offset: 1, limit: 1 })).items).toEqual(page.items);
    expect((await listCheckinLogs({ accountId: '8', includeDetached: true })).total).toBe(0);
    expect((await listCheckinLogs({ q: 'CLAIM-8', includeDetached: true })).items).toEqual(history.items);
    expect(JSON.stringify(history)).not.toContain('snapshot-secret');
    expect(listCheckinLogsPageSchema.safeParse({ ...history, items: [{ ...history.items[0], canRetry: true }] }).success).toBe(false);
    expect(adapter.checkin).not.toHaveBeenCalled();
    expect(tasks.listBackgroundTasks()).toHaveLength(0);
  });

  it('时区换算与半开区间先于分页，时间相同按 ID 降序，状态、账号、站点和搜索共享汇总范围', async () => {
    const filter = {
      accountId: '7', siteId: '4', q: 'PREVIOUS', status: 'success',
      from: '2026-01-01T08:00:01+08:00', to: '2026-01-01T00:00:03Z', limit: 1,
    };
    expect(await listCheckinLogs(filter)).toMatchObject({
      total: 2, summary: { success: 2, skipped: 0, failed: 0 },
      items: [{ id: 4, reward: '10', balanceReward: 0, verificationState: 'unverified', presetLabel: expect.any(String) }],
    });
    expect(await listCheckinLogs({ ...filter, offset: '1' })).toMatchObject({
      total: 2, items: [{ id: 3, balanceReward: 0, rewardKind: 'points' }],
    });
    expect(await listCheckinLogs({ ...filter, offset: 2 })).toMatchObject({ items: [], total: 2 });
    expect((await listCheckinLogs({ ...filter, siteId: 99 })).total).toBe(0);
    expect((await listCheckinLogs({ from: '2026-01-01T00:00:00.001Z', to: '2026-01-01T00:00:01.500Z' })).items)
      .toMatchObject([{ id: 2, outcomeLabel: expect.any(String), presetId: null, verificationState: null }]);
    expect((await listCheckinLogs({ q: '奖励' })).items).toMatchObject([{ id: 1, rewardKind: null, balanceReward: 1.25 }]);
    const { db, schema } = database;
    await db.update(schema.accounts).set({ identityRevision: 2 }).run();
    expect(await listCheckinLogs({ status: 'failed' })).toMatchObject({
      items: [{ canRetry: false, balanceReward: 0 }], retryAccountIds: [],
    });
  });

  it('拒绝旧 view、无关筛选、宽松强制转换、非法时间和范围，生成可供 OpenAPI 使用的输入及输出结构', async () => {
    for (const input of [
      { view: 'query' }, { level: 'error' }, { status: 'active' }, { q: 'x'.repeat(201) }, { includeDetached: 'yes' },
      { includeDetached: 1 }, { offset: '' }, { offset: -1 }, { accountId: '1e2' }, { accountId: 0 }, { siteId: ' 7' },
      { limit: '101' }, { limit: '0' }, { limit: true }, { limit: [1] }, { offset: Number.MAX_SAFE_INTEGER + 1 },
      { from: 'not-a-date' }, { to: '2026-02-31T00:00:00Z' }, { from: '2026-01-01T00:00:00' },
      { from: '2026-01-02T00:00:00Z', to: '2026-01-01T00:00:00Z' },
      { from: '2026-01-01T08:00:00+08:00', to: '2026-01-01T00:00:00Z' },
    ]) {
      await expect(listCheckinLogs(input)).rejects.toMatchObject({ code: 'invalid_input', statusCode: 400 });
    }
    expect(z.toJSONSchema(listCheckinLogsQuerySchema, { io: 'input' })).toMatchObject({
      properties: { limit: { type: 'integer', minimum: 1, maximum: 100 }, includeDetached: { type: 'boolean', default: false } },
    });
    expect(z.toJSONSchema(listCheckinLogsPageSchema)).toMatchObject({ additionalProperties: false });
    expect(adapter.checkin).not.toHaveBeenCalled();
  });
});
