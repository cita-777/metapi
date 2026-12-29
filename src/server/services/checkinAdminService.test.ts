import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  checkinTaskResultSchema, listCheckinLogsPageSchema, listCheckinLogsQuerySchema,
} from '../../shared/checkinAdminContracts.js';

const adapter = vi.hoisted(() => ({ checkin: vi.fn(), supportsCheckin: true }));
const updateSchedule = vi.hoisted(() => vi.fn());
const sendNotification = vi.hoisted(() => vi.fn());
vi.mock('./platforms/index.js', () => ({ getAdapter: () => adapter }));
vi.mock('./notifyService.js', () => ({ sendNotification }));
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
  sendNotification.mockClear();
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
  const task = await tasks.waitForBackgroundTaskCompletion(id);
  expect(task?.status).toBe('succeeded');
  return checkinTaskResultSchema.parse(task?.result);
}

function deferCheckin() {
  const started = Promise.withResolvers<void>();
  const response = Promise.withResolvers<{ success: boolean; message: string; reward?: string }>();
  adapter.checkin.mockImplementationOnce(() => { started.resolve(); return response.promise; });
  return { started: started.promise, reply: response.resolve, reject: response.reject };
}

function deferNotification() {
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  sendNotification.mockImplementationOnce(() => { started.resolve(); return release.promise; });
  return { started: started.promise, release: release.resolve, reject: () => release.reject(new Error('通知投递失败')) };
}

describe('签到执行与观察', () => {
  it('全量和单账号复用各自任务，重叠的实际领取只有一次，反复查看任务和历史不重发', async () => {
    const { started, reply } = deferCheckin();
    const all = await commands.triggerAdminCheckin({});
    expect(await commands.triggerAdminCheckin({})).toEqual({ ...all, reused: true });
    await started;
    const single = await commands.triggerAdminCheckin({ accountId: 7 });
    expect(await commands.triggerAdminCheckin({ accountId: 7 })).toEqual({ ...single, reused: true });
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
    const { db, schema } = database;
    const events = await db.select().from(schema.events).where(eq(schema.events.type, 'checkin')).all();
    expect(events).toHaveLength(2);
    expect(events).toEqual(expect.arrayContaining([
      expect.objectContaining({ title: '签到汇总' }),
      expect.objectContaining({ title: '签到成功', relatedId: 7, relatedType: 'account', message: 'current @ Current: ok' }),
    ]));
  });

  it.each([{}, { accountIds: [7] }])('同范围 %j 的命令和管理过程复用任务，另一范围只共用领取', async (scope) => {
    const app = await createRouteApp((await import('../trpc/index.js')).registerAdminRpc);
    const { started, reply } = deferCheckin();
    const admin = await commands.triggerAdminCheckin(scope);
    await started;
    const trigger = (payload: object) => app.inject({ method: 'POST', url: '/api/trpc/checkin.trigger', payload });
    const same = await trigger(scope);
    const other = await trigger('accountIds' in scope ? {} : { accountIds: [7] });
    reply({ success: true, message: 'ok', reward: '2.5' });
    expect(same.json().result.data).toEqual({ ...admin, reused: true });
    const { taskId, reused } = other.json().result.data;
    expect(reused).toBe(false);
    expect(taskId).not.toBe(admin.taskId);
    const result = await terminal(admin.taskId);
    expect(await terminal(taskId)).toEqual(result);
    expect(result.results).toMatchObject([{ accountId: 7, status: 'success' }]);
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect(await listCheckinLogs()).toMatchObject({ total: 1, items: [{ balanceReward: 2.5 }] });
  });

  it.each([
    ['admin', 7], ['admin', 9], ['cron', 7], ['interval', 9],
  ] as const)('%s 仍在同站队列中，单账号和指定范围共用账号 %i 的未确认结果', async (entry, id) => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values([
      { id: 8, siteId: 4, accessToken: 'session-8' }, { id: 9, siteId: 4, accessToken: 'session-9' },
    ]).run();
    const gate = Promise.withResolvers<void>();
    const started = Promise.withResolvers<void>();
    adapter.checkin.mockImplementation(async (_url, session) => {
      if (session === 'session-8') { started.resolve(); await gate.promise; }
      return { success: false, claimState: 'unconfirmed', message: 'HTTP 503' };
    });
    const { checkinAll } = await import('./checkinService.js');
    const finished = entry === 'admin'
      ? terminal((await commands.triggerAdminCheckin({})).taskId)
      : checkinAll({ scheduleMode: entry });
    await started.promise;
    try {
      const single = await commands.triggerAdminCheckin({ accountId: id });
      expect(await terminal(single.taskId)).toMatchObject({
        summary: { failed: 1 }, results: [{ accountId: id, status: 'failed', message: '未确认签到成功' }],
      });
      const selected = await commands.triggerAdminCheckin({ accountIds: [id] });
      expect((await terminal(selected.taskId)).summary.failed).toBe(1);
    } finally {
      gate.resolve();
      await finished;
    }
    expect(adapter.checkin).toHaveBeenCalledTimes(3);
    expect((await listCheckinLogs({ accountId: id })).total).toBe(1);
    const events = await db.select().from(schema.events).where(eq(schema.events.relatedId, id)).all();
    expect(events.filter(event => event.type === 'checkin')).toHaveLength(1);
  });

  it.each([
    ['session-fixture', '2.5000', '2.5'],
    ['nap_' + 'B'.repeat(43), '0.0000', '0'],
  ])('回执中的奖励文本与凭据部分重合，展示脱敏后历史仍按实际金额记账（%#）', async (accessToken, digits, amount) => {
    const { db, schema } = database;
    await db.update(schema.accounts).set({ accessToken, apiToken: digits }).run();
    adapter.checkin.mockResolvedValueOnce({
      success: true, message: '已签到 9 天 ' + accessToken, reward: '奖励 ' + digits + ' USD ' + accessToken,
    });
    const { checkinAccount } = await import('./checkinService.js');
    const receipt = await checkinAccount(7, { trigger: 'manual' });
    expect(receipt).toMatchObject({ status: 'success', reward: '奖励 *** USD ***' });
    const page = await listCheckinLogs();
    expect(page.items).toMatchObject([{ reward: amount, balanceReward: Number(amount) }]);
    const displayed = JSON.stringify([receipt, page, await db.select().from(schema.events).all()]);
    for (const marker of [accessToken, digits]) expect(displayed).not.toContain(marker);
  });

  it.each([
    ['连续签到 9 天，奖励 1.2500 USD', '1.2500', '连续签到 9 天，奖励 *** USD', 1.25],
    ['连续签到 9 天，奖励 9.0000 USD', '9.0000', '连续签到 9 天，奖励 *** USD', 9],
    ['2026-01-01 连续签到 9 天，奖励 1.25', null, '2026-01-01 连续签到 9 天，奖励 1.25', 1.25],
    ['Day 8, reward: 0', null, 'Day 8, reward: 0', 0],
  ] as const)('旧面板消息含多个数字或需要脱敏时单独保留奖励（%#）', async (message, apiToken, displayed, amount) => {
    const { db, schema } = database;
    await db.update(schema.accounts).set({ apiToken }).run();
    adapter.checkin.mockResolvedValueOnce({ success: true, message });
    const { checkinAccount } = await import('./checkinService.js');
    expect(await checkinAccount(7)).toMatchObject({ message: displayed });
    expect((await listCheckinLogs()).items).toMatchObject([{ reward: String(amount), balanceReward: amount }]);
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
    const batch = await commands.triggerAdminCheckin({ accountIds: [9, 8, 7, 11, 10, 7] });
    expect(await commands.triggerAdminCheckin({ accountIds: [7, 8, 9, 10, 11] })).toEqual({ ...batch, reused: true });
    const receipt = await terminal(batch.taskId);
    expect(receipt.summary).toEqual({ total: 3, success: 1, skipped: 1, failed: 1 });
    expect(receipt.results.map(({ status }) => status)).toEqual(['success', 'skipped', 'failed']);
    const disabled = await commands.triggerAdminCheckin({ accountId: 11 });
    expect((await terminal(disabled.taskId)).results).toMatchObject([{ accountId: 11, status: 'skipped' }]);
    expect(adapter.checkin).toHaveBeenCalledTimes(3);
    expect((await listCheckinLogs()).summary).toEqual({ success: 1, skipped: 1, failed: 1 });
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, 10)).get()).toMatchObject({ checkinEnabled: false });
  });

  it.each(['管理端', 'HTTP', 'cron', 'interval'] as const)('%s 批次中间的账号抛错，保留前一条回执并继续同站签到', async (entry) => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values([
      { id: 8, siteId: 4, accessToken: 'session-8' }, { id: 9, siteId: 4, accessToken: 'session-9' },
    ]).run();
    adapter.checkin.mockResolvedValueOnce({ success: true, message: 'ok', reward: '1' })
      .mockRejectedValueOnce(new Error('adapter-fault session-8'))
      .mockResolvedValueOnce({ success: true, message: 'ok', reward: '2' });

    const summary = { total: 3, success: 2, skipped: 0, failed: 1 };
    const results = [
      { accountId: 7, result: { status: 'success', reward: '1' } },
      { accountId: 8, result: { status: 'failed', success: false, reason: 'unconfirmed', message: '未确认签到成功' } },
      { accountId: 9, result: { status: 'success', reward: '2' } },
    ];
    if (entry === '管理端') {
      const batch = await commands.triggerAdminCheckin({});
      expect(await terminal(batch.taskId)).toMatchObject({
        summary, results: results.map(({ accountId, result }) => ({ accountId, status: result.status })),
      });
    } else if (entry === 'HTTP') {
      const app = await createRouteApp((await import('../trpc/index.js')).registerAdminRpc);
      const response = await app.inject({ method: 'POST', url: '/api/trpc/checkin.trigger', payload: {} });
      expect(response.statusCode).toBe(200);
      const task = await tasks.waitForBackgroundTaskCompletion(response.json().result.data.taskId);
      expect(task).toMatchObject({ status: 'succeeded', error: null, result: {
        summary, results: results.map(({ accountId, result }) => ({ accountId, status: result.status })),
      } });
      expect(task?.message).toContain('失败 1');
      expect(task?.result).toMatchObject({ results: [{}, { message: '未确认签到成功' }, {}] });
    } else {
      const { checkinAll } = await import('./checkinService.js');
      const rows = await checkinAll(entry === 'cron'
        ? { scheduleMode: 'cron' }
        : { scheduleMode: 'interval', accountIds: [7, 8, 9] });
      expect(rows).toMatchObject(results);
      expect(rows[1].result).toEqual(results[1].result);
    }
    expect(adapter.checkin.mock.calls.map(([, session]) => session)).toEqual(['session-fixture', 'session-8', 'session-9']);
    const logs = await listCheckinLogs();
    expect(logs.items).toMatchObject([{ accountId: 9, balanceReward: 2 }, { accountId: 7, balanceReward: 1 }]);
    const events = await db.select().from(schema.events).all();
    expect(events.filter(({ type }) => type === 'checkin')).toMatchObject([
      { title: '签到汇总', level: 'warning', message: '签到批次完成：总计 3，成功 2，跳过 0，失败 1' },
    ]);
    expect(JSON.stringify([tasks.listBackgroundTasks(), events, logs, sendNotification.mock.calls]))
      .not.toMatch(/adapter-fault|session-fixture|session-8|session-9/);
  });

  it('单账号任务登记后、执行前换绑，旧任务跳过，新请求只执行一次', async () => {
    const { db, schema } = database;
    const start = tasks.startBackgroundTask;
    const release = Promise.withResolvers<void>();
    const delayed = vi.spyOn(tasks, 'startBackgroundTask').mockImplementationOnce((options, run) =>
      start(options, async () => { await release.promise; return run(); }));
    adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
    const old = await commands.triggerAdminCheckin({ accountId: 7 });
    try {
      await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement' }).run();
      const current = await commands.triggerAdminCheckin({ accountId: 7 });
      expect(current.taskId).not.toBe(old.taskId);
      expect((await terminal(current.taskId)).summary.success).toBe(1);
    } finally {
      delayed.mockRestore();
      release.resolve();
    }
    expect((await terminal(old.taskId)).summary.skipped).toBe(1);
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect((await listCheckinLogs()).items).toMatchObject([{ identityRevision: 2 }]);
  });

  it('同站批次排队时换绑，旧批次不能再替新身份领取', async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 8, siteId: 4, accessToken: 'old-session' }).run();
    const { started, reply } = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'second' });
    const batch = await commands.triggerAdminCheckin({ accountIds: [7, 8] });
    await started;
    try {
      await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'new-session' })
        .where(eq(schema.accounts.id, 8)).run();
      const current = await commands.triggerAdminCheckin({ accountId: 8 });
      expect((await terminal(current.taskId)).summary.success).toBe(1);
    } finally {
      reply({ success: true, message: 'ok' });
    }
    const result = await terminal(batch.taskId);
    expect(adapter.checkin).toHaveBeenCalledTimes(2);
    expect(result.results).toMatchObject([{ accountId: 7, status: 'success' }, { accountId: 8, status: 'skipped' }]);
    expect((await listCheckinLogs({ accountId: 8 })).items).toMatchObject([{ identityRevision: 2 }]);
  });

  it('换绑后重开批次，保留其他成员未确认的回执，迟到的手动事件不关联新身份', async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 8, siteId: 4, username: 'old-user', accessToken: 'session-8' }).run();
    adapter.checkin.mockResolvedValueOnce({ success: false, claimState: 'unconfirmed', message: '未确认签到成功' });
    const { started, reply } = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'new' });
    const batch = await commands.triggerAdminCheckin({ accountIds: [7, 8] });
    await started;
    const manual = await commands.triggerAdminCheckin({ accountId: 8 });
    try {
      await db.update(schema.accounts).set({ identityRevision: 2, username: 'new-user' })
        .where(eq(schema.accounts.id, 8)).run();
      const current = await commands.triggerAdminCheckin({ accountIds: [8, 7] });
      expect(current.reused).toBe(false);
      const result = await terminal(current.taskId);
      expect(adapter.checkin).toHaveBeenCalledTimes(3);
      expect(result.results).toMatchObject([{ accountId: 7, status: 'failed' }, { accountId: 8, status: 'success' }]);
    } finally {
      reply({ success: true, message: 'ok' });
      await Promise.all([terminal(batch.taskId), terminal(manual.taskId)]);
    }
    const events = await db.select().from(schema.events).where(eq(schema.events.title, '签到成功')).all();
    expect(events).toMatchObject([{ relatedId: null, message: 'old-user @ Current: ok' }]);
    expect((await listCheckinLogs({ accountId: 8 })).items).toMatchObject([
      { identityRevision: 1, accountName: 'old-user', canRetry: false }, { identityRevision: 2, accountName: 'new-user' },
    ]);
  });

  it.each([
    { outcome: { success: false, claimState: 'unconfirmed', message: '未确认签到成功' }, status: 'failed' },
    { outcome: { success: false, message: 'upstream busy' }, status: 'failed' },
    { outcome: { success: true, message: 'ok', reward: '1' }, status: 'success' },
  ])('活动批次中仅改请求头，账号锁释放后仍共用同一身份的回执（%#）', async ({ outcome, status }) => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 8, siteId: 4, accessToken: 'session-8' }).run();
    adapter.checkin.mockResolvedValueOnce(outcome);
    const waiting = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'new' });
    const first = await commands.triggerAdminCheckin({ accountIds: [7, 8] });
    await waiting.started; // 同站串行，7 已完成且释放了账号锁。
    await db.update(schema.sites).set({ customHeaders: '{"x-test":"header-fixture"}' }).run();
    const second = await commands.triggerAdminCheckin({ accountIds: [8, 7] })
      .finally(() => waiting.reply({ success: true, message: 'ok' }));
    expect(second.reused).toBe(false);
    const [original, current] = await Promise.all([terminal(first.taskId), terminal(second.taskId)]);
    expect(adapter.checkin).toHaveBeenCalledTimes(2);
    expect(current).toEqual(original);
    expect(current.results).toMatchObject([{ accountId: 7, status }, { accountId: 8, status: 'success' }]);
    expect((await listCheckinLogs({ accountId: 7 })).total).toBe(1);
    const events = await db.select().from(schema.events).where(eq(schema.events.type, 'checkin')).all();
    expect(events.map((event) => event.title)).toEqual(['签到汇总', '签到汇总']);
    const displayed = JSON.stringify([tasks.listBackgroundTasks(), events, await listCheckinLogs()]);
    for (const marker of ['header-fixture', 'session-fixture', 'session-8']) expect(displayed).not.toContain(marker);

    const later = await commands.triggerAdminCheckin({ accountIds: [7, 8] });
    expect((await terminal(later.taskId)).summary.success).toBe(2);
    expect(adapter.checkin).toHaveBeenCalledTimes(4);
  });

  it.each([false, true])('请求头变更拦下旧批次，只有确定未提交才按新设置继续（此前放行过领取 %s）', async (permitted) => {
    const { db, schema } = database;
    const probing = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const submitted = vi.fn();
    adapter.checkin.mockImplementation(async (_url, _session, _userId, canSubmit) => {
      if (adapter.checkin.mock.calls.length === 1) {
        if (permitted && await canSubmit()) submitted();
        probing.resolve();
        await release.promise;
      }
      if (!await canSubmit()) return { success: false, message: '签到期间站点或账号设置已变更，请重试' };
      submitted();
      return { success: true, message: 'ok' };
    });
    const old = await commands.triggerAdminCheckin({});
    await probing.promise;
    await db.update(schema.sites).set({ customHeaders: '{"x-test":"changed"}' }).run();
    const current = await commands.triggerAdminCheckin({}).finally(() => release.resolve());
    expect((await terminal(old.taskId)).summary.failed).toBe(1);
    expect((await terminal(current.taskId)).summary.success).toBe(permitted ? 0 : 1);
    expect(adapter.checkin).toHaveBeenCalledTimes(permitted ? 1 : 2);
    expect(submitted).toHaveBeenCalledOnce();
  });

  it.each([
    ['站点', '首次即拦截'], ['站点', '放行后再拦截'], ['站点', '未请求许可'],
    ['绑定用户', '首次即拦截'], ['绑定用户', '放行后再拦截'],
  ] as const)('%s恢复原设置后，手动和批量请求只在确认未提交时重新核对（%s）', async (change, state) => {
    const { db, schema } = database;
    await db.update(schema.accounts).set({
      accessToken: 'nap_' + 'B'.repeat(43), extraConfig: JSON.stringify({ platformUserId: 42 }),
    }).run();
    const notification = deferNotification();
    const setChanged = (changed: boolean) => change === '站点'
      ? db.update(schema.sites).set({ status: changed ? 'disabled' : 'active' }).run()
      : db.update(schema.accounts).set({ extraConfig: JSON.stringify({ platformUserId: changed ? 43 : 42 }) }).run();
    const submit = vi.fn(() => ({ success: true, message: 'ok', reward: '1' }));
    const failure = { success: false, message: '签到期间连接或站点设置已变更，未提交签到' };
    adapter.checkin.mockImplementationOnce(async (_url, _token, _user, canSubmit) => {
      if (state === '放行后再拦截' && await canSubmit()) submit();
      await setChanged(true);
      return state !== '未请求许可' && await canSubmit() ? submit() : failure;
    }).mockImplementation(async (_url, _token, _user, canSubmit) => await canSubmit() ? submit() : failure);

    const original = await commands.triggerAdminCheckin({});
    await notification.started;
    expect(submit).toHaveBeenCalledTimes(state === '放行后再拦截' ? 1 : 0);
    await setChanged(false);
    const [manual, selected] = await Promise.all([
      commands.triggerAdminCheckin({ accountId: 7 }),
      commands.triggerAdminCheckin({ accountIds: [7] }),
    ]).finally(notification.release);

    const shouldRecheck = state === '首次即拦截';
    expect((await terminal(original.taskId)).summary.failed).toBe(1);
    const receipt = await terminal(manual.taskId);
    expect(await terminal(selected.taskId)).toEqual(receipt);
    expect(receipt.results).toMatchObject([{ accountId: 7, status: shouldRecheck ? 'success' : 'failed' }]);
    expect(submit).toHaveBeenCalledTimes(state === '未请求许可' ? 0 : 1);
    expect(adapter.checkin).toHaveBeenCalledTimes(shouldRecheck ? 2 : 1);
    expect(sendNotification).toHaveBeenCalledOnce();
    expect((await listCheckinLogs()).summary).toEqual({ success: shouldRecheck ? 1 : 0, failed: 1, skipped: 0 });
    expect(await db.select().from(schema.events).where(eq(schema.events.relatedId, 7)).all())
      .toMatchObject([{ title: shouldRecheck ? '签到成功' : '签到失败' }]);
  });

  it('同一连接重复请求许可时只放行一次，保留首次领取的回执', async () => {
    const { db, schema } = database;
    await db.update(schema.accounts).set({
      accessToken: 'nap_' + 'B'.repeat(43), extraConfig: JSON.stringify({ platformUserId: 42 }),
    }).run();
    const submit = vi.fn(() => ({ success: true, message: 'ok', reward: '1' }));
    adapter.checkin.mockImplementationOnce(async (_url, _token, _user, canSubmit) => {
      const receipt = await canSubmit() ? submit() : { success: false, message: '提交已拦截' };
      if (await canSubmit()) submit();
      return receipt;
    });
    const manual = await commands.triggerAdminCheckin({ accountId: 7 });
    expect((await terminal(manual.taskId)).summary.success).toBe(1);
    expect(submit).toHaveBeenCalledOnce();
    expect((await listCheckinLogs()).items).toMatchObject([{ balanceReward: 1 }]);
  });

  it('同站排队时修改设置，旧批次跳过尚未开始的成员，新批次按自己的设置执行', async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 8, siteId: 4, accessToken: 'session-8' }).run();
    const waiting = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
    const first = await commands.triggerAdminCheckin({});
    await waiting.started;
    await db.update(schema.sites).set({ customHeaders: '{"x-test":"changed"}' }).run();
    const second = await commands.triggerAdminCheckin({}).finally(() => waiting.reply({ success: true, message: 'ok' }));
    expect((await terminal(first.taskId)).results).toMatchObject([{ status: 'success' }, { accountId: 8, status: 'skipped' }]);
    expect((await terminal(second.taskId)).summary.success).toBe(2);
    expect(adapter.checkin).toHaveBeenCalledTimes(2);
    expect((await listCheckinLogs({ accountId: 8 })).total).toBe(1);
  });

  it('另一站仍在签到时重新启用站点，新批次可以执行先前在本地跳过的成员', async () => {
    const { db, schema } = database;
    await db.update(schema.sites).set({ status: 'disabled' }).run();
    await db.insert(schema.sites).values({ id: 5, name: 'Other', url: 'https://other.example.test', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values({ id: 8, siteId: 5, accessToken: 'session-8' }).run();
    const waiting = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
    const first = await commands.triggerAdminCheckin({});
    await waiting.started;
    await vi.waitFor(async () => expect((await listCheckinLogs({ accountId: 7 })).total).toBe(1));
    await db.update(schema.sites).set({ status: 'active' }).where(eq(schema.sites.id, 4)).run();
    const second = await commands.triggerAdminCheckin({}).finally(() => waiting.reply({ success: true, message: 'ok' }));
    expect((await terminal(first.taskId)).summary.skipped).toBe(1);
    expect((await terminal(second.taskId)).summary.success).toBe(2);
    expect(adapter.checkin).toHaveBeenCalledTimes(2);
  });

  it('多批次重叠时首批结束不能清掉仍在使用的回执，换绑成员独立执行', async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 8, siteId: 4, accessToken: 'session-8' }).run();
    const gate = () => ({ started: Promise.withResolvers<void>(), release: Promise.withResolvers<void>() });
    const original = gate();
    const replacement = gate();
    adapter.checkin.mockImplementation(async (_url, session) => {
      if (session === 'session-fixture') return { success: false, claimState: 'unconfirmed', message: '未确认签到成功' };
      const waiting = session === 'session-8' ? original : replacement;
      waiting.started.resolve();
      await waiting.release.promise;
      return { success: true, message: 'ok' };
    });
    const scope = { accountIds: [7, 8] };
    const first = await commands.triggerAdminCheckin(scope);
    await original.started.promise;
    await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement' })
      .where(eq(schema.accounts.id, 8)).run();
    const second = await commands.triggerAdminCheckin(scope);
    await replacement.started.promise;
    original.release.resolve();
    await terminal(first.taskId);
    await db.update(schema.sites).set({ customHeaders: '{"x-test":"changed"}' }).run();
    const third = await commands.triggerAdminCheckin(scope).finally(() => replacement.release.resolve());
    const results = await Promise.all([terminal(second.taskId), terminal(third.taskId)]);
    expect(adapter.checkin).toHaveBeenCalledTimes(3);
    expect(results[0]).toEqual(results[1]);
    expect((await listCheckinLogs({ accountId: 7 })).total).toBe(1);
    expect((await listCheckinLogs({ accountId: 8 })).total).toBe(2);
  });

  it('并行站点先抛错时，仍在执行的同站队列保留回执，全部结束后释放', async () => {
    const { db, schema } = database;
    await db.insert(schema.sites).values({ id: 5, name: 'Other', url: 'https://other.example.test', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values([
      { id: 8, siteId: 4, accessToken: 'session-8' }, { id: 9, siteId: 5, accessToken: 'session-9' },
    ]).run();
    const failed = Promise.withResolvers<void>();
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    adapter.checkin.mockImplementation(async (_url, session) => {
      if (session === 'session-9') {
        failed.resolve();
        throw new Error('adapter-fault session-9');
      }
      if (session === 'session-fixture') {
        await failed.promise;
        return { success: false, claimState: 'unconfirmed', message: '未确认签到成功' };
      }
      started.resolve();
      await release.promise;
      return { success: true, message: 'ok' };
    });
    const first = await commands.triggerAdminCheckin({});
    await started.promise;
    await db.update(schema.sites).set({ customHeaders: '{"x-test":"changed"}' }).run();
    const second = await commands.triggerAdminCheckin({}).finally(() => release.resolve());
    expect(second.reused).toBe(false);
    for (const batch of [first, second]) {
      const receipt = await terminal(batch.taskId);
      expect(receipt.summary).toEqual({ total: 3, success: 1, skipped: 0, failed: 2 });
      expect([...receipt.results].sort((a, b) => a.accountId - b.accountId)).toMatchObject([
        { accountId: 7, status: 'failed' }, { accountId: 8, status: 'success' }, { accountId: 9, status: 'failed' },
      ]);
    }
    expect(adapter.checkin.mock.calls.map(([, session]) => session).sort()).toEqual(['session-8', 'session-9', 'session-fixture']);
    const events = await db.select().from(schema.events).all();
    const summary = { title: '签到汇总', level: 'warning', message: '签到批次完成：总计 3，成功 1，跳过 0，失败 2' };
    expect(events.filter(({ type }) => type === 'checkin')).toMatchObject([summary, summary]);
    expect(JSON.stringify([tasks.listBackgroundTasks(), events, await listCheckinLogs(), sendNotification.mock.calls]))
      .not.toMatch(/adapter-fault|session-fixture|session-8|session-9/);
    adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
    const later = await commands.triggerAdminCheckin({});
    expect((await terminal(later.taskId)).summary.success).toBe(3);
    expect(adapter.checkin).toHaveBeenCalledTimes(6);
  });

  it('回执里回显的会话和默认密钥不进入任务、日志、事件和健康状态', async () => {
    const { db, schema } = database;
    const key = 'sk-echo-fixture';
    await db.update(schema.accounts).set({ apiToken: key }).run();
    adapter.checkin.mockResolvedValueOnce({ success: false, message: 'failure session-fixture ' + key });
    const started = await commands.triggerAdminCheckin({ accountId: 7 });
    expect((await terminal(started.taskId)).summary.failed).toBe(1);
    const output = JSON.stringify([
      tasks.getBackgroundTask(started.taskId), await listCheckinLogs(), await db.select().from(schema.events).all(),
      await db.select({ extraConfig: schema.accounts.extraConfig }).from(schema.accounts).all(),
    ]);
    expect(output).not.toContain('session-fixture');
    expect(output).not.toContain(key);
  });

  it('账号名和消息中回显的刷新令牌、余额异常名称不进入签到记录、任务、事件或调试输出', async () => {
    const { db, schema } = database;
    const refreshToken = 'private-refresh-marker';
    await db.update(schema.accounts).set({
      username: refreshToken, extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken } }),
    }).run();
    adapter.checkin.mockResolvedValueOnce({ success: true, message: 'ok ' + refreshToken, reward: '0.50' });
    const { refreshBalance } = await import('./balanceService.js');
    vi.mocked(refreshBalance).mockRejectedValueOnce(Object.assign(new Error('private-error-marker'), { name: refreshToken }));
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const { taskId } = await commands.triggerAdminCheckin({ accountId: 7 });
      expect((await terminal(taskId)).summary.success).toBe(1);
      expect(warn).toHaveBeenCalledOnce();
      const logs = await listCheckinLogs();
      expect(logs.items).toMatchObject([{ balanceReward: 0.5 }]);
      expect(JSON.stringify([tasks.getBackgroundTask(taskId), logs, await db.select().from(schema.events).all(), warn.mock.calls]))
        .not.toMatch(/private-refresh-marker|private-error-marker/);
    } finally {
      warn.mockRestore();
    }
  });

  it('非法范围不会创建任务，适配器抛错不会泄漏凭据或自动重试', async () => {
    for (const input of [{ accountId: 0 }, { accountIds: [] }, { accountIds: Array(501).fill(1) }, { accountId: 7, accountIds: [7] }]) {
      await expect(commands.triggerAdminCheckin(input)).rejects.toMatchObject({ code: 'invalid_input' });
    }
    expect(tasks.listBackgroundTasks()).toHaveLength(0);
    adapter.checkin.mockRejectedValueOnce(new Error('session-fixture'));
    const receipt = await commands.triggerAdminCheckin({ accountId: 7 });
    const failed = await tasks.waitForBackgroundTaskCompletion(receipt.taskId);
    expect(failed?.status).toBe('failed');
    expect(JSON.stringify(failed)).not.toContain('session-fixture');
    expect((await listCheckinLogs()).total).toBe(0);
    expect(adapter.checkin).toHaveBeenCalledOnce();
  });

  it('排程校验在落库前完成，使用服务端时区，不修改签到选择，持久化和生效分开回执', async () => {
    const { db, schema } = database;
    const { saveAdminSettings } = await import('./adminSettingsService.js');
    const ip = '127.0.0.1';
    for (const input of [
      {}, { checkinScheduleMode: 'other' }, { checkinScheduleMode: 'cron', checkinCron: 'no cron' },
      { checkinScheduleMode: 'cron', checkinCron: '0 8 * * *', timeZone: 'UTC' },
      ...[0, 1.5, 25, '2'].map((checkinIntervalHours) => ({ checkinScheduleMode: 'interval', checkinIntervalHours })),
    ]) {
      await expect(saveAdminSettings(input, ip)).rejects.toMatchObject({ statusCode: 400 });
    }
    expect(await db.select().from(schema.settings).all()).toEqual([]);
    expect(updateSchedule).not.toHaveBeenCalled();
    const cron = { checkinScheduleMode: 'cron', checkinCron: '0 9 * * *' };
    const saved = await saveAdminSettings(cron, ip);
    expect(saved).toMatchObject({
      ...cron, serverTimeZone: Intl.DateTimeFormat().resolvedOptions().timeZone, application: { state: 'applied' },
    });
    updateSchedule.mockImplementationOnce(() => { throw new Error('schedule error'); });
    const interval = { checkinScheduleMode: 'interval', checkinIntervalHours: 23 };
    const pending = await saveAdminSettings(interval, ip);
    expect(pending).toMatchObject({ ...interval, application: { state: 'pending' } });
    const rows = await db.select().from(schema.settings).all();
    expect(Object.fromEntries(rows.map((row: { key: string; value: string }) => [row.key, JSON.parse(row.value)]))).toEqual({
      checkin_cron: cron.checkinCron, checkin_schedule_mode: 'interval', checkin_interval_hours: 23,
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
      { ...account, id: 1, status: 'success', message: '2026-01-01 连续签到 9 天，奖励 1.25', createdAt: '2026-01-01 00:00:00' },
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

  it('跨页重试逐项核对原身份，换绑项不能借用新身份正在执行的成功任务', async () => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 9, siteId: 4, accessToken: 'session-9' }).run();
    await db.insert(schema.checkinLogs).values({ id: 9, accountId: 9, identitySnapshot: snapshot(9), status: 'failed' }).run();
    const page = await listCheckinLogs({ limit: 1 });
    expect(page.items).toMatchObject([{ id: 9 }]);
    expect(page.retryTargets).toEqual([
      { accountId: 7, logId: 5, identityRevision: 1 }, { accountId: 9, logId: 9, identityRevision: 1 },
    ]);
    await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'new-session' }).where(eq(schema.accounts.id, 7)).run();
    const { started, reply } = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
    const current = await commands.triggerAdminCheckin({ accountId: 7 });
    await started;
    try {
      const retry = await commands.triggerAdminCheckin({ retryTargets: page.retryTargets });
      expect(retry.taskId).not.toBe(current.taskId);
      const receipt = await terminal(retry.taskId);
      expect(receipt.summary).toEqual({ total: 2, success: 1, failed: 0, skipped: 1 });
      expect(receipt.results).toEqual(expect.arrayContaining([
        expect.objectContaining({ accountId: 7, status: 'skipped', message: expect.stringContaining('无法重试') }),
        expect.objectContaining({ accountId: 9, status: 'success' }),
      ]));
      expect((await listCheckinLogs({ status: 'success' })).items.filter(row => row.id > 9))
        .toMatchObject([{ accountId: 9, identityRevision: 1 }]);
    } finally {
      reply({ success: true, message: 'ok' });
      await terminal(current.taskId);
    }
    expect(adapter.checkin).toHaveBeenCalledTimes(2);
    expect((await listCheckinLogs({ accountId: 7, status: 'success' })).items.filter(row => row.id > 9))
      .toMatchObject([{ identityRevision: 2 }]);
  });

  it('本人重试和手动、定时签到共用一次领取，重连只观察原任务', async () => {
    const { retryTargets } = await listCheckinLogs();
    const { checkinAll } = await import('./checkinService.js');
    const { started, reply } = deferCheckin();
    const retry = await commands.triggerAdminCheckin({ retryTargets });
    await started;
    const again = await commands.triggerAdminCheckin({ retryTargets });
    const cron = checkinAll({ scheduleMode: 'cron' });
    const manual = await commands.triggerAdminCheckin({ accountId: 7 });
    reply({ success: true, message: 'ok' });
    expect(again).toEqual({ ...retry, reused: true });
    const receipt = await terminal(retry.taskId);
    expect(receipt.summary.success).toBe(1);
    expect(await terminal(manual.taskId)).toEqual(receipt);
    expect(await terminal(retry.taskId)).toEqual(receipt);
    expect(await cron).toMatchObject([{ accountId: 7, result: { status: 'success' } }]);
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect((await listCheckinLogs()).items[0]).toMatchObject({ accountId: 7, identityRevision: 1, status: 'success' });
  });

  it.each(['删除原记录', '关闭后重新开启自动签到'])('重试因%s跳过，批次尚未结束时手动签到按自己的资格领取', async change => {
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 9, siteId: 4, accessToken: 'session-9' }).run();
    await db.insert(schema.checkinLogs).values({ id: 9, accountId: 9, identitySnapshot: snapshot(9), status: 'failed' }).run();
    const { retryTargets } = await listCheckinLogs();
    const account = eq(schema.accounts.id, 7);
    const submit = vi.fn(() => ({ success: true, message: 'ok', reward: '1' }));
    const tryClaim = async (canSubmit: () => Promise<boolean>) =>
      await canSubmit() ? submit() : { success: false, message: '提交已拦截' };
    adapter.checkin.mockImplementationOnce(async (_url, _token, _user, canSubmit) => {
      if (change === '删除原记录') await db.delete(schema.checkinLogs).where(eq(schema.checkinLogs.id, 5)).run();
      else await db.update(schema.accounts).set({ checkinEnabled: false }).where(account).run();
      return tryClaim(canSubmit);
    });
    const waiting = deferCheckin();
    adapter.checkin.mockImplementation((_url, _token, _user, canSubmit) => tryClaim(canSubmit));
    const retry = await commands.triggerAdminCheckin({ retryTargets });
    await waiting.started; // 同站第二个账号还在执行，首个账号的跳过回执仍在共享。
    try {
      if (change !== '删除原记录') await db.update(schema.accounts).set({ checkinEnabled: true }).where(account).run();
      const manual = await commands.triggerAdminCheckin({ accountId: 7 });
      const receipt = await terminal(manual.taskId);
      expect(receipt.results).toMatchObject([{ accountId: 7, status: 'success' }]);
      const batch = await commands.triggerAdminCheckin({ accountIds: [7] });
      expect(await terminal(batch.taskId)).toEqual(receipt);
    } finally {
      waiting.reply({ success: true, message: 'ok' });
      await terminal(retry.taskId);
    }
    expect((await terminal(retry.taskId)).results).toMatchObject([
      { accountId: 7, status: 'skipped', message: expect.stringContaining('无法重试') }, { accountId: 9, status: 'success' },
    ]);
    expect(submit).toHaveBeenCalledOnce();
    expect(await db.select().from(schema.events).where(eq(schema.events.relatedId, 7)).all())
      .toMatchObject([{ title: '签到成功' }]);
  });

  it.each(['成功', '失败'])('手动签到被本地拦截，通知投递%s后等待的重试重新核对原记录', async delivery => {
    const { db, schema } = database;
    const { retryTargets } = await listCheckinLogs();
    const notification = deferNotification();
    const submit = vi.fn();
    adapter.checkin.mockImplementation(async (_url, _token, _user, canSubmit) => {
      if (adapter.checkin.mock.calls.length === 1) await db.update(schema.accounts).set({ checkinEnabled: false }).run();
      if (!await canSubmit()) return { success: false, message: '提交已拦截' };
      submit();
      return { success: true, message: 'ok' };
    });
    const manual = await commands.triggerAdminCheckin({ accountId: 7 });
    await notification.started;
    await db.update(schema.accounts).set({ checkinEnabled: true }).run();
    const retry = await commands.triggerAdminCheckin({ retryTargets })
      .finally(delivery === '失败' ? notification.reject : notification.release);
    expect((await terminal(retry.taskId)).summary.success).toBe(1);
    expect((await terminal(manual.taskId)).summary.failed).toBe(1);
    expect(submit).toHaveBeenCalledOnce();
    expect(adapter.checkin).toHaveBeenCalledTimes(2);
  });

  it.each(['成功', '失败'])('重试已放行但结果未确认，通知期间加入的手动签到立即补记一次事件且不再提交（通知%s）', async delivery => {
    const { db, schema } = database;
    const { retryTargets } = await listCheckinLogs();
    const notification = deferNotification();
    const submit = vi.fn();
    adapter.checkin.mockImplementation(async (_url, _token, _user, canSubmit) => {
      if (await canSubmit()) submit();
      return { success: false, claimState: 'unconfirmed', message: 'HTTP 503' };
    });
    const retry = await commands.triggerAdminCheckin({ retryTargets });
    await notification.started;
    const manual = await commands.triggerAdminCheckin({ accountId: 7 });
    const events = () => db.select().from(schema.events).where(eq(schema.events.relatedId, 7)).all();
    try {
      await vi.waitFor(async () => expect(await events()).toMatchObject([{ title: '签到失败' }]));
    } finally {
      if (delivery === '失败') notification.reject();
      else notification.release();
    }
    const result = await terminal(retry.taskId);
    expect(result.results).toEqual([{ accountId: 7, status: 'failed', message: '未确认签到成功' }]);
    expect(await terminal(manual.taskId)).toEqual(result);
    expect(submit).toHaveBeenCalledOnce();
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect(await events()).toHaveLength(1);
  });

  it('重试期间加入手动签到，适配器抛错不能当作未提交', async () => {
    const { retryTargets } = await listCheckinLogs();
    const pending = deferCheckin();
    const retry = await commands.triggerAdminCheckin({ retryTargets });
    await pending.started;
    const manual = await commands.triggerAdminCheckin({ accountId: 7 });
    sendNotification.mockResolvedValueOnce({ failed: 0 });
    pending.reject(new Error('adapter-fault'));
    expect((await terminal(retry.taskId)).results).toEqual([
      { accountId: 7, status: 'failed', message: '未确认签到成功' },
    ]);
    expect(await tasks.waitForBackgroundTaskCompletion(manual.taskId))
      .toMatchObject({ status: 'failed', error: '未确认签到成功' });
    expect(adapter.checkin).toHaveBeenCalledOnce();
  });

  it('重试记录在适配器返回普通失败前失效，不能据此认定未提交', async () => {
    const { db, schema } = database;
    const { retryTargets } = await listCheckinLogs();
    const pending = deferCheckin();
    adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
    const retry = await commands.triggerAdminCheckin({ retryTargets });
    await pending.started;
    const manual = await commands.triggerAdminCheckin({ accountId: 7 });
    await db.delete(schema.checkinLogs).where(eq(schema.checkinLogs.id, 5)).run();
    pending.reply({ success: false, message: 'upstream busy' });
    expect((await terminal(retry.taskId)).results).toMatchObject([
      { accountId: 7, status: 'skipped', message: expect.stringContaining('无法重试') },
    ]);
    expect((await terminal(manual.taskId)).summary.success).toBe(0);
    expect(adapter.checkin).toHaveBeenCalledOnce();
  });

  it.each(['脱离', '删除记录', '删除连接', '停用自动签到', '成功记录', '错误账号', '错误站点', '空快照', '旧代次'])(
    '重试只剩一个目标时仍核实原日志和批次资格（%s）', async change => {
      const { db, schema } = database;
      const { retryTargets } = await listCheckinLogs();
      const log = eq(schema.checkinLogs.id, 5);
      switch (change) {
        case '脱离': await db.update(schema.checkinLogs).set({ accountId: null }).where(log).run(); break;
        case '删除记录': await db.delete(schema.checkinLogs).where(log).run(); break;
        case '删除连接': await db.delete(schema.accounts).where(eq(schema.accounts.id, 7)).run(); break;
        case '停用自动签到': await db.update(schema.accounts).set({ checkinEnabled: false }).run(); break;
        case '成功记录': await db.update(schema.checkinLogs).set({ status: 'success' }).where(log).run(); break;
        case '错误账号': await db.update(schema.checkinLogs).set({ identitySnapshot: snapshot(9) }).where(log).run(); break;
        case '错误站点': await db.update(schema.checkinLogs).set({ identitySnapshot: JSON.stringify({ ...JSON.parse(snapshot(7)), siteId: 5 }) }).where(log).run(); break;
        case '空快照': await db.update(schema.checkinLogs).set({ identitySnapshot: null }).where(log).run(); break;
        case '旧代次': await db.update(schema.accounts).set({ identityRevision: 2 }).run(); break;
      }
      const before = await listCheckinLogs({ includeDetached: true });
      expect(before.retryTargets).toEqual([]);
      const retry = await commands.triggerAdminCheckin({ retryTargets });
      expect((await terminal(retry.taskId)).results).toMatchObject([{ accountId: 7, status: 'skipped' }]);
      expect(adapter.checkin).not.toHaveBeenCalled();
      expect(await listCheckinLogs({ includeDetached: true })).toEqual(before);
      if (change === '停用自动签到') {
        adapter.checkin.mockResolvedValue({ success: true, message: 'ok' });
        const manual = await commands.triggerAdminCheckin({ accountId: 7 });
        expect((await terminal(manual.taskId)).summary.success).toBe(1);
        expect(adapter.checkin).toHaveBeenCalledOnce();
      }
    },
  );

  it.each(['换绑', '解除关联'])('已选入任务，在适配器准备提交期间%s也必须拦截', async change => {
    const { db, schema } = database;
    const { retryTargets } = await listCheckinLogs();
    const submit = vi.fn();
    adapter.checkin.mockImplementationOnce(async (_url, _token, _user, canSubmit) => {
      if (change === '换绑') await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement' }).run();
      else await db.update(schema.checkinLogs).set({ accountId: null }).where(eq(schema.checkinLogs.id, 5)).run();
      if (await canSubmit()) submit();
      return { success: false, message: '提交已拦截' };
    });
    const retry = await commands.triggerAdminCheckin({ retryTargets });
    expect((await terminal(retry.taskId)).results).toMatchObject([{ accountId: 7, status: 'skipped' }]);
    expect(adapter.checkin).toHaveBeenCalledOnce();
    expect(submit).not.toHaveBeenCalled();
    expect((await listCheckinLogs({ includeDetached: true })).total).toBe(6);
  });

  it('500 项上限只计仍可重试的连接，越过整页失效历史后还能找到第 501 个', async () => {
    const { db, schema } = database;
    const ids = Array.from({ length: 1001 }, (_, i) => i + 10);
    await db.insert(schema.accounts).values(ids.map(id => ({
      id, siteId: 4, accessToken: 'fixture', identityRevision: id < 511 ? 2 : 1,
    }))).run();
    await db.insert(schema.checkinLogs).values(ids.map(id => ({
      id, accountId: id, identitySnapshot: snapshot(id), status: 'failed',
    }))).run();
    const first = await listCheckinLogs({ limit: 1 });
    expect(first.retryTargets).toHaveLength(500);
    expect(first.retryTargets.at(-1)).toEqual({ accountId: 1009, logId: 1009, identityRevision: 1 });
    expect(first.retryLimitReached).toBe(true);
    await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, 7)).run();
    const exact = await listCheckinLogs({ limit: 1, offset: 2 });
    expect(exact.retryTargets).toHaveLength(500);
    expect(exact.retryTargets.at(-1)).toEqual({ accountId: 1010, logId: 1010, identityRevision: 1 });
    expect(exact.retryLimitReached).toBe(false);
  });

  it.each(['签到成功，获得了 1.25 USD', 'checkin success, reward is $1.25'])('从旧面板成功日志还原余额奖励（%s）', async (message) => {
    const { db, schema } = database;
    await db.update(schema.checkinLogs).set({ message }).where(eq(schema.checkinLogs.id, 1)).run();
    const page = await listCheckinLogs({ status: 'success' });
    expect(page.items.find((entry) => entry.id === 1)).toMatchObject({ rewardKind: null, balanceReward: 1.25 });
  });

  it('默认在分页、汇总、重试前排除已移除账号，显式包含时保留原快照且永不重试', async () => {
    const page = await listCheckinLogs({ limit: '1' });
    expect(page).toMatchObject({
      total: 5, limit: 1, offset: 0, summary: { success: 3, failed: 1, skipped: 1 },
      items: [{ id: 5, accountId: 7, accountName: 'at-claim-7', canRetry: true }], retryTargets: [{ logId: 5, accountId: 7, identityRevision: 1 }],
    });
    const history = await listCheckinLogs({ includeDetached: '1', limit: '1' });
    expect(history).toMatchObject({
      total: 6, summary: { success: 3, failed: 2, skipped: 1 }, retryTargets: [{ logId: 5, accountId: 7, identityRevision: 1 }],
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
      items: [{ canRetry: false, balanceReward: 0 }], retryTargets: [],
    });
  });

  it('整秒存储按完整小数秒划定半开区间，亚毫秒非零部分和纯零尾数不混淆', async () => {
    const from = '2026-01-01T08:00:00.0001+08:00';
    const to = '2026-01-01T00:00:01.0000000001Z';
    expect(await listCheckinLogs({ from, to })).toMatchObject({ total: 1, items: [{ id: 2 }] });
    expect(await listCheckinLogs({ from: '2026-01-01T00:00:00.00000Z', to: from }))
      .toMatchObject({ total: 1, items: [{ id: 1 }] });
    expect((await listCheckinLogs({ from, to: '2026-01-01T00:00:00.0002Z' })).total).toBe(0);
    for (const fraction of ['00010', '0000999']) {
      await expect(listCheckinLogs({ from, to: `2026-01-01T00:00:00.${fraction}Z` }))
        .rejects.toMatchObject({ code: 'invalid_input', statusCode: 400 });
    }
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
