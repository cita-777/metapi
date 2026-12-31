import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { eq, sql } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { MANUAL_CHECKIN_MESSAGES } from './alertRules.js';

const relogin = vi.hoisted(() => vi.fn());
vi.mock('./accountAutoRelogin.js', () => ({ tryAutoRelogin: relogin }));
vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));

const url = 'https://panel.example.test';
const accessToken = `nap_${'B'.repeat(43)}`;
const profile = { id: 123, status: 1, quota_per_unit: 500_000, quota: 4_000_000, today_income: 0 };
const ready = { enabled: true, stats: { checked_in_today: false } };
let database: typeof import('../db/index.js');
let checkinAccount: typeof import('./checkinService.js').checkinAccount;
let checkinAll: typeof import('./checkinService.js').checkinAll;
let app: Awaited<ReturnType<typeof createRouteApp>>;
let refreshBalance: typeof import('./balanceService.js').refreshBalance;

beforeAll(async () => {
  database = await migrateTestDb();
  ({ checkinAccount, checkinAll } = await import('./checkinService.js'));
  ({ refreshBalance } = await import('./balanceService.js'));
  app = await createRouteApp((await import('../routes/api/adminHttp.js')).adminHttpRoutes, (await import('../trpc/index.js')).registerAdminRpc);
});

async function triggerManual(accountId: number) {
  const { waitForBackgroundTaskCompletion } = await import('./backgroundTaskService.js');
  const response = await app.inject({ method: 'POST', url: '/api/trpc/checkin.trigger', payload: { accountId } });
  expect(response.statusCode).toBe(200);
  return waitForBackgroundTaskCompletion(response.json().result.data.taskId);
}

beforeEach(async () => {
  fetchMock.mockReset();
  relogin.mockReset().mockResolvedValue({ accessToken: 'replacement', platformUserId: 123 });
  const { db, schema } = database;
  await db.delete(schema.checkinLogs).run();
  await db.delete(schema.events).run();
  await db.delete(schema.sites).run();
});

async function fixture(platformUserId: unknown = 123, token = accessToken) {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'new-api', url }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, username: 'test_123', accessToken: token, balance: 1, lastBalanceRefresh: new Date().toISOString(),
    extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId }),
  }).returning().get();
  return {
    id: account.id,
    addConnection: (status = 'active') => db.insert(schema.accounts).values({
      siteId: site.id, username: 'other', accessToken: 'nap_' + 'F'.repeat(43), extraConfig: account.extraConfig, status,
    }).returning().get(),
    current: () => getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id))),
    logs: () => db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).all(),
  };
}

function ok(data: unknown) {
  fetchMock.mockResolvedValueOnce(Response.json({ success: true, data }));
}

function readyToClaim() {
  ok(profile);
  ok(ready);
}

function submitted() {
  return fetchMock.mock.calls.filter(([target, init]) => target === url + '/api/user/checkin' && init.method === 'POST');
}

describe('New API 站点级令牌的签到与余额', () => {
  it.each([null, '123x', 123.5])('不将用户名后缀或不完整的配置 %s 用作绑定身份', async (value) => {
    const account = await fixture(value);
    expect(await checkinAccount(account.id)).toMatchObject({ status: 'failed' });
    expect(fetchMock).not.toHaveBeenCalled();
    expect((await account.current()).lastCheckinAt).toBeNull();
  });

  it('已绑定 ID 不匹配时不刷新余额，也不把连接记为凭据失效', async () => {
    const account = await fixture(456);
    ok(profile);
    await expect(refreshBalance(account.id)).rejects.toThrow('用户 ID');
    expect(await account.current()).toMatchObject({ balance: 1, status: 'active' });
    expect(relogin).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each(['123x', 123.5, 0, ''])('已存 ID %j 无效时保留余额，不能当作未绑定处理', async (value) => {
    const account = await fixture(value);
    ok(profile);
    await expect(refreshBalance(account.id)).rejects.toThrow('用户 ID');
    expect(await account.current()).toMatchObject({ balance: 1, status: 'active' });
    expect(relogin).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('没有保存用户 ID 时允许查余额，不将用户名推断值当作绑定身份', async () => {
    const account = await fixture();
    const { db, schema } = database;
    await db.update(schema.accounts).set({ extraConfig: JSON.stringify({ credentialMode: 'session' }) })
      .where(eq(schema.accounts.id, account.id)).run();
    ok({ ...profile, id: 456 });
    expect(await refreshBalance(account.id)).toMatchObject({ balance: 8, used: 0, quota: 8 });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([
    ['零奖励', false, { success: true, data: { quota_awarded: 0 } }, '0'],
    ['本次领取', false, { success: true, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } }, '0.5'],
    ['回执包含签到天数', false, { success: true, message: '签到成功，已经签到 7 天，获得 0.5', data: { reward: 0.5 } }, '0.5'],
    ['已签到', true, null, '0'],
    ['提交前已由其他客户端领取', false, { success: false, message: '今天已经签到过啦' }, '0'],
  ] as const)('%s 时以回执记账，余额差额不能覆盖奖励', async (_label, checked, claim, reward) => {
    const account = await fixture('123');
    ok(profile);
    ok({ enabled: true, stats: { checked_in_today: checked } });
    if (claim) fetchMock.mockResolvedValueOnce(Response.json(claim));
    ok(profile);
    expect(await checkinAccount(account.id, { scheduleMode: 'interval' })).toMatchObject({ status: 'success', reward });
    expect(submitted()).toHaveLength(checked ? 0 : 1);
    expect(await account.logs()).toMatchObject([{ status: 'success', reward }]);
    expect(await account.current()).toMatchObject({ balance: 8, lastCheckinAt: claim?.success ? expect.any(String) : null });
  });

  it.each(['cron', 'interval'] as const)('%s 批次首个账号写入失败后不再查余额，同站下个账号照常完成', async (scheduleMode) => {
    const { db, schema } = database;
    const account = await fixture();
    const before = await account.current();
    const other = await account.addConnection();
    readyToClaim();
    ok({ reward: 2 });
    ok(profile);
    ok({ checked_in: true });
    ok(profile);
    await db.run(sql`CREATE TRIGGER reject_first BEFORE UPDATE OF last_checkin_at ON accounts
      WHEN OLD.username = 'test_123' BEGIN SELECT RAISE(ABORT, 'time failure'); END`);
    try {
      const results = await checkinAll({ scheduleMode });
      expect(results).toMatchObject([
        { accountId: account.id, result: { status: 'success', reward: '2' } },
        { accountId: other.id, result: { status: 'success', reward: '0' } },
      ]);
      expect(submitted()).toHaveLength(1);
      expect(fetchMock).toHaveBeenCalledTimes(6);
      expect(await account.current()).toEqual(before);
      expect(await account.logs()).toMatchObject([{ status: 'success', reward: '2' }]);
      expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, other.id)).get()).toMatchObject({ balance: 8 });
      expect(await db.select().from(schema.events).all()).toMatchObject([
        { type: 'checkin', title: '签到汇总', message: expect.stringContaining('成功 2') },
      ]);
    } finally {
      await db.run(sql`DROP TRIGGER reject_first`);
    }
  });

  it.each(['cron', 'interval'] as const)('%s 模式下，关闭自动签到的连接可以手动签到，批量任务仍跳过', async (scheduleMode) => {
    const account = await fixture();
    const { db, schema } = database;
    await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, account.id)).run();
    expect(await checkinAll({ scheduleMode })).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
    const { config } = await import('../config.js');
    const previous = config.checkinScheduleMode;
    try {
      config.checkinScheduleMode = scheduleMode;
      ok(profile);
      ok(ready);
      ok({ quota_per_unit: 500_000, quota_awarded: 250_000 });
      ok(profile);
      const response = await triggerManual(account.id);
      expect(response).toMatchObject({ status: 'succeeded', result: { results: [{ accountId: account.id, status: 'success' }] } });
      expect((await app.inject('/api/checkin/logs')).json().items).toMatchObject([{ reward: '0.5', balanceReward: 0.5 }]);
      expect(submitted()).toHaveLength(1);
      expect(await account.logs()).toMatchObject([{ status: 'success', reward: '0.5' }]);
      expect((await account.current()).checkinEnabled).toBe(false);
    } finally {
      config.checkinScheduleMode = previous;
    }
  });

  it.each(['cron', 'interval'] as const)('旧调用仅传 %s 时仍按自动任务检查已关闭的开关', async (scheduleMode) => {
    const account = await fixture();
    const { db, schema } = database;
    await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, account.id)).run();
    readyToClaim();
    await checkinAccount(account.id, { scheduleMode });
    expect(submitted()).toHaveLength(0);
    expect((await account.current()).lastCheckinAt).toBeNull();
  });

  it.each(['manual', 'batch'])('%s 读取状态期间关闭自动签到时不再提交', async (trigger) => {
    const account = await fixture();
    const { db, schema } = database;
    ok(profile);
    const status = deferNextFetch();
    const pending = trigger === 'batch'
      ? checkinAll({ scheduleMode: 'cron' })
      : triggerManual(account.id);
    await status.started;
    await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, account.id)).run();
    status.respond(Response.json({ success: true, data: ready }));
    await pending;
    expect(submitted()).toHaveLength(0);
    expect(await account.logs()).toMatchObject([{ status: 'failed', message: expect.stringContaining('设置已变更') }]);
  });

  it.each(['开关', '请求头'])('自动签到被%s变更拦下后，后来的手动调用重新核对绑定身份并领取一次', async (change) => {
    const account = await fixture();
    const { db, schema } = database;
    ok(profile);
    const status = deferNextFetch();
    const batch = checkinAccount(account.id, { scheduleMode: 'cron', skipEvent: true });
    await status.started;
    if (change === '开关') {
      await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, account.id)).run();
    } else {
      await db.update(schema.sites).set({ customHeaders: '{"x-test-checkin":"new"}' }).run();
    }
    readyToClaim();
    ok({ reward: 2 });
    ok(profile);
    const manual = checkinAccount(account.id, { trigger: 'manual', scheduleMode: 'cron' });
    status.respond(Response.json({ success: true, data: ready }));
    expect(await batch).toMatchObject({ status: 'failed', message: expect.stringContaining('设置已变更') });
    expect(await manual).toMatchObject({ status: 'success', reward: '2' });
    expect(submitted()).toHaveLength(1);
    expect(await account.logs()).toMatchObject([{ status: 'failed' }, { status: 'success', reward: '2' }]);
  });

  it.each(['原会话', '重登', '通知失败'])('旧会话读取状态期间关闭自动签到，只有后来加入的手动调用可以提交（%s）', async mode => {
    const { db, schema } = database;
    const account = await fixture(123, 'session=legacy');
    const renew = mode === '重登';
    if (mode === '通知失败') {
      const { sendNotification } = await import('./notifyService.js');
      vi.mocked(sendNotification).mockRejectedValueOnce(new Error('通知投递失败'));
    }
    if (renew) {
      fetchMock.mockResolvedValueOnce(Response.json({ success: false, message: 'access token expired' }, { status: 401 }));
      relogin.mockImplementationOnce(async () => {
        const accessToken = 'session=renewed';
        await db.update(schema.accounts).set({ accessToken }).where(eq(schema.accounts.id, account.id)).run();
        return { accessToken, platformUserId: 123 };
      });
    }
    const status = deferNextFetch();
    const batch = checkinAccount(account.id, { trigger: 'batch', skipEvent: true });
    await status.started;
    await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, account.id)).run();
    const manual = checkinAccount(account.id, { trigger: 'manual', scheduleMode: 'cron' });
    const joined = checkinAccount(account.id);
    ok(ready);
    ok({ reward: 2 });
    ok(profile);
    status.respond(Response.json({ success: true, data: ready }));

    const [automatic, first, second] = await Promise.all([batch, manual, joined]);
    expect(automatic).toMatchObject({ status: 'failed', message: expect.stringContaining('未提交签到') });
    expect(first).toMatchObject({ status: 'success', reward: '2' });
    expect(second).toEqual(first);
    expect(relogin).toHaveBeenCalledTimes(renew ? 1 : 0);
    expect(submitted()).toHaveLength(1);
    expect(submitted()[0][1].headers.Cookie).toBe(renew ? 'session=renewed' : 'session=legacy');
    expect(await account.logs()).toMatchObject([{ status: 'failed' }, { status: 'success', reward: '2' }]);
    expect((await account.current()).checkinEnabled).toBe(false);
    expect(await db.select().from(schema.events).where(eq(schema.events.relatedId, account.id)).all())
      .toMatchObject([{ title: '签到成功' }]);
  });

  it('冲突行使用通用签到状态，读取期间修改站点设置则不提交', async () => {
    const account = await fixture();
    const { db, schema } = database;
    await db.update(schema.sites).set({ platform: ' AnyRouter ' }).run();
    await db.insert(schema.sites).values({ name: 'same', platform: 'new-api', url }).run();
    ok(profile);
    const status = deferNextFetch();
    const pending = checkinAccount(account.id);
    await status.started;
    await db.update(schema.sites).set({ useSystemProxy: true }).run();
    status.respond(Response.json({ success: true, data: { checked_in: false } }));
    expect(await pending).toMatchObject({ status: 'failed', message: expect.stringContaining('设置已变更') });
    expect(submitted()).toHaveLength(0);
  });

  it('手动和定时签到重叠时只领取并记账一次，结束后可重新查询', async () => {
    const account = await fixture();
    readyToClaim();
    const claim = deferNextFetch();
    ok(profile);
    const manual = checkinAccount(account.id);
    const scheduled = checkinAccount(account.id, { trigger: 'batch', scheduleMode: 'cron', skipEvent: true });
    await claim.started;
    expect(submitted()).toHaveLength(1);
    claim.respond(Response.json({ success: true, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } }));
    for (const result of await Promise.all([manual, scheduled])) {
      expect(result).toMatchObject({ status: 'success', reward: '0.5' });
    }
    expect(await account.logs()).toMatchObject([{ status: 'success', reward: '0.5' }]);
    expect(fetchMock).toHaveBeenCalledTimes(4);
    ok(profile);
    ok({ enabled: true, stats: { checked_in_today: true } });
    ok(profile);
    expect(await checkinAccount(account.id)).toMatchObject({ status: 'success', reward: '0' });
    expect(submitted()).toHaveLength(1);
    expect(await account.logs()).toHaveLength(2);
  });

  it('批量签到先提交时，加入的手动调用共用一次领取和一条脱敏账号事件', async () => {
    const account = await fixture();
    const { db, schema } = database;
    readyToClaim();
    const claim = deferNextFetch();
    ok(profile);
    const batch = checkinAccount(account.id, { trigger: 'batch', scheduleMode: 'cron', skipEvent: true });
    await claim.started;
    const first = checkinAccount(account.id, { trigger: 'manual' });
    const second = checkinAccount(account.id);
    claim.respond(Response.json({ success: true, message: accessToken, data: { reward: 1.25 } }));
    for (const result of await Promise.all([batch, first, second])) {
      expect(result).toMatchObject({ status: 'success', reward: '1.25' });
    }
    expect(submitted()).toHaveLength(1);
    const logs = await account.logs();
    expect(logs).toMatchObject([{ status: 'success', reward: '1.25' }]);
    const events = await db.select().from(schema.events).where(eq(schema.events.type, 'checkin')).all();
    expect(events).toMatchObject([{
      relatedType: 'account', relatedId: account.id, title: '签到成功', createdAt: logs[0].createdAt,
    }]);
    expect(JSON.stringify(events)).not.toContain(accessToken);
  });

  it.each(['同一连接', '同用户另一连接'])('提交期间变更站点地址，%s在新地址独立签到', async (mode) => {
    const { db, schema } = database;
    const account = await fixture();
    const next = mode === '同一连接' ? account : await account.addConnection();
    readyToClaim();
    const pending = deferNextFetch();
    const first = checkinAccount(account.id);
    await pending.started;
    const changed = url + '/other';
    await db.update(schema.sites).set({ url: changed }).run();
    readyToClaim();
    ok({ reward: 2 });
    ok(profile);
    ok(profile);
    const second = checkinAccount(next.id);
    try {
      await vi.waitFor(() => expect(fetchMock.mock.calls.filter(([, init]) => init.method === 'POST')
        .map(([target]) => target)).toEqual([url + '/api/user/checkin', changed + '/api/user/checkin']));
    } finally {
      pending.respond(Response.json({ success: true, data: { reward: 1 } }));
      await Promise.all([first, second]);
    }
    expect(await first).toMatchObject({ status: 'success', reward: '1' });
    expect(await second).toMatchObject({ status: 'success', reward: '2' });
  });

  it.each([true, false])('历史重试读取状态期间换绑，即使原身份今天已签到也不报告成功（%s）', async checked => {
    const account = await fixture();
    const { db, schema } = database;
    const { siteId } = await account.current();
    await db.insert(schema.checkinLogs).values({
      accountId: account.id, status: 'failed', identitySnapshot: JSON.stringify({
        version: 1, accountId: account.id, accountName: 'test', siteId, siteName: 'fixture',
        platform: 'new-api', accountIdentityRevision: 1, credentialType: 'session',
      }),
    }).run();
    const { retryTargets } = (await app.inject('/api/checkin/logs')).json();
    expect(retryTargets).toHaveLength(1);
    ok(profile);
    const waiting = deferNextFetch();
    const response = await app.inject({ method: 'POST', url: '/api/trpc/checkin.trigger', payload: { retryTargets } });
    expect(response.statusCode).toBe(200);
    await waiting.started;
    await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement' }).run();
    waiting.respond(Response.json({ success: true, data: { enabled: true, stats: { checked_in_today: checked } } }));
    const { waitForBackgroundTaskCompletion } = await import('./backgroundTaskService.js');
    const task = await waitForBackgroundTaskCompletion(response.json().result.data.taskId);
    expect(task?.result).toMatchObject({ results: [{ accountId: account.id, status: 'skipped' }] });
    expect(submitted()).toHaveLength(0);
    expect(await account.logs()).toMatchObject([{ status: 'failed' }]);
  });

  it.each([123, 456])('读取状态期间更换令牌绑定 %s，旧请求不再提交，新的签到也不复用旧请求', async (id) => {
    const account = await fixture();
    const { db, schema } = database;
    ok(profile);
    const waiting = deferNextFetch();
    const old = checkinAccount(account.id);
    await waiting.started;
    const next = { ...profile, id };
    await db.update(schema.accounts).set({
      accessToken: `nap_${'D'.repeat(43)}`, identityRevision: 2,
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: next.id }),
    }).where(eq(schema.accounts.id, account.id)).run();

    ok(next);
    ok(ready);
    ok({ quota_per_unit: 500_000, quota_awarded: 250_000 });
    ok(next);
    const current = checkinAccount(account.id);
    waiting.respond(Response.json({ success: true, data: ready }));
    expect(await old).toMatchObject({ status: 'failed' });
    expect(await current).toMatchObject({ status: 'success', reward: '0.5' });
    expect(submitted()).toHaveLength(1);
    expect(submitted()[0][1].headers.Authorization).not.toBe(`Bearer ${accessToken}`);
  });

  it.each([123, 456])('同站另一连接仍须核对身份，只有确认同一用户才合并在途领取（返回 ID %s）', async (id) => {
    const account = await fixture();
    const { db, schema } = database;
    const other = await account.addConnection('expired');
    readyToClaim();
    const claim = deferNextFetch();
    const first = checkinAccount(account.id);
    await claim.started;
    ok({ ...profile, id });
    const same = id === profile.id;
    if (same) ok(ready);
    ok(profile);
    if (same) ok(profile);
    const second = checkinAccount(other.id);
    try {
      await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(same ? 5 : 4));
    } finally {
      claim.respond(Response.json({ success: true, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } }));
    }
    expect(await first).toMatchObject({ status: 'success', reward: '0.5' });
    expect(await second).toMatchObject(same
      ? { status: 'success', message: '今日已签到', reward: '0' }
      : { status: 'failed', message: expect.stringContaining('用户 ID') });
    expect(submitted()).toHaveLength(1);
    const logs = await db.select().from(schema.checkinLogs).all();
    expect(logs.filter((entry) => Number(entry.reward) > 0)).toMatchObject([{ accountId: account.id, reward: '0.5' }]);
    expect(logs.find((entry) => entry.accountId === other.id)).toMatchObject(same
      ? { status: 'success', message: '今日已签到', reward: '0' }
      : { status: 'failed', reward: null });
    const current = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, other.id)));
    expect(current).toMatchObject(same
      ? { status: 'active', lastCheckinAt: expect.any(String), balance: 8 }
      : { status: 'expired', lastCheckinAt: null });
    if (same) expect(parseStoredJson(current.extraConfig)).toHaveProperty('runtimeHealth.state', 'healthy');
  });

  it.each(['成功', '未确认'])('同用户另一连接已提交且结果%s，迟到的未签状态和随后加入批次的手动请求都不重发', async outcome => {
    const account = await fixture();
    const { db, schema } = database;
    const { readCheckinTargets, runCheckinBatch, withCheckinClaims } = await import('./checkinService.js');
    const other = await account.addConnection();
    const success = outcome === '成功';
    ok(profile);
    const pending = deferNextFetch();
    await withCheckinClaims(await readCheckinTargets({ accountId: other.id }), async members => {
      const slow = runCheckinBatch(members);
      await pending.started;
      readyToClaim();
      if (success) {
        ok({ quota_per_unit: 500_000, quota_awarded: 250_000 });
        ok(profile);
      } else {
        fetchMock.mockRejectedValueOnce(new Error('回执丢失'));
        ok(ready);
      }
      const owner = await checkinAccount(account.id);
      if (success) ok(profile);
      pending.respond(Response.json({ success: true, data: ready }));
      const [shared] = await slow;
      expect(owner).toMatchObject(success ? { status: 'success', reward: '0.5' } : { status: 'failed', reason: 'unconfirmed' });
      expect(shared.result).toMatchObject(success
        ? { status: 'success', message: '今日已签到', reward: '0' }
        : { status: 'failed', reason: 'unconfirmed' });
      // 两个连接的锁都已释放，原批次仍保留回执。即使上游仍显示未签，也不能重发。
      readyToClaim();
      expect((await triggerManual(other.id))?.result).toMatchObject({ results: [{ accountId: other.id, status: owner.status }] });
    });
    expect(submitted()).toHaveLength(1);
    const logs = await db.select().from(schema.checkinLogs).all();
    expect(logs.map((row) => row.reward).sort()).toEqual(success ? ['0', '0.5'] : [null, null]);
    expect(await db.select().from(schema.events).where(eq(schema.events.relatedId, other.id)).all())
      .toMatchObject([{ title: success ? '签到成功' : '签到失败' }]);
  });

  it('提交方令牌过期时，另一连接单独记录未确认结果并保留重试资格', async () => {
    const account = await fixture();
    const { db, schema } = database;
    const other = await account.addConnection();
    readyToClaim();
    const claim = deferNextFetch();
    const first = checkinAccount(account.id);
    await claim.started;
    readyToClaim();
    const second = checkinAccount(other.id);
    try {
      await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(5));
    } finally {
      claim.respond(Response.json({ success: false, code: 'ACCESS_TOKEN_EXPIRED' }, { status: 403 }));
    }
    expect(await first).toMatchObject({ status: 'failed', message: expect.stringContaining('过期') });
    expect(await second).toMatchObject({ status: 'failed', message: expect.stringContaining('未确认') });
    expect((await account.current()).status).toBe('expired');
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, other.id)).get())
      .toMatchObject({ status: 'active', lastCheckinAt: null });
    expect(submitted()).toHaveLength(1);
    const records = (await app.inject({ method: 'GET', url: '/api/checkin/logs' })).json();
    const log = records.items.find((row: { accountId: number }) => row.accountId === other.id);
    expect(records).toMatchObject({
      retryTargets: [{ accountId: other.id, logId: log.id, identityRevision: 1 }], summary: { failed: 2, success: 0 },
    });
  });

  it.each([
    [403, 'ACCESS_TOKEN_EXPIRED', 'expired'],
    [403, 'ACCESS_TOKEN_LEGACY_RETIRED', 'expired'],
    [403, 'ACCESS_TOKEN_SCOPE_DENIED', 'active'],
    [401, 'ACCESS_TOKEN_SCOPE_DENIED', 'active'],
    [403, undefined, 'active'],
  ] as const)('提交遇到 HTTP %s 和 %s 时按明确代码判定凭据，不暴露正文', async (status, code, expected) => {
    const account = await fixture();
    readyToClaim();
    const response = Response.json({ success: false, code, message: 'private diagnostic' }, { status });
    fetchMock.mockResolvedValueOnce(response);
    const result = await checkinAccount(account.id);
    expect(result).toMatchObject({ status: 'failed', success: false });
    expect(result.message).not.toContain('private diagnostic');
    expect(response.bodyUsed).toBe(true);
    if (code === 'ACCESS_TOKEN_SCOPE_DENIED') expect(result.message).toContain('权限');
    expect(submitted()).toHaveLength(1);
    expect(relogin).not.toHaveBeenCalled();
    expect(await account.current()).toMatchObject({ status: expected, lastCheckinAt: null });
    expect(await account.logs()).toMatchObject([{ status: 'failed', message: result.message, reward: null }]);
  });

  it.each([401, 307, 503, 'lost'] as const)('提交后遇到 %s 不重登或重放，保留失败分类', async (status) => {
    const account = await fixture();
    readyToClaim();
    if (status === 'lost') fetchMock.mockRejectedValueOnce(new Error('private diagnostic, request id 401'));
    else fetchMock.mockResolvedValueOnce(Response.json({ success: false, message: 'private diagnostic' }, { status }));
    const result = await checkinAccount(account.id);
    expect(result).toMatchObject({ status: 'failed', success: false });
    expect(result.message).not.toContain('private diagnostic');
    expect(relogin).not.toHaveBeenCalled();
    expect(submitted()).toHaveLength(1);
    expect(submitted()[0][1].redirect).toBe('error');
    expect(await account.current()).toMatchObject({ status: status === 401 ? 'expired' : 'active', lastCheckinAt: null });
    expect(await account.logs()).toMatchObject([{ status: 'failed', reward: null }]);
  });

  it('成功回执要求 Turnstile 时只提交一次，跳过签到且不记奖励或推进签到时间', async () => {
    const account = await fixture();
    readyToClaim();
    fetchMock.mockResolvedValueOnce(Response.json({
      success: true, message: 'Turnstile token is invalid', data: { reward: 2 },
    }));
    ok(profile);
    const message = MANUAL_CHECKIN_MESSAGES.Turnstile;
    expect(await checkinAccount(account.id)).toEqual({ success: true, status: 'skipped', skipped: true, message });
    expect(await account.logs()).toMatchObject([{ status: 'skipped', message, reward: null }]);
    const current = await account.current();
    expect(current).toMatchObject({ status: 'active', balance: 1, lastCheckinAt: null });
    expect(parseStoredJson(current.extraConfig)).toMatchObject({ runtimeHealth: { state: 'degraded', source: 'checkin', reason: message } });
    expect(submitted()).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(relogin).not.toHaveBeenCalled();
  });

  it.each([
    ['Turnstile token 为空', 'skipped', '人工签到'],
    ['checkin endpoint not found', 'skipped', '不支持签到'],
    ['不确定是否已经签到', 'failed', '未确认'],
  ])('提交回执“%s”按 %s 处理，不计为已签', async (message, status, expected) => {
    const account = await fixture();
    readyToClaim();
    fetchMock.mockResolvedValueOnce(Response.json({ success: false, message }));
    expect(await checkinAccount(account.id)).toMatchObject({ status });
    expect(await account.logs()).toMatchObject([{ status, message: expect.stringContaining(expected), reward: null }]);
    expect(await account.current()).toMatchObject({ status: 'active', lastCheckinAt: null });
    expect(fetchMock).toHaveBeenCalledTimes(expected === '未确认' ? 4 : 3);
  });
});
