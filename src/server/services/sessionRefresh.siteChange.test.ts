import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { eq, sql } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { encryptAccountPassword } from './accountCredentialService.js';

const notify = vi.hoisted(() => vi.fn());
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let refreshBalance: typeof import('./balanceService.js').refreshBalance;
let checkinAccount: typeof import('./checkinService.js').checkinAccount;
let executeRefreshPass: typeof import('./sub2apiRefreshScheduler.js').executeSub2ApiManagedRefreshPass;

beforeAll(async () => {
  database = await migrateTestDb();
  ({ refreshBalance } = await import('./balanceService.js'));
  ({ checkinAccount } = await import('./checkinService.js'));
  ({ executeSub2ApiManagedRefreshPass: executeRefreshPass } = await import('./sub2apiRefreshScheduler.js'));
});

beforeEach(async () => {
  fetchMock.mockReset();
  notify.mockReset();
  await database.db.delete(database.schema.events).run();
  await database.db.delete(database.schema.checkinLogs).run();
  await database.db.delete(database.schema.sites).run();
});
afterEach(() => vi.restoreAllMocks());

async function fixture(platform: 'new-api' | 'sub2api', due = false, status = 'expired') {
  const { db, schema } = database;
  await db.insert(schema.sites).values({ id: 1, name: '面板', platform, url: 'https://panel.example.test' }).run();
  await db.insert(schema.accounts).values({
    id: 1, siteId: 1, accessToken: 'fixture-session', status, balance: 9,
    extraConfig: JSON.stringify({
      credentialMode: 'session', platformUserId: 42, runtimeHealth: { state: 'degraded', reason: '原状态' },
      ...(platform === 'new-api'
        ? { autoRelogin: { username: 'demo', passwordCipher: encryptAccountPassword('fixture') } }
        : { sub2apiAuth: { refreshToken: 'fixture-refresh', tokenExpiresAt: Date.now() + (due ? 60_000 : 600_000) } }),
    }),
  }).run();
  const current = () => getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, 1)));
  const account = await current();
  const adapter = (await import('./platforms/index.js')).getAdapter(platform)!;
  const balance = vi.spyOn(adapter, 'getBalance').mockResolvedValue({ balance: 10, used: 1, quota: 11, todayIncome: 1 });
  return {
    adapter, balance, account, current,
    change: (field: '地址' | '平台') => db.update(schema.sites).set(field === '地址'
      ? { url: 'https://other.example.test' } : { platform: 'openai' }).where(eq(schema.sites.id, account.siteId)).run(),
  };
}

const renewed = () => Response.json({ code: 0, data: {
  access_token: 'renewed-session', refresh_token: 'renewed-refresh', expires_in: 3600,
} });

it.each(['new-api', 'sub2api'] as const)('%s 站点未变更时正常更新会话、恢复过期连接并查询余额', async (platform) => {
  const { adapter, balance, account, current } = await fixture(platform, true);
  if (platform === 'new-api') {
    balance.mockRejectedValueOnce(new Error('HTTP 401: unauthorized'));
    vi.spyOn(adapter, 'login').mockResolvedValueOnce({ success: true, accessToken: 'renewed-session', platformUserId: 99 });
  } else {
    fetchMock.mockResolvedValueOnce(renewed());
  }
  expect(await refreshBalance(account.id)).toMatchObject({ balance: 10 });
  const saved = await current();
  expect(saved).toMatchObject({ accessToken: 'renewed-session', status: 'active', balance: 10 });
  expect(parseStoredJson(saved.extraConfig)).toMatchObject(platform === 'new-api'
    ? { platformUserId: 99 } : { sub2apiAuth: { refreshToken: 'renewed-refresh' } });
  expect(balance.mock.calls.at(-1)?.[1]).toBe('renewed-session');
});

it.each(['地址', '平台'] as const)('余额自动重登期间修改站点%s，丢弃登录回执且不再查询', async (field) => {
  const { adapter, balance, account, change, current } = await fixture('new-api');
  balance.mockRejectedValueOnce(new Error('HTTP 401: unauthorized'));
  const pending = Promise.withResolvers<Awaited<ReturnType<typeof adapter.login>>>();
  const login = vi.spyOn(adapter, 'login').mockReturnValueOnce(pending.promise);
  const refreshing = refreshBalance(account.id);
  await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
  await change(field);
  pending.resolve({ success: true, accessToken: 'renewed-session', platformUserId: 99 });
  expect(await refreshing).toMatchObject({ skipped: true, reason: 'identity_changed' });
  expect(await current()).toEqual(account);
  expect(balance).toHaveBeenCalledOnce();
  expect(fetchMock).not.toHaveBeenCalled();
});

it.each(['成功', '失败', '抛错'])('签到自动重登期间换址，登录%s后记签到失败且不改连接', async (state) => {
  const { db, schema } = database;
  const { adapter, balance, account, change, current } = await fixture('new-api', false, 'active');
  const checkin = vi.spyOn(adapter, 'checkin').mockResolvedValueOnce({ success: false, message: 'HTTP 401: unauthorized' })
    .mockResolvedValue({ success: true, message: '签到成功' });
  const pending = Promise.withResolvers<Awaited<ReturnType<typeof adapter.login>>>();
  const login = vi.spyOn(adapter, 'login').mockReturnValueOnce(pending.promise);
  const checking = checkinAccount(account.id);
  await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
  await change('地址');
  if (state === '抛错') pending.reject(new Error('HTTP 503'));
  else pending.resolve(state === '成功' ? { success: true, accessToken: 'renewed-session', platformUserId: 99 } : { success: false });
  expect(await checking).toMatchObject({ status: 'failed', success: false, message: '签到期间站点或账号设置已变更，请重试' });
  expect(await db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).get())
    .toMatchObject({ status: 'failed', reward: null });
  expect(await current()).toEqual(account);
  expect(checkin).toHaveBeenCalledOnce();
  expect(balance).not.toHaveBeenCalled();
});

it.each([
  ['地址', true, 200], ['平台', false, 200], ['地址', true, 503],
] as const)('Sub2API 续期期间修改站点%s，停止余额查询（提前续期 %s，HTTP %i）', async (field, due, status) => {
  const { balance, account, change, current } = await fixture('sub2api', due);
  if (!due) balance.mockRejectedValueOnce(new Error('HTTP 401: unauthorized'));
  const pending = deferNextFetch();
  const refreshing = refreshBalance(account.id);
  await pending.started;
  await change(field);
  pending.respond(status === 200 ? renewed() : new Response(null, { status }));
  expect(await refreshing).toMatchObject({ skipped: true, reason: 'identity_changed' });
  expect(await current()).toEqual(account);
  expect(balance).toHaveBeenCalledTimes(due ? 0 : 1);
  expect(fetchMock).toHaveBeenCalledOnce();
});

it('后台续期期间站点换址，不写入旧会话，也不计入续期成功', async () => {
  const { account, change, current } = await fixture('sub2api', true, 'active');
  const pending = deferNextFetch();
  const pass = executeRefreshPass();
  await pending.started;
  await change('地址');
  pending.respond(renewed());
  expect(await pass).toMatchObject({ refreshed: 0, failedAccountIds: [account.id] });
  expect(await current()).toEqual(account);
  expect(fetchMock).toHaveBeenCalledOnce();
});

describe.each(['地址', '平台', '未变更'] as const)('签到返回前站点%s', (field) => {
  it.each([
    ['成功', { success: true, message: '签到成功', reward: '2' }, []],
    ['普通失败', { success: false, message: '请求失败' }, ['签到失败']],
    ['凭据过期', { success: false, message: 'token expired', claimState: 'rejected' }, ['Token 已失效', '签到失败']],
    ['防护拦截', { success: false, message: 'Cloudflare challenge detected' }, ['触发 Cloudflare 验证', '签到失败']],
  ] as const)('%s时保留原操作日志和事件，只有原连接可更新和提醒', async (state, receipt, titles) => {
    const { db, schema } = database;
    const { adapter, balance, account, change, current } = await fixture('new-api', false, receipt.success ? 'expired' : 'active');
    const checkin = vi.spyOn(adapter, 'checkin').mockImplementationOnce(async () => {
      if (field !== '未变更') await change(field);
      return receipt;
    });
    const status = receipt.success ? 'success' : 'failed';
    expect(await checkinAccount(account.id)).toMatchObject({ status });
    expect(checkin).toHaveBeenCalledOnce();
    const log = await getRequiredRow(db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)));
    expect(log).toMatchObject({ status, message: receipt.message, reward: receipt.success ? '2' : null });
    expect(parseStoredJson(log.identitySnapshot)).toMatchObject({
      accountId: account.id, accountIdentityRevision: account.identityRevision, siteId: account.siteId, platform: 'new-api',
    });
    expect(await db.select().from(schema.events).where(eq(schema.events.type, 'checkin')).all())
      .toMatchObject([{ relatedId: account.id, message: expect.stringContaining(receipt.message) }]);
    const unchanged = field === '未变更';
    expect(notify.mock.calls.map(([title]) => title)).toEqual(unchanged ? titles : []);
    expect(await db.select().from(schema.events).where(eq(schema.events.type, 'token')).all())
      .toHaveLength(unchanged && state === '凭据过期' ? 1 : 0);
    expect(balance).toHaveBeenCalledTimes(unchanged && receipt.success ? 1 : 0);
    const saved = await current();
    if (!unchanged) expect(saved).toEqual(account);
    else {
      expect(saved).toMatchObject({ status: state === '凭据过期' ? 'expired' : 'active',
        balance: receipt.success ? 10 : 9, lastCheckinAt: receipt.success ? expect.any(String) : null });
      expect(parseStoredJson(saved.extraConfig)).toHaveProperty('runtimeHealth.state', receipt.success ? 'healthy' : 'unhealthy');
    }
  });
});

it.each(['领取', '刷新余额'])('签到%s期间删除连接时用原身份快照保存回执', async (stage) => {
  const { db, schema } = database;
  const { adapter, balance, account } = await fixture('new-api');
  vi.spyOn(adapter, 'checkin').mockImplementationOnce(async () => {
    if (stage === '领取') await db.delete(schema.accounts).run();
    return { success: true, message: '签到成功', reward: '2' };
  });
  balance.mockImplementationOnce(async () => {
    await db.delete(schema.accounts).run();
    return { balance: 11, used: 1, quota: 12, todayIncome: 2 };
  });
  expect(await checkinAccount(account.id)).toMatchObject({ status: 'success' });
  const log = await getRequiredRow(db.select().from(schema.checkinLogs));
  expect(log).toMatchObject({ accountId: null, status: 'success', reward: '2' });
  expect(parseStoredJson(log.identitySnapshot)).toMatchObject({ accountId: account.id, accountIdentityRevision: account.identityRevision });
  expect(balance).toHaveBeenCalledTimes(stage === '领取' ? 0 : 1);
  expect(notify).not.toHaveBeenCalled();
});

it('签到期间仅禁用站点仍保留签到时间，余额查询遵守禁用状态', async () => {
  const { db, schema } = database;
  const { adapter, balance, account, current } = await fixture('new-api');
  vi.spyOn(adapter, 'checkin').mockImplementationOnce(async () => {
    await db.update(schema.sites).set({ status: 'disabled' }).run();
    return { success: true, message: '签到成功' };
  });
  expect(await checkinAccount(account.id)).toMatchObject({ status: 'success' });
  expect(await current()).toMatchObject({ lastCheckinAt: expect.any(String), balance: account.balance, status: 'active' });
  expect(balance).not.toHaveBeenCalled();
});

it('记录签到时间后换址，不向新站点查询余额或推算奖励', async () => {
  const { db, schema } = database;
  const { adapter, balance, account, current } = await fixture('new-api');
  await db.update(schema.accounts).set({ lastBalanceRefresh: new Date().toISOString() }).run();
  vi.spyOn(adapter, 'checkin').mockResolvedValueOnce({ success: true, message: '签到成功' });
  await db.run(sql`CREATE TRIGGER move_site AFTER UPDATE OF last_checkin_at ON accounts
    BEGIN UPDATE sites SET url = url || '/changed' WHERE id = NEW.site_id; END`);
  try {
    expect(await checkinAccount(account.id)).toMatchObject({ status: 'success' });
    expect(balance).not.toHaveBeenCalled();
    expect((await current()).balance).toBe(account.balance);
    expect(await db.select().from(schema.checkinLogs).get()).toMatchObject({ status: 'success', reward: null });
  } finally {
    await db.run(sql`DROP TRIGGER move_site`);
  }
});

it.each(['健康状态', '过期事件'])('签到写入%s失败时告警，回滚连接变更并保留失败回执，不通知', async (stage) => {
  const { db, schema } = database;
  const { adapter, balance, account, current } = await fixture('new-api', false, 'active');
  const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
  const checkin = vi.spyOn(adapter, 'checkin').mockResolvedValueOnce({ success: false, claimState: 'rejected', message: 'token expired' });
  await db.run(stage === '健康状态'
    ? sql`CREATE TRIGGER reject_checkin BEFORE UPDATE OF extra_config ON accounts BEGIN SELECT RAISE(ABORT, 'health failure'); END`
    : sql`CREATE TRIGGER reject_checkin BEFORE INSERT ON events WHEN NEW.type = 'token' BEGIN SELECT RAISE(ABORT, 'event failure'); END`);
  try {
    expect(await checkinAccount(account.id)).toMatchObject({ success: false, status: 'failed', message: 'token expired' });
    expect(checkin).toHaveBeenCalledOnce();
    expect(warning).toHaveBeenCalledExactlyOnceWith(expect.stringContaining('签到状态保存失败'), 'SQLITE_CONSTRAINT_TRIGGER');
    expect(await db.select().from(schema.checkinLogs).all()).toMatchObject([
      { accountId: account.id, status: 'failed', message: 'token expired', reward: null },
    ]);
    expect(await db.select().from(schema.events).all()).toMatchObject([
      { relatedId: account.id, type: 'checkin', title: '签到失败', level: 'error' },
    ]);
    expect(await current()).toEqual(account);
    expect(balance).not.toHaveBeenCalled();
    expect(notify).not.toHaveBeenCalled();
  } finally {
    await db.run(sql`DROP TRIGGER reject_checkin`);
  }
});

it.each([
  ['会话', true, 200], ['会话', false, 503], ['续期凭据', false, 200], ['身份', true, 503],
] as const)('续期期间变更%s时跳过余额查询（提前续期 %s，HTTP %i）', async (field, due, status) => {
  const { db, schema } = database;
  const { balance, account, current } = await fixture('sub2api', due, 'active');
  if (!due) balance.mockRejectedValueOnce(new Error('HTTP 401: unauthorized'));
  const pending = deferNextFetch();
  const refreshing = refreshBalance(account.id);
  await pending.started;
  const patch = field === '身份' ? { identityRevision: account.identityRevision + 1 }
    : field === '会话' ? { accessToken: 'replacement' }
      : { extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'replacement' } }) };
  await db.update(schema.accounts).set(patch).where(eq(schema.accounts.id, account.id)).run();
  const before = await current();
  pending.respond(status === 200 ? renewed() : new Response(null, { status }));
  expect(await refreshing).toMatchObject({ skipped: true, reason: 'identity_changed' });
  expect(await current()).toEqual(before);
  expect(balance).toHaveBeenCalledTimes(due ? 0 : 1);
  expect(fetchMock).toHaveBeenCalledOnce();
  expect(notify).not.toHaveBeenCalled();
});

it('续期失败且连接未变时保留上游错误，不重复查询余额', async () => {
  const { balance, account, current } = await fixture('sub2api', false, 'active');
  balance.mockRejectedValueOnce(new Error('HTTP 401: unauthorized'));
  fetchMock.mockResolvedValueOnce(new Response(null, { status: 503 }));
  await expect(refreshBalance(account.id)).rejects.toThrow('HTTP 503');
  expect(parseStoredJson((await current()).extraConfig)).toHaveProperty('runtimeHealth.state', 'unhealthy');
  expect(balance).toHaveBeenCalledOnce();
  expect(fetchMock).toHaveBeenCalledOnce();
});

it('续期条件更新耗尽重试时跳过余额查询，不重复发起续期', async () => {
  const { db } = database;
  const { balance, account, current } = await fixture('sub2api', true, 'active');
  await db.run(sql`CREATE TRIGGER ignore_session BEFORE UPDATE OF access_token ON accounts BEGIN SELECT RAISE(IGNORE); END`);
  try {
    fetchMock.mockResolvedValueOnce(renewed());
    expect(await refreshBalance(account.id)).toMatchObject({ skipped: true, reason: 'identity_changed' });
    expect(await current()).toEqual(account);
    expect(balance).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledOnce();
  } finally {
    await db.run(sql`DROP TRIGGER ignore_session`);
  }
});
