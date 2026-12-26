import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const relogin = vi.hoisted(() => vi.fn());
vi.mock('./accountAutoRelogin.js', () => ({ tryAutoRelogin: relogin }));
vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));

const url = 'https://anyrouter.top';
const accessToken = `nap_${'B'.repeat(43)}`;
const profile = { id: 123, status: 1, quota: 4_000_000, today_income: 0 };
const ready = { enabled: true, stats: { checked_in_today: false } };
let database: typeof import('../db/index.js');
let checkinAccount: typeof import('./checkinService.js').checkinAccount;
let refreshBalance: typeof import('./balanceService.js').refreshBalance;

beforeAll(async () => {
  database = await migrateTestDb();
  ({ checkinAccount } = await import('./checkinService.js'));
  ({ refreshBalance } = await import('./balanceService.js'));
});

beforeEach(async () => {
  fetchMock.mockReset();
  relogin.mockReset().mockResolvedValue({ accessToken: 'replacement', platformUserId: 123 });
  const { db, schema } = database;
  await db.delete(schema.checkinLogs).run();
  await db.delete(schema.events).run();
  await db.delete(schema.sites).run();
});

async function fixture(platformUserId: unknown = 123) {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'anyrouter', url }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, username: 'test_123', accessToken, balance: 1, lastBalanceRefresh: new Date().toISOString(),
    extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId }),
  }).returning().get();
  return {
    id: account.id,
    current: () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get(),
    logs: () => db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).all(),
  };
}

function ok(data: unknown) {
  fetchMock.mockResolvedValueOnce(Response.json({ success: true, data }));
}

function submitted() {
  return fetchMock.mock.calls.filter(([target, init]) => target === url + '/api/user/checkin' && init.method === 'POST');
}

describe('AnyRouter 站点级令牌的签到与余额', () => {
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

  it.each([
    ['零奖励', false, { success: true, data: { quota_awarded: 0 } }, '0'],
    ['本次领取', false, { success: true, data: { quota_awarded: 250_000 } }, '0.5'],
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

  it('手动和定时签到重叠时只领取并记账一次，结束后可重新查询', async () => {
    const account = await fixture();
    ok(profile);
    ok(ready);
    const claim = deferNextFetch();
    ok(profile);
    const manual = checkinAccount(account.id);
    const scheduled = checkinAccount(account.id, { scheduleMode: 'cron', skipEvent: true });
    await claim.started;
    expect(submitted()).toHaveLength(1);
    claim.respond(Response.json({ success: true, data: { quota_awarded: 250_000 } }));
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

  it('读取状态期间换绑新身份，旧请求不再提交，新的签到也不复用旧请求', async () => {
    const account = await fixture();
    const { db, schema } = database;
    ok(profile);
    const waiting = deferNextFetch();
    const old = checkinAccount(account.id);
    await waiting.started;
    const next = { ...profile, id: 456 };
    await db.update(schema.accounts).set({
      accessToken: `nap_${'D'.repeat(43)}`, identityRevision: 2,
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: next.id }),
    }).where(eq(schema.accounts.id, account.id)).run();

    ok(next);
    ok(ready);
    ok({ quota_awarded: 250_000 });
    ok(next);
    const current = checkinAccount(account.id);
    waiting.respond(Response.json({ success: true, data: ready }));
    expect(await old).toMatchObject({ status: 'failed' });
    expect(await current).toMatchObject({ status: 'success', reward: '0.5' });
    expect(submitted()).toHaveLength(1);
    expect(submitted()[0][1].headers.Authorization).not.toBe(`Bearer ${accessToken}`);
  });

  it.each([401, 307, 503, 'lost'] as const)('提交后遇到 %s 不重登或重放，保留失败分类', async (status) => {
    const account = await fixture();
    ok(profile);
    ok(ready);
    if (status === 'lost') fetchMock.mockRejectedValueOnce(new Error('private diagnostic'));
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

  it.each([
    ['Turnstile token 为空', 'skipped', '人工签到'],
    ['checkin endpoint not found', 'skipped', '不支持签到'],
    ['不确定是否已经签到', 'failed', '未确认'],
  ])('提交回执“%s”按 %s 处理，不计为已签', async (message, status, expected) => {
    const account = await fixture();
    ok(profile);
    ok(ready);
    fetchMock.mockResolvedValueOnce(Response.json({ success: false, message }));
    expect(await checkinAccount(account.id)).toMatchObject({ status });
    expect(await account.logs()).toMatchObject([{ status, message: expect.stringContaining(expected), reward: null }]);
    expect(await account.current()).toMatchObject({ status: 'active', lastCheckinAt: null });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
