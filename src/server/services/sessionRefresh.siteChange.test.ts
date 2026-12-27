import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { encryptAccountPassword } from './accountCredentialService.js';

vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));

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
  const current = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, 1)).get();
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
  expect(JSON.parse(saved.extraConfig!)).toMatchObject(platform === 'new-api'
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
