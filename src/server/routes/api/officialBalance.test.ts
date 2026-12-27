import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { config } from '../../config.js';
let balanceService: typeof import('../../services/balanceService.js');
let dashboard: typeof import('../../services/dashboardSnapshotService.js');
let tasks: typeof import('../../services/backgroundTaskService.js');
let runtime: typeof import('../../services/runtimeSettingsService.js');

const mocks = vi.hoisted(() => ({
  fetch: vi.fn(), send: vi.fn(), proxies: new WeakMap<object, string>(),
}));
vi.mock('undici', async (importOriginal) => {
  const actual = await importOriginal<typeof import('undici')>();
  return { ...actual, fetch: mocks.fetch, ProxyAgent: class extends actual.ProxyAgent {
    constructor(url: string) { super(url); mocks.proxies.set(this, url); }
  } };
});
vi.mock('../../services/notifyService.js', () => ({ sendNotification: mocks.send }));

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let app: Awaited<ReturnType<typeof createRouteApp>>;
const apiKey = 'example-official-key';
const siteProxy = 'http://127.0.0.1:17992';
const accountProxy = 'http://127.0.0.1:17991';
const extraConfig = JSON.stringify({ credentialMode: 'apikey', proxyUrl: accountProxy, note: '保留备注' });
const source = { siteId: 1, accessToken: '', apiToken: apiKey, extraConfig };
const kimi = { code: 0, status: true, scode: '0x0', data: { available_balance: 3.5, cash_balance: 2, voucher_balance: 1.5 } };
const deep = { is_available: true, balance_infos: [
  { currency: 'USD', total_balance: '1.25', granted_balance: '0', topped_up_balance: '1.25' },
  { currency: 'CNY', total_balance: '14', granted_balance: '0', topped_up_balance: '14' },
] };
const account = () => database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, 1)).get();
const post = (url: string, payload = {}) => app.inject({ method: 'POST', url, payload });

beforeAll(async () => {
  database = await migrateTestDb();
  balanceService = await import('../../services/balanceService.js');
  dashboard = await import('../../services/dashboardSnapshotService.js');
  tasks = await import('../../services/backgroundTaskService.js');
  runtime = await import('../../services/runtimeSettingsService.js');
  app = await createRouteApp((await import('./accounts.js')).accountsRoutes, (await import('./sites.js')).sitesRoutes);
});

beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.sites).run();
  await db.delete(schema.settings).run();
  await db.delete(schema.events).run();
  await db.insert(schema.sites).values({
    id: 1, name: 'Kimi', platform: 'claude', url: 'https://api.moonshot.cn/anthropic', proxyUrl: siteProxy,
    customHeaders: JSON.stringify({ Authorization: 'example-override', Cookie: 'example-cookie' }), customHeadersOverrideRequestHeaders: true,
  }).run();
  await db.insert(schema.siteApiEndpoints).values({ siteId: 1, url: 'https://relay.example.test/v1' }).run();
  Object.assign(config, { balanceCnyPerUsd: 7, notifyEnabled: true, notifyBalance: true, notifyBalanceThresholdUsd: 1 });
  mocks.send.mockReset().mockResolvedValue({ succeeded: 1 });
  mocks.fetch.mockReset().mockImplementation(async (url: string) => Response.json(url.includes('deepseek') ? deep : kimi));
});

it('定时刷新已有连接，折算后落库、汇总、提醒，两个视图使用同一次汇率', async () => {
  const { db, schema } = database;
  await db.insert(schema.sites).values({ id: 2, name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', proxyUrl: siteProxy }).run();
  await db.insert(schema.accounts).values([{ ...source, id: 1 }, { ...source, id: 2, siteId: 2, extraConfig: null }]).run();
  await balanceService.refreshAllBalances();
  expect(mocks.fetch).toHaveBeenCalledTimes(2);
  for (const [url, options] of mocks.fetch.mock.calls) {
    const isKimi = url === 'https://api.moonshot.cn/v1/users/me/balance';
    if (!isKimi) expect(url).toBe('https://api.deepseek.com/user/balance');
    expect(mocks.proxies.get(options.dispatcher)).toBe(isKimi ? accountProxy : siteProxy);
    const headers = new Headers(options.headers);
    expect(headers.get('authorization')).toBe('Bearer ' + apiKey);
    expect(headers.has('cookie')).toBe(false);
    expect(options.redirect).toBe('error');
  }
  expect(await account()).toMatchObject({ balance: 0.5, balanceUsed: null, quota: null, lastBalanceRefresh: expect.any(String) });
  expect(JSON.parse((await account()).extraConfig)).toMatchObject({ note: '保留备注' });
  expect((await dashboard.getDashboardSummarySnapshot({ forceRefresh: true })).payload.totalBalance).toBe(3.75);
  expect((await app.inject({ url: '/api/sites?view=management' })).json()).toEqual(expect.arrayContaining([
    expect.objectContaining({ id: 1, totalBalance: 0.5 }), expect.objectContaining({ id: 2, totalBalance: 3.25 }),
  ]));
  expect(mocks.send).toHaveBeenCalledExactlyOnceWith('账号余额不足', expect.stringContaining('$0.5000'), 'warning');
  await runtime.saveRuntimeSettings({ balanceCnyPerUsd: 8 }, '');
  for (const query of ['refresh=1', 'view=management']) {
    const response = await app.inject({ url: '/api/accounts?' + query });
    expect(response.json().accounts).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 1, balance: 0.5, balanceConversion: { cny: 3.5, cnyPerUsd: 7 },
        capabilities: { canCheckin: false, canRefreshBalance: true, proxyOnly: false } }),
      expect.objectContaining({ id: 2, balance: 3.25, balanceConversion: { cny: 14, usd: 1.25, cnyPerUsd: 7 } }),
    ]));
    if (query === 'view=management') expect(response.body).not.toContain(apiKey);
  }
  await balanceService.refreshAllBalances();
  expect((await dashboard.getDashboardSummarySnapshot({ forceRefresh: true })).payload.totalBalance).toBe(3.4375);
  expect(mocks.send).toHaveBeenCalledOnce();
});

it('跳过模型发现的新连接也自动刷新余额', async () => {
  const result = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken: apiKey, skipModelFetch: true });
  expect(result.statusCode).toBe(200);
  expect(result.json()).toMatchObject({ queued: true, capabilities: { canRefreshBalance: true } });
  await vi.waitFor(() => expect(tasks.getBackgroundTask(result.json().jobId)?.status).toBe('succeeded'));
  expect(mocks.fetch).toHaveBeenCalledOnce();
  expect((await database.db.select().from(database.schema.accounts).get()).balance).toBe(0.5);
});

it('从双币种改为只返回美元时移除上次的折算明细', async () => {
  const { db, schema } = database;
  await db.update(schema.sites).set({ url: 'https://api.deepseek.com/anthropic' }).where(eq(schema.sites.id, 1)).run();
  await db.insert(schema.accounts).values({ ...source, id: 1 }).run();
  await balanceService.refreshBalance(1);
  expect(JSON.parse((await account()).extraConfig).balanceConversion).toEqual({ cny: 14, usd: 1.25, cnyPerUsd: 7 });
  mocks.fetch.mockResolvedValueOnce(Response.json({ ...deep, balance_infos: [deep.balance_infos[0]] }));
  await balanceService.refreshBalance(1);
  const saved = await account();
  expect(saved.balance).toBe(1.25);
  expect(JSON.parse(saved.extraConfig)).toEqual(JSON.parse(extraConfig));
});

it('刷新失败不覆盖余额、时间、转发状态或凭据，健康检查也不使用余额权限', async () => {
  const { db, schema } = database;
  await db.insert(schema.accounts).values({ ...source, id: 1 }).run();
  await balanceService.refreshBalance(1);
  const saved = await account();
  for (const [status, body, reason] of [
    [401, { error: apiKey }, /401/], [302, {}, /302|重定向/], [429, {}, /429|频繁/],
    [503, {}, /503/], [200, { ...kimi, code: 42 }, /42/], [200, {}, /余额/],
  ] as const) {
    mocks.fetch.mockResolvedValueOnce(Response.json(body, { status, headers: { Location: 'https://other.example.test/' } }));
    const result = await post('/api/accounts/1/balance');
    expect(result.statusCode).toBe(400);
    expect(result.json().message).toMatch(reason);
    expect(result.body).not.toContain(apiKey);
    expect(await account()).toEqual(saved);
  }
  mocks.fetch.mockRejectedValueOnce(new Error(apiKey));
  await expect(balanceService.refreshBalance(1)).rejects.toThrow(/余额/);
  mocks.fetch.mockClear();
  await post('/api/accounts/health/refresh', { wait: true, accountId: 1 });
  expect(mocks.fetch).not.toHaveBeenCalled();
  expect(await account()).toEqual(saved);
});

it('非官方主机、端点池中的官方地址与 OAuth 连接都不启用余额请求', async () => {
  const { db, schema } = database;
  await db.insert(schema.sites).values({ id: 2, name: '兼容', platform: 'openai', url: 'https://example.test/api.deepseek.com' }).run();
  await db.insert(schema.siteApiEndpoints).values({ siteId: 2, url: 'https://api.deepseek.com/v1' }).run();
  await db.insert(schema.accounts).values([{ ...source, id: 1, siteId: 2 }, { ...source, id: 2, oauthProvider: 'claude' }]).run();
  await balanceService.refreshAllBalances();
  expect(mocks.fetch).not.toHaveBeenCalled();
  expect(await balanceService.refreshBalance(1)).toMatchObject({ reason: 'proxy_only', skipped: true });
  const list = (await app.inject({ url: '/api/accounts?view=management' })).json();
  expect(list.accounts.map((item: { capabilities: { canRefreshBalance: boolean } }) => item.capabilities.canRefreshBalance)).toEqual([false, false]);
});
