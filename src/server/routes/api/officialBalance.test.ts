import { strict as assert } from 'node:assert';
import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { eq, sql } from 'drizzle-orm';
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
const account = () => getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, 1)));
const post = (url: string, payload = {}) => app.inject({ method: 'POST', url, payload });

beforeAll(async () => {
  database = await migrateTestDb();
  balanceService = await import('../../services/balanceService.js');
  dashboard = await import('../../services/dashboardSnapshotService.js');
  tasks = await import('../../services/backgroundTaskService.js');
  runtime = await import('../../services/runtimeSettingsService.js');
  app = await createRouteApp((await import('../../trpc/index.js')).registerAdminRpc, (await import('./adminHttp.js')).adminHttpRoutes);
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
  const saved = await account();
  expect(saved).toMatchObject({ balance: 0.5, balanceUsed: null, quota: null, lastBalanceRefresh: expect.any(String) });
  expect(parseStoredJson(saved.extraConfig)).toMatchObject({ note: '保留备注' });
  expect((await dashboard.getDashboardSummarySnapshot({ forceRefresh: true })).payload.totalBalance).toBe(3.75);
  expect((await app.inject({ url: '/api/sites' })).json()).toEqual(expect.arrayContaining([
    expect.objectContaining({ id: 1, totalBalanceUsd: 0.5 }), expect.objectContaining({ id: 2, totalBalanceUsd: 3.25 }),
  ]));
  expect(mocks.send).toHaveBeenCalledExactlyOnceWith('账号余额不足', expect.stringContaining('$0.5000'), 'warning');
  await runtime.saveRuntimeSettings({ balanceCnyPerUsd: 8 }, '');
  for (const query of ['refresh=true', 'refresh=false']) {
    const response = await app.inject({ url: '/api/accounts?' + query });
    expect(response.json().accounts).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 1, balanceUsd: 0.5,
        capabilities: { canCheckin: false, canRefreshBalance: true, proxyOnly: false } }),
      expect.objectContaining({ id: 2, balanceUsd: 3.25 }),
    ]));
    expect(response.body).not.toContain(apiKey);
  }
  await balanceService.refreshAllBalances();
  expect((await dashboard.getDashboardSummarySnapshot({ forceRefresh: true })).payload.totalBalance).toBe(3.4375);
  expect(mocks.send).toHaveBeenCalledOnce();
});

it.each(['提醒', '余额'])('%s事务失败时以余额是否已保存为准', async (stage) => {
  const { db, schema } = database;
  await db.insert(schema.accounts).values({ ...source, id: 1, balance: 9 }).run();
  const before = await account();
  await db.run(stage === '提醒'
    ? sql`CREATE TRIGGER reject_write BEFORE INSERT ON settings WHEN NEW.key LIKE 'balance_alert_state:%'
      BEGIN SELECT RAISE(ABORT, 'private failure'); END`
    : sql`CREATE TRIGGER reject_write BEFORE UPDATE OF balance ON accounts BEGIN SELECT RAISE(ABORT, 'balance failure'); END`);
  const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
  try {
    if (stage === '提醒') {
      await expect(balanceService.refreshBalance(1)).resolves.toMatchObject({ balance: 0.5 });
      expect(await account()).toMatchObject({ balance: 0.5, lastBalanceRefresh: expect.any(String) });
      expect(warning).toHaveBeenCalledOnce();
      expect(warning.mock.calls[0].join(' ')).toMatch(/(?:SQLITE_[A-Z_]+|Error)$/);
      expect(JSON.stringify(warning.mock.calls)).not.toMatch(/private failure|https?:|example-official-key|INSERT/i);
    } else {
      await expect(balanceService.refreshBalance(1)).rejects.toThrow();
      expect(await account()).toEqual(before);
      expect(warning).not.toHaveBeenCalled();
    }
    expect(await db.select().from(schema.settings).where(eq(schema.settings.key, 'balance_alert_state:1')).get()).toBeUndefined();
    expect(mocks.send).not.toHaveBeenCalled();
  } finally {
    warning.mockRestore();
    await db.run(sql`DROP TRIGGER reject_write`);
  }
});

async function completedInitialization(jobId: string) {
  const task = await tasks.waitForBackgroundTaskCompletion(jobId);
  assert(task?.status === 'succeeded');
  const { db, schema } = database;
  const events = await vi.waitFor(async () => {
    const rows = await db.select().from(schema.events).where(eq(schema.events.relatedType, 'task')).all();
    expect(rows).toHaveLength(2);
    return rows;
  });
  return { task, event: events.find((row) => !row.title.endsWith('已开始')) };
}

it.each([
  ['站点被禁用', '连接已保存，站点已禁用，未刷新余额'],
  ['连接换绑', '连接已保存，余额未刷新。连接或站点设置已变更，请重新刷新'],
] as const)('初始化等待令牌期间%s，任务和事件提示未刷新余额', async (change, warning) => {
  const { db, schema } = database;
  await db.update(schema.sites).set({ platform: 'new-api', url: 'https://panel.example.test' }).where(eq(schema.sites.id, 1)).run();
  const adapter = (await import('../../services/platforms/index.js')).getAdapter('new-api')!;
  const tokens = Promise.withResolvers<[]>();
  vi.spyOn(adapter, 'verifyToken').mockResolvedValue({ tokenType: 'session', userInfo: { username: 'demo' } });
  const list = vi.spyOn(adapter, 'getApiTokens').mockReturnValue(tokens.promise);
  const read = vi.spyOn(adapter, 'getBalance');
  try {
    const response = await post('/api/accounts', {
      siteId: 1, credentialMode: 'session', accessToken: 'example-session', skipModelFetch: true,
    });
    expect(response.statusCode).toBe(201);
    const { accountId: id, initialization: { taskId: jobId } } = response.json();
    await vi.waitFor(() => expect(list).toHaveBeenCalled());
    if (change === '连接换绑') {
      await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'example-replacement' })
        .where(eq(schema.accounts.id, id)).run();
    } else {
      await db.update(schema.sites).set({ status: 'disabled' }).where(eq(schema.sites.id, 1)).run();
    }
    tokens.resolve([]);
    const { task, event } = await completedInitialization(jobId);
    expect(read).not.toHaveBeenCalled();
    expect(mocks.fetch).not.toHaveBeenCalled();
    expect(task).toMatchObject({
      message: warning, result: { refreshedBalance: false, coverageRefresh: { balance: { success: false, error: warning } } },
    });
    expect(event).toMatchObject({ level: 'warning', title: expect.stringContaining('部分完成'), message: warning });
  } finally {
    tokens.resolve([]);
    vi.restoreAllMocks();
  }
});

it('刷新余额前身份代次不符时返回跳过原因，账号已删除时返回 null', async () => {
  const { db, schema } = database;
  await db.insert(schema.accounts).values({ ...source, id: 1, identityRevision: 2 }).run();
  expect(await balanceService.refreshBalance(1, 1)).toMatchObject({ skipped: true, reason: 'identity_changed' });
  await db.delete(schema.accounts).where(eq(schema.accounts.id, 1)).run();
  expect(await balanceService.refreshBalance(1, 1)).toBeNull();
  expect(mocks.fetch).not.toHaveBeenCalled();
});

it('跳过模型发现时余额 401 仍保留已保存的连接和余额，任务及事件提示脱敏原因', async () => {
  const { db, schema } = database;
  const pending = Promise.withResolvers<Response>();
  mocks.fetch.mockReturnValueOnce(pending.promise);
  const response = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken: apiKey, skipModelFetch: true });
  const { accountId: id, initialization: { taskId: jobId } } = response.json();
  expect(response.statusCode).toBe(201);
  await vi.waitFor(() => expect(mocks.fetch).toHaveBeenCalledOnce());
  const lastBalanceRefresh = '2026-01-01T00:00:00.000Z';
  await db.update(schema.accounts).set({ balance: 12.5, lastBalanceRefresh }).where(eq(schema.accounts.id, id)).run();
  pending.resolve(Response.json({ error: apiKey }, { status: 401 }));
  const { task, event } = await completedInitialization(jobId);
  const warning = expect.stringMatching(/余额刷新失败.*HTTP 401/);
  expect(task).toMatchObject({
    status: 'succeeded', error: null, message: warning,
    result: { refreshedBalance: false, coverageRefresh: { refresh: [], rebuild: null, balance: { success: false, error: warning } } },
  });
  expect(event).toMatchObject({ level: 'warning', title: expect.stringContaining('部分完成'), message: task.message });
  expect(JSON.stringify({ task, event })).not.toContain(apiKey);
  expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, id)).get())
    .toMatchObject({ status: 'active', apiToken: apiKey, balance: 12.5, lastBalanceRefresh });
  expect(mocks.send).not.toHaveBeenCalled();
});

it.each(['余额 429', '余额查询期间更换平台'])('初始化时%s，保留连接、提示原因并继续发现模型和重建路由', async (scenario) => {
  const { db, schema } = database;
  const warning = scenario === '余额 429' ? expect.stringMatching(/余额刷新失败.*HTTP 429/)
    : '连接已保存，余额未刷新。连接或站点设置已变更，请重新刷新';
  mocks.fetch.mockImplementation(async (url: string) => {
    if (!url.endsWith('/users/me/balance')) return Response.json({ data: [{ id: 'kimi-test' }] });
    if (scenario === '余额 429') return Response.json({ error: apiKey }, { status: 429 });
    await db.update(schema.sites).set({ platform: 'openai' }).where(eq(schema.sites.id, 1)).run();
    return Response.json(kimi);
  });
  const response = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken: apiKey });
  expect(response.statusCode).toBe(201);
  const { accountId: id, initialization: { taskId: jobId } } = response.json();
  const { task, event } = await completedInitialization(jobId);
  expect(task.result).toMatchObject({
    refreshedBalance: false, refreshedModels: true, rebuiltRoutes: true,
    coverageRefresh: {
      refresh: [{ accountId: id, status: 'success', modelCount: 1 }], rebuild: null,
      balance: { success: false, error: warning },
    },
  });
  expect(task.message).toEqual(warning);
  expect(event).toMatchObject({ level: 'warning', message: warning });
  expect(JSON.stringify({ task, event })).not.toContain(apiKey);
  expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, id)).get())
    .toMatchObject({ status: 'active', apiToken: apiKey, lastBalanceRefresh: null });
  expect(await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.accountId, id)).get()).toBeTruthy();
});

it.each([
  [401, 'invalid token', 'expired', 'auth'],
  [503, 'unavailable', 'active', 'balance'],
  [401, 'invalid_request_error', 'active', 'balance'],
] as const)('会话连接首次余额 %i %s 按原规则记健康和过期，提示、事件与通知不回显凭据或响应正文', async (status, reason, accountStatus, healthSource) => {
  const { db, schema } = database;
  const session = 'example-session-credential';
  await db.insert(schema.sites).values({ id: 2, name: '面板', platform: 'new-api', url: 'https://panel.example.test' }).run();
  const adapter = (await import('../../services/platforms/index.js')).getAdapter('new-api')!;
  vi.spyOn(adapter, 'verifyToken').mockResolvedValue({ tokenType: 'session', userInfo: { username: 'demo' }, apiToken: apiKey });
  vi.spyOn(adapter, 'getApiTokens').mockResolvedValue([]);
  vi.spyOn(adapter, 'getBalance').mockRejectedValue(new Error(`HTTP ${status}: ${reason} ${session} ${apiKey} private-body`));
  try {
    const response = await post('/api/accounts', { siteId: 2, credentialMode: 'session', accessToken: session, skipModelFetch: true });
    expect(response.statusCode).toBe(201);
    const { accountId: id, initialization: { taskId: jobId } } = response.json();
    const { task, event } = await completedInitialization(jobId);
    expect(task.message).toContain(`连接已保存，余额刷新失败（HTTP ${status}）`);
    expect(event).toMatchObject({ level: 'warning', message: task.message });
    const saved = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, id)));
    expect(saved).toMatchObject({ status: accountStatus, accessToken: session });
    expect(parseStoredJson(saved.extraConfig)).toMatchObject({
      runtimeHealth: { state: 'unhealthy', source: healthSource, reason: expect.stringContaining(`HTTP ${status}`) },
    });
    const events = await db.select().from(schema.events).all();
    const expired = events.filter((row) => row.type === 'token');
    if (accountStatus === 'expired') {
      expect(expired).toMatchObject([{ relatedId: id, title: 'Token 已失效', message: expect.stringContaining('HTTP 401') }]);
      expect(mocks.send).toHaveBeenCalledExactlyOnceWith('Token 已失效', expired[0].message, 'error');
    } else {
      expect(expired).toHaveLength(0);
      expect(mocks.send).not.toHaveBeenCalled();
    }
    const messages = JSON.stringify([task, events, saved.extraConfig, mocks.send.mock.calls]);
    for (const text of [apiKey, session, 'private-body']) expect(messages).not.toContain(text);
  } finally {
    vi.restoreAllMocks();
  }
});

it('逐条添加官方 Key 时每个回执都能查到对应连接的余额任务', async () => {
  const keys = ['example-first', 'example-second'];
  mocks.fetch.mockImplementation(async (_url, options) =>
    new Headers(options.headers).get('authorization') === 'Bearer ' + keys[0]
      ? Response.json({ error: keys[0] }, { status: 429 })
      : Response.json(kimi));
  const items = [];
  for (const [index, accessToken] of keys.entries()) {
    const response = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken, username: `测试 #${index + 1}`, skipModelFetch: true });
    expect(response.statusCode).toBe(201);
    items.push(response.json());
  }
  for (const [index, item] of items.entries()) {
    const task = await tasks.waitForBackgroundTaskCompletion(item.initialization.taskId);
    assert(task?.status === 'succeeded');
    expect(task.result).toMatchObject({ accountId: item.accountId, refreshedBalance: index === 1 });
    if (!index) expect(task.result).toMatchObject({ coverageRefresh: { balance: { error: expect.stringContaining('HTTP 429') } } });
    for (const key of keys) expect(JSON.stringify([items, task])).not.toContain(key);
  }
});

it('跳过模型发现的新连接也自动刷新余额，成功时保持原来的完成提示', async () => {
  const result = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken: apiKey, skipModelFetch: true });
  expect(result.statusCode).toBe(201);
  expect(result.json().initialization.status).toBe('queued');
  const { task, event } = await completedInitialization(result.json().initialization.taskId);
  const title = '初始化连接 #' + result.json().accountId;
  expect(task).toMatchObject({ message: title + '已完成', result: { refreshedBalance: true } });
  expect(task.result).not.toHaveProperty('coverageRefresh');
  expect(event).toMatchObject({ level: 'info', title: title + ' 已完成', message: title + '已完成' });
  expect(mocks.fetch).toHaveBeenCalledOnce();
  expect(await database.db.select().from(database.schema.accounts).get()).toMatchObject({ balance: 0.5 });
});

it.each([
  ['站点地址', 200, { url: 'https://gateway.example.test/v1' }],
  ['站点平台', 200, { platform: 'openai' }],
  ['站点地址', 401, { url: 'https://gateway.example.test/v1' }],
  ['连接身份', 401, { identityRevision: 2, apiToken: 'example-replacement' }],
] as const)('官方查询期间改变%s，丢弃原响应 %i，不写余额、折算或提醒', async (_field, status, change) => {
  const { db, schema } = database;
  await db.insert(schema.accounts).values({
    ...source, id: 1, balance: 9, lastBalanceRefresh: '2026-01-01T00:00:00.000Z',
    extraConfig: JSON.stringify({ ...JSON.parse(extraConfig), balanceConversion: { cny: 72, cnyPerUsd: 8 } }),
  }).run();
  const pending = Promise.withResolvers<Response>();
  mocks.fetch.mockReturnValueOnce(pending.promise);
  const refreshing = balanceService.refreshBalance(1);
  await vi.waitFor(() => expect(mocks.fetch).toHaveBeenCalledOnce());
  if ('identityRevision' in change) await db.update(schema.accounts).set(change).where(eq(schema.accounts.id, 1)).run();
  else await db.update(schema.sites).set(change).where(eq(schema.sites.id, 1)).run();
  const saved = await account();
  pending.resolve(Response.json(kimi, { status }));
  expect(await refreshing).toMatchObject({ skipped: true, balance: 9 });
  expect(await account()).toEqual(saved);
  expect(await db.select().from(schema.settings).all()).toEqual([]);
  expect(await db.select().from(schema.events).all()).toEqual([]);
  expect(mocks.send).not.toHaveBeenCalled();
});

async function changeSiteDuringSessionQuery<T>(query: () => Promise<T>, status: number) {
  const { db, schema } = database;
  await db.update(schema.sites).set({ platform: 'new-api', url: 'https://panel.example.test' }).where(eq(schema.sites.id, 1)).run();
  await db.insert(schema.accounts).values({
    id: 1, siteId: 1, accessToken: 'example-session', balance: 9, status: 'active',
    extraConfig: JSON.stringify({ credentialMode: 'session', runtimeHealth: { state: 'degraded', reason: '保留原状态' } }),
  }).run();
  const saved = await account();
  const adapter = (await import('../../services/platforms/index.js')).getAdapter('new-api')!;
  const pending = Promise.withResolvers<Awaited<ReturnType<typeof adapter.getBalance>>>();
  const read = vi.spyOn(adapter, 'getBalance').mockReturnValueOnce(pending.promise);
  try {
    const refreshing = query();
    await vi.waitFor(() => expect(read).toHaveBeenCalledOnce());
    await db.update(schema.sites).set({ url: 'https://other.example.test' }).where(eq(schema.sites.id, 1)).run();
    if (status === 200) pending.resolve({ balance: 0.5, used: 0, quota: 0.5, currency: 'USD', todayIncome: 1 });
    else pending.reject(new Error(status === 401 ? 'HTTP 401: invalid token' : 'HTTP 503: unavailable'));
    const result = await refreshing;
    expect(await account()).toEqual(saved);
    expect(await db.select().from(schema.events).all()).toEqual([]);
    expect(mocks.send).not.toHaveBeenCalled();
    return result;
  } finally {
    read.mockRestore();
  }
}

it.each([200, 401])('会话站点换址后，旧查询返回 %i 也不改余额、健康或凭据状态', async (status) => {
  const result = await changeSiteDuringSessionQuery(() => balanceService.refreshBalance(1), status);
  expect(result).toMatchObject({ skipped: true, reason: 'identity_changed' });
});

it('定时全量刷新期间换址，不把留存金额当作本次查到的余额', async () => {
  const results = await changeSiteDuringSessionQuery(balanceService.refreshAllBalances, 200);
  expect(results).toEqual([{ accountId: 1, balance: null }]);
});

const changedMessage = '连接或站点设置已变更，请重新刷新';

it.each([true, false])('单个余额续期失败时按是否更换凭据（%s）区分冲突与上游错误', async (changed) => {
  const { db, schema } = database;
  await db.update(schema.sites).set({ platform: 'sub2api', url: 'https://panel.example.test' }).run();
  await db.insert(schema.accounts).values({
    id: 1, siteId: 1, accessToken: 'fixture-session', extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'fixture-refresh' } }),
  }).run();
  const adapter = (await import('../../services/platforms/index.js')).getAdapter('sub2api')!;
  const read = vi.spyOn(adapter, 'getBalance').mockRejectedValue(new Error('HTTP 401: unauthorized'));
  mocks.fetch.mockImplementationOnce(async () => {
    if (changed) await db.update(schema.accounts).set({ accessToken: 'replacement' }).run();
    return new Response(null, { status: 503 });
  });
  try {
    const result = await post('/api/trpc/accounts.refreshBalance', { id: 1 });
    expect(result.statusCode).toBe(changed ? 409 : 422);
    expect(result.json().error).toMatchObject({ message: changed ? changedMessage : expect.stringContaining('HTTP 503') });
    expect(read).toHaveBeenCalledOnce();
    expect(mocks.fetch).toHaveBeenCalledOnce();
  } finally {
    read.mockRestore();
  }
});

it('批量刷新期间会话站点换址，旧请求返回 503 时保留该连接供重试', async () => {
  const result = await changeSiteDuringSessionQuery(
    async () => post('/api/trpc/accounts.batch', { ids: [1], action: 'refreshBalance' }), 503,
  );
  expect(result.statusCode).toBe(200);
  expect(result.json().result.data.items).toMatchObject([{ id: 1, write: 'failed', reason: changedMessage }]);
});

it.each([200, 503])('单个刷新期间换址，旧请求返回 %i 时提示 409 而不报告成功', async (status) => {
  const result = await changeSiteDuringSessionQuery(async () => post('/api/trpc/accounts.refreshBalance', { id: 1 }), status);
  expect(result.statusCode).toBe(409);
  expect(result.json().error).toMatchObject({ message: changedMessage });
});

it('健康检查期间换址，跳过旧请求，不把已有的降级状态当作本次检测结果', async () => {
  const result = await changeSiteDuringSessionQuery(
    async () => post('/api/trpc/accounts.refreshHealth', { accountId: 1, wait: true }), 503,
  );
  expect(result.statusCode).toBe(200);
  expect(result.json().result.data).toMatchObject({
    summary: { total: 1, success: 0, failed: 0, skipped: 1, unknown: 1, degraded: 0 },
    results: [{ accountId: 1, status: 'skipped', state: 'unknown', reason: 'identity_changed', message: changedMessage }],
  });
});

it.each(['换成 API Key', '站点换址', '删除账号'])('批量健康检查中途%s，不对后续连接发起余额查询', async (change) => {
  const { db, schema } = database;
  await db.insert(schema.sites).values([
    { id: 2, name: '首站', platform: 'new-api', url: 'https://first.example.test' },
    { id: 3, name: '次站', platform: 'new-api', url: 'https://second.example.test' },
  ]).run();
  await db.insert(schema.accounts).values([
    { id: 1, siteId: 2, accessToken: 'first' }, { id: 2, siteId: 3, accessToken: 'second', balance: 9 },
  ]).run();
  const adapter = (await import('../../services/platforms/index.js')).getAdapter('new-api')!;
  const pending = Promise.withResolvers<Awaited<ReturnType<typeof adapter.getBalance>>>();
  const read = vi.spyOn(adapter, 'getBalance').mockReturnValue(pending.promise);
  const current = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, 2)).get();
  try {
    const checking = post('/api/trpc/accounts.refreshHealth', { wait: true });
    await vi.waitFor(() => expect(read).toHaveBeenCalledOnce());
    if (change === '换成 API Key') {
      await db.update(schema.accounts).set({
        ...source, identityRevision: 2, balance: 17,
        extraConfig: JSON.stringify({ credentialMode: 'apikey', runtimeHealth: { state: 'degraded', reason: '保留原状态' } }),
      }).where(eq(schema.accounts.id, 2)).run();
    } else if (change === '站点换址') {
      await db.update(schema.sites).set({ url: 'https://changed.example.test' }).where(eq(schema.sites.id, 3)).run();
    } else await db.delete(schema.accounts).where(eq(schema.accounts.id, 2)).run();
    const before = await current();
    pending.resolve({ balance: 8, used: 0, quota: 8, currency: 'USD', todayIncome: 1 });
    const response = await checking;
    expect(read).toHaveBeenCalledOnce();
    expect(mocks.fetch).not.toHaveBeenCalled();
    expect(await current()).toEqual(before);
    expect(response.json().result.data).toMatchObject({
      summary: { total: 2, success: 1, failed: 0, skipped: 1 },
      results: [
        { accountId: 1, status: 'success' },
        { accountId: 2, status: 'skipped', state: 'unknown', reason: 'identity_changed', message: changedMessage },
      ],
    });
  } finally {
    read.mockRestore();
  }
});

it('站点禁用后单个刷新保留上次余额，未报告的累计消费和总额度仍为 null', async () => {
  const { db, schema } = database;
  await db.insert(schema.accounts).values({ ...source, id: 1 }).run();
  const amounts = { balanceUsd: 0.5, usedUsd: null, quotaUsd: null };
  expect((await post('/api/trpc/accounts.refreshBalance', { id: 1 })).json().result.data).toMatchObject(amounts);

  await db.update(schema.sites).set({ status: 'disabled' }).where(eq(schema.sites.id, 1)).run();
  const skipped = await post('/api/trpc/accounts.refreshBalance', { id: 1 });
  expect(skipped.statusCode).toBe(200);
  expect(skipped.json().result.data).toMatchObject({ ...amounts, skipped: true, reason: 'site_disabled' });
  expect(mocks.fetch).toHaveBeenCalledOnce();
});

it.each([
  ['apikey', true, 'healthy', '模型探测成功'],
  ['apikey', false, 'unknown', '尚未检测'],
  ['session', false, 'unknown', '尚未检测'],
] as const)('禁用站点后刷新余额再启用，%s 连接按已有探测结果显示状态（有模型：%s）', async (mode, hasModels, state, reason) => {
  const { db, schema } = database;
  const credentials = mode === 'apikey' ? source : { siteId: 1, accessToken: 'example-session' };
  await db.insert(schema.accounts).values({ ...credentials, id: 1 }).run();
  if (hasModels) {
    await db.insert(schema.modelAvailability).values({ accountId: 1, modelName: 'example-model', available: true }).run();
  }
  const health = async (query = 'refresh=true') => (await app.inject({ url: '/api/accounts?' + query })).json().accounts[0].runtimeHealth;
  await db.update(schema.sites).set({ status: 'disabled' }).where(eq(schema.sites.id, 1)).run();
  expect((await post('/api/trpc/accounts.refreshBalance', { id: 1 })).json().result.data).toMatchObject({ skipped: true, reason: 'site_disabled' });
  expect(mocks.fetch).not.toHaveBeenCalled();
  expect(await health()).toMatchObject({ state: 'disabled' });

  await db.update(schema.sites).set({ status: 'active' }).where(eq(schema.sites.id, 1)).run();
  const expected = { state, reason, checkedAt: null };
  expect(await health()).toMatchObject(expected);
  if (mode === 'apikey') {
    expect((await post('/api/trpc/accounts.refreshBalance', { id: 1 })).json().result.data).toMatchObject({ balanceUsd: 0.5 });
  }
  expect(await health('refresh=true')).toMatchObject(expected);

  await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, 1)).run();
  expect(await health()).toMatchObject({ state: 'disabled' });
});

it('站点已禁用、仅代理的连接在批量刷新时列出原因，单独刷新仍返回 200 和跳过回执', async () => {
  const { db, schema } = database;
  await db.insert(schema.sites).values([
    { id: 2, name: '已禁用', platform: 'new-api', status: 'disabled', url: 'https://disabled.example.test' },
    { id: 3, name: '仅代理', platform: 'openai', url: 'https://gateway.example.test' },
  ]).run();
  await db.insert(schema.accounts).values([
    { ...source, id: 1 }, { id: 2, siteId: 2, accessToken: 'example-session', balance: 9 },
    { ...source, id: 3, siteId: 3, balance: 9 },
  ]).run();
  for (const [id, reason] of [[2, 'site_disabled'], [3, 'proxy_only']] as const) {
    const result = await post('/api/trpc/accounts.refreshBalance', { id });
    expect(result.statusCode).toBe(200);
    expect(result.json().result.data).toMatchObject({ balanceUsd: 9, skipped: true, reason });
  }
  const batch = await post('/api/trpc/accounts.batch', { ids: [1, 2, 3], action: 'refreshBalance' });
  expect(batch.json().result.data.items).toMatchObject([
    { id: 1, write: 'updated' },
    { id: 2, write: 'failed', reason: '站点已禁用未刷新余额' },
    { id: 3, write: 'failed', reason: '当前连接不支持查询余额' },
  ]);
  expect(mocks.fetch).toHaveBeenCalledOnce();
});

it('从双币种改为只返回美元时移除上次的折算明细', async () => {
  const { db, schema } = database;
  await db.update(schema.sites).set({ url: 'https://api.deepseek.com/anthropic' }).where(eq(schema.sites.id, 1)).run();
  await db.insert(schema.accounts).values({ ...source, id: 1 }).run();
  await balanceService.refreshBalance(1);
  const first = await account();
  expect(parseStoredJson(first.extraConfig)).toHaveProperty('balanceConversion', { cny: 14, usd: 1.25, cnyPerUsd: 7 });
  mocks.fetch.mockResolvedValueOnce(Response.json({ ...deep, balance_infos: [deep.balance_infos[0]] }));
  await balanceService.refreshBalance(1);
  const saved = await account();
  expect(saved.balance).toBe(1.25);
  expect(parseStoredJson(saved.extraConfig)).toEqual(JSON.parse(extraConfig));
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
    const result = await post('/api/trpc/accounts.refreshBalance', { id: 1 });
    expect(result.statusCode).toBe(422);
    expect(result.json().error.message).toMatch(reason);
    expect(result.body).not.toContain(apiKey);
    expect(await account()).toEqual(saved);
  }
  mocks.fetch.mockRejectedValueOnce(new Error(apiKey));
  await expect(balanceService.refreshBalance(1)).rejects.toThrow(/余额/);
  mocks.fetch.mockClear();
  await post('/api/trpc/accounts.refreshHealth', { wait: true, accountId: 1 });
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
  const list = (await app.inject({ url: '/api/accounts?refresh=true' })).json();
  expect(list.accounts.map((item: { capabilities: { canRefreshBalance: boolean } }) => item.capabilities.canRefreshBalance)).toEqual([false, false]);
});
