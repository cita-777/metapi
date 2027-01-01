import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { deferNextFetch, fetchMock } from '../../test-fixtures/undiciMock.js';
import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ background: vi.fn(), converge: vi.fn(), diagnose: vi.fn() }));
vi.mock(import('../../services/backgroundTaskService.js'), async load => {
  const tasks = await load();
  return {
    ...tasks,
    startBackgroundTask: (options, run) => options.type === 'checkin'
      ? tasks.startBackgroundTask(options, run) : mocks.background(options, run),
  };
});
vi.mock('../../services/accountMutationWorkflow.js', () => ({
  convergeAccountMutation: mocks.converge, rebuildRoutesBestEffort: vi.fn(),
}));
vi.mock(import('../../services/accountVerificationDiagnostics.js'), async (load) => ({
  ...await load(), diagnoseAccountVerificationFailure: mocks.diagnose,
}));
vi.mock('../../services/notifyService.js', () => ({ sendNotification: vi.fn() }));

const origin = 'https://panel.example.test';
const accessToken = `nap_${'C'.repeat(43)}`;
const profile = { id: 7, username: 'test_456', status: 1, quota_per_unit: 500_000, quota: 500_000 };
const preview = '/api/account-verifications';
let app: FastifyInstance;
let database: typeof import('../../db/index.js');
let siteId: number;
let requestId = 0;

beforeAll(async () => {
  database = await migrateTestDb();
  const { adminHttpRoutes } = await import('./adminHttp.js');
  app = await createRouteApp(adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
});

beforeEach(async () => {
  fetchMock.mockReset();
  mocks.diagnose.mockReset().mockResolvedValue({ reason: 'needs-user-id' });
  mocks.background.mockReset().mockReturnValue({ task: { id: 'init' } });
  mocks.converge.mockReset().mockResolvedValue({ refreshedModels: true, rebuiltRoutes: true });
  const { db, schema } = database;
  await db.delete(schema.resourceIdentityOperations).run();
  await db.delete(schema.checkinLogs).run();
  await db.delete(schema.events).run();
  await db.delete(schema.sites).run();
  const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'new-api', url: origin }).returning().get();
  siteId = site.id;
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

function request(url: string, extra: Record<string, unknown> = {}) {
  return app.inject({
    method: 'POST', url, remoteAddress: `192.0.2.${++requestId}`,
    payload: { siteId, accessToken, credentialMode: 'session', ...extra },
  });
}

function verifyReplies(keys: string[] = []) {
  fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: profile }));
  fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { items: keys.map((key) => ({ key, status: 1 })) } }));
}

async function expectHealthFailure(message: string) {
  const { db, schema } = database;
  const account = await db.insert(schema.accounts).values({
    siteId, username: profile.username, accessToken, status: 'active',
    extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: profile.id }),
  }).returning().get();
  const response = await app.inject({
    method: 'POST', url: '/api/trpc/accounts.refreshHealth', payload: { accountId: account.id, wait: true },
  });
  const saved = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
  expect.soft(response.json().result.data.results[0]).toMatchObject({ status: 'failed', state: 'unhealthy', message });
  expect.soft(parseStoredJson(saved.extraConfig)).toMatchObject({ runtimeHealth: { source: 'health-refresh', reason: message } });
  return account;
}

describe('New API 站点级访问令牌验证和保存', () => {
  it.each(['请核对账号状态和用户 ID private-body', ' 请核对账号状态和用户 ID'])(
    '健康检查不放行夹带其他内容的提示 %j', async (message) => {
      const { getAdapter } = await import('../../services/platforms/index.js');
      vi.spyOn(getAdapter('new-api')!, 'getBalance').mockRejectedValueOnce(new Error(message));
      await expectHealthFailure('余额刷新失败（未知错误）');
    },
  );

  it.each([
    ['资料停用', { ...profile, status: 2 }],
    ['用户 ID 不同', { ...profile, id: profile.id + 1 }],
  ] as const)('手动健康检查和批量刷新在%s时保留核对提示', async (_reason, data) => {
    fetchMock.mockImplementation(async () => Response.json({ success: true, data }));
    const message = '请核对账号状态和用户 ID';
    const account = await expectHealthFailure(message);
    const batch = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.batch', payload: { ids: [account.id], action: 'refreshBalance' },
    });
    expect(batch.json().result.data.items).toMatchObject([{ id: account.id, write: 'failed', reason: message }]);
  });

  it('预览与新建各自验证一次，跳过额外诊断，保存认证 ID 并继续发现模型', async () => {
    verifyReplies(['sk-first']);
    expect((await request(preview)).json()).toMatchObject({
      verified: true, credentialMode: 'session', platformUserId: 7,
    });
    verifyReplies();
    const saved = await request('/api/accounts', { platformUserId: 7 });
    expect(saved.statusCode, saved.body).toBe(201);
    const account = await getRequiredRow(database.db.select().from(database.schema.accounts));
    expect(parseStoredJson(account.extraConfig)).toMatchObject({ platformUserId: 7, credentialMode: 'session' });
    expect(saved.json()).toMatchObject({ initialization: { status: 'queued' } });
    expect(mocks.diagnose).not.toHaveBeenCalled();
    expect(fetchMock.mock.calls.map(([url]) => new URL(url).pathname)).toEqual([
      '/api/user/self', '/api/token/', '/api/user/self', '/api/token/',
    ]);
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { items: [] } }));
    await mocks.background.mock.calls[0][1]();
    expect(mocks.converge).toHaveBeenCalledWith(expect.objectContaining({
      refreshBalance: true, refreshModels: true, rebuildRoutes: true,
    }));
  });

  it('预览成功后凭据过期，保存仍会拒绝且不入库', async () => {
    verifyReplies();
    expect((await request(preview)).json().verified).toBe(true);
    fetchMock.mockResolvedValueOnce(Response.json({ success: false, code: 'ACCESS_TOKEN_EXPIRED' }, { status: 401 }));
    const created = await request('/api/accounts');
    expect(created.statusCode).toBe(422);
    expect(created.json().message).toContain('已过期');
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(0);
    expect(mocks.background).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it.each([
    ['PUT', 7, false], ['POST', 7, false], ['POST', 999, true],
    ['POST', undefined, true],
  ] as const)('%s 换凭据时已有 ID %s 不会覆盖认证身份', async (method, previousId, changed) => {
    const { db, schema } = database;
    const account = await db.insert(schema.accounts).values({
      siteId, username: 'previous_999', accessToken: 'old', apiToken: 'sk-keep', status: 'expired',
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: previousId }),
    }).returning().get();
    const key = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'existing', token: 'sk-keep', isDefault: true,
    }).returning().get();
    verifyReplies(changed ? ['sk-new'] : []);
    const response = await app.inject({
      method, url: method === 'PUT' ? `/api/accounts/${account.id}/session` : '/api/trpc/accounts.edit',
      payload: { ...(method === 'POST' && { id: account.id }), expectedIdentityRevision: account.identityRevision, accessToken, status: 'active' },
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.statusCode).toBe(200);
    const current = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    expect(current).toMatchObject({ status: 'active', accessToken, apiToken: changed ? 'sk-new' : 'sk-keep' });
    expect(parseStoredJson(current.extraConfig)).toMatchObject({ platformUserId: 7 });
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, key.id)).get())
      .toMatchObject({ identityStatus: changed ? 'quarantined' : 'active', enabled: !changed });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][1].headers).not.toHaveProperty('New-API-User');
    expect(mocks.converge).toHaveBeenCalledWith(expect.objectContaining({ refreshModels: true }));
  });

  it.each([
    ['PUT', 7], ['POST', 7], ['POST', 456],
  ] as const)('%s 换令牌时原用户为 %s，只有不同用户能在前一次签到返回前另行领取', async (method, previousId) => {
    const { db, schema } = database;
    const changed = previousId !== profile.id;
    const account = await db.insert(schema.accounts).values({
      siteId, username: 'test_456', accessToken: `nap_${'D'.repeat(43)}`,
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: previousId }),
    }).returning().get();
    const { waitForBackgroundTaskCompletion } = await import('../../services/backgroundTaskService.js');
    const trigger = async () => {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/checkin.trigger', payload: { accountId: account.id } });
      expect(response.statusCode).toBe(200);
      return waitForBackgroundTaskCompletion(response.json().result.data.taskId);
    };
    const reply = (data: unknown) => fetchMock.mockResolvedValueOnce(Response.json({ success: true, data }));
    const ready = { enabled: true, stats: { checked_in_today: false } };
    reply({ ...profile, id: previousId });
    reply(ready);
    const claim = deferNextFetch();
    const first = trigger();
    await claim.started;
    verifyReplies();
    const replaced = await app.inject({
      method, url: method === 'PUT' ? `/api/accounts/${account.id}/session` : '/api/trpc/accounts.edit',
      payload: { ...(method === 'POST' && { id: account.id }), expectedIdentityRevision: account.identityRevision, accessToken, status: 'active' },
    });
    expect(replaced.statusCode).toBe(200);
    const current = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    expect(current.identityRevision).toBe(account.identityRevision + 1);
    reply(profile);
    reply(ready);
    reply({ quota_awarded: 0 });
    reply({ ...profile, today_income: 0 });
    const checkin = vi.spyOn(await import('../../services/checkinService.js'), 'checkinAccount');
    const second = trigger();
    const claims = () => fetchMock.mock.calls.filter(([url, init]) => url.endsWith('/api/user/checkin') && init.method === 'POST');
    try {
      // 确认第二个路由已开始读取新绑定，再放行原请求。
      await vi.waitFor(() => expect(checkin).toHaveBeenCalled());
      if (changed) await vi.waitFor(() => expect(claims()).toHaveLength(2));
    } finally {
      claim.respond(Response.json({ success: true, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } }));
    }
    for (const task of await Promise.all([first, second])) {
      expect(task).toMatchObject({ status: 'succeeded', result: { results: [{ accountId: account.id, status: 'success' }] } });
    }
    expect(claims()).toHaveLength(changed ? 2 : 1);
    const logs = await db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).all();
    expect(logs.map((row) => row.reward).sort()).toEqual(changed ? ['0', '0.5'] : ['0.5']);
    const history = await app.inject(`/api/checkin/logs?accountId=${account.id}`);
    expect(history.json().items).toEqual(expect.arrayContaining([
      expect.objectContaining({ identityRevision: account.identityRevision, reward: '0.5', balanceReward: 0.5, canRetry: false }),
      ...(changed ? [expect.objectContaining({ identityRevision: current.identityRevision, reward: '0', balanceReward: 0 })] : []),
    ]));
    expect(history.json().total).toBe(changed ? 2 : 1);
  });

  describe.each(['PUT', 'POST'] as const)('%s 轮换会话凭据', (method) => {
    it.each([
      ['原 Key 仍在', ['sk-found', 'sk-keep'], 'sk-keep'],
      ['单页确认缺失', ['sk-found'], 'sk-found'],
      ['有打码项', ['sk-found', 'sk-k***ep'], 'sk-keep'],
      ['单页完整 10 条', Array.from({ length: 10 }, (_, index) => `sk-row-${index}`), 'sk-row-0'],
      ['两页共 101 条漏掉原 Key', Array.from({ length: 101 }, (_, index) => `sk-row-${index}`), 'sk-keep'],
    ] as const)('复用验证清单（%s）', async (_case, keys, expected) => {
      const { db, schema } = database;
      const account = await db.insert(schema.accounts).values({
        siteId, username: profile.username, accessToken: 'original', apiToken: 'sk-keep',
        extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: profile.id }),
      }).returning().get();
      fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: profile }));
      const items = keys.map((key, index) => ({ id: index + 1, key, status: 1 }));
      for (let offset = 0; offset < items.length; offset += 100) {
        fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: {
          page: 1 + offset / 100, total: items.length, page_size: 100, items: items.slice(offset, offset + 100),
        } }));
      }
      const masked = keys.some((key) => key.includes('*'));
      if (masked) fetchMock.mockResolvedValueOnce(Response.json({ success: false }, { status: 403 }));
      const response = await app.inject({
        method, url: method === 'PUT' ? `/api/accounts/${account.id}/session` : '/api/trpc/accounts.edit',
        payload: { ...(method === 'POST' && { id: account.id }), expectedIdentityRevision: account.identityRevision, accessToken, status: 'active' },
      });
      expect(response.statusCode).toBe(200);
      for (const value of [accessToken, 'sk-keep', ...keys, 'canConfirmAbsence']) {
        expect(response.body).not.toContain(value);
      }
      expect(fetchMock.mock.calls.map(([url]) => new URL(url).pathname)).toEqual([
        '/api/user/self', '/api/token/', ...(items.length > 100 ? ['/api/token/'] : []), ...(masked ? ['/api/token/batch/keys'] : []),
      ]);
      expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
        .toMatchObject({ accessToken, apiToken: expected, identityRevision: account.identityRevision + 1 });
    });
  });

  describe.each(['profile', 'list'])('%s 阶段超时', (stage) => {
    it.each(['preview', 'create', 'update', 'rebind', 'other-site'])('%s 验证上限 25 秒，取消请求且不诊断或写入', async (operation) => {
      const { db, schema } = database;
      if (operation === 'other-site') {
        await db.update(schema.sites).set({ platform: ' AnyRouter ', url: 'https://alias.example.test' }).where(eq(schema.sites.id, siteId)).run();
      }
      const existing = operation === 'update' || operation === 'rebind'
        ? await db.insert(schema.accounts).values({ siteId, accessToken: 'original' }).returning().get()
        : null;
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      if (stage === 'list') fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: profile }));
      const pending = deferNextFetch();
      const response = existing ? app.inject({
        method: operation === 'update' ? 'POST' : 'PUT',
        url: operation === 'rebind' ? `/api/accounts/${existing.id}/session` : '/api/trpc/accounts.edit',
        payload: { ...(operation === 'update' && { id: existing.id }), expectedIdentityRevision: 1, status: 'active', accessToken },
      }) : request(operation === 'create' ? '/api/accounts' : preview);
      await pending.started;
      await vi.advanceTimersByTimeAsync(25_000);
      const result = await response;
      if (existing) expect(result.statusCode).toBe(400);
      else if (operation === 'create') expect(result.json().code).toBe('VERIFICATION_REQUIRED');
      else expect(result.json()).toEqual({ verified: false, reason: 'unverified' });
      pending.respond(Response.json({ success: true, data: { items: [{ id: 5, key: 'main********test', status: 1 }] } }));
      await vi.advanceTimersByTimeAsync(0);
      expect(fetchMock).toHaveBeenCalledTimes(stage === 'list' ? 2 : 1);
      for (const [, init] of fetchMock.mock.calls) expect(init.signal.aborted).toBe(true);
      expect(mocks.background).not.toHaveBeenCalled();
      expect(mocks.diagnose).not.toHaveBeenCalled();
      expect(mocks.converge).not.toHaveBeenCalled();
      expect(await db.select({ accessToken: schema.accounts.accessToken }).from(schema.accounts).all())
        .toEqual(existing ? [{ accessToken: 'original' }] : []);
    });
  });

  it.each([
    ['anyrouter', origin, 'nap_fixture'], ['new-api', origin, 'old-access-token'],
  ])('保留旧凭据的用户 ID 诊断（%s %s）', async (platform, url, credential) => {
    const { db, schema } = database;
    await db.update(schema.sites).set({ platform, url }).where(eq(schema.sites.id, siteId)).run();
    fetchMock.mockImplementation(async () => Response.json({ success: false, message: 'unknown' }));
    expect((await request(preview, { accessToken: credential })).json()).toMatchObject({ verified: false, reason: 'needs-user-id' });
    expect(mocks.diagnose).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls.length).toBeLessThanOrEqual(4);
  });

  it('保留独立 API Key 的模型发现，站点令牌误填时不发请求', async () => {
    const invalid = await request(preview, { credentialMode: 'apikey' });
    expect(invalid.json().reason).toBe('mode-mismatch');
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValueOnce(Response.json({ data: [{ id: 'test-model' }] }));
    const key = await request(preview, { accessToken: 'sk-separate', credentialMode: 'apikey', platformUserId: 7 });
    expect(key.json()).toMatchObject({ verified: true, credentialMode: 'apikey', models: ['test-model'] });
    expect(new URL(fetchMock.mock.calls[0][0]).pathname).toBe('/v1/models');
  });
});
