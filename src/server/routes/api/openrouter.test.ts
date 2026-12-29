import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { keyRpc, editToken, tokenBatch, tokenTarget, syncResult } from '../../test-fixtures/keyRpc.js';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { eq, sql } from 'drizzle-orm';
import { adminAccountSchemas } from '../../../shared/adminAccountSchemas.js';
import { getBrand } from '../../../shared/modelBrand.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { detectPlatformByUrlHint, OPENROUTER_URL } from '../../../shared/platformIdentity.js';

let getAdapter: typeof import('../../services/platforms/index.js').getAdapter;
let refreshBalance: typeof import('../../services/balanceService.js').refreshBalance;
let getBackgroundTask: typeof import('../../services/backgroundTaskService.js').getBackgroundTask;
let getModelContextLength: typeof import('../../services/modelContextLengthCache.js').getModelContextLength;
let refreshModelsForAccount: typeof import('../../services/modelService.js').refreshModelsForAccount;
let fetchModelPricingCatalog: typeof import('../../services/modelPricingService.js').fetchModelPricingCatalog;
let detectSite: typeof import('../../services/siteDetector.js').detectSite;

const management = 'sk-or-v1-example-management';
const modelKey = 'sk-or-v1-example-model';
const otherModelKey = 'example-other-model';
const otherManagement = 'example-other-management';
const rotatedManagement = 'example-rotated-management';
const model = 'openai/gpt-x:free';
let typed: NonNullable<ReturnType<typeof getAdapter>>;
let app: Awaited<ReturnType<typeof createRouteApp>>;
let database: Awaited<ReturnType<typeof migrateTestDb>>;
let url: string;
const calls: string[] = [];
let credits: unknown;
let creditStatus = 200;
let verificationStatus = 200;
let expired = false;
let creationStatus = 201;
let modelStatus = 200;
let onVerify: (() => Promise<void>) | undefined;
let onCreate: (() => Promise<void>) | undefined;
let creationBody: Record<string, unknown> | undefined;
const upstream = createServer(async (req, res) => {
  const key = req.headers.authorization;
  const role = [management, otherManagement, rotatedManagement].some((value) => key === 'Bearer ' + value) ? 'management'
    : key === 'Bearer ' + modelKey ? 'model' : key === 'Bearer ' + otherModelKey ? 'other-model' : 'unknown';
  const path = req.url?.replace(/^\/api\/v1/, '');
  calls.push(`${role} ${req.method} ${path}`);
  const send = (status: number, data: unknown) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(data));
  if (path === '/key') await onVerify?.();
  if (path === '/key') return send(verificationStatus, { data: { is_management_key: role === 'management', creator_user_id: key === 'Bearer ' + otherManagement ? 'other' : 'example', expires_at: expired ? '2000-01-01T00:00:00Z' : null }, error: key });
  if (path === '/credits') return send(creditStatus, { data: credits, error: key });
  if (path === '/keys' && req.method === 'POST') {
    let text = '';
    for await (const chunk of req) text += chunk;
    creationBody = JSON.parse(text);
    await onCreate?.();
    if (creationStatus === 0) return req.socket.destroy();
    if (creationStatus === 202) return res.writeHead(201).end('{');
    if (creationStatus === 203) return send(201, { data: { hash: 'example-id', label: 'masked' } });
    return send(creationStatus, { key: modelKey, data: { hash: 'example-id', label: 'masked' } });
  }
  if (path === '/models/user') {
    const architecture = { input_modalities: ['text', 'image'], output_modalities: ['text'] };
    return send(role === 'other-model' ? 200 : modelStatus, { data: [
      { id: model, architecture, context_length: 64000, pricing: { prompt: '0', completion: '0' } },
      { id: 'vendor/text', architecture, pricing: { prompt: '0.000002', completion: '0.000006', input_cache_read: '0' } },
      { id: 'vendor/variable', architecture, pricing: { prompt: '-1', completion: '-1' } },
      { id: 'vendor/invalid', architecture, pricing: { prompt: 'bad', completion: '0' } },
      { id: 'vendor/image', architecture: { modality: 'text->image' } },
      { id: 'vendor/video', architecture: { output_modalities: ['video'] } },
    ], error: key });
  }
  return send(404, { error: key });
});

beforeAll(async () => {
  database = await migrateTestDb();
  ({ getAdapter } = await import('../../services/platforms/index.js'));
  ({ refreshBalance } = await import('../../services/balanceService.js'));
  ({ getBackgroundTask } = await import('../../services/backgroundTaskService.js'));
  ({ getModelContextLength } = await import('../../services/modelContextLengthCache.js'));
  ({ refreshModelsForAccount } = await import('../../services/modelService.js'));
  ({ fetchModelPricingCatalog } = await import('../../services/modelPricingService.js'));
  ({ detectSite } = await import('../../services/siteDetector.js'));
  typed = getAdapter('openrouter')!;
  app = await createRouteApp(
    (await import('../../trpc/index.js')).registerAdminRpc,
    (await import('./adminHttp.js')).adminHttpRoutes,
  );
  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const address = upstream.address();
  if (!address || typeof address === 'string') throw new Error('测试地址无效');
  url = `http://127.0.0.1:${address.port}/api/v1`;
});
afterAll(async () => {
  await new Promise<void>((resolve) => upstream.close(() => resolve()));
});
beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.resourceIdentityOperations).run();
  await db.delete(schema.sites).run();
  await db.insert(schema.sites).values({ id: 1, name: 'example', url, platform: 'openrouter' }).run();
  creditStatus = verificationStatus = modelStatus = 200;
  creationStatus = 201;
  expired = false;
  onVerify = undefined;
  onCreate = undefined;
  credits = { total_credits: 30, total_usage: 12.25, grant_credits: 99, grant_usage: 20 };
  calls.length = 0;
  creationBody = undefined;
});

const post = (path: string, payload: Record<string, unknown>) => app.inject({ method: 'POST', url: path, payload });
const create = (body: Record<string, unknown> = {}) => post('/api/accounts', {
  siteId: 1, accessToken: management, credentialMode: 'session',
  ...(body.autoCreateModelKey === true ? { creationId: randomUUID() } : {}), ...body,
});
const account = async (id: number) => database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, id)).get();
const tokens = async () => database.db.select().from(database.schema.accountTokens).all();
const finish = async (response: { statusCode: number; body: string; json(): unknown }) => {
  expect(response.statusCode).toBe(201);
  expect(response.body.includes(management) || response.body.includes(modelKey)).toBe(false);
  const { accountId, initialization } = adminAccountSchemas.createAccount.response.parse(response.json());
  if (initialization.status !== 'queued') throw new Error('未登记连接初始化任务');
  await vi.waitFor(() => expect(getBackgroundTask(initialization.taskId)?.status).toBe('succeeded'));
  return accountId;
};

describe('OpenRouter', () => {
  it('按官方主机识别并保留原有兼容站点的身份', async () => {
    for (const address of ['openrouter.ai', 'https://openrouter.ai/api/', OPENROUTER_URL, 'openrouter.ai/api/v1/messages']) {
      expect(await detectSite(address)).toMatchObject({ platform: 'openrouter', url: OPENROUTER_URL });
    }
    for (const address of ['api.openrouter.ai', 'openrouter.ai.example.org', 'example.org/openrouter.ai', 'example.org?q=openrouter.ai', 'https://openrouter.ai@example.org']) {
      expect(detectPlatformByUrlHint(address)).not.toBe('openrouter');
    }
    expect(getAdapter('openai')?.supportsApiKeyBalance).toBeFalsy();
    expect(getBrand('openrouter')?.icon).toBe('openrouter');
    expect(getBrand(model)?.name).toBe('OpenAI');
  });

  it('凭据请求和转发的主备地址都拒绝明文外部地址，保留 HTTPS 代理与回环地址', async () => {
    const { OpenRouterAdapter } = await import('../../services/platforms/openrouter.js');
    const { requireSiteApiBaseUrl } = await import('../../services/siteApiEndpointService.js');
    let sent = 0;
    class NoNetworkAdapter extends OpenRouterAdapter {
      protected override async fetchJsonResponse(): Promise<never> {
        sent++;
        throw new Error('unexpected request');
      }
    }
    const adapter = new NoNetworkAdapter();
    const plain = 'http://127.0.0.1.example.org/api/v1';
    const hint = 'OpenRouter 地址必须使用 HTTPS';
    await expect(adapter.verifyToken(plain, modelKey)).rejects.toThrow(hint);
    await expect(adapter.getBalance(plain, management)).rejects.toThrow(hint);
    await expect(adapter.getModels(plain, modelKey)).rejects.toThrow(hint);
    await expect(adapter.getModelPricing(plain, modelKey)).rejects.toThrow(hint);
    await expect(adapter.createApiToken(plain, management)).rejects.toThrow(hint);
    expect(sent).toBe(0);
    const { db, schema } = database;
    const site = await db.select().from(schema.sites).where(eq(schema.sites.id, 1)).get();
    for (const allowed of [url, 'http://localhost:4000', 'http://[::1]:8000', 'https://proxy.example.org/router']) {
      expect(await requireSiteApiBaseUrl({ ...site, url: allowed })).toBe(allowed);
    }
    await expect(requireSiteApiBaseUrl({ ...site, url: plain })).rejects.toThrow(hint);
    await db.insert(schema.siteApiEndpoints).values({ siteId: 1, url: plain }).run();
    await expect(requireSiteApiBaseUrl(site)).rejects.toThrow(hint);
    expect(await requireSiteApiBaseUrl({ ...site, platform: 'openai' })).toBe(plain);
  });

  it('新建和编辑 OpenRouter 站点时拒绝明文主地址及备用地址，保留原配置', async () => {
    const { createSiteConfiguration, updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    const site = { name: 'test', platform: 'openrouter', url: 'https://proxy.example.org/api/v1' };
    const invalid = { success: false, reason: 'invalid', error: 'OpenRouter 地址必须使用 HTTPS' };
    for (const change of [
      { url: 'http://openrouter.ai/api' },
      { url: 'http://plain.example.org' },
      { apiEndpoints: [{ url }, { url: 'http://plain.example.org', enabled: false }] },
    ]) {
      expect(await createSiteConfiguration({ ...site, ...change })).toEqual(invalid);
      expect(await updateSiteConfiguration(1, change)).toEqual(invalid);
    }
    const { db, schema } = database;
    expect(await db.select().from(schema.sites).all()).toMatchObject([{ url }]);
    expect(await db.select().from(schema.siteApiEndpoints).all()).toHaveLength(0);
    expect(await createSiteConfiguration({ ...site, apiEndpoints: [{ url }, { url: 'https://example.org' }] }))
      .toMatchObject({ success: true });
  });

  it('只改平台到 OpenRouter 时也检查原有备用地址，其他平台仍可保留 HTTP', async () => {
    const { createSiteConfiguration, updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    const original = await createSiteConfiguration({
      name: 'other', platform: 'openai', url: 'https://proxy.example.org', apiEndpoints: [{ url: 'http://plain.example.org' }],
    });
    if (!original.success) throw new Error(original.error);
    const { id } = original.data;
    expect(await updateSiteConfiguration(id, { platform: 'openrouter' }))
      .toMatchObject({ success: false, reason: 'invalid', error: 'OpenRouter 地址必须使用 HTTPS' });
    expect(await updateSiteConfiguration(id, { platform: 'openrouter', apiEndpoints: [{ url }] }))
      .toMatchObject({ success: true });
  });

  it('端点池在排序前排除遗留的明文地址，全部不合规时明确提示 HTTPS', async () => {
    const { requireSiteApiBaseUrl, runWithSiteApiEndpointPool } = await import('../../services/siteApiEndpointService.js');
    const { db, schema } = database;
    const site = await db.select().from(schema.sites).where(eq(schema.sites.id, 1)).get();
    const plain = 'http://plain.example.org';
    const allowed = 'https://proxy.example.org/api/v1';
    await db.insert(schema.siteApiEndpoints).values([
      { siteId: 1, sortOrder: 0, url: plain },
      { siteId: 1, sortOrder: 1, url: allowed },
    ]).run();
    const send = vi.fn(async ({ baseUrl }: { baseUrl: string }) => baseUrl);
    expect(await runWithSiteApiEndpointPool(site, send)).toBe(allowed);
    expect(await requireSiteApiBaseUrl(site)).toBe(allowed);
    await db.delete(schema.siteApiEndpoints).where(eq(schema.siteApiEndpoints.url, allowed)).run();
    await db.update(schema.siteApiEndpoints).set({ cooldownUntil: '2099-01-01T00:00:00Z' }).run();
    await expect(runWithSiteApiEndpointPool(site, send)).rejects.toThrow('OpenRouter 地址必须使用 HTTPS');
    expect(send).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ baseUrl: allowed }));
  });

  it('预览和提交均核对类型，即使跳过模型发现也不能混用两类 Key', async () => {
    for (const [accessToken, credentialMode] of [[management, 'apikey'], [modelKey, 'session']]) {
      const body = { siteId: 1, accessToken, credentialMode, skipModelFetch: true, autoCreateModelKey: true };
      expect((await post('/api/account-verifications', { siteId: 1, accessToken, credentialMode })).json()).toMatchObject({ verified: false, reason: 'mode-mismatch' });
      expect((await create({ ...body, autoCreateModelKey: false })).json().code).toBe('mode-mismatch');
    }
    expect(calls.every((call) => call.endsWith('GET /key'))).toBe(true);
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(0);
  });

  it('校验成功只返回凭据类别，过期管理 Key 和无效限额都不会触发新建', async () => {
    for (const [key, mode] of [[management, 'session'], [modelKey, 'apikey']]) {
      const result = await post('/api/account-verifications', { siteId: 1, accessToken: key, credentialMode: mode });
      expect(result.json()).toMatchObject({ verified: true, credentialMode: mode });
      expect(result.body.includes(key)).toBe(false);
    }
    expect((await create({ autoCreateModelKey: true, limitUsd: -0.5 })).statusCode).toBe(400);
    expired = true;
    expect((await create({ autoCreateModelKey: true })).json().message).toContain('已过期');
    expect(calls.every((call) => call.endsWith('GET /key'))).toBe(true);
  });

  it.each([401, 403, 429, 503])('校验 HTTP %i 不误报、不泄露凭据、不创建', async (status) => {
    verificationStatus = status;
    const response = await create({ autoCreateModelKey: true });
    expect(response.statusCode).toBe(422);
    expect(response.body.includes(management)).toBe(false);
    expect(response.json().code === 'invalid-access-token').toBe(status === 401);
    expect(calls).toEqual(['management GET /key']);
  });

  it('普通 Key 读取美元余额和累计消费；余额错误保留原值和转发健康', async () => {
    const id = await finish(await create({ accessToken: modelKey, credentialMode: 'apikey' }));
    const saved = await account(id);
    expect(!saved.accessToken && saved.apiToken === modelKey).toBe(true);
    expect(saved).toMatchObject({ balance: 17.75, balanceUsed: 12.25, quota: 30, checkinEnabled: false });
    expect(calls).toContain('model GET /credits');
    const list = await app.inject({ url: '/api/accounts?refresh=true' });
    expect(list.body.includes(modelKey)).toBe(false);
    expect(list.json().accounts[0]).toMatchObject({ balanceUsd: 17.75, balanceUsedUsd: 12.25, capabilities: { canCheckin: false, canRefreshBalance: true } });
    for (const status of [403, 401, 429, 503]) {
      creditStatus = status;
      if (status === 403) {
        expect((await post('/api/trpc/accounts.refreshBalance', { id })).json().error.message).toContain('检查余额查询权限');
      }
      await expect(refreshBalance(id)).rejects.toThrow(status === 403 ? /无权查看账户余额/ : /OpenRouter/);
      expect(await account(id)).toMatchObject({ balance: 17.75, status: 'active', extraConfig: saved.extraConfig, lastBalanceRefresh: saved.lastBalanceRefresh });
    }
    expect((await app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id, expectedIdentityRevision: 1, apiToken: management } })).statusCode).toBe(400);
    expect((await account(id)).apiToken === modelKey).toBe(true);
  });

  it('同址旧站点按 New API 展示，保留连接能力和 OpenRouter 的管理 Key 限制', async () => {
    const { db, schema } = database;
    await db.insert(schema.sites).values([
      { id: 2, name: 'old', url, platform: 'anyrouter' },
      { id: 3, name: 'panel', url, platform: 'new-api' },
    ]).run();
    await db.insert(schema.accounts).values([
      { siteId: 1, accessToken: management, apiToken: modelKey },
      { siteId: 2, accessToken: 'fixture-session' },
    ]).run();
    const sites = await app.inject({ url: '/api/sites' });
    expect(sites.json()).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 1, platform: 'openrouter', connectionModes: ['apikey', 'session'] }),
      expect.objectContaining({ id: 2, platform: 'new-api', connectionModes: ['apikey', 'session', 'password'] }),
    ]));
    const list = await app.inject({ url: '/api/accounts?refresh=true' });
    expect(list.body.includes(management) || list.body.includes(modelKey)).toBe(false);
    const accounts = list.json().accounts;
    expect(accounts.find((row: { siteId: number }) => row.siteId === 1)).toMatchObject({
      site: { platform: 'openrouter' }, hasModelKey: true, capabilities: { canCheckin: false, canRefreshBalance: true, proxyOnly: false },
    });
    expect(accounts.find((row: { siteId: number }) => row.siteId === 2)).toMatchObject({
      site: { platform: 'new-api' }, capabilities: { canCheckin: true, canRefreshBalance: true, proxyOnly: false },
    });
    const edit = (platform: string) => app.inject({ method: 'PATCH', url: '/api/sites/2', payload: { scope: 'ordinary', platform } });
    expect((await edit('new-api')).statusCode).toBe(200);
    const blocked = await edit('openrouter');
    expect(blocked.statusCode).toBe(409);
    expect(blocked.json()).toMatchObject({ code: 'SITE_CONFLICT', message: '已有连接的站点不能直接切换管理 Key 类型，请新建站点' });
    expect((await db.select().from(schema.sites).where(eq(schema.sites.id, 2)).get()).platform).toBe('anyrouter');
  });

  it('其他 API Key 连接不新增余额请求', async () => {
    const { db, schema } = database;
    await db.insert(schema.sites).values({ id: 2, name: 'legacy', url, platform: 'openai' }).run();
    await db.insert(schema.accounts).values({ id: 400, siteId: 2, accessToken: '', apiToken: modelKey }).run();
    expect(await refreshBalance(400)).toMatchObject({ skipped: true, reason: 'proxy_only' });
    expect(calls).toHaveLength(0);
  });

  it('允许负余额，拒绝缺失或非数字字段，不合计赠送额度', async () => {
    credits = { total_credits: 1, total_usage: 2, grant_credits: 100 };
    expect(await typed.getBalance(url, modelKey)).toEqual({ currency: 'USD', balance: -1, used: 2, quota: 1 });
    for (credits of [{}, { total_credits: 1 }, { total_credits: null, total_usage: 0 }, { total_credits: 1, total_usage: 'NaN' }]) {
      await expect(typed.getBalance(url, management)).rejects.toThrow('有效余额');
    }
  });

  it('仅发布用户可用的对话模型、上下文和可靠的单价，失败不读取公开目录', async () => {
    expect(await typed.getModels(url, modelKey, undefined, 'example')).toEqual([model, 'vendor/text', 'vendor/variable', 'vendor/invalid']);
    expect(getModelContextLength(model, 'example')).toBe(64000);
    const pricing = await fetchModelPricingCatalog({
      site: { id: 100, url, platform: 'openrouter' }, account: { id: 100, apiToken: modelKey, accessToken: management, extraConfig: null },
      modelName: model,
    });
    expect(pricing?.models.map((row) => row.groupPricing.default)).toEqual([
      expect.objectContaining({ inputPerMillion: 0, outputPerMillion: 0 }),
      expect.objectContaining({ inputPerMillion: 2, outputPerMillion: 6, cacheReadPerMillion: 0 }),
    ]);
    expect(pricing?.models[1].groupPricing.default.cacheCreationPerMillion).toBeUndefined();
    const { estimateProxyCost } = await import('../../services/modelPricingService.js');
    const estimate = (modelName: string) => estimateProxyCost({
      site: { id: 100, url, platform: 'openrouter' }, account: { id: 100, apiToken: modelKey, accessToken: management, extraConfig: null },
      modelName, promptTokens: 1_000_000, completionTokens: 1_000_000,
    });
    expect(await estimate(model)).toBe(0);
    expect(await estimate('vendor/text')).toBe(8);
    modelStatus = 503;
    await expect(typed.getModels(url, modelKey)).rejects.toThrow('503');
    expect(calls.every((call) => call === 'model GET /models/user')).toBe(true);
  });

  it('默认 Key 的失败已缓存时，实际转发 Key 只补查一次，同时更新计费和参考价', async () => {
    const { resolveAttemptBilling } = await import('../../proxy-core/proxyAccounting.js');
    const { getCachedModelRoutingReferenceCost } = await import('../../services/modelPricingService.js');
    const input = {
      site: { id: 120, url, platform: 'openrouter' }, account: { id: 120, apiToken: modelKey, accessToken: management, extraConfig: null },
      modelName: 'vendor/text',
    };
    modelStatus = 429;
    expect(await fetchModelPricingCatalog(input)).toBeNull();
    const bill = (tokenValue: string) => resolveAttemptBilling({
      surface: 'embeddings', selected: { ...input, tokenValue }, modelName: input.modelName, requestStartedAtMs: Date.now(),
      latencyMs: 1, upstreamUsagePresent: true, upstreamHeaders: null,
      parsedUsage: { promptTokens: 1_000_000, completionTokens: 1_000_000, totalTokens: 2_000_000,
        cacheReadTokens: 0, cacheCreationTokens: 0, promptTokensIncludeCache: false },
    });
    await bill(management);
    await bill(modelKey);
    expect(calls).toEqual(['model GET /models/user']);
    const results = await Promise.all([bill(otherModelKey), bill(otherModelKey)]);
    for (const row of results) expect(row.estimatedCost).toBe(8);
    expect((await bill(otherModelKey)).estimatedCost).toBe(8);
    expect(getCachedModelRoutingReferenceCost(input)).toBe(4);
    expect(calls).toEqual(['model GET /models/user', 'other-model GET /models/user']);
  });

  it('补查也失败时不按转发次数重复请求目录', async () => {
    const { estimateProxyCost } = await import('../../services/modelPricingService.js');
    const input = {
      site: { id: 121, url, platform: 'openrouter' }, account: { id: 121, apiToken: modelKey, accessToken: management, extraConfig: null },
      modelName: 'vendor/text', totalTokens: 1_000_000,
    };
    modelStatus = 503;
    expect(await fetchModelPricingCatalog(input)).toBeNull();
    const bill = () => estimateProxyCost({ ...input, tokenValue: 'example-unavailable' });
    await Promise.all([bill(), bill()]);
    await bill();
    expect(calls).toEqual(['model GET /models/user', 'unknown GET /models/user']);
  });

  it.each([false, true])('默认 Key 和 B 取价失败后 C 仍能取价，同一 Key 只请求一次（并发=%s）', async (concurrent) => {
    const { estimateProxyCost, getCachedModelRoutingReferenceCost } = await import('../../services/modelPricingService.js');
    const id = concurrent ? 123 : 122;
    const input = {
      site: { id, url, platform: 'openrouter' }, account: { id, apiToken: modelKey, accessToken: management, extraConfig: null },
      modelName: 'vendor/text', completionTokens: 1_000_000,
    };
    modelStatus = 503;
    const billB = () => estimateProxyCost({ ...input, tokenValue: 'example-unavailable' });
    const billC = () => estimateProxyCost({ ...input, tokenValue: otherModelKey });
    if (concurrent) {
      // 两个不同的 Key 先等同一份默认目录，再各自判断是否还要补查。
      const [, , , first, second] = await Promise.all([fetchModelPricingCatalog(input), billB(), billB(), billC(), billC()]);
      expect([first, second]).toEqual([6, 6]);
    } else {
      expect(await fetchModelPricingCatalog(input)).toBeNull();
      await billB();
      await billB();
      expect(await billC()).toBe(6);
    }
    expect(await billB()).toBe(6);
    expect(getCachedModelRoutingReferenceCost(input)).toBe(4);
    expect(calls).toEqual(['model GET /models/user', 'unknown GET /models/user', 'other-model GET /models/user']);
  });

  it.each([false, true])('自动建 Key 后如实报告路由重建失败，跳过模型获取时不误报（skipModelFetch=%s）', async (skipModelFetch) => {
    const workflow = await import('../../services/routeRefreshWorkflow.js');
    const rebuild = vi.spyOn(workflow, 'rebuildRoutesOnly').mockRejectedValueOnce(new Error('internal route detail'));
    try {
      const response = await create({ autoCreateModelKey: true, skipModelFetch });
      const id = await finish(response);
      const result = getBackgroundTask(response.json().initialization.taskId)?.result;
      expect((await account(id)).apiToken === modelKey).toBe(true);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
      expect(JSON.stringify(result)).not.toContain('internal route detail');
      expect(rebuild).toHaveBeenCalledTimes(skipModelFetch ? 0 : 1);
      if (skipModelFetch) {
        expect(result).not.toHaveProperty('coverageRefresh');
      } else {
        expect(result).toMatchObject({
          refreshedModels: true, rebuiltRoutes: false,
          coverageRefresh: {
            refresh: [{ accountId: id, status: 'success' }],
            rebuild: { success: false, error: '模型 Key 已保存，但路由重建失败。请刷新模型，不要重新创建 Key' },
          },
        });
      }
    } finally {
      rebuild.mockRestore();
    }
  });

  it('同一操作只提交一次，模型发现失败后仍能用已保存的 Key 恢复', async () => {
    modelStatus = 503;
    const input = { creationId: randomUUID(), autoCreateModelKey: true, limitUsd: 0.25 };
    const results = await Promise.all([create(input), create(input)]);
    expect(results.map((row) => row.statusCode).sort()).toEqual([201, 409]);
    const id = await finish(results.find((row) => row.statusCode === 201)!);
    expect(creationBody).toEqual({ name: 'metapi', limit: 0.25 });
    expect((await account(id)).apiToken === modelKey).toBe(true);
    expect((await tokens())[0].token === modelKey).toBe(true);
    expect(calls).toContain('management GET /credits');
    expect(calls).toContain('model GET /models/user');
    expect(calls).not.toContain('management GET /models/user');
    modelStatus = 200;
    expect((await refreshModelsForAccount(id)).refreshed).toBe(true);
    expect((await create(input)).statusCode).toBe(409);
    expect(calls.filter((item) => item.includes('POST'))).toHaveLength(1);
    const operation = await database.db.select().from(database.schema.resourceIdentityOperations)
      .where(eq(database.schema.resourceIdentityOperations.operationKey, 'model-key:' + input.creationId)).get();
    expect(JSON.parse(operation.afterIdentity)).toMatchObject({ accountId: id, hash: 'example-id' });
    expect(JSON.stringify(operation).includes(modelKey) || JSON.stringify(operation).includes(management)).toBe(false);
    const result = await keyRpc(app, 'accountTokens.sync', { accountId: id, expectedIdentityRevision: 1 });
    expect(result.json().result).toMatchObject({ status: 'skipped', reason: 'metadata_only' });
    const token = (await tokens())[0];
    expect(token.token === modelKey && token.enabled && token.isDefault).toBe(true);
    const batch = await keyRpc(app, 'accountTokens.syncAll', {});
    expect((await syncResult(batch.json().taskId)).results).toEqual([{ accountId: id, status: 'skipped', reason: 'metadata_only' }]);
    expect((await tokens())[0].token === modelKey).toBe(true);
    expect(calls.some((call) => call.includes('GET /keys'))).toBe(false);
    const secret = await keyRpc(app, 'accountTokens.readSecret', await tokenTarget(token.id));
    expect(secret.statusCode).toBe(422);
    for (const response of [await app.inject({ url: '/api/accounts?refresh=true' }), await keyRpc(app, 'accountTokens.list', {}), secret]) {

      expect(response.body.includes(management) || response.body.includes(modelKey)).toBe(false);
    }
  });

  async function changeSite(change: '禁用' | '平台变更' | '地址变更') {
    const { db, schema } = database;
    const fields = change === '禁用' ? { status: 'disabled' }
      : change === '平台变更' ? { platform: 'openai' } : { url: url + '/other' };
    await db.update(schema.sites).set(fields).where(eq(schema.sites.id, 1)).run();
  }

  it('停用站点仍可只登记管理 Key', async () => {
    await changeSite('禁用');
    const id = await finish(await create({ autoCreateModelKey: false }));
    expect((await account(id))?.accessToken === management).toBe(true);
    expect(calls).toContain('management GET /key');
    expect(calls).not.toContain('management POST /keys');
    expect(await tokens()).toHaveLength(0);
  });

  it.each([
    ['remainQuota', 10], ['unlimitedQuota', false], ['expiredTime', 2_000_000_000],
    ['expiredTime', '2032-01-01T00:00:00Z'], ['expiredTime', 0], ['expiredTime', 'invalid'],
    ['allowIps', '127.0.0.1'], ['modelLimitsEnabled', true], ['modelLimits', model],
    ['group', 'vip'], ['source', 'sync'],
  ] as const)('新建模型 Key 在验证前拒绝不支持的 %s=%s', async (field, value) => {
    const accountId = await finish(await create());
    calls.length = 0;
    const response = await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, creationId: randomUUID(), [field]: value });
    expect(response.statusCode).toBe(400);
    expect(response.json().data.code).toBe('BAD_REQUEST');
    expect(calls).toHaveLength(0);
    expect(await database.db.select().from(database.schema.resourceIdentityOperations).all()).toHaveLength(0);
    expect(await tokens()).toHaveLength(0);
  });

  it('新建模型 Key 省略面板限额，保留本地模型范围和美元限额', async () => {
    const accountId = await finish(await create());
    const response = await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1,
      accountId, creationId: randomUUID(), limitUsd: 0.5, modelAllowlist: [model],
      unlimitedQuota: true, modelLimitsEnabled: false,

    });
    expect(response.statusCode).toBe(200);
    expect(creationBody).toEqual({ name: 'metapi', limit: 0.5 });
    expect((await tokens())[0].modelAllowlist).toBe(JSON.stringify([model]));
  });

  it('自动创建模型 Key 同样在验证前拒绝额外传入的限制，修正后可用同一提交 ID 创建', async () => {
    const input = { autoCreateModelKey: true, creationId: randomUUID() };
    verificationStatus = 401;
    const rejected = await create({ ...input, allowIps: '127.0.0.1' });
    expect(rejected.statusCode).toBe(400);
    expect(rejected.json().code).toBe('BAD_REQUEST');
    expect(calls).toHaveLength(0);
    verificationStatus = 200;
    await finish(await create(input));
    expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
  });

  it.each([
    ['modelAllowlist', [model]], ['modelAllowlist', model], ['enabled', false], ['isDefault', false],
    ['name', 'custom'], ['token', 'example-paste'],
  ] as const)('自动创建在验证前拒绝无法应用的令牌选项 %s（%#）', async (field, value) => {
    const { db, schema } = database;
    creationStatus = 503;
    const response = await create({ autoCreateModelKey: true, [field]: value });
    expect(calls).toEqual([]);
    expect(response.statusCode).toBe(400);
    expect(response.json().code).toBe('BAD_REQUEST');
    expect(await db.select().from(schema.resourceIdentityOperations).all()).toHaveLength(0);
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    expect(await tokens()).toHaveLength(0);
  });

  it.each([{ modelAllowlist: null }, { modelAllowlist: [] }])('自动创建拒绝旧令牌字段空范围和首个令牌的默认选项 $modelAllowlist', async ({ modelAllowlist }) => {
    expect((await create({ autoCreateModelKey: true, modelAllowlist, enabled: true, isDefault: true, name: 'metapi' })).statusCode).toBe(400);
    await finish(await create({ autoCreateModelKey: true }));
    expect(creationBody).toEqual({ name: 'metapi' });
    expect(await tokens()).toMatchObject([{ name: 'metapi', enabled: true, isDefault: true, modelAllowlist: null }]);
  });

  describe.each(['新建连接', '令牌页新建'])('%s', (entry) => {
    async function prepareSubmit({ creationId }: { creationId?: string } = { creationId: randomUUID() }) {
      if (entry === '新建连接') return (id = creationId) => create({ autoCreateModelKey: true, creationId: id });
      const accountId = await finish(await create());
      return (id = creationId) => keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, creationId: id });
    }

    it.each([undefined, 'invalid'])('缺少或误填 creationId（%s）时不验证、不登记、不创建', async (creationId) => {
      const { db, schema } = database;
      const submit = await prepareSubmit({ creationId });
      calls.length = 0;
      creationStatus = 503;
      const response = await submit();
      expect(calls).toEqual([]);
      expect(response.statusCode).toBe(400);
      if (entry === '新建连接') expect(response.json().code).toMatch(/INVALID_ACCOUNT|BAD_REQUEST/);
      else expect(response.json().data.code).toBe('BAD_REQUEST');
      expect(await db.select().from(schema.resourceIdentityOperations).all()).toHaveLength(0);
      expect(await tokens()).toHaveLength(0);
      expect(await db.select({ id: schema.accounts.id }).from(schema.accounts).all()).toHaveLength(entry === '新建连接' ? 0 : 1);
    });

    it('结果不明后用同一 creationId 的不同大小写重试，保留一笔小写登记且不重复创建', async () => {
      const creationId = 'abcdefab-cdef-4abc-8abc-abcdefabcdef';
      const submit = await prepareSubmit({ creationId });
      creationStatus = 503;
      expect((await submit(creationId.toUpperCase())).json().message).toContain('可能已创建');
      const retry = await submit(creationId);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
      expect(retry.json().message).toContain('已提交过本次操作');
      const { db, schema } = database;
      expect(await db.select().from(schema.resourceIdentityOperations).all()).toMatchObject([
        { operationKey: 'model-key:' + creationId },
      ]);
    });

    it('结果不明一分钟后重试同一 creationId，仍只创建一次', async () => {
      const submit = await prepareSubmit();
      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        creationStatus = 503;
        expect((await submit()).json().message).toContain('可能已创建');
        vi.setSystemTime(Date.now() + 60_000);
        creationStatus = 201;
        expect((await submit()).json().message).toContain('已提交过本次操作');
        expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
        expect(await tokens()).toHaveLength(0);
      } finally {
        vi.useRealTimers();
      }
    });

    it('停用站点不登记创建操作、不请求上游，启用后可继续提交原表单', async () => {
      const { db, schema } = database;
      const submit = await prepareSubmit();
      await changeSite('禁用');
      calls.length = 0;
      const rejected = await submit();
      expect(rejected.statusCode).toBe(entry === '新建连接' ? 409 : 422);
      expect(rejected.json().message).toBe(entry === '新建连接' ? '站点已禁用，无法创建令牌' : '不支持的操作');
      expect(calls).toHaveLength(0);
      expect(await db.select().from(schema.resourceIdentityOperations).all()).toHaveLength(0);
      expect(await tokens()).toHaveLength(0);
      await db.update(schema.sites).set({ status: 'active' }).where(eq(schema.sites.id, 1)).run();
      const created = await submit();
      if (entry === '新建连接') await finish(created);
      else expect(created.json().committed).toBe(true);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
    });

    it.each(['禁用', '平台变更', '地址变更'] as const)('验证期间站点%s，撤销创建登记且恢复后可重用提交 ID', async (change) => {
      const { db, schema } = database;
      const submit = await prepareSubmit();
      calls.length = 0;
      onVerify = () => changeSite(change);
      const rejected = await submit();
      expect(rejected.statusCode).toBe(409);
      expect(rejected.json().message).toBe(entry === '新建连接' ? '验证期间站点已变更，请重新打开表单' : '连接身份或令牌已变更，请重新读取');
      expect(calls).toEqual(['management GET /key']);
      expect(await db.select().from(schema.resourceIdentityOperations).all()).toHaveLength(0);
      expect(await tokens()).toHaveLength(0);
      expect(await db.select({ id: schema.accounts.id }).from(schema.accounts).all()).toHaveLength(entry === '新建连接' ? 0 : 1);
      onVerify = undefined;
      await db.update(schema.sites).set({ status: 'active', platform: 'openrouter', url }).where(eq(schema.sites.id, 1)).run();
      const created = await submit();
      if (entry === '新建连接') await finish(created);
      else expect(created.json().committed).toBe(true);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
    });

    it('上游创建过程中停用站点仍按原身份保存已创建的模型 Key', async () => {
      const submit = await prepareSubmit();
      onCreate = () => changeSite('禁用');
      const response = await submit();
      if (entry === '新建连接') await finish(response);
      else expect(response.json().committed).toBe(true);
      expect((await tokens()).some((token) => token.token === modelKey)).toBe(true);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
    });

    it.each(['平台变更', '地址变更'] as const)('上游创建过程中站点%s，保留登记并提示核对已创建的 Key', async (change) => {
      const { db, schema } = database;
      const submit = await prepareSubmit();
      onCreate = () => changeSite(change);
      const response = await submit();
      expect(response.json().message).toContain('OpenRouter 已创建模型 Key「metapi」');
      expect(response.json().message).toContain('核对并移除');
      expect(response.body.includes(modelKey)).toBe(false);
      expect(await tokens()).toHaveLength(0);
      await db.update(schema.sites).set({ platform: 'openrouter', url }).where(eq(schema.sites.id, 1)).run();
      expect((await submit()).json().message).toContain('已提交过本次操作');
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
    });

    it.each([
      { status: 401, message: '无效或已过期' },
      { status: 403, message: '检查 Key 权限' },
      { status: 422, message: 'HTTP 422' },
      { status: 429, message: '请稍后再试' },
    ])('明确拒绝 $status 后允许原表单重试，成功后阻止重复提交', async ({ status, message }) => {
      const submit = await prepareSubmit();
      creationStatus = status;
      const rejected = await submit();
      expect(rejected.statusCode).toBe(400);
      expect(rejected.json().message).toContain(message);
      expect(await tokens()).toHaveLength(0);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
      creationStatus = 201;
      const retried = await submit();
      if (entry === '新建连接') await finish(retried);
      else expect(retried.json()).toMatchObject({ committed: true, local: 'saved' });
      expect((await submit()).json().message).toContain('已提交过本次操作');
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(2);
      expect(await tokens()).toHaveLength(1);
    });

    it.each(['exception', 'true', 'false', 'timeout', 'unavailable'] as const)('适配器未返回完整创建回执时保留登记，只提示核对（%s）', async (failure) => {
      const submit = await prepareSubmit();
      const upstream = vi.spyOn(typed, 'createApiToken');
      try {
        if (failure === 'true' || failure === 'false') upstream.mockResolvedValueOnce(failure === 'true');
        else if (failure === 'exception') upstream.mockRejectedValueOnce(new Error('private fixture ' + management));
        else {
          const { OpenRouterCreationError } = await import('../../services/platforms/openrouter.js');
          upstream.mockRejectedValueOnce(new OpenRouterCreationError(failure === 'timeout' ? 408 : 503));
        }
        const first = await submit();
        expect(first.statusCode).toBe(entry === '新建连接' ? 409 : 502);
        expect(first.json().message).toContain('可能已创建');
        expect(first.body).not.toContain(management);
        expect(first.body).not.toContain('private fixture');
        const duplicate = await submit();
        expect(duplicate.statusCode).toBe(409);
        expect(duplicate.json().message).toContain('已提交过本次操作');
        expect(upstream).toHaveBeenCalledOnce();
        expect(await tokens()).toHaveLength(0);
      } finally {
        upstream.mockRestore();
      }
    });

    it.each([0, 202, 203, 408, 503])('断线或响应异常 %i 时不重发，提示先去核对', async (status) => {
      const submit = await prepareSubmit();
      creationStatus = status;
      expect((await submit()).json().message).toContain('可能已创建');
      creationStatus = 201;
      expect((await submit()).json().message).toContain('已提交过本次操作');
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
      expect(await tokens()).toHaveLength(0);
    });
  });

  it('适配器在请求前拒绝无效限额时释放登记，修正限额后可用同一 ID 提交', async () => {
    const { createManagedModelKey } = await import('../../services/managedModelKeyService.js');
    const accountId = await finish(await create());
    const { db, schema } = database;
    const site = await db.select().from(schema.sites).where(eq(schema.sites.id, 1)).get();
    const creationId = randomUUID();
    await expect(createManagedModelKey({
      site, adapter: typed, managementKey: management, account: await account(accountId), creationId, limitUsd: 0,
    })).rejects.toMatchObject({ outcome: 'not_created' });
    expect(calls.some((call) => call.endsWith('POST /keys'))).toBe(false);
    expect((await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, creationId, limitUsd: 1 })).statusCode).toBe(200);
    expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
  });

  it('释放登记失败也保留上游的拒绝原因', async () => {
    const { db } = database;
    await db.run(sql`CREATE TRIGGER reject_release BEFORE DELETE ON resource_identity_operations
      BEGIN SELECT RAISE(ABORT, 'release failed'); END`);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      creationStatus = 403;
      const input = { autoCreateModelKey: true, creationId: randomUUID() };
      expect((await create(input)).json().message).toContain('检查 Key 权限');
      expect((await create(input)).json().message).toContain('已提交过本次操作');
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
      expect(warn).toHaveBeenCalledWith('[model-key] 释放创建登记失败', expect.stringMatching(/^(?:SQLITE_[A-Z_]+|Error)$/));
      expect(JSON.stringify(warn.mock.calls)).not.toContain('release failed');
      expect(JSON.stringify(warn.mock.calls)).not.toContain(input.creationId);
    } finally {
      warn.mockRestore();
      await db.run(sql`DROP TRIGGER reject_release`);
    }
  });

  it('不勾选时可保存管理 Key，不尝试模型探测。令牌页新建、手填、移除只影响本地记录', async () => {
    const accountId = await finish(await create({ autoCreateModelKey: false }));
    await refreshModelsForAccount(accountId);
    const { db, schema } = database;
    const site = await db.select().from(schema.sites).where(eq(schema.sites.id, 1)).get();
    const owner = await account(accountId);
    const { probeRuntimeModel } = await import('../../services/runtimeModelProbe.js');
    expect(await probeRuntimeModel({ site, account: owner, modelName: model, timeoutMs: 1000, tokenValue: management }))
      .toMatchObject({ status: 'inconclusive' });
    expect(await fetchModelPricingCatalog({ site, account: owner, modelName: model })).toBeNull();
    expect(calls).toEqual(['management GET /key', 'management GET /credits']);
    const add = (body: Record<string, unknown>) => keyRpc(app, 'token' in body ? 'accountTokens.save' : 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, ...body });
    expect((await add({ token: management })).statusCode).toBe(422);
    expect((await add({ token: ' ' })).statusCode).toBe(400);
    expect((await add({ limitUsd: 0 })).statusCode).toBe(400);
    expect((await add({ remainQuota: 1 })).statusCode).toBe(400);
    const result = await add({ name: 'custom', creationId: randomUUID() });
    expect(result.json()).toMatchObject({ committed: true, local: 'saved' });
    expect(creationBody).toEqual({ name: 'custom' });
    const id = result.json().id;
    expect((await editToken(app, id, { token: management })).statusCode).toBe(422);
    const removed = await tokenBatch(app, [id], 'delete');
    expect(removed.json().outcomes).toEqual([{ id, status: 'updated' }]);
    expect(calls.some(call => call.includes('DELETE'))).toBe(false);
    expect((await account(accountId)).apiToken).toBeNull();
    expect((await add({ token: modelKey })).statusCode).toBe(200);
    expect((await account(accountId)).apiToken === modelKey).toBe(true);
    expect(calls.filter((item) => item.includes('POST'))).toHaveLength(1);
  });

  it('建 Key 的两类操作经正式导出和导入后仍阻止重复提交，只有站点登记允许代次为零', async () => {
    const { exportBackup, importBackup } = await import('../../services/backupService.js');
    const { validateBackupAccountsSection } = await import('../../services/backupValidation.js');
    const initial = { autoCreateModelKey: true, creationId: randomUUID() };
    const accountId = await finish(await create(initial));
    const add = { accountId, creationId: randomUUID() };
    expect((await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, ...add })).statusCode).toBe(200);
    const { db, schema } = database;
    const readOperations = () => db.select().from(schema.resourceIdentityOperations)
      .orderBy(schema.resourceIdentityOperations.operationKey).all();
    const before = await readOperations();
    expect(before).toHaveLength(2);
    const backup = await exportBackup('accounts');
    if (!('accounts' in backup)) throw new Error('缺少账号备份');
    for (const resourceType of ['account', 'token', 'model-key']) {
      const operation = { ...before[0], resourceType, expectedRevision: 0 };
      expect(() => validateBackupAccountsSection({ ...backup.accounts, identityOperations: [operation] })).toThrow('identityOperations');
    }
    await db.delete(schema.resourceIdentityOperations).run();
    await db.delete(schema.sites).run();
    await importBackup(JSON.parse(JSON.stringify(backup)));
    expect(await readOperations()).toEqual(before);
    expect((await create(initial)).statusCode).toBe(409);
    expect((await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, ...add })).statusCode).toBe(409);
    expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(2);
  });

  it.each([
    ['新连接', '缺少登记'], ['已有连接', '缺少登记'], ['已有连接', '登记已完成'],
    ['已有连接', '另一笔提交'], ['已有连接', '登记归属变更'], ['已有连接', '原登记'],
  ])('%s 创建期间恢复账号备份（%s），只接受本次未完成的登记', async (kind, state) => {
    const { exportBackup, importBackup } = await import('../../services/backupService.js');
    const { db, schema } = database;
    const accountId = kind === '新连接' ? null : await finish(await create({ apiToken: otherModelKey }));
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    onCreate = () => { entered.resolve(); return release.promise; };
    const request = accountId === null ? create({ autoCreateModelKey: true })
      : keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, creationId: randomUUID(), isDefault: true });
    const response = request.then((result) => result);
    const operations = () => db.select().from(schema.resourceIdentityOperations).all();
    const snapshot = async () => JSON.stringify({
      accounts: await db.select().from(schema.accounts).all(), tokens: await tokens(), operations: await operations(),
    });
    let restored: string;
    try {
      await entered.promise;
      const backup = await exportBackup('accounts');
      if (!('accounts' in backup)) throw new Error('缺少账号备份');
      const registration = backup.accounts.identityOperations?.[0];
      if (!registration) throw new Error('缺少创建登记');
      expect(JSON.parse(registration.result).submitted).toBe(true);
      if (state === '缺少登记') backup.accounts.identityOperations = [];
      if (state === '登记归属变更') registration.resourceId++;
      if (state === '登记已完成') registration.result = JSON.stringify({ committed: true });
      if (state === '另一笔提交') registration.result = JSON.stringify({ submitted: true, submissionId: randomUUID() });
      await importBackup(JSON.parse(JSON.stringify(backup)));
      // 恢复会另起后台任务刷新模型，等它完成后再比较本次创建有无改动。
      const { getRunningTaskByDedupeKey } = await import('../../services/backgroundTaskService.js');
      await vi.waitFor(() => expect(getRunningTaskByDedupeKey('refresh-models-and-rebuild-routes')).toBeNull());
      if (accountId !== null) expect((await account(accountId)).identityRevision).toBe(1);
      restored = await snapshot();
    } finally {
      release.resolve();
    }
    const result = await response;
    expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
    expect(result.body.includes(modelKey)).toBe(false);
    if (state === '原登记') {
      expect(result.statusCode).toBe(200);
      expect((await tokens()).filter((row) => row.token === modelKey && row.isDefault).length).toBe(1);
      expect(JSON.parse((await operations())[0].result)).toEqual({ committed: true, tokenId: result.json().id });
    } else {
      expect(result.statusCode).toBe(accountId === null ? 409 : 200);
      if (accountId !== null) expect(result.json()).toMatchObject({ committed: true, id: null, local: 'unconfirmed' });
      expect(result.json().message).toContain('OpenRouter 已创建模型 Key「metapi」');
      expect(result.json().message).toContain('核对并移除');
      expect(await snapshot() === restored).toBe(true);
    }
  });

  it('换到另一管理身份时保存请求中校验过的模型 Key 并隔离旧令牌', async () => {
    const id = await finish(await create({ autoCreateModelKey: true }));
    const change = (apiToken: string) => app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit', payload: { id, expectedIdentityRevision: 1, accessToken: otherManagement, apiToken },
    });
    expect((await change(management)).statusCode).toBe(400);
    expect((await change(otherModelKey)).statusCode).toBe(200);
    expect(calls).toContain('other-model GET /key');
    const saved = await account(id);
    expect(saved.identityRevision).toBe(2);
    expect(saved.apiToken === otherModelKey).toBe(true);
    const rows = await tokens();
    expect(rows.find((row) => row.token === modelKey)?.identityStatus).toBe('quarantined');
    const fresh = rows.find((row) => row.token === otherModelKey);
    expect(fresh?.accountIdentityRevision).toBe(2);
    expect(fresh?.isDefault).toBe(true);
    expect((await tokenBatch(app, [fresh.id], 'delete')).statusCode).toBe(200);
    expect((await account(id)).apiToken).toBeNull();
  });

  it.each([true, false])('跳过模型发现时，自动创建为 %s 的模型 Key 也恰有一条默认记录', async (autoCreateModelKey) => {
    const id = await finish(await create({ autoCreateModelKey, skipModelFetch: true, ...(autoCreateModelKey ? {} : { apiToken: modelKey }) }));
    const rows = await tokens();
    expect(rows).toHaveLength(1);
    expect(rows[0].accountId === id && rows[0].token === modelKey && rows[0].isDefault).toBe(true);
    expect(calls).not.toContain('model GET /models/user');
    expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(autoCreateModelKey ? 1 : 0);
  });

  it.each(['平台', '地址'])('普通 API Key 验证期间站点%s变更时不写入连接', async (field) => {
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    const { db, schema } = database;
    await db.update(schema.sites).set({ platform: 'openai' }).run();
    const change = field === '平台' ? { platform: 'openrouter' } : { url: url + '/changed' };
    let changed = false;
    const verify = vi.spyOn(getAdapter('openai')!, 'getModels').mockImplementationOnce(async () => {
      changed = (await updateSiteConfiguration(1, change)).success;
      return ['fixture-model'];
    });
    try {
      const response = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken: 'example-model' });
      expect(changed).toBe(true);
      expect(response.statusCode).toBe(409);
      expect(response.json().initialization?.taskId).toBeUndefined();
      expect(response.json().message).toBe('验证期间站点已变更，请重新打开表单');
      expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    } finally {
      verify.mockRestore();
    }
  });

  it('普通平台验证成功后正常新增并初始化，连接先写入时禁止切换为 OpenRouter', async () => {
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    const { db, schema } = database;
    await db.update(schema.sites).set({ platform: 'openai' }).run();
    const verify = vi.spyOn(getAdapter('openai')!, 'getModels').mockResolvedValue(['fixture-model']);
    try {
      const response = await post('/api/accounts', { siteId: 1, credentialMode: 'apikey', accessToken: 'example-model' });
      const id = await finish(response);
      expect(response.json()).toMatchObject({ accountId: id, initialization: { status: 'queued' }, identityRevision: 1 });
      expect((await account(id)).siteId).toBe(1);
      expect(await updateSiteConfiguration(1, { platform: 'openrouter' })).toMatchObject({
        success: false, reason: 'conflict', error: '已有连接的站点不能直接切换管理 Key 类型，请新建站点',
      });
    } finally {
      verify.mockRestore();
    }
  });

  it('账号密码登录期间站点切换为 OpenRouter 时拒绝旧平台的新连接', async () => {
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    const { db, schema } = database;
    await db.update(schema.sites).set({ platform: 'new-api' }).run();
    const adapter = getAdapter('new-api')!;
    let changed = false;
    const login = vi.spyOn(adapter, 'login').mockImplementationOnce(async () => {
      changed = (await updateSiteConfiguration(1, { platform: 'openrouter' })).success;
      return { success: true, accessToken: 'example-session' };
    });
    const readKey = vi.spyOn(adapter, 'getApiToken').mockResolvedValue(null);
    const readKeys = vi.spyOn(adapter, 'getApiTokens').mockResolvedValue([]);
    try {
      const response = await post('/api/trpc/accounts.login', { siteId: 1, username: 'example', password: 'fixture' });
      expect(changed).toBe(true);
      expect(response.statusCode).toBe(409);
      expect(response.json().error.message).toBe('验证期间站点已变更，请重新打开表单');
      expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    } finally {
      login.mockRestore();
      readKey.mockRestore();
      readKeys.mockRestore();
    }
  });

  it.each(['平台', '地址'])('验证期间站点%s变更，旧表单不能插入连接', async (field) => {
    const change = field === '平台' ? { platform: 'openai' } : { url: url + '/other' };
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    let changed = false;
    onVerify = async () => { changed = (await updateSiteConfiguration(1, change)).success; };
    const response = await create({ autoCreateModelKey: false });
    expect(changed).toBe(true);
    expect(response.json().message).toContain('重新打开表单');
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(0);
  });

  it('普通平台身份验证期间空站点先切换为 OpenRouter，迁入返回 409 并保留原连接', async () => {
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    const id = await finish(await create());
    const { db, schema } = database;
    await db.insert(schema.sites).values({ id: 2, name: 'target', url: url + '/other', platform: 'openai' }).run();
    const verify = vi.spyOn(getAdapter('openai')!, 'getModels').mockImplementationOnce(async () => {
      expect((await updateSiteConfiguration(2, { platform: 'openrouter' })).success).toBe(true);
      return [model];
    });
    try {
      const response = await post('/api/trpc/accounts.changeIdentity', { id: id,
        siteId: 2, expectedRevision: 1, credentialMode: 'apikey', accessToken: modelKey, operationKey: randomUUID(),
      });
      expect(response.statusCode).toBe(409);
      expect(response.json().error.message).toBe('验证期间站点已变更，请重新打开表单');
      expect((await account(id)).siteId).toBe(1);
    } finally {
      verify.mockRestore();
    }
  });

  it('令牌迁移的目标已有连接，核对归属期间不能把站点切换为 OpenRouter', async () => {
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    await finish(await create({ apiToken: modelKey }));
    const [token] = await tokens();
    const { db, schema } = database;
    await db.insert(schema.sites).values({ id: 2, name: 'target', url: url + '/other', platform: 'new-api' }).run();
    const target = await db.insert(schema.accounts).values({ siteId: 2, accessToken: 'example-session' }).returning().get();
    const list = vi.spyOn(getAdapter('new-api')!, 'getApiTokens').mockImplementationOnce(async () => {
      expect(await updateSiteConfiguration(2, { platform: 'openrouter' })).toMatchObject({ success: false, reason: 'conflict' });
      return [{ name: 'example', key: otherModelKey, enabled: true }];
    });
    try {
      const response = await keyRpc(app, 'accountTokens.reassign', { id: token.id,
        accountId: target.id, token: otherModelKey, expectedRevision: token.revision,
        targetIdentityRevision: target.identityRevision, operationKey: randomUUID(),
      });
      expect(response.statusCode).toBe(200);
      expect((await tokens())[0].accountId).toBe(target.id);
    } finally {
      list.mockRestore();
    }
  });

  it('连接先完成写入，站点不能再切换管理 Key 类型', async () => {
    const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
    await finish(await create({ autoCreateModelKey: false }));
    expect(await updateSiteConfiguration(1, { platform: 'openai' })).toMatchObject({ success: false, reason: 'conflict' });
  });

  it('旧表单的预期连接代次冲突时拒绝建 Key，不登记也不访问上游', async () => {
    const accountId = await finish(await create());
    const snapshot = await app.inject({ method: 'GET', url: '/api/accounts?refresh=true' });
    expect(snapshot.json().accounts).toMatchObject([{ id: accountId, identityRevision: 1 }]);
    const creationId = randomUUID();
    calls.length = 0;
    const submit = (expectedIdentityRevision: number) => keyRpc(app, 'accountTokens.createUpstream', { accountId, creationId, expectedIdentityRevision });
    expect((await submit(2)).statusCode).toBe(409);
    expect(calls).toEqual([]);
    expect(await database.db.select().from(database.schema.resourceIdentityOperations).all()).toHaveLength(0);
    expect((await submit(1)).statusCode).toBe(200);
  });

  it('粘贴前连接已换绑时返回 409，不验证模型 Key 也不写入', async () => {
    const accountId = await finish(await create());
    const { db, schema } = database;
    await db.update(schema.accounts).set({ identityRevision: 2 }).where(eq(schema.accounts.id, accountId)).run();
    calls.length = 0;
    const response = await keyRpc(app, 'accountTokens.save', { accountId, token: modelKey, expectedIdentityRevision: 1 });
    expect(response.statusCode).toBe(409);
    expect(response.json().data.reason).toBe('conflict');
    expect(calls).toEqual([]);
    expect(await tokens()).toHaveLength(0);
  });

  it('粘贴模型 Key 验证期间换绑时返回 409，事务不留下令牌或默认 Key', async () => {
    const accountId = await finish(await create());
    const { db, schema } = database;
    calls.length = 0;
    onVerify = async () => {
      await db.update(schema.accounts).set({ identityRevision: 2 }).where(eq(schema.accounts.id, accountId)).run();
    };
    const response = await keyRpc(app, 'accountTokens.save', { accountId, token: modelKey, expectedIdentityRevision: 1 });
    expect(response.statusCode).toBe(409);
    expect(response.json().data.reason).toBe('conflict');
    expect(calls).toEqual(['model GET /key']);
    expect(await tokens()).toHaveLength(0);
    expect((await account(accountId)).apiToken).toBeFalsy();
  });

  it.each(['粘贴', '替换', '编辑管理连接', '编辑普通连接', '轮换管理 Key', '更换管理身份', '换绑普通连接'])(
    '%s 验证期间地址变更返回 409，原模型 Key 和默认项不变', async (action) => {
      const { updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
      const accountId = await finish(await create(action === '编辑普通连接'
        ? { credentialMode: 'apikey', accessToken: modelKey } : { apiToken: modelKey }));
      const rows = await tokens();
      let changed = false;
      onVerify = async () => {
        onVerify = undefined;
        changed = (await updateSiteConfiguration(1, { url: url + '/other' })).success;
      };
      const token = { token: otherModelKey, isDefault: true };
      const write = () => {
        if (action === '粘贴') return keyRpc(app, 'accountTokens.save', { expectedIdentityRevision: 1, accountId, ...token });
        if (action === '替换') return editToken(app, rows[0].id, token);
        if (action === '换绑普通连接') return post('/api/trpc/accounts.changeIdentity', { id: accountId,
          siteId: 1, credentialMode: 'apikey', accessToken: otherModelKey, expectedRevision: 1, operationKey: randomUUID(),
        });
        return app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: accountId, expectedIdentityRevision: 1,
          apiToken: otherModelKey,
          ...(action === '更换管理身份' ? { accessToken: otherManagement } : {}),
          ...(action === '轮换管理 Key' ? { accessToken: rotatedManagement } : {}),
        } });
      };
      const response = await write();
      expect(changed).toBe(true);
      expect(response.statusCode).toBe(409);
      if (action === '粘贴' || action === '替换') expect(response.json().data.reason).toBe('conflict');
      else expect(response.json().error?.message ?? response.json().message).toContain('验证期间站点已变更');
      const owner = await account(accountId);
      expect(owner.identityRevision).toBe(1);
      expect(owner.apiToken === modelKey).toBe(true);
      expect(JSON.stringify(await tokens()) === JSON.stringify(rows)).toBe(true);
    },
  );

  it('编辑连接选中停用的模型 Key 时明确拒绝，并回滚连接和默认项', async () => {
    const id = await finish(await create({ apiToken: modelKey }));
    expect((await keyRpc(app, 'accountTokens.save', { expectedIdentityRevision: 1, accountId: id, token: otherModelKey, enabled: false })).statusCode).toBe(200);
    const snapshot = async () => JSON.stringify([await account(id), await tokens()]);
    const before = await snapshot();
    const result = await app.inject({ method: 'POST', url: '/api/trpc/accounts.edit',
      payload: { id, expectedIdentityRevision: 1, apiToken: otherModelKey, displayName: '不应保存' } });
    expect(result.statusCode).toBe(409);
    expect(result.json().error.message).toBe('该模型 Key 已停用，请先在令牌管理中启用');
    expect(result.body.includes(otherModelKey)).toBe(false);
    expect(await snapshot() === before).toBe(true);
  });

  it.each([null, ''])('编辑连接清空 apiToken（%s）不验证模型 Key', async (apiToken) => {
    const id = await finish(await create({ apiToken: modelKey }));
    calls.length = 0;
    const response = await app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id, expectedIdentityRevision: 1, apiToken } });
    expect(response.statusCode).toBe(apiToken === null ? 200 : 400);
    expect(calls.some((call) => call.endsWith('GET /key'))).toBe(false);
  });

  it('地址未变时依次粘贴、替换和编辑模型 Key，同步更新默认项', async () => {
    const accountId = await finish(await create());
    const added = await keyRpc(app, 'accountTokens.save', { expectedIdentityRevision: 1, accountId, token: modelKey });
    expect(added.statusCode).toBe(200);
    const replaced = await editToken(app, added.json().id, { token: otherModelKey });
    expect(replaced.statusCode).toBe(200);
    expect((await account(accountId)).apiToken === otherModelKey).toBe(true);
    expect((await tokens()).some((row) => row.isDefault && row.token === otherModelKey)).toBe(true);
    const updated = await app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: accountId, expectedIdentityRevision: 1, apiToken: modelKey } });
    expect(updated.statusCode).toBe(200);
    expect((await account(accountId)).apiToken === modelKey).toBe(true);
    expect((await tokens()).filter((row) => row.isDefault).map((row) => row.token === modelKey)).toEqual([true]);
  });

  it('粘贴必须传连接代次，保留默认项、启用状态和模型范围', async () => {
    const accountId = await finish(await create());
    expect((await keyRpc(app, 'accountTokens.save', { accountId, token: modelKey })).statusCode).toBe(400);
    expect(await tokens()).toHaveLength(0);
    const add = (payload: Record<string, unknown>) => keyRpc(app, 'accountTokens.save', { expectedIdentityRevision: 1, accountId, ...payload });
    expect((await add({ token: modelKey })).statusCode).toBe(200);
    const response = await add({ name: '备用', token: otherModelKey, enabled: false, modelAllowlist: [model] });
    expect(response.statusCode).toBe(200);
    expect(response.body.includes(otherModelKey)).toBe(false);
    expect((await account(accountId)).apiToken === modelKey).toBe(true);
    const saved = (await tokens()).find((token) => token.id === response.json().id);
    expect(saved).toMatchObject({
      name: '备用', enabled: false, isDefault: false, accountIdentityRevision: 1, modelAllowlist: JSON.stringify([model]),
    });
  });

  it('已创建但刷新异常时回执可提示用户单独刷新，不附带内部错误', async () => {
    const accountId = await finish(await create());
    const workflow = await import('../../services/modelService.js');
    const refresh = vi.spyOn(workflow, 'refreshModelsForAccount').mockRejectedValueOnce(new Error('internal detail'));

    try {
      const result = await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, creationId: randomUUID() });
      expect(result.json()).toMatchObject({
        committed: true, local: 'saved',
        coverage: { refresh: [{ accountId, status: 'failed' }] },

      });
      expect(result.body.includes('internal detail')).toBe(false);
      expect(await tokens()).toHaveLength(1);
    } finally {
      refresh.mockRestore();
    }
  });

  it('不同表单并发为同一管理 Key 新建时也只提交一次', async () => {
    const accountId = await finish(await create());
    const add = () => keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, accountId, creationId: randomUUID() });
    const responses = await Promise.all([add(), add()]);
    expect(responses.map((entry) => entry.statusCode).sort()).toEqual([200, 409]);
    expect(responses.find(entry => entry.statusCode === 409)?.json().data.reason).toBe('unconfirmed');
    expect(calls.filter((item) => item.includes('POST'))).toHaveLength(1);
    expect(await tokens()).toHaveLength(1);
  });

  it.each(['轮换管理 Key', '仅变更代次', '仅更换凭据', '改绑站点', '删除连接'])(
    '令牌页验证期间%s，返回 409 并回滚登记，恢复后可重用创建 ID', async (change) => {
      const { db, schema } = database;
      const accountId = await finish(await create());
      const creationId = randomUUID();
      const submit = (id: number, expectedIdentityRevision = 1) => keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision, accountId: id, creationId });
      const target = eq(schema.accounts.id, accountId);
      calls.length = 0;
      onVerify = async () => {
        if (change === '删除连接') {
          await db.delete(schema.accounts).where(target).run();
        } else if (change === '改绑站点') {
          await db.insert(schema.sites).values({ id: 2, name: 'other', url: url + '/other', platform: 'openrouter' }).run();
          await db.update(schema.accounts).set({ siteId: 2 }).where(target).run();
        } else {
          await db.update(schema.accounts).set({
            ...(change === '仅变更代次' ? {} : { accessToken: rotatedManagement }),
            ...(change === '仅更换凭据' ? {} : { identityRevision: 2 }),
          }).where(target).run();
        }
      };
      const rejected = await submit(accountId);
      expect(calls).toEqual(['management GET /key']);
      expect(rejected.statusCode).toBe(409);
      expect(rejected.json().data.reason).toBe('conflict');
      expect(await db.select().from(schema.resourceIdentityOperations).all()).toHaveLength(0);
      expect(await tokens()).toHaveLength(0);
      onVerify = undefined;
      if (change === '改绑站点') await db.update(schema.accounts).set({ siteId: 1 }).where(target).run();
      const retryId = change === '删除连接' ? await finish(await create()) : accountId;
      const { identityRevision } = await account(retryId);
      if (identityRevision !== 1) {
        expect((await submit(retryId)).statusCode).toBe(409);
        expect(calls).toEqual(['management GET /key']);
      }
      expect((await submit(retryId, identityRevision)).json().committed).toBe(true);
      expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
      expect(await tokens()).toHaveLength(1);
    },
  );

  it('上游回执到达前身份变化，拒绝保存并说明已创建的名称', async () => {
    const accountId = await finish(await create());
    const { db, schema } = database;
    onCreate = async () => { await db.update(schema.accounts).set({ identityRevision: 2 }).where(eq(schema.accounts.id, accountId)).run(); };
    const input = { accountId, name: 'example', creationId: randomUUID() };
    const result = await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, ...input });
    expect(result.json().message).toContain('已创建模型 Key「example」');
    expect(result.json().message).toContain('请到 OpenRouter 核对并移除');
    const operation = await db.select().from(schema.resourceIdentityOperations).get();
    expect(JSON.parse(operation.result).submitted).toBe(true);
    expect(result.body.includes(modelKey)).toBe(false);
    expect((await keyRpc(app, 'accountTokens.createUpstream', { expectedIdentityRevision: 1, ...input })).json().data.reason).toBe('conflict');
    expect(calls.filter((call) => call.endsWith('POST /keys'))).toHaveLength(1);
    expect(await tokens()).toHaveLength(0);
  });
});
