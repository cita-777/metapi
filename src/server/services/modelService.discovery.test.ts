import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { CODEX_CLIENT_VERSION } from '../shared/codexClientIdentity.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import Database from 'better-sqlite3';
import { assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import {
  buildAccountModelContextLengthScope,
  clearModelContextLengthCache,
  setModelContextLengths,
  getModelContextLength,
  getAllModelContextLengths,
} from './modelContextLengthCache.js';

const getApiTokenMock = vi.fn();
const getApiTokensMock = vi.fn();
const getModelsMock = vi.fn();
const undiciFetchMock = vi.fn();
const proxyAgentCtorMock = vi.fn();
const refreshOauthAccessTokenSingleflightMock = vi.fn();

class MockProxyAgent {
  readonly proxyUrl: string;

  constructor(proxyUrl: string) {
    this.proxyUrl = proxyUrl;
    proxyAgentCtorMock(proxyUrl);
  }
}

class MockAgent {}

vi.mock('./platforms/index.js', () => ({
  getAdapter: () => ({
    getApiToken: (...args: unknown[]) => getApiTokenMock(...args),
    getApiTokens: (...args: unknown[]) => getApiTokensMock(...args),
    getModels: (...args: unknown[]) => getModelsMock(...args),
  }),
}));

vi.mock('undici', () => ({
  fetch: (...args: unknown[]) => undiciFetchMock(...args),
  ProxyAgent: MockProxyAgent,
  Agent: MockAgent,
}));

vi.mock('./oauth/refreshSingleflight.js', () => ({
  refreshOauthAccessTokenSingleflight: (...args: unknown[]) => refreshOauthAccessTokenSingleflightMock(...args),
}));

type DbModule = typeof import('../db/index.js');
type ModelServiceModule = typeof import('./modelService.js');

describe('refreshModelsForAccount credential discovery', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let refreshModelsForAccount: ModelServiceModule['refreshModelsForAccount'];
  let refreshModelsAndRebuildRoutes: ModelServiceModule['refreshModelsAndRebuildRoutes'];
  let rebuildTokenRoutesFromAvailability: ModelServiceModule['rebuildTokenRoutesFromAvailability'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const modelService = await import('./modelService.js');

    refreshModelsForAccount = modelService.refreshModelsForAccount;
    refreshModelsAndRebuildRoutes = modelService.refreshModelsAndRebuildRoutes;
    rebuildTokenRoutesFromAvailability = modelService.rebuildTokenRoutesFromAvailability;
  });

  beforeEach(async () => {
    getApiTokenMock.mockReset();
    getApiTokensMock.mockReset();
    getModelsMock.mockReset();
    undiciFetchMock.mockReset();
    proxyAgentCtorMock.mockReset();
    refreshOauthAccessTokenSingleflightMock.mockReset();
    clearModelContextLengthCache();

    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.siteApiEndpoints).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.sites).run();
    withConfig({ systemProxyUrl: '' });
    const { invalidateSiteProxyCache } = await import('./siteProxy.js');
    invalidateSiteProxyCache();
  });

  it('discards late discovery after identity replacement and leaves replacement observations and metadata untouched', async () => {
    const site = await db.insert(schema.sites).values({ name: 'race', url: 'https://race.invalid', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'old-session' }).returning().get();
    const entered = Promise.withResolvers<void>(); const oldResult = Promise.withResolvers<string[]>();
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockImplementation(async (_url: string, token: string, _user: unknown, scope: string) => {
      if (token !== 'old-session') return [];
      entered.resolve(); await oldResult.promise;
      setModelContextLengths(new Map([['old-model', 999]]), scope);
      return ['old-model'];
    });
    const pending = refreshModelsForAccount(account.id);
    await entered.promise;
    await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement' }).where(eq(schema.accounts.id, account.id)).run();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'new-model', available: true }).run();
    setModelContextLengths(new Map([['new-model', 4096]]), buildAccountModelContextLengthScope(account.id));
    oldResult.resolve(['old-model']);
    expect(await pending).toMatchObject({ status: 'failed' });
    expect((await db.select().from(schema.modelAvailability).all()).map((row) => row.modelName)).toEqual(['new-model']);
    expect(getAllModelContextLengths(buildAccountModelContextLengthScope(account.id)).has('old-model')).toBe(false);
    expect(getModelContextLength('new-model', buildAccountModelContextLengthScope(account.id))).toBe(4096);
  });

  it('刷新期间手动停用令牌，丢弃旧探测结果且不改动其他令牌的更新时间', async () => {
    const site = await db.insert(schema.sites).values({ name: 'race', url: 'https://race.invalid', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'session', apiToken: 'sk-local' }).returning().get();
    const updatedAt = '2020-01-01T00:00:00.000Z';
    const [current, sibling] = await db.insert(schema.accountTokens).values([
      { accountId: account.id, name: 'current', token: 'sk-local', isDefault: true, updatedAt },
      { accountId: account.id, name: 'other', token: 'sk-sibling', enabled: false, updatedAt },
    ]).returning().all();
    getModelsMock.mockImplementation(async (_url: string, credential: string) => {
      if (credential !== current.token) return [];
      await db.update(schema.accountTokens).set({ enabled: false, revision: current.revision + 1 })
        .where(eq(schema.accountTokens.id, current.id)).run();
      return ['obsolete'];
    });

    expect(await refreshModelsForAccount(account.id)).toMatchObject({ status: 'failed', tokenScanned: 0 });
    expect(await db.select().from(schema.tokenModelAvailability).all()).toEqual([]);
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, current.id)).get())
      .toMatchObject({ enabled: false, revision: current.revision + 1 });
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, sibling.id)).get()).toEqual(sibling);
  });

  it('discovers models from account session credential without account_tokens', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockImplementation(async (_baseUrl: string, token: string) => (
      token === 'session-token' ? ['claude-sonnet-4-5-20250929', 'claude-opus-4-6'] : []
    ));

    const site = await db.insert(schema.sites).values({
      name: 'site-a',
      url: 'https://site-a.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'alice',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      errorCode: null,
      errorMessage: '',
      modelCount: 2,
      modelsPreview: ['claude-sonnet-4-5-20250929', 'claude-opus-4-6'],
      tokenScanned: 0,
      discoveredByCredential: true,
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(rows.map((row) => row.modelName).sort()).toEqual([
      'claude-opus-4-6',
      'claude-sonnet-4-5-20250929',
    ]);

    const tokenRows = await db.select().from(schema.tokenModelAvailability).all();
    expect(tokenRows).toHaveLength(0);
  });

  it.each(['upstream', 'legacy'] as const)('跳过 %s 返回的已停用令牌，同时继续发现 Session 模型', async (source) => {
    const disabledKey = 'sk-disabled';
    const site = await db.insert(schema.sites).values({
      name: 'token-state', url: 'https://token-state.example.test', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'session', apiToken: source === 'legacy' ? disabledKey : null,
    }).returning().get();
    await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'disabled', token: disabledKey, enabled: false,
    }).run();
    getApiTokenMock.mockImplementation(async () => {
      // 上游返回前，同一账号已选定另一个默认令牌。
      const { ensureDefaultTokenForAccount } = await import('./accountTokenService.js');
      await ensureDefaultTokenForAccount(account.id, 'sk-active');
      return disabledKey;
    });
    getModelsMock.mockImplementation(async (_url: string, credential: string) => [`model-${credential}`]);

    const result = await refreshModelsForAccount(account.id);

    expect(result.status).toBe('success');
    const credentials = getModelsMock.mock.calls.map(([, credential]) => credential);
    expect(credentials).toContain('session');
    expect(credentials).not.toContain(disabledKey);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ apiToken: source === 'upstream' ? 'sk-active' : null });
  });

  it('发现到的 Key 属于创建时停用的令牌时，不启用也不拿它读取模型', async () => {
    getApiTokensMock.mockResolvedValue([
      { name: 'Similar', key: 'sk-mask-next-tail', enabled: true },
      { name: 'Later', key: 'sk-mask-full-tail', enabled: true },
    ]);
    getModelsMock.mockResolvedValue([]);
    const site = await db.insert(schema.sites).values({
      name: 'created-disabled', url: 'https://created-disabled.example.com', platform: 'new-api', status: 'active',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'alice', accessToken: 'session-token', apiToken: null, status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'Later', token: 'sk-mask***tail', valueStatus: 'masked_pending', source: 'created_disabled', enabled: false, modelAllowlist: '["chosen"]',
    }).returning().get();

    await refreshModelsForAccount(account.id);

    expect(await db.select().from(schema.accountTokens).all())
      .toMatchObject([
        { id: token.id, name: 'Later', token: 'sk-mask-full-tail', valueStatus: 'ready', enabled: false, isDefault: false, modelAllowlist: '["chosen"]' },
        { name: 'Similar', token: 'sk-mask-next-tail', enabled: true, isDefault: true, modelAllowlist: null },
      ]);
    expect((await db.select().from(schema.accounts).get())?.apiToken).toBe('sk-mask-next-tail');
    expect(getModelsMock.mock.calls.some((call) => call[1] === 'sk-mask-next-tail')).toBe(true);
    expect(getModelsMock.mock.calls.some((call) => call[1] === 'sk-mask-full-tail')).toBe(false);
  });

  it('preserves earlier context-length entries when later credential scans return only a subset', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockImplementation(async (_baseUrl: string, token: string, _platformUserId: unknown, contextScope?: string) => {
      if (!contextScope) return [];

      if (token === 'session-token') {
        setModelContextLengths(new Map([
          ['model-a', 256000],
          ['model-b', 256000],
        ]), contextScope);
        return ['model-a', 'model-b'];
      }

      if (token === 'managed-token-subset') {
        setModelContextLengths(new Map([
          ['model-a', 128000],
        ]), contextScope);
        return ['model-a'];
      }

      return [];
    });

    const site = await db.insert(schema.sites).values({
      name: 'site-context-merge',
      url: 'https://site-context-merge.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'context-merge-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'subset-token',
      token: 'managed-token-subset',
      source: 'manual',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).run();

    const result = await refreshModelsForAccount(account.id);
    const contextScope = buildAccountModelContextLengthScope(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 2,
      modelsPreview: ['model-a', 'model-b'],
      tokenScanned: 1,
      discoveredByCredential: true,
    });
    expect(getModelContextLength('model-a', contextScope)).toBe(128000);
    expect(getModelContextLength('model-b', contextScope)).toBe(256000);
  });

  it('clears stale account context-length metadata when a successful refresh finds no lengths', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockResolvedValue(['model-a']);

    const site = await db.insert(schema.sites).values({
      name: 'site-context-clear',
      url: 'https://site-context-clear.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'context-clear-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    const contextScope = buildAccountModelContextLengthScope(account.id);
    setModelContextLengths(new Map([
      ['model-a', 256000],
    ]), contextScope);

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['model-a'],
    });
    expect(getModelContextLength('model-a', contextScope)).toBe(1_000_000);
  });

  it('uses unique temporary context scopes across concurrent refreshes for the same account', async () => {
    getApiTokenMock.mockResolvedValue(null);

    const seenScopes: string[] = [];
    const { promise: gate, resolve: releaseGate } = Promise.withResolvers<void>();

    getModelsMock.mockImplementation(async (_baseUrl: string, token: string, _platformUserId: unknown, contextScope?: string) => {
      if (token === 'shared-session-token' && contextScope) {
        seenScopes.push(contextScope);
        if (seenScopes.length <= 2) {
          await gate;
        }
      }
      return ['mock-concurrent-model'];
    });

    const site = await db.insert(schema.sites).values({
      name: 'site-concurrent-context-scope',
      url: 'https://site-concurrent-context-scope.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'concurrent-context-user',
      accessToken: 'shared-session-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    const firstRefresh = refreshModelsForAccount(account.id);
    const secondRefresh = refreshModelsForAccount(account.id);
    await vi.waitFor(() => expect(seenScopes).toHaveLength(1));
    expect(getModelsMock).toHaveBeenCalledTimes(1);
    releaseGate();

    const [firstResult, secondResult] = await Promise.all([firstRefresh, secondRefresh]);

    expect(firstResult.status).toBe('success');
    expect(secondResult.status).toBe('success');
    const persisted = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id)).all();
    expect(persisted.map((row) => row.modelName)).toEqual(['mock-concurrent-model']);
    expect(seenScopes).toHaveLength(2);
    expect(seenScopes[0]).not.toBe(seenScopes[1]);
    expect(seenScopes[0]).toMatch(/^account:\d+:refresh:[^:]+:scan:1$/);
    expect(seenScopes[1]).toMatch(/^account:\d+:refresh:[^:]+:scan:1$/);
  });

  it('uses the configured ai endpoint for direct model discovery credentials', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockImplementation(async (baseUrl: string, token: string) => (
      baseUrl === 'https://api.example.com' && token === 'session-token'
        ? ['gpt-4.1']
        : []
    ));

    const site = await db.insert(schema.sites).values({
      name: 'nihao-panel',
      url: 'https://console.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    await db.insert(schema.siteApiEndpoints).values({
      siteId: site.id,
      url: 'https://api.example.com',
      enabled: true,
      sortOrder: 0,
    }).run();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'nihao-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gpt-4.1'],
    });
    expect(getModelsMock).toHaveBeenCalledWith(
      'https://api.example.com',
      'session-token',
      undefined,
      expect.stringMatching(/^account:\d+:refresh:[^:]+:scan:\d+$/),
      site,
    );
  });

  it('deduplicates discovered model names before writing availability rows', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockResolvedValue(['? ', '?', 'GPT-4.1', 'gpt-4.1']);

    const site = await db.insert(schema.sites).values({
      name: 'site-dedupe',
      url: 'https://site-dedupe.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'dedupe-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 2,
      modelsPreview: ['?', 'GPT-4.1'],
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    expect(rows.map((row) => row.modelName).sort()).toEqual(['?', 'GPT-4.1']);
  });

  it('reuses one in-flight full refresh when concurrent callers request a rebuild', async () => {
    getApiTokenMock.mockResolvedValue(null);

    const { promise: gate, resolve: releaseGate } = Promise.withResolvers<void>();

    getModelsMock.mockImplementation(async () => {
      await gate;
      return ['gpt-5-nano'];
    });

    const site = await db.insert(schema.sites).values({
      name: 'site-concurrent-refresh',
      url: 'https://site-concurrent-refresh.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'concurrent-refresh-user',
      accessToken: 'shared-credential',
      apiToken: 'shared-credential',
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'shared-credential',
      source: 'manual',
      enabled: true,
      isDefault: true,
    }).run();

    const firstRefresh = refreshModelsAndRebuildRoutes();
    const secondRefresh = refreshModelsAndRebuildRoutes();
    await Promise.resolve();
    await Promise.resolve();
    releaseGate();

    const results = await Promise.allSettled([firstRefresh, secondRefresh]);
    expect(results.every((item) => item.status === 'fulfilled')).toBe(true);
    expect(getModelsMock).toHaveBeenCalledTimes(2);

    const modelRows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(modelRows.map((row) => row.modelName)).toEqual(['gpt-5-nano']);

    const token = await db.select().from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .get();
    const tokenRows = await db.select().from(schema.tokenModelAvailability)
      .where(eq(schema.tokenModelAvailability.tokenId, token!.id))
      .all();
    expect(tokenRows.map((row) => row.modelName)).toEqual(['gpt-5-nano']);
  });

  it('marks runtime health unhealthy when model discovery fails', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('HTTP 401: invalid token'));

    const site = await db.insert(schema.sites).values({
      name: 'site-fail',
      url: 'https://site-fail.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fail-user',
      accessToken: '',
      apiToken: 'sk-invalid',
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      modelCount: 0,
      modelsPreview: [],
      tokenScanned: 0,
      status: 'failed',
      errorCode: 'unauthorized',
    });

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.runtimeHealth?.state).toBe('unhealthy');
    expect(parsed.runtimeHealth?.source).toBe('model-discovery');
    expect(parsed.runtimeHealth?.reason).toBe('模型获取失败，API Key 已无效');
    expect(parsed.runtimeHealth?.checkedAt).toMatch(/\d{4}-\d{2}-\d{2}T/);
  });

  it('clears stale context lengths when a refresh discovers no models', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockResolvedValue([]);

    const site = await db.insert(schema.sites).values({
      name: 'site-context-fail',
      url: 'https://site-context-fail.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'context-fail-user',
      accessToken: 'expired-token',
      apiToken: null,
      status: 'active',
    }).returning().get();
    const contextScope = buildAccountModelContextLengthScope(account.id);
    setModelContextLengths(new Map([['stale-model', 256000]]), contextScope);

    const result = await refreshModelsForAccount(account.id);

    expect(result.status).toBe('failed');
    expect(getModelContextLength('stale-model', contextScope)).toBe(1_000_000);
  });

  it.each([
    ['HTTP 403: 登录超时，请重新登录', 'unauthorized'],
    ['模型发现超时（12s）', 'timeout'],
    ['HTTP 504: request timed out; previous attempt returned HTTP 403', 'timeout'],
    ['HTTP 504: previous attempt returned HTTP 403', 'unknown'],
    ['gemini-3 validation failed: HTTP 403: request timeout', 'unauthorized'],
    ['请求超时', 'timeout'],
  ])('模型读取失败“%s”归类为 %s', async (message, errorCode) => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error(message));
    const site = await db.insert(schema.sites).values({
      name: 'classify', url: 'https://classify.example.com', platform: 'new-api', status: 'active',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'alice', accessToken: 'session-token', apiToken: null, status: 'active',
    }).returning().get();
    expect(await refreshModelsForAccount(account.id)).toMatchObject({ status: 'failed', errorCode });
  });

  it('New API 模型发现遇到验证页时提供固定提示', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error("Unexpected token '<', \"<html><scr\"... is not valid JSON"));

    const site = await db.insert(schema.sites).values({
      name: 'panel',
      url: 'https://panel.example.test',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'shielded-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      modelCount: 0,
      modelsPreview: [],
      tokenScanned: 0,
      status: 'failed',
      errorCode: 'unknown',
      errorMessage: '模型获取失败：站点返回了防护页面，请在目标站点创建 API Key 后再同步模型',
    });

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.runtimeHealth?.reason).toBe('模型获取失败：站点返回了防护页面，请在目标站点创建 API Key 后再同步模型');
  });

  it('旧别名在模型发现遇到 HTTP 403 验证页时保留同一提示', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('HTTP 403: <html><script>var arg1="abc123"</script></html>'));

    const site = await db.insert(schema.sites).values({
      name: 'legacy-panel',
      url: 'https://panel-403.example.test',
      platform: ' AnyRouter ',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'shielded-user-403',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'failed',
      errorCode: 'unauthorized',
      errorMessage: '模型获取失败：站点返回了防护页面，请在目标站点创建 API Key 后再同步模型',
    });
  });

  it('does not scan hidden managed tokens for direct apikey connections', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockImplementation(async (_baseUrl: string, token: string) => (
      token === 'sk-direct-credential' ? ['gpt-4.1'] : ['legacy-should-not-be-used']
    ));

    const site = await db.insert(schema.sites).values({
      name: 'apikey-direct-site',
      url: 'https://apikey-direct.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'apikey-direct-user',
      accessToken: '',
      apiToken: 'sk-direct-credential',
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    const hiddenToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'legacy-hidden',
      token: 'sk-legacy-hidden',
      source: 'legacy',
      enabled: true,
      isDefault: true,
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gpt-4.1'],
      tokenScanned: 0,
      discoveredByCredential: true,
    });

    const tokenRows = await db.select().from(schema.tokenModelAvailability)
      .where(eq(schema.tokenModelAvailability.tokenId, hiddenToken.id))
      .all();
    expect(tokenRows).toHaveLength(0);
  });

  it('returns structured result when account missing', async () => {
    const result = await refreshModelsForAccount(9999);

    expect(result).toMatchObject({
      accountId: 9999,
      refreshed: false,
      status: 'failed',
      errorCode: 'account_not_found',
      errorMessage: '账号不存在',
      modelCount: 0,
      modelsPreview: [],
      reason: 'account_not_found',
    });
  });

  it('returns structured result when site disabled', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-disabled',
      url: 'https://site-disabled.example.com',
      platform: 'new-api',
      status: 'disabled',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'disabled-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: false,
      status: 'skipped',
      errorCode: 'site_disabled',
      errorMessage: '站点已禁用',
      modelCount: 0,
      modelsPreview: [],
      reason: 'site_disabled',
    });
  });

  it('returns structured result when account inactive', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-inactive',
      url: 'https://site-inactive.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'inactive-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'disabled',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: false,
      status: 'skipped',
      errorCode: 'adapter_or_status',
      errorMessage: '平台不可用或账号未激活',
      modelCount: 0,
      modelsPreview: [],
      reason: 'adapter_or_status',
    });
  });

  it('preserves existing availability when allowInactive refresh fails', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('upstream unavailable'));

    const site = await db.insert(schema.sites).values({
      name: 'site-rebind-refresh',
      url: 'https://site-rebind-refresh.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rebind-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'disabled',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-stored-token',
      source: 'manual',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-4.1',
      available: true,
      latencyMs: 120,
      checkedAt: '2026-03-21T11:30:00.000Z',
    }).run();
    const contextScope = buildAccountModelContextLengthScope(account.id);
    setModelContextLengths(new Map([['gpt-4.1', 128000]]), contextScope);

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id,
      modelName: 'gpt-4.1',
      available: true,
      latencyMs: 90,
      checkedAt: '2026-03-21T11:30:00.000Z',
    }).run();

    const result = await refreshModelsForAccount(account.id, { allowInactive: true });

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'failed',
      modelCount: 0,
      discoveredByCredential: false,
    });

    const modelRows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(modelRows).toHaveLength(1);
    expect(modelRows[0]).toMatchObject({
      accountId: account.id,
      modelName: 'gpt-4.1',
      available: true,
    });

    const tokenRows = await db.select().from(schema.tokenModelAvailability)
      .where(eq(schema.tokenModelAvailability.tokenId, token.id))
      .all();
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]).toMatchObject({
      tokenId: token.id,
      modelName: 'gpt-4.1',
      available: true,
    });
    expect(getModelContextLength('gpt-4.1', contextScope)).toBe(128000);
  });

  it('does not scan masked_pending placeholders as token credentials', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockImplementation(async (_baseUrl: string, token: string) => (
      token === 'sk-mask***tail' ? ['gpt-5.2-codex'] : []
    ));

    const site = await db.insert(schema.sites).values({
      name: 'site-placeholder',
      url: 'https://site-placeholder.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'placeholder-user',
      accessToken: '',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).returning().get();

    const placeholder = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-token',
      token: 'sk-mask***tail',
      source: 'sync',
      enabled: true,
      isDefault: false,
      valueStatus: 'masked_pending',
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'failed',
      tokenScanned: 0,
    });

    const placeholderModels = await db.select().from(schema.tokenModelAvailability)
      .where(eq(schema.tokenModelAvailability.tokenId, placeholder.id))
      .all();
    expect(placeholderModels).toEqual([]);
    expect(getModelsMock).not.toHaveBeenCalledWith(site.url, 'sk-mask***tail', account.username);
  });

  it('discovers codex models from upstream cloud endpoint without adapter model fetch', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex plan discovery should not call adapter.getModels'));
    undiciFetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        models: [
          { id: 'gpt-5.4' },
          { id: 'gpt-5.3-codex' },
          { id: 'gpt-5.2-codex' },
          { id: 'gpt-5.2' },
          { id: 'gpt-5.1-codex-max' },
          { id: 'gpt-5.1-codex' },
          { id: 'gpt-5.1' },
          { id: 'gpt-5-codex' },
          { id: 'gpt-5' },
          { id: 'gpt-5.1-codex-mini' },
          { id: 'gpt-5-codex-mini' },
        ],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'codex-site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-123',
          email: 'codex-user@example.com',
          planType: 'plus',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      errorCode: null,
      tokenScanned: 0,
      discoveredByCredential: true,
      modelCount: 11,
    });
    expect(result.modelsPreview).toEqual([
      'gpt-5.4',
      'gpt-5.3-codex',
      'gpt-5.2-codex',
      'gpt-5.2',
      'gpt-5.1-codex-max',
      'gpt-5.1-codex',
      'gpt-5.1',
      'gpt-5-codex',
      'gpt-5',
      'gpt-5.1-codex-mini',
    ]);
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(undiciFetchMock).toHaveBeenCalledTimes(1);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe(`https://chatgpt.com/backend-api/codex/models?client_version=${CODEX_CLIENT_VERSION}`);
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'GET',
      headers: expect.objectContaining({
        Authorization: 'Bearer oauth-access-token',
        'Chatgpt-Account-Id': 'chatgpt-account-123',
        Originator: 'codex_cli_rs',
      }),
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    const modelNames = rows.map((row) => row.modelName);
    expect(modelNames.sort()).toEqual([
      'gpt-5',
      'gpt-5-codex',
      'gpt-5-codex-mini',
      'gpt-5.1',
      'gpt-5.1-codex',
      'gpt-5.1-codex-max',
      'gpt-5.1-codex-mini',
      'gpt-5.2',
      'gpt-5.2-codex',
      'gpt-5.3-codex',
      'gpt-5.4',
    ]);
  });

  it('云端发现写回时保留同代次新增的额度和手动模型', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'codex-quota', url: 'https://chatgpt.com/backend-api/codex', platform: 'codex',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'session', extraConfig: JSON.stringify({
        oauth: { provider: 'codex', accountId: 'legacy-id', refreshToken: 'refresh' },
      }),
    }).returning().get();
    const { recordOauthQuotaHeadersSnapshot } = await import('./oauth/quota.js');
    undiciFetchMock.mockImplementationOnce(async () => {
      await recordOauthQuotaHeadersSnapshot({
        accountId: account.id, expectedIdentityRevision: account.identityRevision,
        headers: { 'x-codex-primary-used-percent': '45', 'x-codex-primary-window-minutes': '300' },
      });
      await db.insert(schema.modelAvailability).values({
        accountId: account.id, modelName: 'gpt-live', isManual: true, available: false,
      }).run();
      return Response.json({ models: [{ id: 'gpt-live' }] });
    });

    await expect(refreshModelsForAccount(account.id)).resolves.toMatchObject({ status: 'success', modelCount: 1 });
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({ oauthProvider: 'codex', oauthAccountKey: 'legacy-id' });
    assert(typeof saved?.extraConfig === 'string');
    expect(JSON.parse(saved.extraConfig).oauth).toMatchObject({
      refreshToken: 'refresh', modelDiscoveryStatus: 'healthy', quota: { windows: { fiveHour: { used: 45 } } },
    });
    const rows = await db.select().from(schema.modelAvailability).where(eq(schema.modelAvailability.accountId, account.id)).all();
    expect(rows).toEqual([expect.objectContaining({ modelName: 'gpt-live', isManual: true, available: true })]);
  });

  it('uses the configured ai endpoint for codex cloud model discovery', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex plan discovery should not call adapter.getModels'));
    undiciFetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        models: [
          { id: 'gpt-5.3-codex' },
        ],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'codex-panel-site',
      url: 'https://chatgpt.com/panel-codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    await db.insert(schema.siteApiEndpoints).values({
      siteId: site.id,
      url: 'https://chatgpt.com/backend-api/codex',
      enabled: true,
      sortOrder: 0,
    }).run();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-456',
          email: 'codex-user@example.com',
          planType: 'plus',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gpt-5.3-codex'],
    });
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe(`https://chatgpt.com/backend-api/codex/models?client_version=${CODEX_CLIENT_VERSION}`);
  });

  it('rotates codex cloud discovery across configured ai endpoints after a retryable failure', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex plan discovery should not call adapter.getModels'));
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 502,
        json: async () => ({ error: 'bad gateway' }),
        text: async () => 'bad gateway',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [
            { id: 'gpt-5.3-codex' },
          ],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'codex-pool-site',
      url: 'https://chatgpt.com/panel-codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    await db.insert(schema.siteApiEndpoints).values([
      {
        siteId: site.id,
        url: 'https://chatgpt.com/backend-api/codex-a',
        enabled: true,
        sortOrder: 0,
      },
      {
        siteId: site.id,
        url: 'https://chatgpt.com/backend-api/codex-b',
        enabled: true,
        sortOrder: 1,
      },
    ]).run();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-pool-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-789',
          email: 'codex-pool-user@example.com',
          planType: 'plus',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gpt-5.3-codex'],
    });
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe(`https://chatgpt.com/backend-api/codex-a/models?client_version=${CODEX_CLIENT_VERSION}`);
    expect(String(undiciFetchMock.mock.calls[1]?.[0] || '')).toBe(`https://chatgpt.com/backend-api/codex-b/models?client_version=${CODEX_CLIENT_VERSION}`);

    const endpoints = await db.select().from(schema.siteApiEndpoints)
      .where(eq(schema.siteApiEndpoints.siteId, site.id))
      .all();
    const firstEndpoint = endpoints.find((item) => item.url === 'https://chatgpt.com/backend-api/codex-a');
    const secondEndpoint = endpoints.find((item) => item.url === 'https://chatgpt.com/backend-api/codex-b');
    expect(firstEndpoint?.cooldownUntil).toBeTruthy();
    expect(firstEndpoint?.lastFailureReason).toContain('HTTP 502');
    expect(secondEndpoint?.lastSelectedAt).toBeTruthy();
  });

  it('discovers Claude OAuth models from the upstream /v1/models response', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('claude oauth discovery should not call adapter.getModels'));
    undiciFetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        data: [
          { id: 'claude-3-7-sonnet-latest' },
          { id: 'claude-opus-4-1-20250805' },
        ],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'claude-site',
      url: 'https://api.anthropic.com',
      platform: 'claude',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'claude-user@example.com',
      accessToken: 'claude-oauth-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'claude',
          email: 'claude-user@example.com',
          accountKey: 'claude-user@example.com',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      errorCode: null,
      tokenScanned: 0,
      discoveredByCredential: true,
      discoveredApiToken: false,
      modelCount: 2,
      modelsPreview: ['claude-3-7-sonnet-latest', 'claude-opus-4-1-20250805'],
    });
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(undiciFetchMock).toHaveBeenCalledTimes(1);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe('https://api.anthropic.com/v1/models');
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'GET',
      headers: expect.objectContaining({
        Authorization: 'Bearer claude-oauth-token',
        Accept: 'application/json',
        'anthropic-version': '2023-06-01',
      }),
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(rows.map((row) => row.modelName).sort()).toEqual([
      'claude-3-7-sonnet-latest',
      'claude-opus-4-1-20250805',
    ]);
  });

  it('refreshes claude oauth access token during cloud model discovery through singleflight and retries with the refreshed account state', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('claude oauth discovery should not call adapter.getModels'));
    refreshOauthAccessTokenSingleflightMock.mockImplementation(async (accountId: number) => {
      const refreshedExtraConfig = JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'claude',
          email: 'claude-refreshed-user@example.com',
          accountKey: 'claude-refreshed-user@example.com',
          refreshToken: 'claude-refresh-token-next',
        },
      });

      await db.update(schema.accounts).set({
        accessToken: 'claude-access-token-refreshed',
        oauthProvider: 'claude',
        oauthAccountKey: 'claude-refreshed-user@example.com',
        extraConfig: refreshedExtraConfig,
        status: 'active',
        updatedAt: '2026-03-21T00:00:00.000Z',
      }).where(eq(schema.accounts.id, accountId)).run();

      return {
        accountId,
        accessToken: 'claude-access-token-refreshed',
        accountKey: 'claude-refreshed-user@example.com',
        extraConfig: refreshedExtraConfig,
      };
    });
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'expired' }),
        text: async () => 'expired',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          data: [
            { id: 'claude-sonnet-4-5-20250929' },
          ],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'claude-refresh-site',
      url: 'https://api.anthropic.com',
      platform: 'claude',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'claude-user@example.com',
      accessToken: 'claude-access-token-expired',
      apiToken: null,
      status: 'active',
      oauthProvider: 'claude',
      oauthAccountKey: 'claude-user@example.com',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'claude',
          email: 'claude-user@example.com',
          accountKey: 'claude-user@example.com',
          refreshToken: 'claude-refresh-token',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['claude-sonnet-4-5-20250929'],
      discoveredByCredential: true,
    });
    expect(refreshOauthAccessTokenSingleflightMock).toHaveBeenCalledWith(account.id, account.identityRevision);
    expect(undiciFetchMock).toHaveBeenCalledTimes(2);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe('https://api.anthropic.com/v1/models');
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'GET',
      headers: expect.objectContaining({
        Authorization: 'Bearer claude-access-token-expired',
      }),
    });
    expect(String(undiciFetchMock.mock.calls[1]?.[0] || '')).toBe('https://api.anthropic.com/v1/models');
    expect(undiciFetchMock.mock.calls[1]?.[1]).toMatchObject({
      method: 'GET',
      headers: expect.objectContaining({
        Authorization: 'Bearer claude-access-token-refreshed',
      }),
    });

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    expect(latest).toMatchObject({
      accessToken: 'claude-access-token-refreshed',
      oauthProvider: 'claude',
      oauthAccountKey: 'claude-refreshed-user@example.com',
    });
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.oauth).toMatchObject({
      email: 'claude-refreshed-user@example.com',
      refreshToken: 'claude-refresh-token-next',
      modelDiscoveryStatus: 'healthy',
    });
    expect(parsed.oauth).not.toHaveProperty('provider');
  });

  it('refreshes codex oauth access token during cloud model discovery through singleflight and retries with the refreshed account state', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex oauth discovery should not call adapter.getModels'));
    refreshOauthAccessTokenSingleflightMock.mockImplementation(async (accountId: number) => {
      const refreshedExtraConfig = JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          email: 'codex-refreshed-user@example.com',
          accountId: 'chatgpt-account-refreshed',
          planType: 'plus',
          refreshToken: 'codex-refresh-token-next',
        },
      });

      await db.update(schema.accounts).set({
        accessToken: 'codex-access-token-refreshed',
        oauthProvider: 'codex',
        oauthAccountKey: 'chatgpt-account-refreshed',
        extraConfig: refreshedExtraConfig,
        status: 'active',
        updatedAt: '2026-03-21T00:00:00.000Z',
      }).where(eq(schema.accounts.id, accountId)).run();

      return {
        accountId,
        accessToken: 'codex-access-token-refreshed',
        accountKey: 'chatgpt-account-refreshed',
        extraConfig: refreshedExtraConfig,
      };
    });
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'expired' }),
        text: async () => 'expired',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [
            { id: 'gpt-5.4' },
          ],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'codex-refresh-site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'codex-access-token-expired',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-original',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          email: 'codex-user@example.com',
          accountId: 'chatgpt-account-original',
          planType: 'plus',
          refreshToken: 'codex-refresh-token',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gpt-5.4'],
      discoveredByCredential: true,
    });
    expect(refreshOauthAccessTokenSingleflightMock).toHaveBeenCalledWith(account.id, account.identityRevision);
    expect(undiciFetchMock).toHaveBeenCalledTimes(2);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe(`https://chatgpt.com/backend-api/codex/models?client_version=${CODEX_CLIENT_VERSION}`);
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'GET',
      headers: expect.objectContaining({
        Authorization: 'Bearer codex-access-token-expired',
      }),
    });
    expect(String(undiciFetchMock.mock.calls[1]?.[0] || '')).toBe(`https://chatgpt.com/backend-api/codex/models?client_version=${CODEX_CLIENT_VERSION}`);
    expect(undiciFetchMock.mock.calls[1]?.[1]).toMatchObject({
      method: 'GET',
      headers: expect.objectContaining({
        Authorization: 'Bearer codex-access-token-refreshed',
      }),
    });

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    expect(latest).toMatchObject({
      accessToken: 'codex-access-token-refreshed',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-refreshed',
    });
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.oauth).toMatchObject({
      email: 'codex-refreshed-user@example.com',
      refreshToken: 'codex-refresh-token-next',
      modelDiscoveryStatus: 'healthy',
    });
    expect(parsed.oauth).not.toHaveProperty('provider');
  });

  it('preserves refreshed codex oauth metadata when the retry after refresh still fails', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex oauth discovery should not call adapter.getModels'));
    refreshOauthAccessTokenSingleflightMock.mockImplementation(async (accountId: number) => {
      const refreshedExtraConfig = JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          email: 'codex-refreshed-user@example.com',
          accountId: 'chatgpt-account-refreshed',
          planType: 'plus',
          refreshToken: 'codex-refresh-token-next',
          tokenExpiresAt: 1770000000000,
        },
      });

      await db.update(schema.accounts).set({
        accessToken: 'codex-access-token-refreshed',
        oauthProvider: 'codex',
        oauthAccountKey: 'chatgpt-account-refreshed',
        extraConfig: refreshedExtraConfig,
        status: 'active',
        updatedAt: '2026-03-21T00:00:00.000Z',
      }).where(eq(schema.accounts.id, accountId)).run();

      return {
        accountId,
        accessToken: 'codex-access-token-refreshed',
        accountKey: 'chatgpt-account-refreshed',
        extraConfig: refreshedExtraConfig,
      };
    });
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'expired' }),
        text: async () => 'expired',
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        json: async () => ({ error: 'still unavailable' }),
        text: async () => 'still unavailable',
      });

    const site = await db.insert(schema.sites).values({
      name: 'codex-refresh-failure-site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'codex-access-token-expired',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-original',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          email: 'codex-user@example.com',
          accountId: 'chatgpt-account-original',
          planType: 'plus',
          refreshToken: 'codex-refresh-token-old',
          tokenExpiresAt: 1760000000000,
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'failed',
      errorCode: 'unknown',
      discoveredByCredential: false,
    });
    expect(refreshOauthAccessTokenSingleflightMock).toHaveBeenCalledWith(account.id, account.identityRevision);

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    expect(latest).toMatchObject({
      accessToken: 'codex-access-token-refreshed',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-refreshed',
    });
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.oauth).toMatchObject({
      email: 'codex-refreshed-user@example.com',
      refreshToken: 'codex-refresh-token-next',
      tokenExpiresAt: 1770000000000,
      modelDiscoveryStatus: 'abnormal',
    });
  });

  it('Codex 令牌换新提交后，在可能失败的账号重读之前通知导入调用方', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', platform: 'codex', url: 'https://chatgpt.com/backend-api/codex',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'old', oauthProvider: 'codex',
      extraConfig: JSON.stringify({ oauth: { refreshToken: 'original' } }),
    }).returning().get();
    const credentials = {
      accessToken: 'renewed', oauthAccountKey: 'subject',
      extraConfig: JSON.stringify({ oauth: { refreshToken: 'rotated' } }),
    };
    const prepare = vi.spyOn(Database.prototype, 'prepare');
    const onOauthRefreshed = vi.fn();
    undiciFetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }));
    refreshOauthAccessTokenSingleflightMock.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set(credentials).where(eq(schema.accounts.id, account.id)).run();
      prepare.mockImplementationOnce(() => { throw new Error('private-read-error'); });
      return {
        accountId: account.id, identityRevision: account.identityRevision, accessToken: credentials.accessToken,
        accountKey: credentials.oauthAccountKey, extraConfig: credentials.extraConfig,
      };
    });
    try {
      const result = await refreshModelsForAccount(account.id, { onOauthRefreshed });
      expect(onOauthRefreshed).toHaveBeenCalledWith(expect.objectContaining({ id: account.id, ...credentials }));
      expect(result.status).toBe('failed');
      expect(result.errorMessage).not.toMatch(/private-|Failed query/);
      expect(undiciFetchMock).toHaveBeenCalledTimes(1);
    } finally {
      prepare.mockRestore();
    }
  });

  it.each(['codex', 'claude', 'antigravity'].flatMap(provider =>
    ['发现状态', '健康状态'].map(stage => ({ provider, stage })),
  ))('$provider $stage 写入失败时保留原有账号和令牌模型', async ({ provider, stage }) => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', platform: provider, url: 'https://models.invalid',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', oauthProvider: provider, status: 'disabled',
      extraConfig: JSON.stringify({ oauth: { lastDiscoveredModels: ['old'], refreshToken: 'private-refresh' } }),
    }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'default', token: 'fixture',
    }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'old', available: true }).run();
    await db.insert(schema.tokenModelAvailability).values({ tokenId: token.id, modelName: 'old', available: true }).run();
    const models = [{ id: 'new' }];
    undiciFetchMock.mockResolvedValueOnce(Response.json(provider === 'claude' ? { data: models } : { models }));
    const condition = stage === '发现状态'
      ? sql`json_extract(NEW.extra_config, '$.oauth.modelDiscoveryStatus') = 'healthy'`
      : sql`json_extract(NEW.extra_config, '$.runtimeHealth.state') = 'healthy'`;
    await db.run(sql`CREATE TRIGGER reject_discovery BEFORE UPDATE OF extra_config ON accounts
      WHEN ${condition} BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
    try {
      const result = await refreshModelsForAccount(account.id, { allowInactive: true });
      const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      const { oauth, runtimeHealth } = JSON.parse(latest!.extraConfig!);
      const messages = [result.errorMessage, oauth.lastModelSyncError, runtimeHealth?.reason];
      expect(messages.some(message => /private-|Failed query|params:/.test(message))).toBe(false);
      expect(undiciFetchMock).toHaveBeenCalledTimes(1);
      expect(result.status).toBe('failed');
      expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([{ modelName: 'old', available: true }]);
      expect(await db.select().from(schema.tokenModelAvailability).all()).toMatchObject([{ modelName: 'old', available: true }]);
      expect(oauth.lastDiscoveredModels).toEqual(['old']);
    } finally {
      await db.run(sql`DROP TRIGGER reject_discovery`);
    }
  });

  it.each(['claude', 'antigravity'].flatMap(provider => [
    { provider, status: 403, refresh: false },
    { provider, status: 403, refresh: true },
    { provider, status: 200, refresh: false },
  ]))('$provider 目录异常时保留旧目录，不保存响应正文（HTTP $status，换新 $refresh）', async ({ provider, status, refresh }) => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', platform: provider, url: 'https://models.invalid',
    }).returning().get();
    await db.insert(schema.siteApiEndpoints).values({ siteId: site.id, url: 'https://endpoint.invalid' }).run();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', oauthProvider: provider,
      extraConfig: JSON.stringify({ oauth: { lastDiscoveredModels: ['old'], refreshToken: 'private-refresh' } }),
    }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'old', available: true }).run();
    const body = refresh ? 'UNAUTHENTICATED private-upstream-body' : 'private-upstream-body';
    undiciFetchMock.mockResolvedValueOnce(new Response(body, { status }));
    refreshOauthAccessTokenSingleflightMock.mockRejectedValueOnce(new Error('private-token-response'));

    const result = await refreshModelsForAccount(account.id);
    expect(undiciFetchMock).toHaveBeenCalledTimes(1);
    expect(refreshOauthAccessTokenSingleflightMock).toHaveBeenCalledTimes(refresh ? 1 : 0);
    expect(result).toMatchObject({ status: 'failed', errorCode: status === 403 ? 'unauthorized' : 'unknown' });
    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const { oauth, runtimeHealth } = JSON.parse(latest!.extraConfig!);
    const endpoint = await db.select().from(schema.siteApiEndpoints).where(eq(schema.siteApiEndpoints.siteId, site.id)).get();
    const messages = [result.errorMessage, oauth.lastModelSyncError, runtimeHealth.reason, endpoint?.lastFailureReason];
    expect(messages.some(message => /private-/.test(message))).toBe(false);
    if (status === 403) expect(messages.every(message => /HTTP 403/.test(message))).toBe(true);
    expect(oauth.lastDiscoveredModels).toEqual(['old']);
    expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([{ modelName: 'old', available: true }]);
  });

  it.each([
    ['codex', 'Codex', '请求'],
    ['codex', 'Codex', '读取目录'],
    ['claude', 'Claude OAuth', '请求'],
    ['claude', 'Claude OAuth', '读取下一页'],
    ['claude', 'Claude OAuth', '读取错误正文'],
    ['antigravity', 'Antigravity', '请求'],
    ['antigravity', 'Antigravity', '读取目录'],
    ['antigravity', 'Antigravity', '请求内置地址'],
  ])('%s 刷新模型超时取消在途操作，不改变地址状态（%s，%s）', async (provider, label, phase) => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', platform: provider, url: 'https://models.invalid',
    }).returning().get();
    const endpoints = phase === '请求内置地址' ? [] : await db.insert(schema.siteApiEndpoints).values([
      { siteId: site.id, url: 'https://endpoint.invalid', lastFailedAt: '2024-01-01T00:00:00.000Z', lastFailureReason: 'previous failure' },
      { siteId: site.id, url: 'https://fallback.invalid', sortOrder: 1 },
    ]).returning().all();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', oauthProvider: provider,
    }).returning().get();
    const started = Promise.withResolvers<AbortSignal>();
    const paged = phase === '读取下一页';
    if (paged) undiciFetchMock.mockResolvedValueOnce(Response.json({
      data: [{ id: 'first' }], has_more: true, last_id: 'first',
    }));
    undiciFetchMock.mockImplementationOnce(async (_url, { signal }) => {
      const waitForAbort = () => {
        started.resolve(signal);
        return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
      };
      if (phase.startsWith('请求')) return waitForAbort();
      if (phase === '读取错误正文') return { ok: false, status: 503, text: waitForAbort };
      return { ok: true, json: waitForAbort };
    });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const pending = refreshModelsForAccount(account.id);
      const signal = await started.promise;
      await vi.advanceTimersByTimeAsync(12_000);
      expect(await pending).toMatchObject({
        status: 'failed', errorCode: 'timeout', errorMessage: `读取 ${label} 模型超时（12 秒），请检查此连接使用的代理`,
      });
      expect(signal.aborted).toBe(true);
      expect(undiciFetchMock).toHaveBeenCalledTimes(paged ? 2 : 1);
      if (paged) expect(undiciFetchMock.mock.calls[1][0]).toContain('after_id=first');
      expect(await db.select().from(schema.siteApiEndpoints).orderBy(schema.siteApiEndpoints.id).all()).toEqual(endpoints);
    } finally {
      vi.useRealTimers();
    }
  });

  it('Claude 目录提交后的探测结果写入失败不覆盖已保存的模型和健康状态', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', platform: 'claude', url: 'https://models.invalid', postRefreshProbeEnabled: true,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', oauthProvider: 'claude',
    }).returning().get();
    undiciFetchMock.mockResolvedValueOnce(Response.json({ data: [{ id: 'new' }] }));
    const probe = vi.spyOn(await import('./runtimeModelProbe.js'), 'probeRuntimeModel')
      .mockResolvedValue({ status: 'unsupported', latencyMs: 7, reason: 'fixture' });
    await db.run(sql`CREATE TRIGGER reject_probe BEFORE UPDATE OF available ON model_availability
      BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
    try {
      const result = await refreshModelsForAccount(account.id);
      expect(probe).toHaveBeenCalledTimes(1);
      expect(result).toMatchObject({ status: 'success', modelsPreview: ['new'] });
      expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([{ modelName: 'new', available: true }]);
      const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      expect(JSON.parse(latest!.extraConfig!)).toMatchObject({
        oauth: { modelDiscoveryStatus: 'healthy', lastDiscoveredModels: ['new'] }, runtimeHealth: { state: 'healthy' },
      });
    } finally {
      probe.mockRestore();
      await db.run(sql`DROP TRIGGER reject_probe`);
    }
  });

  it.each([
    [401, 'Codex 模型目录鉴权失败（HTTP 401），请重新授权'],
    [403, 'Codex 模型目录鉴权失败（HTTP 403），请检查账号权限'],
    [503, 'Codex 模型目录返回异常（HTTP 503），请稍后重试'],
    [200, 'Codex 模型目录返回异常，请稍后重试'],
  ] as const)('Codex 目录 HTTP %s 刷新失败保留已有模型，错误不含正文', async (status, message) => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex plan discovery should not call adapter.getModels'));
    undiciFetchMock.mockResolvedValue(new Response('private-upstream-body', { status }));
    refreshOauthAccessTokenSingleflightMock.mockRejectedValue(new Error('private-token-response'));

    const site = await db.insert(schema.sites).values({
      name: 'codex-team-site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'team-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-team',
          email: 'team-user@example.com',
          planType: 'team',
          lastDiscoveredModels: ['gpt-5.2-codex'],
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      checkedAt: '2026-03-16T12:00:00.000Z',
    }).run();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'failed',
      errorCode: status === 401 || status === 403 ? 'unauthorized' : 'unknown',
      errorMessage: message,
      tokenScanned: 0,
      discoveredByCredential: false,
      modelCount: 0,
    });
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(undiciFetchMock).toHaveBeenCalledTimes(1);

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(rows).toMatchObject([{ modelName: 'gpt-5.2-codex', available: true }]);

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.oauth).toMatchObject({
      modelDiscoveryStatus: 'abnormal',
    });
    expect(parsed.oauth).not.toHaveProperty('provider');
    expect(parsed.oauth.lastModelSyncError).toBe(message);
    expect(parsed.oauth.lastDiscoveredModels).toEqual(['gpt-5.2-codex']);
    expect(parsed.oauth.lastModelSyncAt).toMatch(/\d{4}-\d{2}-\d{2}T/);
    expect(parsed.runtimeHealth?.state).toBe('unhealthy');
  });

  it('applies account proxy override to codex oauth cloud discovery requests', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('codex oauth discovery should not call adapter.getModels'));
    undiciFetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        models: [
          { id: 'gpt-5.4' },
        ],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'codex-account-proxy-site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-proxy-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        proxyUrl: 'http://127.0.0.1:7890',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-proxy',
          email: 'codex-proxy-user@example.com',
          planType: 'plus',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gpt-5.4'],
    });
    expect(undiciFetchMock).toHaveBeenCalledTimes(1);
    expect(proxyAgentCtorMock).toHaveBeenCalledWith('http://127.0.0.1:7890');
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'GET',
      dispatcher: expect.any(MockProxyAgent),
    });
  });

  it('refreshes antigravity oauth access token during model discovery through singleflight and retries with the refreshed account state', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('antigravity oauth discovery should not call adapter.getModels'));
    refreshOauthAccessTokenSingleflightMock.mockImplementation(async (accountId: number) => {
      const refreshedExtraConfig = JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'antigravity',
          email: 'antigravity-refreshed-user@example.com',
          accountId: 'antigravity-refreshed-user@example.com',
          accountKey: 'antigravity-refreshed-user@example.com',
          projectId: 'project-refresh-demo',
          refreshToken: 'antigravity-refresh-token-next',
        },
      });

      await db.update(schema.accounts).set({
        accessToken: 'antigravity-access-token-refreshed',
        oauthProvider: 'antigravity',
        oauthAccountKey: 'antigravity-refreshed-user@example.com',
        oauthProjectId: 'project-refresh-demo',
        extraConfig: refreshedExtraConfig,
        status: 'active',
        updatedAt: '2026-03-21T00:00:00.000Z',
      }).where(eq(schema.accounts.id, accountId)).run();

      return {
        accountId,
        accessToken: 'antigravity-access-token-refreshed',
        accountKey: 'antigravity-refreshed-user@example.com',
        extraConfig: refreshedExtraConfig,
      };
    });
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'expired' }),
        text: async () => 'expired',
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'expired' }),
        text: async () => 'expired',
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'expired' }),
        text: async () => 'expired',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: {
            'gemini-3-pro-preview': { displayName: 'Gemini 3 Pro Preview' },
          },
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'antigravity-refresh-site',
      url: 'https://cloudcode-pa.googleapis.com',
      platform: 'antigravity',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'antigravity-user@example.com',
      accessToken: 'antigravity-access-token-expired',
      apiToken: null,
      status: 'active',
      oauthProvider: 'antigravity',
      oauthAccountKey: 'antigravity-user@example.com',
      oauthProjectId: 'project-refresh-demo',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'antigravity',
          email: 'antigravity-user@example.com',
          accountId: 'antigravity-user@example.com',
          accountKey: 'antigravity-user@example.com',
          projectId: 'project-refresh-demo',
          refreshToken: 'antigravity-refresh-token',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gemini-3-pro-preview'],
      discoveredByCredential: true,
    });
    expect(refreshOauthAccessTokenSingleflightMock).toHaveBeenCalledWith(account.id, account.identityRevision);
    expect(undiciFetchMock).toHaveBeenCalledTimes(4);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe('https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels');
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'POST',
      headers: expect.objectContaining({
        Authorization: 'Bearer antigravity-access-token-expired',
      }),
    });
    expect(String(undiciFetchMock.mock.calls[3]?.[0] || '')).toBe('https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels');
    expect(undiciFetchMock.mock.calls[3]?.[1]).toMatchObject({
      method: 'POST',
      headers: expect.objectContaining({
        Authorization: 'Bearer antigravity-access-token-refreshed',
      }),
    });

    const latest = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    expect(latest).toMatchObject({
      accessToken: 'antigravity-access-token-refreshed',
      oauthProvider: 'antigravity',
      oauthAccountKey: 'antigravity-refreshed-user@example.com',
      oauthProjectId: 'project-refresh-demo',
    });
    const parsed = JSON.parse(latest!.extraConfig || '{}');
    expect(parsed.oauth).toMatchObject({
      email: 'antigravity-refreshed-user@example.com',
      refreshToken: 'antigravity-refresh-token-next',
      modelDiscoveryStatus: 'healthy',
    });
    expect(parsed.oauth).not.toHaveProperty('provider');
    expect(parsed.oauth).not.toHaveProperty('projectId');
  });

  it('discovers antigravity oauth models via fetchAvailableModels fallback using the oauth project id', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('antigravity oauth discovery should not call adapter.getModels'));
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        json: async () => ({ error: 'unavailable' }),
        text: async () => 'unavailable',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: {
            'gemini-3-pro-preview': { displayName: 'Gemini 3 Pro Preview' },
            'claude-sonnet-4-5-20250929': { displayName: 'Claude Sonnet 4.5' },
          },
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'antigravity-site',
      url: 'https://cloudcode-pa.googleapis.com',
      platform: 'antigravity',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'antigravity-user@example.com',
      accessToken: 'antigravity-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'antigravity',
          email: 'antigravity-user@example.com',
          projectId: 'project-demo',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      errorCode: null,
      tokenScanned: 0,
      discoveredByCredential: true,
      discoveredApiToken: false,
      modelCount: 2,
      modelsPreview: ['gemini-3-pro-preview', 'claude-sonnet-4-5-20250929'],
    });
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(undiciFetchMock).toHaveBeenCalledTimes(2);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe('https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels');
    expect(String(undiciFetchMock.mock.calls[1]?.[0] || '')).toBe('https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels');
    expect(undiciFetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'POST',
      headers: expect.objectContaining({
        Authorization: 'Bearer antigravity-access-token',
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'antigravity/1.19.6 darwin/arm64',
      }),
    });
    const discoveryHeaders = undiciFetchMock.mock.calls[0]?.[1]?.headers as Record<string, string>;
    expect(discoveryHeaders).not.toHaveProperty('X-Goog-Api-Client');
    expect(discoveryHeaders).not.toHaveProperty('Client-Metadata');
    expect(JSON.parse(String(undiciFetchMock.mock.calls[0]?.[1]?.body || '{}'))).toEqual({
      project: 'project-demo',
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(rows.map((row) => row.modelName).sort()).toEqual([
      'claude-sonnet-4-5-20250929',
      'gemini-3-pro-preview',
    ]);
  });

  it('continues antigravity discovery after fetch errors and trims the oauth project id before posting', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('antigravity oauth discovery should not call adapter.getModels'));
    undiciFetchMock
      .mockRejectedValueOnce(new Error('network boom'))
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: {
            'gemini-3-pro-preview': { displayName: 'Gemini 3 Pro Preview' },
          },
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'antigravity-site-trimmed',
      url: 'https://cloudcode-pa.googleapis.com',
      platform: 'antigravity',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'antigravity-trimmed@example.com',
      accessToken: 'antigravity-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'antigravity',
      oauthAccountKey: 'antigravity-trimmed@example.com',
      oauthProjectId: '  project-demo  ',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'antigravity',
          email: 'antigravity-trimmed@example.com',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      errorCode: null,
      tokenScanned: 0,
      discoveredByCredential: true,
      discoveredApiToken: false,
      modelCount: 1,
      modelsPreview: ['gemini-3-pro-preview'],
    });
    expect(undiciFetchMock).toHaveBeenCalledTimes(2);
    expect(String(undiciFetchMock.mock.calls[1]?.[0] || '')).toBe('https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels');
    expect(JSON.parse(String(undiciFetchMock.mock.calls[1]?.[1]?.body || '{}'))).toEqual({
      project: 'project-demo',
    });
  });

  it('rotates antigravity discovery across configured ai endpoints before using built-in fallback hosts', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockRejectedValue(new Error('antigravity oauth discovery should not call adapter.getModels'));
    undiciFetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        json: async () => ({ error: 'endpoint-a unavailable' }),
        text: async () => 'endpoint-a unavailable',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: {
            'gemini-3-pro-preview': { displayName: 'Gemini 3 Pro Preview' },
          },
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const site = await db.insert(schema.sites).values({
      name: 'antigravity-endpoint-pool-site',
      url: 'https://cloudcode-panel.example.com',
      platform: 'antigravity',
      status: 'active',
    }).returning().get();

    await db.insert(schema.siteApiEndpoints).values([
      {
        siteId: site.id,
        url: 'https://api-antigravity-a.example.com',
        enabled: true,
        sortOrder: 0,
      },
      {
        siteId: site.id,
        url: 'https://api-antigravity-b.example.com',
        enabled: true,
        sortOrder: 1,
      },
    ]).run();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'antigravity-endpoint-pool@example.com',
      accessToken: 'antigravity-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'antigravity',
          email: 'antigravity-endpoint-pool@example.com',
          projectId: 'project-demo',
        },
      }),
    }).returning().get();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
      modelCount: 1,
      modelsPreview: ['gemini-3-pro-preview'],
    });
    expect(undiciFetchMock).toHaveBeenCalledTimes(2);
    expect(String(undiciFetchMock.mock.calls[0]?.[0] || '')).toBe('https://api-antigravity-a.example.com/v1internal:fetchAvailableModels');
    expect(String(undiciFetchMock.mock.calls[1]?.[0] || '')).toBe('https://api-antigravity-b.example.com/v1internal:fetchAvailableModels');

    const endpoints = await db.select().from(schema.siteApiEndpoints).all();
    const firstEndpoint = endpoints.find((item) => item.url === 'https://api-antigravity-a.example.com');
    const secondEndpoint = endpoints.find((item) => item.url === 'https://api-antigravity-b.example.com');
    expect(firstEndpoint?.cooldownUntil).toBeTruthy();
    expect(firstEndpoint?.lastFailureReason).toContain('HTTP 503');
    expect(secondEndpoint?.lastSelectedAt).toBeTruthy();
  });

  it('preserves manual models after successful model refresh', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockResolvedValue(['gpt-4.1', 'claude-opus-4-6']);

    const site = await db.insert(schema.sites).values({
      name: 'site-manual',
      url: 'https://site-manual.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'manual-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    // Add a manual model before refresh
    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'my-custom-model',
      available: true,
      isManual: true,
    }).run();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    const modelNames = rows.map((r) => r.modelName).sort();
    expect(modelNames).toContain('my-custom-model');
    expect(modelNames).toContain('gpt-4.1');
    expect(modelNames).toContain('claude-opus-4-6');

    const manualRow = rows.find((r) => r.modelName === 'my-custom-model');
    expect(manualRow?.isManual).toBe(true);
  });

  it('preserves manual models even when discovered models overlap', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockResolvedValue(['gpt-4.1', 'my-custom-model']);

    const site = await db.insert(schema.sites).values({
      name: 'site-overlap',
      url: 'https://site-overlap.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'overlap-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    // Manual model that also exists upstream
    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'my-custom-model',
      available: true,
      isManual: true,
    }).run();

    const result = await refreshModelsForAccount(account.id);

    expect(result).toMatchObject({
      accountId: account.id,
      refreshed: true,
      status: 'success',
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    // Should have gpt-4.1 (discovered) and my-custom-model (manual, kept as-is)
    const modelNames = rows.map((r) => r.modelName).sort();
    expect(modelNames).toEqual(['gpt-4.1', 'my-custom-model']);

    // The manual model should still have isManual=true (not overwritten by discovery)
    const manualRow = rows.find((r) => r.modelName === 'my-custom-model');
    expect(manualRow?.isManual).toBe(true);
  });

  it('preserves manual models when refresh fails and restores previous availability', async () => {
    getApiTokenMock.mockResolvedValue(null);
    getModelsMock.mockResolvedValue([]);

    const site = await db.insert(schema.sites).values({
      name: 'site-fail',
      url: 'https://site-fail.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fail-user',
      accessToken: 'session-token',
      apiToken: null,
      status: 'active',
    }).returning().get();

    // Existing synced model
    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-4.1',
      available: true,
      isManual: false,
    }).run();

    // Manual model
    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'my-custom-model',
      available: true,
      isManual: true,
    }).run();

    const result = await refreshModelsForAccount(account.id, { allowInactive: true });

    expect(result).toMatchObject({
      status: 'failed',
    });

    const rows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    // Both manual model and restored synced model should exist
    const modelNames = rows.map((r) => r.modelName).sort();
    expect(modelNames).toContain('my-custom-model');
    expect(modelNames).toContain('gpt-4.1');

    const manualRow = rows.find((r) => r.modelName === 'my-custom-model');
    expect(manualRow?.isManual).toBe(true);
  });

  it('rebuilds one pooled route channel for grouped oauth accounts that share a model', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-a@example.com',
      accessToken: 'oauth-access-token-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-model-pool-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-model-pool-a', email: 'pool-a@example.com' },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-b@example.com',
      accessToken: 'oauth-access-token-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-model-pool-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-model-pool-b', email: 'pool-b@example.com' },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      { accountId: accountA.id, modelName: 'gpt-5.4', available: true },
      { accountId: accountB.id, modelName: 'gpt-5.4', available: true },
    ]).run();
    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id,
      provider: 'codex',
      name: 'Codex Pool',
      strategy: 'round_robin',
      enabled: true,
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([
      { unitId: routeUnit.id, accountId: accountA.id, sortOrder: 0 },
      { unitId: routeUnit.id, accountId: accountB.id, sortOrder: 1 },
    ]).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();
    expect(rebuild.createdChannels).toBe(1);

    const channels = await db.select().from(schema.routeChannels).all();
    expect(channels).toHaveLength(1);
    expect(channels[0]).toMatchObject({
      oauthRouteUnitId: routeUnit.id,
    });
  });

  it('API Key 刷新模型返回空列表且上游拒绝时判为无效，正常有模型时不多发探测请求', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'apikey-probe',
      url: 'https://apikey-probe.example.test',
      platform: 'openai',
      status: 'active',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: '',
      apiToken: 'sk-test',
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    getModelsMock.mockResolvedValueOnce(['gpt-test']);
    const ok = await refreshModelsForAccount(account.id);
    expect(ok).toMatchObject({ status: 'success', modelCount: 1 });
    expect(undiciFetchMock).not.toHaveBeenCalled();

    getModelsMock.mockResolvedValueOnce([]);
    undiciFetchMock.mockResolvedValueOnce({
      status: 401,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"error":"invalid_api_key"}',
    });
    const failed = await refreshModelsForAccount(account.id);
    expect(failed).toMatchObject({
      status: 'failed',
      errorCode: 'unauthorized',
      errorMessage: '模型获取失败，API Key 已无效',
    });
    expect(undiciFetchMock).toHaveBeenCalledTimes(1);
  });
});
