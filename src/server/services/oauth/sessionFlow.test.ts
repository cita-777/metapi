import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { OAuthProviderExchangeResult } from './providers.js';
import { adminAccountSchemas } from '../../../shared/adminAccountSchemas.js';
import type { OAuthSessionEvent } from '../../../shared/oauthSession.js';

const mocks = vi.hoisted(() => ({ exchange: vi.fn(), renew: vi.fn(), refresh: vi.fn(), rebuild: vi.fn() }));
vi.mock('../modelService.js', () => ({ refreshModelsForAccount: mocks.refresh, MODEL_DISCOVERY_TIMEOUT_MS: 12000 }));
vi.mock('../routeRefreshWorkflow.js', () => ({
  rebuildRoutesOnly: mocks.rebuild, rebuildRoutesBestEffort: async () => true, listOwnerSourceRouteIds: async () => [],
}));
vi.mock('../siteConfigurationService.js', () => ({ invalidateSiteCaches: vi.fn() }));
vi.mock('./requestProxy.js', () => ({ resolveOauthProviderProxyUrl: async () => null, resolveOauthAccountProxyUrl: async () => null }));
let database: typeof import('../../db/index.js');
let oauth: typeof import('./service.js');
let sessions: typeof import('./sessionStore.js');
let provider: import('./providers.js').OAuthProviderDefinition;

beforeAll(async () => {
  database = await migrateTestDb();
  oauth = await import('./service.js');
  sessions = await import('./sessionStore.js');
  provider = (await import('./providers.js')).getOAuthProviderDefinition('codex')!;
  vi.spyOn(provider, 'exchangeAuthorizationCode').mockImplementation(mocks.exchange);
  vi.spyOn(provider, 'refreshAccessToken').mockImplementation(mocks.renew);
});
const credentials = { accessToken: 'access-secret', refreshToken: 'refresh-secret', accountId: 'user-a' };
beforeEach(async () => {
  fetchMock.mockReset();
  mocks.renew.mockReset();
  mocks.exchange.mockReset().mockResolvedValue(credentials);
  mocks.refresh.mockReset().mockResolvedValue({ status: 'success' });
  mocks.rebuild.mockReset().mockResolvedValue({});
  await database.db.delete(database.schema.sites).run();
  await database.db.delete(database.schema.resourceIdentityOperations).run();
});
afterEach(() => {
  sessions.shutdownOauthSessions();
  vi.useRealTimers();
});

async function fixture(status = 'active') {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values(provider.site).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, status, oauthProvider: 'codex', oauthAccountKey: 'user-a', accessToken: 'original',
    extraConfig: JSON.stringify({ proxyUrl: 'http://localhost:9000', useSystemProxy: false, oauth: { refreshToken: 'original-refresh', lastModelSyncError: 'upstream-secret' } }),
  }).returning().get();
  return { site, account };
}

function callback(start: { authorizationUrl: string; sessionId: string }) {
  const state = new URL(start.authorizationUrl).searchParams.get('state')!;
  const callbackUrl = provider.loopback.redirectUri + '?' + new URLSearchParams({ state, code: 'code-secret' });
  return { state, manual: { sessionId: start.sessionId, callbackUrl } };
}

describe('授权会话与连接归属', () => {
  it.each([true, false])('人工与自动回调竞速和重放只交换、保存一次（人工先到 %s）', async (manualFirst) => {
    const start = await oauth.startOauthSession({ provider: 'codex', initialStatus: 'disabled' });
    const { state, manual } = callback(start);
    expect(start).not.toHaveProperty('state');
    expect(start.sessionId).not.toBe(state);
    expect(oauth.getOauthSessionStatus(state)).toBeNull();
    const events: OAuthSessionEvent[] = [];
    sessions.subscribeOauthSession(start.sessionId, (event) => { events.push(event); });
    const issued = Promise.withResolvers<void>();
    const exchange = Promise.withResolvers<OAuthProviderExchangeResult>();
    mocks.exchange.mockImplementationOnce(() => { issued.resolve(); return exchange.promise; });
    const automatic = () => oauth.handleOauthCallback({ provider: 'codex', state, code: 'code-secret' });
    const submit = () => oauth.submitOauthCallback(manual);
    const [first, second] = manualFirst ? [submit, automatic] : [automatic, submit];
    const pending = first();
    await issued.promise;
    await expect(second()).rejects.toMatchObject({ statusCode: 409 });
    exchange.resolve(credentials);
    await pending;
    await expect(automatic()).rejects.toMatchObject({ statusCode: 409 });
    await expect(submit()).resolves.toMatchObject({ status: 'success', identityRevision: 1 });
    expect(mocks.exchange).toHaveBeenCalledOnce();
    expect(mocks.rebuild).toHaveBeenCalledOnce();
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(1);
    expect(events).toMatchObject([{ session: { status: 'pending' } }, { session: { status: 'success', revision: 2 } }]);
    expect(JSON.stringify(events)).not.toContain(state);
    expect(JSON.stringify(events)).not.toContain('secret');
  });

  it('拒绝不同会话、提供方、回调地址和重复 state，且不消耗正确的回调', async () => {
    const start = await oauth.startOauthSession({ provider: 'codex', initialStatus: 'disabled' });
    const { state, manual } = callback(start);
    const other = await oauth.startOauthSession({ provider: 'codex' });
    await expect(oauth.submitOauthCallback({ ...manual, sessionId: other.sessionId })).rejects.toThrow();
    await expect(oauth.handleOauthCallback({ provider: 'claude', state, code: 'other' })).rejects.toThrow();
    await expect(oauth.submitOauthCallback({ ...manual, callbackUrl: manual.callbackUrl.replace('1455', '54545') })).rejects.toThrow();
    await expect(oauth.submitOauthCallback({ ...manual, callbackUrl: manual.callbackUrl + '&state=other' })).rejects.toThrow();
    expect(mocks.exchange).not.toHaveBeenCalled();
    await expect(oauth.submitOauthCallback(manual)).resolves.toMatchObject({ status: 'success' });
  });

  it('凭据交换期间到期不会建站、写入或发布成功', async () => {
    vi.useFakeTimers();
    const start = await oauth.startOauthSession({ provider: 'codex' });
    const { manual } = callback(start);
    mocks.exchange.mockImplementationOnce(() => {
      vi.advanceTimersByTime(600_000);
      return credentials;
    });
    await expect(oauth.submitOauthCallback(manual)).rejects.toMatchObject({ statusCode: 409 });
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toBeNull();
    expect(await database.db.select().from(database.schema.sites).all()).toHaveLength(0);
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(0);
  });

  it.each(['new', 'rebind'] as const)('%s 激活期间授权失效时撤销暂存写入', async (kind) => {
    const target = kind === 'rebind' ? await fixture() : undefined;
    vi.useFakeTimers();
    const start = target
      ? await oauth.startOauthRebind(target.account.id, { expectedIdentityRevision: 1 })
      : await oauth.startOauthSession({ provider: 'codex' });
    mocks.refresh.mockImplementationOnce(() => {
      vi.advanceTimersByTime(600_000);
      return { status: 'success' };
    });
    const { manual } = callback(start);
    await expect(oauth.submitOauthCallback(manual)).rejects.toMatchObject({ statusCode: 409 });
    await expect(oauth.submitOauthCallback(manual)).rejects.toMatchObject({ statusCode: 404 });
    const rows = await database.db.select().from(database.schema.accounts).all();
    expect(rows).toMatchObject(target ? [{ id: target.account.id, status: 'active', accessToken: 'original' }] : []);
    expect(mocks.exchange).toHaveBeenCalledOnce();
  });

  it('激活期间用户选择停用，新凭据仍保存但不能自动启用', async () => {
    const { account } = await fixture();
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1, proxyUrl: null });
    mocks.refresh.mockImplementationOnce(() => {
      expect(oauth.isOauthAccountImportStaged(account.id)).toBe(true);
      oauth.keepStagedOauthAccountDisabled(account.id);
      return { status: 'success' };
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).resolves.toMatchObject({ status: 'success' });
    expect(mocks.exchange).toHaveBeenCalledWith(expect.objectContaining({ proxyUrl: null }));
    expect(await database.db.select().from(database.schema.accounts).get())
      .toMatchObject({ status: 'disabled', accessToken: credentials.accessToken });
    expect((await oauth.listAdminOauthConnections({ accountId: account.id })).items[0].hasProxy).toBe(false);
  });

  it.each(['批量停用', '其他进程停用', '更新代理', '清除代理', '无外部更新'] as const)(
    '重绑在路由重建期间过期，只撤销本次修改（%s）', async (change) => {
      const { db, schema } = database;
      const { account } = await fixture();
      const app = change === '批量停用' ? await createRouteApp((await import('../../routes/api/accounts.js')).accountsRoutes) : null;
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1, proxyUrl: 'http://localhost:9001' });
      const expiresAt = sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt;
      const rebuilding = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      mocks.rebuild.mockImplementationOnce(() => { rebuilding.resolve(); return release.promise; });
      const pending = oauth.submitOauthCallback(callback(start).manual);
      await rebuilding.promise;
      const staged = oauth.isOauthAccountImportStaged(account.id);
      const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      const active = await read();
      let batch;
      try {
        if (app) {
          batch = await app.inject({ method: 'POST', url: '/api/accounts/batch', payload: { ids: [account.id], action: 'disable' } });
        } else if (change === '其他进程停用') {
          await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, account.id)).run();
        } else if (change === '更新代理' || change === '清除代理') {
          await oauth.updateOauthConnectionProxySettings({
            accountId: account.id, proxyUrl: change === '更新代理' ? 'http://localhost:9002' : null, useSystemProxy: true,
          });
        }
      } finally {
        vi.setSystemTime(new Date(expiresAt));
        release.resolve();
      }
      await expect(pending).rejects.toMatchObject({ statusCode: 409 });
      expect(active).toMatchObject({ status: 'active', identityRevision: 2, accessToken: credentials.accessToken });
      if (app) expect(batch?.json()).toMatchObject({ successIds: [account.id], failedItems: [] });
      const saved = await read();
      expect(saved).toMatchObject({
        status: change === '批量停用' || change === '其他进程停用' ? 'disabled' : 'active',
        accessToken: account.accessToken, identityRevision: 3,
      });
      const config = JSON.parse(saved.extraConfig);
      expect(config.oauth.refreshToken).toBe('original-refresh');
      if (change === '更新代理' || change === '清除代理') {
        expect(config).toMatchObject({ proxyUrl: change === '更新代理' ? 'http://localhost:9002' : null, useSystemProxy: true });
      } else {
        expect(saved.extraConfig).toBe(account.extraConfig);
      }
      expect(staged).toBe(true);
      expect(oauth.isOauthAccountImportStaged(account.id)).toBe(false);
    },
  );

  it.each([
    { field: '系统代理', staged: false, update: { useSystemProxy: true }, expected: { proxyUrl: 'http://localhost:9000', useSystemProxy: true } },
    { field: '连接代理', staged: true, update: { proxyUrl: 'http://localhost:9002' }, expected: { proxyUrl: 'http://localhost:9002', useSystemProxy: false } },
    { field: '清除连接代理', staged: true, update: { proxyUrl: null }, expected: { proxyUrl: null, useSystemProxy: false } },
  ])('重绑失败时只保留用户单独修改的代理字段（$field）', async ({ staged, update, expected }) => {
    const { db, schema } = database;
    const { account } = await fixture();
    const start = await oauth.startOauthRebind(account.id, {
      expectedIdentityRevision: 1, proxyUrl: 'http://localhost:9001', useSystemProxy: staged,
    });
    mocks.rebuild.mockImplementationOnce(async () => {
      await oauth.updateOauthConnectionProxySettings({ accountId: account.id, ...update });
      throw new Error('fixture rebuild failed');
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toThrow('OAuth 授权失败');
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({ accessToken: 'original', identityRevision: 3 });
    expect(JSON.parse(saved.extraConfig)).toMatchObject({ ...expected, oauth: { refreshToken: 'original-refresh' } });
  });

  it.each([
    { kind: '新建', rebind: false, accessToken: 'renewed' },
    { kind: '重绑', rebind: true, accessToken: 'renewed' },
    { kind: '仅刷新令牌变化', rebind: false, accessToken: credentials.accessToken },
  ])('回调在额度查询换新后到期，保留同一身份的换新结果（$kind）', async ({ rebind, accessToken }) => {
    const { db, schema } = database;
    const target = rebind ? await fixture() : undefined;
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = target
      ? await oauth.startOauthRebind(target.account.id, { expectedIdentityRevision: 1, proxyUrl: null })
      : await oauth.startOauthSession({ provider: 'codex' });
    const expiresAt = sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt;
    mocks.renew.mockResolvedValueOnce({ accountId: 'user-a', accessToken, refreshToken: 'rotated' });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 })).mockResolvedValueOnce(Response.json({
      rate_limit: { primary_window: { used_percent: 5, limit_window_seconds: 18000 } },
    }));
    let quota: Awaited<ReturnType<typeof oauth.syncOauthConnectionQuota>> | undefined;
    mocks.rebuild.mockImplementationOnce(async () => {
      const active = await db.select().from(schema.accounts).get();
      quota = await oauth.syncOauthConnectionQuota(active.id, active.identityRevision);
      vi.setSystemTime(new Date(expiresAt));
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toMatchObject({ statusCode: 409 });
    expect(quota).toEqual({ status: 'completed' });
    expect(mocks.renew).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ refreshToken: credentials.refreshToken }));
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toBeNull();
    const rows = await db.select().from(schema.accounts).all();
    expect(rows).toMatchObject([{
      accessToken, oauthAccountKey: 'user-a', status: target ? 'active' : 'disabled', identityRevision: target ? 3 : 1,
    }]);
    expect(JSON.parse(rows[0]!.extraConfig!)).toMatchObject({
      oauth: { refreshToken: 'rotated' }, ...(target && { proxyUrl: 'http://localhost:9000' }),
    });
    expect(mocks.rebuild).toHaveBeenCalledTimes(2);
  });

  it.each([
    { field: '账号', rebind: false, update: { oauthAccountKey: 'user-b' } },
    { field: '账号缺失', rebind: false, update: { oauthAccountKey: null } },
    { field: '项目', rebind: false, update: { oauthProjectId: 'different-project' } },
    { field: '代次', rebind: false, update: { identityRevision: 2, accessToken: 'different' } },
    { field: '重绑期间换了账号', rebind: true, update: { oauthAccountKey: 'user-b' } },
    { field: '重绑期间换了提供方和凭据', rebind: true, update: { oauthProvider: 'claude', accessToken: 'different' } },
  ])('回调到期时不删除、停用或覆盖其他身份的连接（$field）', async ({ rebind, update }) => {
    const { db, schema } = database;
    const target = rebind ? await fixture() : undefined;
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = target
      ? await oauth.startOauthRebind(target.account.id, { expectedIdentityRevision: 1 })
      : await oauth.startOauthSession({ provider: 'codex' });
    const expiresAt = sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt;
    mocks.rebuild.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set(update).run();
      vi.setSystemTime(new Date(expiresAt));
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toMatchObject({ statusCode: 409 });
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{
      status: 'active', identityRevision: target ? 2 : 1, accessToken: credentials.accessToken, ...update,
    }]);
  });

  it('Codex 导入重建失败时保留激活前的代理更新和激活后的停用', async () => {
    const { db, schema } = database;
    const { account } = await fixture();
    mocks.refresh.mockImplementationOnce(async () => {
      await oauth.updateOauthConnectionProxySettings({ accountId: account.id, proxyUrl: 'http://localhost:9002' });
      mocks.rebuild.mockImplementationOnce(async () => {
        await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, account.id)).run();
        throw new Error('fixture rebuild failed');
      });
      return { status: 'success' };
    });
    await expect(oauth.importOauthConnectionsFromNativeJson({
      proxyUrl: null,
      data: { type: 'codex', account_id: 'user-a', access_token: 'imported', refresh_token: 'imported-refresh' },
    })).rejects.toThrow('fixture rebuild failed');
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({ status: 'disabled', accessToken: account.accessToken, identityRevision: 3 });
    expect(JSON.parse(saved.extraConfig)).toMatchObject({
      proxyUrl: 'http://localhost:9002', oauth: { refreshToken: 'original-refresh' },
    });
  });

  it('重绑和删除须匹配发起时的代次，授权期间后台轮换的同代次凭据也不覆盖', async () => {
    const { account } = await fixture();
    await expect(oauth.startOauthRebind(account.id, { expectedIdentityRevision: 2 })).rejects.toMatchObject({ statusCode: 409 });
    await expect(oauth.deleteOauthConnection(account.id, 2)).rejects.toMatchObject({ statusCode: 409 });
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
    const { db, schema } = database;
    await db.update(schema.accounts).set({ accessToken: 'newer' }).where(eq(schema.accounts.id, account.id)).run();
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toMatchObject({ statusCode: 409 });
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ accessToken: 'newer', identityRevision: 1 }]);
  });

  it('拒绝换成另一上游账号，也不允许普通授权覆盖已保存的绑定', async () => {
    const { account } = await fixture();
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
    mocks.exchange.mockResolvedValueOnce({ ...credentials, accountId: 'user-b' });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toMatchObject({ statusCode: 409 });
    const create = await oauth.startOauthSession({ provider: 'codex' });
    await expect(oauth.submitOauthCallback(callback(create).manual)).rejects.toMatchObject({ statusCode: 409 });
    expect(await database.db.select().from(database.schema.accounts).all()).toEqual([account]);
    expect(mocks.refresh).not.toHaveBeenCalled();
  });

  it('开始授权与查询使用不同的返回，回调和上游错误不会出现在失败结果', async () => {
    const providers = { providers: oauth.listOauthProviders(), defaults: oauth.getOauthProviderDefaults() };
    expect(adminAccountSchemas.listOAuthProviders.response.parse(providers)).toEqual(providers);
    const start = await oauth.startOauthSession({ provider: 'codex' });
    expect(adminAccountSchemas.startOAuthSession.response.parse(start)).toEqual(start);
    const { state, manual } = callback(start);
    mocks.exchange.mockRejectedValueOnce(new Error('provider-secret ' + state));
    await expect(oauth.submitOauthCallback(manual)).rejects.toThrow('OAuth 授权失败');
    const failed = await oauth.submitOauthCallback(manual);
    expect(failed).toMatchObject({ status: 'error', code: 'authorization_failed' });
    expect(JSON.stringify(failed)).not.toContain('secret');
    expect(JSON.stringify(failed)).not.toContain(state);
    expect(mocks.exchange).toHaveBeenCalledOnce();
  });

  it('显式变更身份要求同一管理身份，确认和回调重放只提交一次且不会把 state 写入操作表', async () => {
    const { account, site } = await fixture('disabled');
    const start = await oauth.startOauthSession({
      provider: 'codex',
      identityChange: { accountId: account.id, siteId: site.id, expectedRevision: 1, adminToken: 'admin-secret' },
    });
    const { state, manual } = callback(start);
    mocks.exchange.mockResolvedValueOnce({ ...credentials, accountId: 'changed' });
    const prepared = await oauth.submitOauthCallback(manual);
    expect(prepared).toMatchObject({ status: 'prepared', revision: 2 });
    expect(await oauth.submitOauthCallback(manual)).toEqual(prepared);
    await expect(oauth.confirmOauthIdentityChange(start.sessionId, 'wrong')).rejects.toMatchObject({ statusCode: 403 });
    const { db, schema } = database;
    expect(await db.select().from(schema.accounts).all()).toEqual([account]);
    for (let attempt = 0; attempt < 2; attempt++) {
      expect(await oauth.confirmOauthIdentityChange(start.sessionId, 'admin-secret')).toMatchObject({ committed: true, revision: 2 });
    }
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toMatchObject({ status: 'success', revision: 3 });
    const operations = await db.select().from(schema.resourceIdentityOperations).all();
    expect(operations).toHaveLength(1);
    expect(JSON.stringify(operations)).not.toContain(state);
    expect(JSON.stringify(operations)).not.toContain('secret');
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ oauthAccountKey: 'changed', status: 'disabled' });
    expect(mocks.exchange).toHaveBeenCalledOnce();
  });

  it('待确认期间身份变动立即结束订阅并清除临时凭据', async () => {
    const { account, site } = await fixture();
    const start = await oauth.startOauthSession({
      provider: 'codex',
      identityChange: { accountId: account.id, siteId: site.id, expectedRevision: 1, adminToken: 'admin-secret' },
    });
    await oauth.submitOauthCallback(callback(start).manual);
    const finished = Promise.withResolvers<OAuthSessionEvent>();
    sessions.subscribeOauthSession(start.sessionId, finished.resolve, { afterRevision: 2 });
    const { db, schema } = database;
    await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'newer' }).where(eq(schema.accounts.id, account.id)).run();
    await expect(oauth.confirmOauthIdentityChange(start.sessionId, 'admin-secret')).rejects.toMatchObject({ statusCode: 409 });
    expect(await finished.promise).toMatchObject({ session: { revision: 3, status: 'error', code: 'identity_conflict' } });
    expect(sessions.getOauthSessionById(start.sessionId)?.preparedExchange).toBeUndefined();
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ identityRevision: 2, accessToken: 'newer' });
    expect(await db.select().from(schema.resourceIdentityOperations).all()).toHaveLength(0);
  });

  it('独立的额度同步拒绝旧身份，同步失败不覆盖保存成功的会话', async () => {
    const { account } = await fixture();
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
    const saved = await oauth.submitOauthCallback(callback(start).manual);
    expect(saved).toMatchObject({ status: 'success', identityRevision: 2 });
    await expect(oauth.syncOauthConnectionQuota(account.id, 1)).rejects.toMatchObject({ statusCode: 409 });
    const quota = await import('./quota.js');
    const refresh = vi.spyOn(quota, 'refreshOauthQuotaSnapshot').mockRejectedValueOnce(new Error('upstream-secret'));
    try {
      expect(await oauth.syncOauthConnectionQuota(account.id, 2)).toEqual({ status: 'failed', failedSteps: ['quota'] });
    } finally {
      refresh.mockRestore();
    }
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toEqual(saved);
    expect(await database.db.select().from(database.schema.accounts).get())
      .toMatchObject({ identityRevision: 2, accessToken: credentials.accessToken });
  });

  it('重绑保持用户停用和代理，按账号筛选时总数也只包含该账号', async () => {
    const { account, site } = await fixture('disabled');
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'other', oauthProvider: 'codex' }).run();
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
    await expect(oauth.submitOauthCallback(callback(start).manual)).resolves.toMatchObject({ status: 'success', identityRevision: 2 });
    expect(mocks.exchange).toHaveBeenCalledWith(expect.objectContaining({ proxyUrl: 'http://localhost:9000' }));
    expect(mocks.refresh).not.toHaveBeenCalled();
    const page = await oauth.listAdminOauthConnections({ accountId: account.id });
    expect(page).toMatchObject({
      total: 1, items: [{ accountId: account.id, accountStatus: 'disabled', identityRevision: 2, hasProxy: true }],
    });
    expect(JSON.stringify(page)).not.toMatch(/secret|proxyUrl|localhost|accessToken|routeParticipation/);
    expect(await oauth.listAdminOauthConnections({ siteId: site.id + 1, accountId: account.id })).toMatchObject({ total: 0 });
    await expect(oauth.deleteAdminOauthConnection(account.id, { expectedIdentityRevision: 2 })).resolves.toBeUndefined();
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ accessToken: 'other' }]);
  });
});
