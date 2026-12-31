import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { eq } from 'drizzle-orm';
import { afterEach, assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { OAuthProviderExchangeResult } from './providers.js';
import { adminAccountSchemas } from '../../../shared/adminAccountSchemas.js';
import type { OAuthSessionEvent } from '../../../shared/oauthSession.js';

const mocks = vi.hoisted(() => ({ exchange: vi.fn(), renew: vi.fn(), refresh: vi.fn(), rebuild: vi.fn() }));
vi.mock('../modelService.js', () => ({ refreshModelsForAccount: mocks.refresh, MODEL_DISCOVERY_TIMEOUT_MS: 12000 }));
vi.mock('../routeRefreshWorkflow.js', () => ({
  rebuildRoutesOnly: mocks.rebuild, rebuildRoutesBestEffort: async () => true, listOwnerSourceRouteIds: async () => [],
}));
vi.mock('../siteConfigurationService.js', () => ({ invalidateSiteCaches: vi.fn(), replaceSiteDisabledModels: vi.fn() }));
vi.mock('./requestProxy.js', () => ({ resolveOauthProviderProxyUrl: async () => null, resolveOauthAccountProxyUrl: async () => null }));
let database: typeof import('../../db/index.js');
let oauth: typeof import('./service.js');
let oauthCredentials: typeof import('./credentials.js');
let sessions: typeof import('./sessionStore.js');
let provider: import('./providers.js').OAuthProviderDefinition;

beforeAll(async () => {
  database = await migrateTestDb();
  oauth = await import('./service.js');
  oauthCredentials = await import('./credentials.js');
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

const disabledConnectionHint = '请先刷新「OAuth 管理」的连接列表，核对当前账号和工作区。若身份匹配且连接仍停用，可按需在编辑页启用并保存。未读到模型时，在「模型」中点「重新读取」。已有连接无需重复添加';

function renewOnQuotaRead(accessToken = 'renewed') {
  mocks.renew.mockResolvedValueOnce({ accountId: 'user-a', accessToken, refreshToken: 'rotated' });
  fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 })).mockResolvedValueOnce(Response.json({
    rate_limit: { primary_window: { used_percent: 5, limit_window_seconds: 18000 } },
  }));
}

describe('授权会话与连接归属', () => {
  it.each([true, false])('人工与自动回调竞速和重放只交换、保存一次（人工先到 %s）', async (manualFirst) => {
    const start = await oauth.startOauthSession({ provider: 'codex', initialStatus: 'disabled' });
    const { state, manual } = callback(start);
    expect(start).not.toHaveProperty('state');
    expect(start.sessionId).not.toBe(state);
    expect(await oauth.readOauthSession(state)).toBeNull();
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
      expect(oauthCredentials.isOauthAccountImportStaged(account.id)).toBe(true);
      oauthCredentials.keepStagedOauthAccountDisabled(account.id);
      return { status: 'success' };
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).resolves.toMatchObject({ status: 'success' });
    expect(mocks.exchange).toHaveBeenCalledWith(expect.objectContaining({ proxyUrl: null }));
    expect(await database.db.select().from(database.schema.accounts).get())
      .toMatchObject({ status: 'disabled', accessToken: credentials.accessToken });
    expect((await oauth.listAdminOauthConnections({ accountId: account.id })).items[0].hasProxy).toBe(false);
  });

  it.each([
    ['新建', '单条'], ['新建', '批量'], ['停用重绑', '单条'], ['停用重绑', '批量'],
  ] as const)('Codex %s在路由重建中拒绝%s启用，回调到期时撤销暂存写入', async (kind, entry) => {
    const { db, schema } = database;
    const target = kind === '停用重绑' ? await fixture('disabled') : undefined;
    const app = await createRouteApp((await import('../../trpc/index.js')).registerAdminRpc);
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = target
      ? await oauth.startOauthRebind(target.account.id, { expectedIdentityRevision: 1 })
      : await oauth.startOauthSession({ provider: 'codex', initialStatus: 'disabled' });
    const expiresAt = sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt;
    const rebuilding = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    mocks.rebuild.mockImplementationOnce(() => { rebuilding.resolve(); return release.promise; });
    const pending = oauth.submitOauthCallback(callback(start).manual);
    await rebuilding.promise;
    const readStaged = () => getRequiredRow(db.select().from(schema.accounts));
    const { id, identityRevision } = await readStaged();
    const staged = oauthCredentials.isOauthAccountImportStaged(id);
    let response;
    let during;
    try {
      response = entry === '批量'
        ? await app.inject({ method: 'POST', url: '/api/trpc/accounts.batch', payload: { ids: [id], action: 'enable' } })
        : await app.inject({
          method: 'POST', url: '/api/trpc/accounts.edit',
          payload: { id, expectedIdentityRevision: identityRevision, status: 'active' },
        });
      during = await readStaged();
    } finally {
      vi.setSystemTime(new Date(expiresAt));
      release.resolve();
    }
    await expect(pending).rejects.toMatchObject({ statusCode: 409 });
    const message = expect.stringContaining('授权或导入尚未完成');
    expect(staged).toBe(true);
    if (entry === '批量') {
      expect(response.statusCode).toBe(200);
      expect(response.json().result.data.items).toMatchObject([{ id, write: 'failed', reason: message }]);
    } else {
      expect(response.statusCode).toBe(409);
      expect(response.json().error).toMatchObject({ message, data: { code: 'CONFLICT' } });
    }
    expect(during.status).toBe('disabled');
    const saved = await db.select().from(schema.accounts).get();
    if (target) {
      expect(saved).toMatchObject({ id, status: 'disabled', accessToken: target.account.accessToken, extraConfig: target.account.extraConfig });
    } else {
      expect(saved).toBeUndefined();
    }
    expect(oauthCredentials.isOauthAccountImportStaged(id)).toBe(false);
  });

  it.each(['批量停用', '其他进程停用', '更新代理', '清除代理', '无外部更新'] as const)(
    '重绑在路由重建期间过期，只撤销本次修改（%s）', async (change) => {
      const { db, schema } = database;
      const { account } = await fixture();
      const app = change === '批量停用' ? await createRouteApp((await import('../../trpc/index.js')).registerAdminRpc) : null;
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1, proxyUrl: 'http://localhost:9001' });
      const expiresAt = sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt;
      const rebuilding = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      mocks.rebuild.mockImplementationOnce(() => { rebuilding.resolve(); return release.promise; });
      const pending = oauth.submitOauthCallback(callback(start).manual);
      await rebuilding.promise;
      const staged = oauthCredentials.isOauthAccountImportStaged(account.id);
      const read = () => getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
      const active = await read();
      let batch;
      try {
        if (app) {
          batch = await app.inject({ method: 'POST', url: '/api/trpc/accounts.batch', payload: { ids: [account.id], action: 'disable' } });
        } else if (change === '其他进程停用') {
          await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, account.id)).run();
        } else if (change === '更新代理' || change === '清除代理') {
          await oauth.updateOauthConnectionProxySettings({
            accountId: account.id, expectedIdentityRevision: active.identityRevision, proxyUrl: change === '更新代理' ? 'http://localhost:9002' : null, useSystemProxy: true,
          });
        }
      } finally {
        vi.setSystemTime(new Date(expiresAt));
        release.resolve();
      }
      await expect(pending).rejects.toMatchObject({ statusCode: 409 });
      expect(active).toMatchObject({ status: 'active', identityRevision: 2, accessToken: credentials.accessToken });
      if (app) expect(batch?.json().result.data.items).toMatchObject([{ id: account.id, write: 'updated' }]);
      const saved = await read();
      expect(saved).toMatchObject({
        status: change === '批量停用' || change === '其他进程停用' ? 'disabled' : 'active',
        accessToken: account.accessToken, identityRevision: 3,
      });
      const config = parseStoredJson(saved.extraConfig);
      expect(config).toHaveProperty('oauth.refreshToken', 'original-refresh');
      if (change === '更新代理' || change === '清除代理') {
        expect(config).toMatchObject({ proxyUrl: change === '更新代理' ? 'http://localhost:9002' : null, useSystemProxy: true });
      } else {
        expect(saved.extraConfig).toBe(account.extraConfig);
      }
      expect(staged).toBe(true);
      expect(oauthCredentials.isOauthAccountImportStaged(account.id)).toBe(false);
    },
  );

  it('停用重绑过期时保留原身份在重建期间完成的独立凭据换新', async () => {
    const { account } = await fixture('disabled');
    const issued = Promise.withResolvers<void>();
    const exchange = Promise.withResolvers<OAuthProviderExchangeResult>();
    mocks.renew.mockImplementationOnce(() => { issued.resolve(); return exchange.promise; });
    const refreshing = oauthCredentials.refreshOauthAccessToken(account.id, account.identityRevision);
    await issued.promise;
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: account.identityRevision });
    const expiresAt = sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt;
    mocks.rebuild.mockImplementationOnce(async () => {
      exchange.resolve({ accountId: 'user-a', accessToken: 'renewed', refreshToken: 'rotated' });
      await expect(refreshing).rejects.toMatchObject({ statusCode: 409 });
      vi.setSystemTime(new Date(expiresAt));
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toMatchObject({ statusCode: 409 });
    const { db, schema } = database;
    const saved = await getRequiredRow(db.select().from(schema.accounts));
    expect(saved).toMatchObject({ id: account.id, status: 'disabled', accessToken: 'renewed', identityRevision: 3 });
    expect(parseStoredJson(saved.extraConfig)).toHaveProperty('oauth.refreshToken', 'rotated');
  });

  it.each([
    { field: '系统代理', staged: false, update: { useSystemProxy: true }, expected: { proxyUrl: 'http://localhost:9000', useSystemProxy: true } },
    { field: '连接代理', staged: true, update: { proxyUrl: 'http://localhost:9002' }, expected: { proxyUrl: 'http://localhost:9002', useSystemProxy: false } },
    { field: '清除连接代理', staged: true, update: { proxyUrl: null }, expected: { proxyUrl: null, useSystemProxy: false } },
    { field: '确认暂存的地址并打开开关', staged: false, update: { proxyUrl: 'http://localhost:9001', useSystemProxy: true }, expected: { proxyUrl: 'http://localhost:9001', useSystemProxy: true } },
    { field: '确认暂存的开关并清除地址', staged: true, update: { proxyUrl: null, useSystemProxy: true }, expected: { proxyUrl: null, useSystemProxy: true } },
  ])('重绑失败时只保留用户明确保存的代理字段（$field）', async ({ staged, update, expected }) => {
    const { db, schema } = database;
    const { account } = await fixture();
    const app = await createRouteApp((await import('../../routes/api/oauth.js')).oauthRoutes,
      (await import('../../routes/api/adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
    const start = await oauth.startOauthRebind(account.id, {
      expectedIdentityRevision: 1, proxyUrl: 'http://localhost:9001', useSystemProxy: staged,
    });
    let status: number | undefined;
    mocks.rebuild.mockImplementationOnce(async () => {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/oauth.updateProxy', payload: { ...update, accountId: account.id, expectedIdentityRevision: 2 } });
      status = response.statusCode;
      throw new Error('fixture rebuild failed');
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toThrow('OAuth 授权失败');
    expect(status).toBe(200);
    const saved = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    expect(saved).toMatchObject({ accessToken: 'original', identityRevision: 3 });
    expect(parseStoredJson(saved.extraConfig)).toMatchObject({ ...expected, oauth: { refreshToken: 'original-refresh' } });
  });

  it.each(['active', 'disabled'])('授权失败仍保留编辑时确认的代理、停用和名称备注（原状态 %s）', async (initialStatus) => {
    const { db, schema } = database;
    const { account } = await fixture(initialStatus);
    const app = await createRouteApp((await import('../../trpc/index.js')).registerAdminRpc);
    const proxyUrl = 'http://localhost:9001';
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1, proxyUrl, useSystemProxy: true });
    let status: number | undefined;
    mocks.rebuild.mockImplementationOnce(async () => {
      const result = await app.inject({
        method: 'POST', url: '/api/trpc/accounts.edit',
        payload: { id: account.id, expectedIdentityRevision: 2, proxyUrl, status: 'disabled', displayName: '自定义名称', note: '已核对' },
      });
      status = result.statusCode;
      throw new Error('fixture rebuild failed');
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toThrow('OAuth 授权失败');
    expect(status).toBe(200);
    const saved = await getRequiredRow(db.select().from(schema.accounts));
    expect(saved).toMatchObject({ accessToken: 'original', status: 'disabled' });
    expect(parseStoredJson(saved.extraConfig)).toMatchObject({ proxyUrl, useSystemProxy: false, displayName: '自定义名称', note: '已核对' });
  });

  it.each(['新建', '重绑'] as const)('额度换新后初始化失败，手动回调和回读都指明实际保留的连接（%s）', async (kind) => {
    const { db, schema } = database;
    const target = kind === '重绑' ? await fixture() : undefined;
    const app = await createRouteApp((await import('../../routes/api/oauth.js')).oauthRoutes,
      (await import('../../routes/api/adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
    const start = target ? await oauth.startOauthRebind(target.account.id, { expectedIdentityRevision: 1 }) : await oauth.startOauthSession({ provider: 'codex' });
    const { state, manual } = callback(start);
    renewOnQuotaRead();
    if (target) {
      mocks.rebuild.mockImplementationOnce(async () => {
        await oauth.syncOauthConnectionQuota(target.account.id, 2);
        throw new Error('rebuild-secret');
      });
    } else {
      mocks.refresh.mockImplementationOnce(async (accountId) => {
        await oauth.syncOauthConnectionQuota(accountId, 1);
        return { status: 'failed', errorMessage: `discovery-secret ${state} ${credentials.accessToken}` };
      });
      // 连接停用已提交，后续重建再次失败也不能丢失恢复步骤。
      mocks.rebuild.mockRejectedValueOnce(new Error('rebuild-secret'));
    }
    const response = await app.inject({
      method: 'POST', url: `/api/oauth/sessions/${start.sessionId}/callbacks`, payload: { callbackUrl: manual.callbackUrl },
    });
    const saved = await getRequiredRow(db.select().from(schema.accounts));
    expect(saved).toMatchObject({ status: target ? 'active' : 'disabled', accessToken: 'renewed' });
    expect(response.statusCode).toBe(200);
    const poll = await app.inject({ method: 'GET', url: `/api/oauth/sessions/${start.sessionId}` });
    expect(response.json()).toEqual(poll.json());
    expect(poll.json()).toMatchObject({ status: 'error', recovery: {
      accountId: saved.id, identityRevision: saved.identityRevision, created: !target, sessionInvalid: false,
    } });
    expect(poll.body).not.toContain(state);
    expect(poll.body).not.toMatch(/secret|renewed|rotated/);
    const snapshot = sessions.getOauthSessionSnapshot(start.sessionId);
    expect(adminAccountSchemas.getOAuthSession.response.parse(snapshot)).toEqual(snapshot);
    expect(snapshot).toMatchObject({ status: 'error', code: 'authorization_failed' });
    expect(snapshot).not.toHaveProperty('accountId');
    expect(snapshot).not.toHaveProperty('error');

    // 同代次也要核对实际主体，并且不能再提示启用已经启用的连接。
    await db.update(schema.accounts).set(target ? { oauthProjectId: 'changed' } : { status: 'active' }).run();
    const changed = await app.inject({ method: 'GET', url: `/api/oauth/sessions/${start.sessionId}` });
    expect(changed.json()).not.toHaveProperty('recovery');
    expect(changed.json().code).toBe('identity_conflict');
  });

  it('换新后另一身份接管连接时，回调仍报告冲突，不给出启用提示或连接编号', async () => {
    const { db, schema } = database;
    const start = await oauth.startOauthSession({ provider: 'codex' });
    renewOnQuotaRead();
    mocks.refresh.mockImplementationOnce(async (accountId) => {
      await oauth.syncOauthConnectionQuota(accountId, 1);
      await db.update(schema.accounts).set({ oauthAccountKey: 'other', accessToken: 'other-secret' }).run();
      return { status: 'failed', errorMessage: 'discovery-secret' };
    });
    await expect(oauth.handleOauthCallback({ provider: 'codex', state: callback(start).state, code: 'code-secret' }))
      .rejects.toMatchObject({ statusCode: 409, message: 'OAuth 连接身份已变更' });
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({ status: 'error', code: 'identity_conflict' });
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toMatchObject({ code: 'identity_conflict' });
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ status: 'active', accessToken: 'other-secret' });
  });

  it.each(['回滚后重建路由期间', '首次查询后'] as const)('%s确认另一身份，旧回调不再提示启用该编号', async (when) => {
    const { db, schema } = database;
    const app = await createRouteApp((await import('../../routes/api/oauth.js')).oauthRoutes,
      (await import('../../routes/api/adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
    const start = await oauth.startOauthSession({ provider: 'codex' });
    const { manual } = callback(start);
    renewOnQuotaRead();
    mocks.refresh.mockImplementationOnce(async (id) => {
      await oauth.syncOauthConnectionQuota(id, 1);
      return { status: 'failed' };
    });
    const rebuilding = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    mocks.rebuild.mockImplementationOnce(() => { rebuilding.resolve(); return release.promise; });
    const url = `/api/oauth/sessions/${start.sessionId}`;
    const poll = async () => (await app.inject({ method: 'GET', url })).json();
    const pending = app.inject({
      method: 'POST', url: url + '/callbacks', payload: { callbackUrl: manual.callbackUrl },
    }).then((response) => response);
    await rebuilding.promise;
    try {
      const account = await getRequiredRow(db.select().from(schema.accounts));
      expect(account.status).toBe('disabled');
      const change = await oauth.startOauthSession({
        provider: 'codex',
        identityChange: { accountId: account.id, siteId: account.siteId, expectedRevision: 1, adminToken: 'admin-secret' },
      });
      mocks.exchange.mockResolvedValueOnce({ ...credentials, accountId: 'user-b', accessToken: 'changed' });
      expect((await oauth.submitOauthCallback(callback(change).manual)).status).toBe('prepared');
      if (when === '首次查询后') {
        release.resolve();
        const { recovery } = (await pending).json();
        expect(recovery).toMatchObject({ created: true, accountId: account.id, identityRevision: account.identityRevision });
        expect((await poll()).recovery).toEqual(recovery);
      }
      await oauth.confirmOauthIdentityChange(change.sessionId, 'admin-secret');
      if (when === '首次查询后') {
        const stale = await app.inject({
          method: 'POST', url: '/api/trpc/accounts.edit',
          payload: { id: account.id, status: 'active', expectedIdentityRevision: account.identityRevision },
        });
        expect(stale.statusCode).toBe(409);
      }
    } finally {
      release.resolve();
    }
    const response = await pending;
    if (when === '回滚后重建路由期间') {
      expect(response.statusCode).toBe(409);
      expect(response.json().code).toBe('OAUTH_CONFLICT');
      expect(sessions.getOauthSessionSnapshot(start.sessionId)).toMatchObject({ code: 'identity_conflict' });
    }
    const result = await poll();
    expect(result.code).toBe('identity_conflict');
    expect(result).not.toHaveProperty('recovery');
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ oauthAccountKey: 'user-b', status: 'disabled' });
  });

  it.each(['浏览器', '回环'] as const)('%s自动回调跨过期限，只在管理端查询或订阅中保留有时限的恢复提示', async (entry) => {
    const { db, schema } = database;
    const app = await createRouteApp((await import('../../routes/api/oauth.js')).oauthRoutes,
      (await import('../../routes/api/adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
    const local = await import('./localCallbackServer.js');
    const loopback = entry === '回环'
      ? await local.startOAuthLoopbackCallbackServer('codex', { host: '127.0.0.1', port: 0 }) : null;
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const start = await oauth.startOauthSession({ provider: 'codex', proxyUrl: 'http://localhost:9001' });
      const { state, manual } = callback(start);
      const deadline = new Date(sessions.getOauthSessionSnapshot(start.sessionId)!.expiresAt);
      const url = `/api/oauth/sessions/${start.sessionId}`;
      const poll = () => app.inject({ method: 'GET', url });
      renewOnQuotaRead();
      let during: string | undefined;
      const { config } = await import('../../config.js');
      const stream = () => app.inject({
        headers: { authorization: 'Bearer ' + config.authToken, accept: 'text/event-stream' },
        url: '/api/trpc/oauth.watch?input=' + encodeURIComponent(JSON.stringify({ sessionId: start.sessionId })),
      }).then(response => response.body);
      let waiting: Promise<string> | undefined;
      mocks.refresh.mockImplementationOnce(async (id) => {
        await oauth.syncOauthConnectionQuota(id, 1);
        vi.setSystemTime(deadline);
        // 到期清理也可能由另一个会话触发。管理端若在此时拿到 404 就会提前结束等待。
        sessions.createOauthSession({ provider: 'codex', redirectUri: provider.loopback.redirectUri });
        during = (await poll()).json().status;
        waiting = stream();
        await vi.waitFor(() => expect(sessions.getOauthSessionStats().listeners).toBe(1));
        return { status: 'success' };
      });
      const query = new URL(manual.callbackUrl).search;
      const html = loopback
        ? await (await fetch(loopback.origin + loopback.path + query)).text()
        : (await app.inject({ method: 'GET', url: '/api/oauth/callback/codex' + query })).body;
      expect(html).toContain('OAuth 授权失败，请返回 Metapi 的「OAuth 管理」');
      expect(html).not.toMatch(/启用|保留|连接 #|secret/);
      expect(html).not.toContain(state);
      const saved = await getRequiredRow(db.select().from(schema.accounts));
      expect(saved).toMatchObject({ status: 'disabled', accessToken: 'renewed' });
      const result = await poll();
      expect(result.statusCode).toBe(200);
      expect(result.json()).toMatchObject({
        provider: 'codex', sessionId: start.sessionId, expiresAt: deadline.toISOString(), status: 'error',
        recovery: { accountId: saved.id, created: true, sessionInvalid: true },
      });
      expect(result.body).not.toContain(state);
      expect(result.body).not.toMatch(/secret|renewed|rotated/);
      expect(during).toBe('pending');
      for (const body of [await waiting, await stream()]) {
        expect(body).toContain('"sessionInvalid":true');
        expect(body).not.toContain(state);
        expect(body).not.toMatch(/secret|renewed|rotated/);
      }
      expect(sessions.getOauthSessionStats()).toMatchObject({ listeners: 0, timers: 0 });
      expect(sessions.getOauthSession(state)).toBeNull();
      expect(sessions.getOauthSessionSnapshot(start.sessionId)).toBeNull();
      expect((await app.inject({ method: 'POST', url: url + '/callbacks', payload: { callbackUrl: manual.callbackUrl } })).statusCode).toBe(404);
      await expect(oauth.handleOauthCallback({ provider: 'codex', state, code: 'replay' })).rejects.toThrow();
      await expect(oauth.confirmOauthIdentityChange(start.sessionId, 'admin-secret')).rejects.toMatchObject({ statusCode: 404 });
      expect(mocks.exchange).toHaveBeenCalledOnce();
      expect((await poll()).json().recovery).toEqual(result.json().recovery);
      await db.update(schema.accounts).set({ identityRevision: saved.identityRevision + 1 }).where(eq(schema.accounts.id, saved.id)).run();
      const changed = await stream();
      expect(changed).toContain('"identity_conflict"');
      expect(changed).not.toMatch(/accountId|recovery|secret/);
      vi.setSystemTime(new Date(Date.parse(result.json().updatedAt) + 600_000));
      expect((await poll()).statusCode).toBe(404);
    } finally {
      if (loopback) await local.stopOAuthLoopbackCallbackServers();
    }
  });

  it('重启清除授权会话后，不重放回调，核对列表中的停用连接即可继续保存', async () => {
    const app = await createRouteApp(
      (await import('../../routes/api/adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc,
    );
    const start = await oauth.startOauthSession({ provider: 'codex' });
    const { state, manual } = callback(start);
    renewOnQuotaRead();
    mocks.refresh.mockImplementationOnce(async (id) => {
      await oauth.syncOauthConnectionQuota(id, 1);
      return { status: 'failed' };
    });
    await expect(oauth.handleOauthCallback({ provider: 'codex', state, code: 'code-secret' })).rejects.toThrow(disabledConnectionHint);
    sessions.shutdownOauthSessions();

    const url = `/api/oauth/sessions/${start.sessionId}`;
    const poll = await app.inject({ method: 'GET', url });
    const replay = await app.inject({ method: 'POST', url: url + '/callbacks', payload: { callbackUrl: manual.callbackUrl } });
    for (const response of [poll, replay]) {
      expect(response.statusCode).toBe(404);
      expect(response.json()).toEqual({ code: 'OAUTH_NOT_FOUND', message: `OAuth 会话不存在或已过期，服务重启后也无法继续原会话。${disabledConnectionHint}` });
    }
    expect(mocks.exchange).toHaveBeenCalledOnce();
    const list = await app.inject({ method: 'GET', url: '/api/oauth/connections' });
    expect(list.json()).toMatchObject({
      total: 1, items: [{ provider: 'codex', accountKey: 'user-a', accountStatus: 'disabled', identityRevision: 1 }],
    });
    const { accountId, identityRevision } = list.json().items[0];
    const saved = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit',
      payload: { id: accountId, status: 'active', expectedIdentityRevision: identityRevision },
    });
    expect(saved.statusCode).toBe(200);
    const { db, schema } = database;
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ id: accountId, status: 'active', accessToken: 'renewed' }]);
  });

  it('未换新时删除失败的新连接，不能用上游文本伪造已保留提示', async () => {
    const start = await oauth.startOauthSession({ provider: 'codex' });
    mocks.refresh.mockResolvedValueOnce({
      status: 'failed', errorMessage: `OAuth 授权未完成，连接 #99 已保留换新后的凭据并停用。${disabledConnectionHint}`,
    });
    await expect(oauth.handleOauthCallback({ provider: 'codex', state: callback(start).state, code: 'code-secret' }))
      .rejects.toMatchObject({ message: 'OAuth 授权失败' });
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({ status: 'error', code: 'authorization_failed' });
    expect(await database.db.select().from(database.schema.accounts).all()).toEqual([]);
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
    renewOnQuotaRead(accessToken);
    let quota: Awaited<ReturnType<typeof oauth.syncOauthConnectionQuota>> | undefined;
    mocks.rebuild.mockImplementationOnce(async () => {
      const active = await getRequiredRow(db.select().from(schema.accounts));
      quota = await oauth.syncOauthConnectionQuota(active.id, active.identityRevision);
      vi.setSystemTime(new Date(expiresAt));
    });
    await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toMatchObject({
      statusCode: 409, message: expect.stringContaining(target ? '原有设置和模型已恢复' : disabledConnectionHint),
    });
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

  it.each(['原身份', '又换了凭据', '只换了刷新令牌', '换绑', '变更项目', '上游返回另一账号'] as const)(
    '第二次额度换新已发出，晚于保留新凭据的回滚返回（%s）', async (change) => {
      const { db, schema } = database;
      const { account } = await fixture();
      const read = () => getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
      const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1, proxyUrl: null });
      const issued = Promise.withResolvers<void>();
      const exchange = Promise.withResolvers<OAuthProviderExchangeResult>();
      renewOnQuotaRead();
      mocks.renew.mockImplementationOnce(() => { issued.resolve(); return exchange.promise; });
      fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
        .mockResolvedValueOnce(Response.json({ rate_limit: { primary_window: { used_percent: 8, limit_window_seconds: 18000 } } }));
      let quota: Promise<unknown> | undefined;
      mocks.rebuild.mockImplementationOnce(async () => {
        await oauth.syncOauthConnectionQuota(account.id, 2);
        quota = oauth.syncOauthConnectionQuota(account.id, 2).catch(() => null);
        await issued.promise;
        throw new Error('rebuild-secret');
      });
      await expect(oauth.submitOauthCallback(callback(start).manual)).rejects.toThrow('原有设置和模型已恢复');
      expect(mocks.renew).toHaveBeenLastCalledWith(expect.objectContaining({ refreshToken: 'rotated' }));
      const restored = await read();
      expect(restored).toMatchObject({ status: 'active', identityRevision: 3, accessToken: 'renewed' });
      if (change === '又换了凭据') {
        mocks.renew.mockResolvedValueOnce({ accountId: 'user-a', accessToken: 'newer', refreshToken: 'newer-refresh' });
        await oauthCredentials.refreshOauthAccessToken(account.id, 3);
      } else if (change === '只换了刷新令牌') {
        assert(typeof restored.extraConfig === 'string');
        const config = JSON.parse(restored.extraConfig);
        config.oauth.refreshToken = 'newer-refresh';
        await db.update(schema.accounts).set({ extraConfig: JSON.stringify(config) }).run();
      } else if (change === '换绑') {
        await db.update(schema.accounts).set({ identityRevision: 4, oauthAccountKey: 'other' }).run();
      } else if (change === '变更项目') {
        await db.update(schema.accounts).set({ oauthProjectId: 'other' }).run();
      }
      const before = await read();
      exchange.resolve({ accountId: change === '上游返回另一账号' ? 'other' : 'user-a', accessToken: 'second', refreshToken: 'second-refresh' });
      const result = await quota;
      const latest = await read();
      if (change !== '原身份') {
        expect(latest).toEqual(before);
        expect(result).not.toEqual({ status: 'completed' });
        return;
      }
      expect(result).toEqual({ status: 'completed' });
      expect(latest).toMatchObject({ identityRevision: 3, accessToken: 'second', status: 'active' });
      expect(parseStoredJson(latest.extraConfig)).toMatchObject({
        proxyUrl: 'http://localhost:9000', oauth: { refreshToken: 'second-refresh' },
      });
    },
  );

  const firstProxy = 'http://localhost:9001';
  const secondProxy = 'http://localhost:9002';
  const importData = { type: 'codex', account_id: 'user-a', access_token: 'first', refresh_token: 'imported' };

  async function pauseFirstImport() {
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    mocks.refresh.mockImplementationOnce(async () => {
      started.resolve();
      await release.promise;
      return { status: 'success' };
    });
    const first = oauth.importOauthConnectionsFromNativeJson({ data: importData, proxyUrl: firstProxy });
    await started.promise;
    return async () => {
      release.resolve();
      await expect(first).rejects.toMatchObject({ statusCode: 409 });
    };
  }

  it.each([
    {
      step: '确认第一次的暂存地址后只改开关',
      before: { proxyUrl: firstProxy }, next: {}, after: { useSystemProxy: true },
      expected: { proxyUrl: firstProxy, useSystemProxy: true },
    },
    {
      step: '第二次暂存不同地址后只确认开关',
      before: { proxyUrl: firstProxy }, next: { proxyUrl: secondProxy, useSystemProxy: true }, after: { useSystemProxy: true },
      expected: { proxyUrl: firstProxy, useSystemProxy: true },
    },
    {
      step: '清空地址后又暂存另一地址',
      before: { proxyUrl: null }, next: { proxyUrl: secondProxy, useSystemProxy: true }, after: null,
      expected: { proxyUrl: null, useSystemProxy: false },
    },
    {
      step: '两次确认各自的暂存地址，只有第一次保存开关',
      before: { proxyUrl: firstProxy, useSystemProxy: true }, next: { proxyUrl: secondProxy, useSystemProxy: false }, after: { proxyUrl: secondProxy },
      expected: { proxyUrl: secondProxy, useSystemProxy: true },
    },
    {
      step: '两次暂存都未手动保存',
      before: null, next: { proxyUrl: secondProxy, useSystemProxy: true }, after: null,
      expected: { proxyUrl: 'http://localhost:9000', useSystemProxy: false },
    },
  ])('替代导入失败时逐项恢复代理设置（$step）', async ({ before, next, after, expected }) => {
    const { db, schema } = database;
    const { account } = await fixture();
    const read = () => getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    const finishFirst = await pauseFirstImport();
    let restored;
    try {
      if (before) await oauth.updateOauthConnectionProxySettings({
        accountId: account.id, expectedIdentityRevision: (await read()).identityRevision, ...before,
      });
      mocks.refresh.mockImplementationOnce(async () => {
        if (after) await oauth.updateOauthConnectionProxySettings({
          accountId: account.id, expectedIdentityRevision: (await read()).identityRevision, ...after,
        });
        return { status: 'failed', errorMessage: 'fixture catalog failed' };
      });
      await expect(oauth.importOauthConnectionsFromNativeJson({
        data: { ...importData, access_token: 'second' }, ...next,
      })).rejects.toThrow('fixture catalog failed');
      restored = await read();
    } finally {
      await finishFirst();
    }
    expect(await read()).toEqual(restored);
    expect(restored).toMatchObject({ status: 'active', identityRevision: 4, accessToken: account.accessToken });
    expect(parseStoredJson(restored.extraConfig)).toMatchObject({ ...expected, oauth: { refreshToken: 'original-refresh' } });
  });

  it('替代导入失败时保留新连接换新的凭据和此前确认的代理地址', async () => {
    const { db, schema } = database;
    const finishFirst = await pauseFirstImport();
    try {
      const account = await getRequiredRow(db.select().from(schema.accounts));
      await oauth.updateOauthConnectionProxySettings({
        accountId: account.id, expectedIdentityRevision: account.identityRevision, proxyUrl: firstProxy,
      });
      renewOnQuotaRead();
      mocks.rebuild.mockImplementationOnce(async () => {
        await oauth.syncOauthConnectionQuota(account.id, account.identityRevision);
        throw new Error('fixture rebuild failed');
      });
      const app = await createRouteApp((await import('../../trpc/index.js')).registerAdminRpc);
      const result = await app.inject({
        method: 'POST', url: '/api/trpc/oauth.import', payload: { data: importData, proxyUrl: secondProxy },
      });
      expect(result.json().error.message).toContain(disabledConnectionHint);
      expect(result.body).not.toMatch(/fixture rebuild failed|renewed|rotated/);
    } finally {
      await finishFirst();
    }
    const saved = await getRequiredRow(db.select().from(schema.accounts));
    expect(saved).toMatchObject({ status: 'disabled', identityRevision: 1, accessToken: 'renewed' });
    expect(parseStoredJson(saved.extraConfig)).toMatchObject({ proxyUrl: firstProxy, oauth: { refreshToken: 'rotated' } });
  });

  it('Codex 导入重建失败时保留激活前的代理更新和激活后的停用', async () => {
    const { db, schema } = database;
    const { account } = await fixture();
    mocks.refresh.mockImplementationOnce(async () => {
      const current = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
      await oauth.updateOauthConnectionProxySettings({ accountId: account.id, expectedIdentityRevision: current.identityRevision, proxyUrl: 'http://localhost:9002' });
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
    const saved = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    expect(saved).toMatchObject({ status: 'disabled', accessToken: account.accessToken, identityRevision: 3 });
    expect(parseStoredJson(saved.extraConfig)).toMatchObject({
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
