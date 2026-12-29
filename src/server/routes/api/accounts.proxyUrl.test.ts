import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  login: vi.fn(), verifyToken: vi.fn(), getModels: vi.fn(), getApiTokens: vi.fn(), getApiToken: vi.fn(),
  diagnose: vi.fn(), background: vi.fn(), converge: vi.fn(),
  dispatcherUrls: new WeakMap<object, string>(),
}));
vi.mock('undici', async () => {
  const actual = await vi.importActual<typeof import('undici')>('undici');
  return { ...actual, ProxyAgent: class extends actual.ProxyAgent {
    constructor(url: string) { super(url); mocks.dispatcherUrls.set(this, url); }
  } };
});
vi.mock('../../services/platforms/index.js', () => ({ getAdapter: () => mocks }));
vi.mock('../../services/accountMutationWorkflow.js', () => ({
  convergeAccountMutation: mocks.converge, rebuildRoutesBestEffort: vi.fn(),
}));
vi.mock('../../services/backgroundTaskService.js', () => ({ startBackgroundTask: mocks.background }));
vi.mock(import('../../services/accountVerificationDiagnostics.js'), async (load) => ({
  ...await load(), diagnoseAccountVerificationFailure: mocks.diagnose,
}));

describe('account creation proxy configuration', () => {
  let app: FastifyInstance;
  let database: typeof import('../../db/index.js');
  let proxy: typeof import('../../services/siteProxy.js');
  let siteId: number;
  let requestId = 0;
  const proxyUrl = 'http://127.0.0.1:17991';
  const siteProxy = { proxyUrl: 'http://127.0.0.1:17992' };

  beforeAll(async () => {
    database = await migrateTestDb();
    proxy = await import('../../services/siteProxy.js');
    const { adminHttpRoutes } = await import('./adminHttp.js');
    app = await createRouteApp(adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    vi.clearAllMocks();
    await database.db.delete(database.schema.accounts).run();
    await database.db.delete(database.schema.sites).run();
    const site = await database.db.insert(database.schema.sites).values({
      name: 'Proxy test', url: 'https://account-proxy.example.test', platform: 'openai', ...siteProxy,
    }).returning().get();
    siteId = site.id;
    mocks.background.mockReturnValue({ task: { id: 'proxy-init-task' } });
    mocks.converge.mockResolvedValue({ refreshedBalance: true, refreshedModels: true, rebuiltRoutes: true });
    mocks.getApiTokens.mockResolvedValue([]); mocks.getApiToken.mockResolvedValue(null);
  });

  function request(url: string, payload: Record<string, unknown>) {
    requestId += 1;
    return app.inject({ method: 'POST', url, remoteAddress: `198.51.100.${requestId}`, payload: { siteId, ...payload } });
  }

  function expectAccountProxy() {
    const dispatcher = proxy.withSiteRecordProxyRequestInit(siteProxy).dispatcher!;
    expect(mocks.dispatcherUrls.get(dispatcher)).toBe(proxyUrl);
  }

  it.each(['session', 'apikey'])('uses and persists the chosen proxy for %s verification and creation', async (credentialMode) => {
    mocks.verifyToken.mockImplementation(async () => { expectAccountProxy(); return { tokenType: 'session', platformUserId: 5566, userInfo: { username: 'alice_999' } }; });
    mocks.getModels.mockImplementation(async () => { expectAccountProxy(); return ['test-model']; });
    const payload = { accessToken: 'fixture-key', credentialMode, proxyUrl: ` ${proxyUrl} ` };

    const verification = await request('/api/account-verifications', payload);
    expect(verification.statusCode).toBe(200);
    expect(verification.json()).toMatchObject({ verified: true, credentialMode });
    const creation = await request('/api/accounts', payload);
    expect(creation.statusCode).toBe(201);
    expect(creation.body).not.toContain(proxyUrl);
    expect(JSON.parse((await database.db.select().from(database.schema.accounts).get()).extraConfig)).toMatchObject({ proxyUrl, credentialMode });
    if (credentialMode === 'session') expect(JSON.parse((await database.db.select().from(database.schema.accounts).get()).extraConfig).platformUserId).toBe(5566);

    if (credentialMode === 'session') {
      mocks.getApiTokens.mockImplementation(async () => { expectAccountProxy(); return []; });
      const initialize = mocks.background.mock.calls[0][1] as () => Promise<unknown>;
      await initialize();
      expect(mocks.getApiTokens).toHaveBeenCalled();
    }
  });

  it('uses the chosen proxy for password login and initial token discovery', async () => {
    mocks.login.mockImplementation(async () => { expectAccountProxy(); return { success: true, accessToken: 'session' }; });
    mocks.getApiToken.mockImplementation(async () => { expectAccountProxy(); return null; });
    mocks.getApiTokens.mockImplementation(async () => { expectAccountProxy(); return []; });
    const response = await request('/api/trpc/accounts.login', { username: 'alice', password: 'fixture-password', proxyUrl });
    expect(response.statusCode).toBe(200);
    expect(response.json().result.data.success).toBe(true);
    expect(JSON.parse((await database.db.select().from(database.schema.accounts).get()).extraConfig)).toMatchObject({ proxyUrl });
  });

  it('uses the chosen proxy when diagnosing verification failure', async () => {
    mocks.verifyToken.mockResolvedValue({ tokenType: 'unknown' });
    mocks.diagnose.mockImplementation(async (options) => {
      expect(mocks.dispatcherUrls.get(options.requestInit({}, undefined).dispatcher)).toBe(proxyUrl);
      return { reason: 'shield-blocked' };
    });
    const response = await request('/api/account-verifications', { accessToken: 'fixture-key', credentialMode: 'session', proxyUrl });
    expect(response.json()).toMatchObject({ verified: false, reason: 'shield-blocked' });
    expect(mocks.diagnose).toHaveBeenCalledOnce();
  });

  it.each(['/api/accounts', '/api/account-verifications', '/api/trpc/accounts.login'])('rejects invalid proxy before sending credentials through %s', async (url) => {
    const response = await request(url, { ...(url.endsWith('login') ? { username: 'alice', password: 'fixture-password' } : { accessToken: 'fixture-key', credentialMode: 'session' }), proxyUrl: 'file:///tmp/proxy' });
    expect(response.statusCode).toBe(400);
    expect(response.body).not.toContain('file:///');
    expect(mocks.verifyToken).not.toHaveBeenCalled(); expect(mocks.login).not.toHaveBeenCalled();
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(0);
  });

  it('keeps site proxy inheritance when no account proxy is supplied', async () => {
    mocks.verifyToken.mockImplementation(async () => {
      expect(mocks.dispatcherUrls.get(proxy.withSiteRecordProxyRequestInit(siteProxy).dispatcher!)).toBe(siteProxy.proxyUrl);
      return { tokenType: 'session' };
    });
    const response = await request('/api/accounts', { accessToken: 'fixture-key', credentialMode: 'session' });
    expect(response.statusCode).toBe(201);
    expect(JSON.parse((await database.db.select().from(database.schema.accounts).get()).extraConfig).proxyUrl).toBeUndefined();
  });
});
