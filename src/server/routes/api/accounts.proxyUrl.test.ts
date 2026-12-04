import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
vi.mock('../../services/accountVerificationDiagnostics.js', () => ({ diagnoseAccountVerificationFailure: mocks.diagnose }));

describe('account creation proxy configuration', () => {
  let app: FastifyInstance;
  let database: typeof import('../../db/index.js');
  let proxy: typeof import('../../services/siteProxy.js');
  let dataDir: string;
  let siteId: number;
  let requestId = 0;
  const proxyUrl = 'http://127.0.0.1:17991';
  const siteProxy = { proxyUrl: 'http://127.0.0.1:17992' };

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-account-proxy-'));
    vi.stubEnv('DATA_DIR', dataDir); vi.stubEnv('DB_TYPE', 'sqlite'); vi.stubEnv('DB_URL', '');
    await import('../../db/migrate.js');
    database = await import('../../db/index.js');
    proxy = await import('../../services/siteProxy.js');
    const { accountsRoutes } = await import('./accounts.js');
    app = Fastify();
    await app.register(accountsRoutes);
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

  afterAll(async () => {
    await app?.close(); await database?.closeDbConnections();
    vi.unstubAllEnvs(); rmSync(dataDir, { recursive: true, force: true });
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

    const verification = await request('/api/accounts/verify-token', payload);
    expect(verification.statusCode).toBe(200);
    expect(verification.json()).toMatchObject({ success: true, tokenType: credentialMode });
    const creation = await request('/api/accounts', payload);
    expect(creation.statusCode).toBe(200);
    expect(JSON.parse(creation.json().extraConfig)).toMatchObject({ proxyUrl, credentialMode });
    if (credentialMode === 'session') expect(JSON.parse(creation.json().extraConfig).platformUserId).toBe(5566);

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
    const response = await request('/api/accounts/login', { username: 'alice', password: 'fixture-password', proxyUrl });
    expect(response.statusCode).toBe(200);
    expect(response.json().success).toBe(true);
    expect(JSON.parse(response.json().account.extraConfig)).toMatchObject({ proxyUrl });
  });

  it('uses the chosen proxy when diagnosing verification failure', async () => {
    mocks.verifyToken.mockResolvedValue({ tokenType: 'unknown' });
    mocks.diagnose.mockImplementation(async (options) => {
      expect(mocks.dispatcherUrls.get(options.requestInit({}, undefined).dispatcher)).toBe(proxyUrl);
      return { reason: 'shield-blocked' };
    });
    const response = await request('/api/accounts/verify-token', { accessToken: 'fixture-key', credentialMode: 'session', proxyUrl });
    expect(response.json()).toMatchObject({ success: false, shieldBlocked: true });
    expect(mocks.diagnose).toHaveBeenCalledOnce();
  });

  it.each(['/api/accounts', '/api/accounts/verify-token', '/api/accounts/login'])('rejects invalid proxy before sending credentials through %s', async (url) => {
    const response = await request(url, { accessToken: 'fixture-key', username: 'alice', password: 'fixture-password', proxyUrl: 'file:///tmp/proxy' });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ success: false, message: 'Invalid proxyUrl' });
    expect(mocks.verifyToken).not.toHaveBeenCalled(); expect(mocks.login).not.toHaveBeenCalled();
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(0);
  });

  it('keeps site proxy inheritance when no account proxy is supplied', async () => {
    mocks.verifyToken.mockImplementation(async () => {
      expect(mocks.dispatcherUrls.get(proxy.withSiteRecordProxyRequestInit(siteProxy).dispatcher!)).toBe(siteProxy.proxyUrl);
      return { tokenType: 'session' };
    });
    const response = await request('/api/accounts', { accessToken: 'fixture-key', credentialMode: 'session' });
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.json().extraConfig).proxyUrl).toBeUndefined();
  });
});
