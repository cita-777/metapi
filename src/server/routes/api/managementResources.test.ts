import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const convergence = vi.hoisted(() => vi.fn());
vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    platformName: 'new-api',
    verifyToken: async () => ({ tokenType: 'session', userInfo: { username: 'upstream' } }),
    getModels: async () => ['gpt-real'],
    login: async () => ({ success: true, accessToken: 'password-login-secret' }),
    getApiToken: async () => null,
    getApiTokens: async () => [],
  }),
}));
vi.mock('../../services/backgroundTaskService.js', async original => ({
  ...await original<typeof import('../../services/backgroundTaskService.js')>(),
  startBackgroundTask: () => ({ task: { id: 'fixture-initialization' } }),
}));
vi.mock('../../services/accountMutationWorkflow.js', () => ({
  convergeAccountMutation: (...args: unknown[]) => convergence(...args),
  rebuildRoutesBestEffort: async () => true,
}));

let database: typeof import('../../db/index.js');
let app: FastifyInstance;
const headers = { authorization: 'Bearer management-fixture' };
beforeAll(async () => {
  vi.stubEnv('AUTH_TOKEN', 'management-fixture');
  database = await migrateTestDb();
  const { authMiddleware } = await import('../../middleware/auth.js');
  const { createAdminAuthHook } = await import('../../middleware/apiPath.js');
  const { isPublicApiRoute } = await import('../../desktop.js');
  app = await createRouteApp(async (server) => {
    server.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
    await server.register((await import('./sites.js')).sitesRoutes);
    await server.register((await import('./accounts.js')).accountsRoutes);
    await server.register((await import('./downstreamApiKeys.js')).downstreamApiKeysRoutes);
    await server.register((await import('./accountTokens.js')).accountTokensRoutes);
    await server.register((await import('../../trpc/index.js')).registerAdminRpc);
    await server.register((await import('./settings.js')).settingsRoutes);
  });
});
beforeEach(async () => {
  convergence.mockReset().mockResolvedValue({});
  await database.db.delete(database.schema.adminSnapshots).run();
  await database.db.delete(database.schema.tokenRoutes).run();
  await database.db.delete(database.schema.accounts).run();
  await database.db.delete(database.schema.sites).run();
  await database.db.delete(database.schema.downstreamApiKeys).run();
  (await import('../../services/snapshotCacheService.js')).clearSnapshotCache();
});
afterAll(() => vi.unstubAllEnvs());

describe('management resource projections', () => {
  it('订阅身份仅记录在连接配置中时，账号列表与站点汇总使用同一归属', async () => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'Claude', url: 'https://api.anthropic.com', platform: 'claude',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'subscription', accessToken: 'fixture-secret',
      extraConfig: JSON.stringify({ credentialMode: 'session', oauth: { provider: 'claude', accountKey: 'fixture' } }),
    }).returning().get();
    const sites = await app.inject({ url: '/api/sites?view=management', headers });
    const accounts = await app.inject({ url: '/api/accounts?view=management', headers });
    expect(sites.json()).toMatchObject([{ id: site.id, oauthAccountCount: 1, preserveOriginalContent: false }]);
    expect(accounts.json()).toMatchObject({ accounts: [{ id: account.id, oauthProvider: 'claude' }] });
    expect(accounts.body).not.toContain('fixture-secret');
  });

  it('persists probe and endpoint controls on creation and exposes editable non-secret settings', async () => {
    const response = await app.inject({ method: 'POST', url: '/api/sites?view=management', headers, payload: {
      name: 'Configured site', platform: 'new-api', url: 'https://configured.example.test',
      customHeadersOverrideRequestHeaders: true, preserveOriginalContent: true, postRefreshProbeEnabled: true,
      postRefreshProbeModel: 'gpt-real', postRefreshProbeScope: 'all', postRefreshProbeLatencyThresholdMs: 1200,
      apiEndpoints: [{ url: 'https://fallback.example.test', enabled: false, sortOrder: 0 }],
    } });
    expect(response.statusCode, response.body).toBe(200);
    const sites = await app.inject({ url: '/api/sites?view=management', headers });
    expect(sites.json()).toMatchObject([{
      id: response.json().id, customHeadersOverrideRequestHeaders: true, preserveOriginalContent: true, postRefreshProbeEnabled: true,
      postRefreshProbeModel: 'gpt-real', postRefreshProbeScope: 'all', postRefreshProbeLatencyThresholdMs: 1200,
      checkinDetection: null, apiEndpoints: [{ url: 'https://fallback.example.test', enabled: false }],
    }]);
    const url = '/api/sites/' + response.json().id;
    const renamed = await app.inject({ method: 'PUT', url: url + '?scope=ordinary', headers, payload: { name: 'Renamed' } });
    expect(renamed.statusCode, renamed.body).toBe(200);
    expect((await app.inject({ url: url + '?view=management', headers })).json()).toMatchObject({
      name: 'Renamed', preserveOriginalContent: true,
    });
    const invalid = await app.inject({ method: 'PUT', url, headers, payload: { preserveOriginalContent: 'true' } });
    expect(invalid.statusCode).toBe(400);
    const updated = await app.inject({ method: 'PUT', url, headers, payload: { preserveOriginalContent: false } });
    expect(updated.statusCode).toBe(200);
    expect((await app.inject({ url: '/api/sites', headers })).json()).toMatchObject([{ preserveOriginalContent: false }]);
  });

  it('lists safe site and account fields without credentials, and keeps notes independent of upstream username', async () => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'new-api', url: 'https://site.example.test', apiKey: 'site-secret', proxyUrl: 'http://u:proxy-secret@localhost:8080', customHeaders: '{"Authorization":"header-secret"}' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, username: 'upstream', accessToken: 'access-secret', apiToken: 'api-secret', extraConfig: '{"credentialMode":"session","displayName":"Visible name","note":"Saved note","oauth":{"refreshToken":"refresh-secret"}}' }).returning().get();
    const sites = await app.inject({ url: '/api/sites?view=management', headers });
    expect(sites.statusCode).toBe(200);
    expect(sites.json()).toMatchObject([{ id: site.id, accountCount: 1, hasProxy: true, hasCustomHeaders: true }]);
    expect(sites.body).not.toContain('secret');
    const accounts = await app.inject({ url: '/api/accounts?view=management', headers });
    expect(accounts.json()).toMatchObject({ accounts: [{ id: account.id, displayName: 'Visible name', note: 'Saved note', balance: null, identityRevision: 1 }] });
    expect(accounts.body).not.toContain('secret');
    const update = await app.inject({ method: 'PUT', url: `/api/accounts/${account.id}?view=management`, headers, payload: { displayName: 'New display', note: 'New note' } });
    expect(update.statusCode).toBe(200);
    expect(update.json()).toEqual({ success: true, id: account.id, identityRevision: 1 });
    expect(update.body).not.toContain('secret');
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved.username).toBe('upstream');
    expect(JSON.parse(saved.extraConfig)).toMatchObject({ displayName: 'New display', note: 'New note', oauth: { refreshToken: 'refresh-secret' } });
  });

  it('reads legacy site and account edits through the management view and reads management edits back', async () => {
    const site = await app.inject({
      method: 'POST', url: '/api/sites', headers,
      payload: { name: 'Before', platform: 'new-api', url: 'https://shared.example.test', customHeaders: { 'X-Fixture': 'site-setting' } },
    });
    expect(site.statusCode, site.body).toBe(200);
    const siteId = site.json().id;
    const managementSites = await app.inject({ url: '/api/sites?view=management', headers });
    expect(managementSites.json()).toMatchObject([{ id: siteId, name: 'Before', hasCustomHeaders: true }]);
    expect(managementSites.body).not.toContain('site-setting');

    const detail = await app.inject({ url: `/api/sites/${siteId}?view=management`, headers });
    expect(detail.json()).toEqual(managementSites.json()[0]);

    const renamed = await app.inject({
      method: 'PUT', url: `/api/sites/${siteId}?view=management`, headers, payload: { name: 'After' },
    });
    expect(renamed.json()).toEqual({ success: true, id: siteId });
    const legacySites = await app.inject({ url: '/api/sites', headers });
    expect(legacySites.json()).toMatchObject([{ id: siteId, name: 'After', customHeaders: expect.stringContaining('site-setting') }]);

    const created = await app.inject({
      method: 'POST', url: '/api/accounts', headers,
      payload: { siteId, accessToken: 'session-fixture', credentialMode: 'session' },
    });
    expect(created.statusCode, created.body).toBe(200);
    expect(created.json()).toMatchObject({ accessToken: 'session-fixture', username: 'upstream' });
    const accountId = created.json().id;
    const updated = await app.inject({
      method: 'PUT', url: `/api/accounts/${accountId}?view=management`, headers,
      payload: { note: 'Shared note', isPinned: true, expectedIdentityRevision: 1 },
    });
    expect(updated.json()).toEqual({ success: true, id: accountId, identityRevision: 1 });
    const accounts = await app.inject({ url: '/api/accounts?refresh=1', headers });
    expect(accounts.json()).toMatchObject({
      accounts: [{ id: accountId, username: 'upstream', isPinned: true, extraConfig: expect.stringContaining('Shared note') }],
      sites: [{ id: siteId }],
    });
    const legacyEdit = await app.inject({
      method: 'PUT', url: `/api/accounts/${accountId}`, headers, payload: { isPinned: false },
    });
    expect(legacyEdit.json()).toMatchObject({ id: accountId, isPinned: false });
    const management = await app.inject({ url: '/api/accounts?view=management', headers });
    expect(management.json()).toMatchObject({ accounts: [{ id: accountId, isPinned: false, note: 'Shared note' }] });
    expect(management.body).not.toContain('session-fixture');
  });

  it('uses the management route preset and token policy in a route linked to the same account', async () => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'Shared', platform: 'new-api', url: 'https://links.example.test',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'site-session' }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'Shared token', token: 'sk-link-fixture', enabled: true,
    }).returning().get();
    const edited = await app.inject({
      method: 'PUT', url: `/api/account-tokens/${token.id}?view=management`, headers,
      payload: { accountId: account.id, expectedRevision: token.revision, modelAllowlist: ['linked-model'] },
    });
    expect(edited.json()).toEqual({ success: true, id: token.id, accountId: account.id, revision: token.revision + 1 });
    const settings = await app.inject({
      method: 'PUT', url: '/api/settings/runtime?view=management', headers, payload: { defaultRoutePreset: 'stable' },
    });
    expect(settings.json()).toMatchObject({ success: true, defaultRoutePreset: 'stable' });
    const route = await app.inject({ method: 'POST', url: '/api/trpc/routes.create', headers, payload: { modelPattern: 'linked-*' } });
    const routeId = route.json().result.data.result.items[0].id;
    const channel = await app.inject({
      method: 'POST', url: '/api/trpc/routes.createChannels', headers,
      payload: { routeId, channels: [{ id: 1, accountId: account.id, tokenId: token.id, sourceModel: 'linked-model' }] },
    });
    expect(channel.statusCode, channel.body).toBe(200);
    const management = await app.inject({ url: '/api/trpc/routes.list', headers });
    expect(management.json().result.data).toMatchObject([{ id: routeId, routingStrategy: 'stable_first', channels: [{
      id: channel.json().result.data.channels[1].id, account: { id: account.id }, site: { id: site.id }, token: { id: token.id },
    }] }]);
    expect(management.body).not.toContain('site-session');
    const legacy = await app.inject({ url: `/api/account-tokens?accountId=${account.id}`, headers });
    expect(legacy.json()).toMatchObject([{ id: token.id, modelAllowlist: ['linked-model'] }]);
  });

  it.each(['/api/sites', '/api/accounts', '/api/account-tokens', '/api/trpc/routes.list', '/api/settings/runtime', '/api/downstream-keys'])('authenticates both representations of %s', async (url) => {
    for (const suffix of ['', '?view=management']) {
      expect((await app.inject({ url: url + suffix })).statusCode).toBe(401);
      expect((await app.inject({ url: url + suffix, headers: { authorization: 'Bearer invalid' } })).statusCode).toBe(403);
    }
  });

  it('persists initial disabled state before queuing initialization and omits secrets from creation result', async () => {
    const site = await database.db.insert(database.schema.sites).values({ name: 'fixture', platform: 'new-api', url: 'https://site.example.test' }).returning().get();
    const response = await app.inject({ method: 'POST', url: '/api/accounts?view=management', headers, payload: { siteId: site.id, accessToken: 'session-secret', credentialMode: 'session', status: 'disabled', displayName: 'Disabled connection', note: 'Wait for enable' } });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ success: true, identityRevision: 1, queued: true, jobId: 'fixture-initialization' });
    expect(response.body).not.toContain('session-secret');
    const saved = await database.db.select().from(database.schema.accounts).get();
    expect(saved.status).toBe('disabled');
    expect(JSON.parse(saved.extraConfig)).toMatchObject({ displayName: 'Disabled connection', note: 'Wait for enable' });
  });

  it('returns the committed revision for password creation without exposing the credential', async () => {
    const site = await database.db.insert(database.schema.sites).values({ name: 'fixture', platform: 'new-api', url: 'https://site.example.test' }).returning().get();
    const response = await app.inject({ method: 'POST', url: '/api/accounts/login?view=management', headers, payload: { siteId: site.id, username: 'upstream', password: 'fixture-password', isPinned: true, sortOrder: 8, unitCost: 0.5 } });
    expect(response.statusCode).toBe(200);
    const saved = await database.db.select().from(database.schema.accounts).get();
    expect(response.json()).toMatchObject({ success: true, account: { id: saved.id, identityRevision: saved.identityRevision } });
    expect(response.body).not.toContain('password-login-secret');
    expect(response.json()).not.toHaveProperty('coverageRefresh');
    expect(saved).toMatchObject({ isPinned: true, sortOrder: 8, unitCost: 0.5 });
  });

  it('密码登录已创建连接但模型发现失败时，回执带上失败原因', async () => {
    const site = await database.db.insert(database.schema.sites).values({ name: 'fixture', platform: 'new-api', url: 'https://site.example.test' }).returning().get();
    convergence.mockResolvedValue({ modelRefreshResult: { status: 'failed', errorMessage: '模型获取失败（请求超时）' } });
    const response = await app.inject({ method: 'POST', url: '/api/accounts/login?view=management', headers, payload: { siteId: site.id, username: 'upstream', password: 'fixture-password' } });
    expect(response.json()).toMatchObject({ success: true, coverageRefresh: { refresh: [{ status: 'failed', errorMessage: '模型获取失败（请求超时）' }] } });
  });

  it('does not report a successful account update when it is deleted during convergence', async () => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'new-api', url: 'https://site.example.test' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'old-session' }).returning().get();
    convergence.mockImplementationOnce(async () => { await db.delete(schema.accounts).where(eq(schema.accounts.id, account.id)).run(); return {}; });
    const response = await app.inject({ method: 'PUT', url: `/api/accounts/${account.id}?view=management`, headers, payload: { note: 'new note', expectedIdentityRevision: 1 } });
    expect(response.statusCode).toBe(409);
    expect(response.json()).not.toMatchObject({ success: true });
  });

  it('keeps key list and normal update masked, reveals only on authenticated directed reads, and preserves zero budgets', async () => {
    const key = await database.db.insert(database.schema.downstreamApiKeys).values({ name: 'fixture', key: 'sk-super-secret-test', maxCost: 0 }).returning().get();
    const list = await app.inject({ url: '/api/downstream-keys?view=management', headers });
    expect(list.json()).toMatchObject({ items: [{ id: key.id, maxCost: 0 }] });
    expect(list.body).not.toContain('sk-super-secret-test');
    const changed = await app.inject({ method: 'PUT', url: `/api/downstream-keys/${key.id}?view=management`, headers, payload: { enabled: false } });
    expect(changed.statusCode).toBe(200);
    expect(changed.body).not.toContain('sk-super-secret-test');
    expect((await app.inject({ url: `/api/downstream-keys/${key.id}/value` })).statusCode).toBe(401);
    const reveal = await app.inject({ url: `/api/downstream-keys/${key.id}/value`, headers });
    expect(reveal.headers['cache-control']).toBe('no-store');
    expect(reveal.json()).toMatchObject({ key: 'sk-super-secret-test' });
    expect((await app.inject({ url: '/api/downstream-keys/999999/value', headers })).statusCode).toBe(404);
  });
});
