import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import { isPublicApiRoute } from '../../src/server/desktop.js';
import { createAdminAuthHook } from '../../src/server/middleware/apiPath.js';
import type { WireCase } from './admin-http-contract.js';

// 先隔离配置再加载服务。即使开发者设置了 DB_URL 或通知地址，契约检查也只能使用临时库和回环上游。
export async function withSiteCases(app: FastifyInstance, verify: (cases: WireCase[]) => Promise<void>) {
  const dataDir = mkdtempSync(join(tmpdir(), 'metapi-admin-contract-'));
  const env = {
    DATA_DIR: dataDir, DB_TYPE: 'sqlite', DB_URL: '', DOTENV_CONFIG_PATH: '/dev/null',
    ADMIN_IP_ALLOWLIST: '', NOTIFY_ENABLED: 'false', AUTH_TOKEN: 'contract-admin',
  };
  const previous = new Map(Object.keys(env).map(key => [key, process.env[key]]));
  Object.assign(process.env, env);
  const mock = Fastify();
  let database: typeof import('../../src/server/db/index.js') | undefined;
  try {
    const { config } = await import('../../src/server/config.js');
    assert(config.dbType === 'sqlite' && !config.dbUrl && config.dataDir === dataDir && !config.notifyEnabled,
      '契约检查只能使用隔离的 SQLite 配置');
    await import('../../src/server/db/migrate.js');
    database = await import('../../src/server/db/index.js');
    const { authMiddleware } = await import('../../src/server/middleware/auth.js');
    app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
    let probes = 0;
    mock.get('/api/v1/auth/me', async () => ({ code: 0, data: { id: 42, username: 'test', balance: 1 } }));
    mock.get('/v1/models', async () => ({ data: [{ id: 'fixture' }] }));
    mock.get('/*', async () => ({ success: true, data: [] }));
    mock.post('/*', async (request, reply) => {
      probes++;
      if ((request.body as { model: string }).model === 'redirect-test') return reply.redirect('/must-not-replay', 307);
      return { id: 'local', choices: [{ message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }] };
    });
    const url = await mock.listen({ host: '127.0.0.1', port: 0 });
    const { db, schema } = database;
    await db.insert(schema.sites).values([
      { id: 1, name: 'Local', url, platform: 'openai' },
      { id: 2, name: 'Panel', url, platform: 'sub2api', checkinPreset: 'none' },
      { id: 3, name: 'Subscription', url: 'https://api.anthropic.com', platform: 'claude', status: 'disabled' },
      { id: 7, name: 'Local panel', url, platform: 'new-api' },
    ]).run();
    await db.insert(schema.accounts).values([
      { id: 1, siteId: 1, accessToken: '', apiToken: 'local-fixture-key', status: 'active' },
      { id: 3, siteId: 2, accessToken: 'old', username: 'test', status: 'disabled', extraConfig: '{"platformUserId":42}' },
      { id: 4, siteId: 3, accessToken: 'other-fixture-session', status: 'disabled', oauthProvider: 'claude' },
      { id: 2, siteId: 3, accessToken: 'local-fixture-session', status: 'disabled', oauthProvider: 'claude' },
      { id: 5, siteId: 7, accessToken: 'local-checkin-session', identityRevision: 2 },
    ]).run();
    await db.insert(schema.modelAvailability).values([
      { accountId: 1, modelName: 'gpt-4o-mini', available: true },
      { accountId: 1, modelName: 'redirect-test', available: true },
    ]).run();

    const identitySnapshot = JSON.stringify({
      version: 1, accountId: 1, accountName: 'Example', siteId: 1, siteName: 'Local', platform: 'openai',
      accountIdentityRevision: 1, credentialType: 'session',
    });
    await db.insert(schema.checkinLogs).values([
      { accountId: 1, identitySnapshot, status: 'success', message: 'Example', reward: '1.25', createdAt: '2026-01-01 10:00:00' },
      { accountId: null, identitySnapshot, status: 'failed', createdAt: '2026-01-01 11:00:00' },
      { id: 16, accountId: 5, status: 'failed', createdAt: '2026-01-01 09:00:00', identitySnapshot: JSON.stringify({
        version: 1, accountId: 5, accountName: 'Example', siteId: 7, siteName: 'Local panel', platform: 'new-api',
        accountIdentityRevision: 2, credentialType: 'session',
      }) },
    ]).run();

    const headers = { authorization: 'Bearer contract-admin' };
    const params = { id: 1 };
    const probe = { siteScope: 'ordinary', scope: 'single', accountId: 1, modelName: 'gpt-4o-mini' };
    const official = { url: 'https://coding.dashscope.aliyuncs.com/v1' };
    const site = { ...official, name: 'Example', initializationPresetId: 'codingplan-openai' };
    const account = { siteId: 1, accessToken: 'local-fixture', credentialMode: 'apikey' };
    const replacement = { accessToken: 'replacement', status: 'disabled', expectedIdentityRevision: 1 };
    // 只用本地授权链接和拒绝回调，绝不向提供方交换凭据。
    const oauth = await import('../../src/server/services/oauth/service.js');
    const start = await oauth.startOauthSession({ provider: 'claude' });
    const session = { sessionId: start.sessionId };
    const callback = new URL(start.instructions.redirectUri);
    callback.searchParams.set('state', new URL(start.authorizationUrl).searchParams.get('state')!);
    callback.searchParams.set('error', 'access_denied');
    const connection = { accountId: 4 };
    const cases: WireCase[] = [
      { operationId: 'listSites', status: 200 },
      { operationId: 'listSites', query: { view: 'management' }, status: 400 },
      { operationId: 'getSite', params, status: 200 },
      { operationId: 'getSite', params: { id: 99 }, status: 404 },
      { operationId: 'listCheckinPresets', status: 200 },
      { operationId: 'listCheckinPresets', query: { view: 'legacy' }, status: 400 },
      { operationId: 'detectSiteCheckin', params: { id: 2 }, status: 200 },
      { operationId: 'detectSiteCheckin', params, status: 422 },
      { operationId: 'detectSite', payload: official, status: 200 },
      { operationId: 'detectSite', payload: { url: 'invalid' }, status: 400 },
      { operationId: 'createSite', payload: site, status: 201 },
      { operationId: 'createSite', payload: site, status: 409 },
      { operationId: 'patchSite', params, payload: { scope: 'ordinary', name: 'Updated' }, status: 200 },
      { operationId: 'patchSite', params: { id: 3 }, payload: { scope: 'oauth', status: 'active' }, status: 200 },
      { operationId: 'patchSite', params: { id: 3 }, payload: { scope: 'ordinary', status: 'disabled' }, status: 409 },
      { operationId: 'patchSite', params, payload: { scope: 'oauth', status: 'active' }, status: 409 },
      { operationId: 'probeSite', params, payload: probe, status: 200 },
      { operationId: 'probeSite', params, payload: { ...probe, siteScope: 'single' }, status: 400 },
      { operationId: 'streamSiteProbe', params, payload: probe, status: 200, events: ['start', 'model', 'complete'] },
      { operationId: 'streamSiteProbe', params, payload: { ...probe, modelName: 'redirect-test' },
        status: 200, events: ['start', 'model', 'action', 'complete'] },
      { operationId: 'streamSiteProbe', params, payload: { ...probe, scope: 'all' }, status: 400 },
      { operationId: 'streamSiteProbe', params, payload: { ...probe, accountId: 99 }, status: 422 },
      { operationId: 'streamSiteProbe', params: { id: 3 }, payload: probe, status: 409 },
      { operationId: 'listAccounts', query: { refresh: 'true', includeOauth: 'false' }, status: 200 },
      { operationId: 'listAccounts', query: { view: 'management' }, status: 400 },
      { operationId: 'verifyAccount', payload: account, status: 200 },
      { operationId: 'verifyAccount', payload: { ...account, siteId: 999 }, status: 404 },
      { operationId: 'createAccount', payload: { ...account, skipModelFetch: true }, status: 201 },
      { operationId: 'createAccount', payload: { ...account, accessTokens: ['fixture'] }, status: 400 },
      { operationId: 'replaceAccountSession', params: { id: 3 }, payload: { ...replacement, expectedIdentityRevision: 2 }, status: 409 },
      { operationId: 'replaceAccountSession', params: { id: 3 }, payload: replacement, status: 200 },
      { operationId: 'listOAuthProviders', status: 200 },
      { operationId: 'listOAuthProviders', query: { view: 'management' }, status: 400 },
      { operationId: 'startOAuthSession', params: { provider: 'claude' }, payload: {}, status: 201 },
      { operationId: 'startOAuthSession', params: { provider: 'missing' }, payload: {}, status: 404 },
      { operationId: 'getOAuthSession', params: session, status: 200 },
      { operationId: 'getOAuthSession', params: { sessionId: 'state' }, status: 400 },
      { operationId: 'submitOAuthCallback', params: session, payload: { callbackUrl: 'http://localhost/wrong' }, status: 400 },
      { operationId: 'submitOAuthCallback', params: session, payload: { callbackUrl: callback.href }, status: 200 },
      { operationId: 'listOAuthConnections', query: { limit: '1' }, status: 200 },
      { operationId: 'listOAuthConnections', query: { view: 'management' }, status: 400 },
      { operationId: 'startOAuthRebind', params: connection, payload: { expectedIdentityRevision: 2 }, status: 409 },
      { operationId: 'startOAuthRebind', params: connection, payload: { expectedIdentityRevision: 1 }, status: 201 },
      { operationId: 'deleteOAuthConnection', params: connection, payload: { expectedIdentityRevision: 2 }, status: 409 },
      { operationId: 'deleteOAuthConnection', params: connection, payload: { expectedIdentityRevision: 1 }, status: 204 },
      { operationId: 'listCheckinLogs', status: 200 },
      { operationId: 'listCheckinLogs', status: 200, query: {
        accountId: '1', siteId: '1', q: 'Example', status: 'success', limit: '1', offset: '0',
        from: '2026-01-01T00:00:00Z', to: '2026-01-02T00:00:00Z', includeDetached: 'false',
      } },
      { operationId: 'listCheckinLogs', status: 200, query: { includeDetached: '1' } },
      { operationId: 'listCheckinLogs', status: 200, query: { siteId: '7', limit: '1', offset: '1' } },
      { operationId: 'listCheckinLogs', status: 400, query: { view: 'query' } },
      { operationId: 'listCheckinLogs', status: 400, query: { limit: '101' } },
      { operationId: 'listCheckinLogs', status: 400, query: { includeDetached: 'yes' } },
      { operationId: 'listCheckinLogs', status: 400, query: { from: '2026-01-01T00:00:00Z', to: '2026-01-01T08:00:00+08:00' } },
    ];
    await verify([
      ...cases.map(item => ({ ...item, headers })),
      ...cases.filter(item => item.status < 300).map(item => ({ ...item, status: 401 })),
    ]);
    assert.equal(probes, 3, '每个站点探测只允许发送一次上游请求');
    const history = (await app.inject({ headers, url: '/api/checkin/logs?siteId=7&limit=1&offset=1' })).json();
    assert.deepEqual(history.items, []);
    assert.deepEqual(history.retryTargets, [{ logId: 16, accountId: 5, identityRevision: 2 }]);
    const accounts: Pick<typeof schema.accounts.$inferSelect, 'id' | 'status'>[] = await db
      .select({ id: schema.accounts.id, status: schema.accounts.status })
      .from(schema.accounts).all();
    assert(!accounts.some(account => account.id === 4), '指定授权账号已删除');
    assert.equal(accounts.find(account => account.id === 2)?.status, 'disabled', '恢复授权站点不能启用其他账号');
    assert.equal(accounts.find(account => account.id === 3)?.status, 'disabled', '换绑不能擅自启用连接');
  } finally {
    await mock.close();
    await database?.closeDbConnections();
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
}
