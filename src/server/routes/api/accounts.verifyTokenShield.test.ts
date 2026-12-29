import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetRequestRateLimitStore } from '../../middleware/requestRateLimit.js';

const verifyTokenMock = vi.fn();
const getModelsMock = vi.fn();
let adapterPlatformName = 'new-api';

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    platformName: adapterPlatformName,
    verifyToken: (...args: unknown[]) => verifyTokenMock(...args),
    getModels: (...args: unknown[]) => getModelsMock(...args),
  }),
}));

const usedProxies: unknown[] = [];
vi.mock('../../services/siteProxy.js', async (load) => {
  const actual = await load<typeof import('../../services/siteProxy.js')>();
  return {
    ...actual,
    withAccountProxyOverride: <T>(proxyUrl: string | null | undefined, run: () => Promise<T>) => {
      usedProxies.push(proxyUrl);
      return actual.withAccountProxyOverride(proxyUrl, run);
    },
  };
});

type DbModule = typeof import('../../db/index.js');

describe('accounts verify-token shield detection', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    verifyTokenMock.mockReset();
    getModelsMock.mockReset();
    usedProxies.length = 0;
    fetchMock.mockReset();
    adapterPlatformName = 'new-api';
    resetRequestRateLimitStore();

    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('returns rebind hint when verify-token reports invalid access token', async () => {
    verifyTokenMock.mockRejectedValueOnce(new Error('invalid access token'));

    const site = await db.insert(schema.sites).values({
      name: 'AnyRouter',
      url: 'https://anyrouter.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'session-or-cookie-token',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'invalid-access-token',
    });
  });

  it('给已有连接更换 Key 时，没有提交代理就沿用连接保存的代理', async () => {
    adapterPlatformName = 'openai';
    getModelsMock.mockResolvedValue(['gpt-test']);
    const [site, otherSite] = [
      await db.insert(schema.sites).values({ name: 'A', url: 'https://a.example.com', platform: 'openai' }).returning().get(),
      await db.insert(schema.sites).values({ name: 'B', url: 'https://b.example.com', platform: 'openai' }).returning().get(),
    ];
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'key', accessToken: '', apiToken: 'sk-old', status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'apikey', proxyUrl: 'http://saved-proxy.example.test:7890' }),
    }).returning().get();
    const verify = async (extra: Record<string, unknown>) => (await app.inject({
      method: 'POST', url: '/api/account-verifications',
      payload: { siteId: site.id, credentialMode: 'apikey', accessToken: 'sk-new', ...extra },
    })).json();

    expect(await verify({ accountId: account.id })).toMatchObject({ verified: true });
    expect(await verify({ accountId: account.id, proxyUrl: 'http://new-proxy.example.test:7890' })).toMatchObject({ verified: true });
    expect(await verify({ accountId: account.id, proxyUrl: null })).toMatchObject({ verified: true });
    expect(usedProxies).toEqual(['http://saved-proxy.example.test:7890', 'http://new-proxy.example.test:7890', null]);

    // 其他站点的连接不能借来验证。
    expect(await verify({ siteId: otherSite.id, accountId: account.id })).toMatchObject({ code: 'ACCOUNT_NOT_FOUND' });
    expect(usedProxies).toHaveLength(3);
  });

  it('rate limits repeated verify-token attempts from the same client ip', async () => {
    verifyTokenMock.mockRejectedValue(new Error('invalid access token'));

    const site = await db.insert(schema.sites).values({
      name: 'AnyRouter',
      url: 'https://anyrouter.example.com',
      platform: 'new-api',
    }).returning().get();

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await app.inject({
        method: 'POST',
        url: '/api/account-verifications',
        remoteAddress: '198.51.100.11',
        payload: { credentialMode: 'auto',
          siteId: site.id,
          accessToken: 'session-or-cookie-token',
        },
      });
      expect(response.statusCode).toBe(200);
    }

    const limited = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      remoteAddress: '198.51.100.11',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'session-or-cookie-token',
      },
    });

    expect(limited.statusCode).toBe(429);
    expect(limited.json()).toMatchObject({
      error: '请求过于频繁，请稍后再试',
    });
  });

  it('avoids raw shieldBlocked misclassification for new-api when verifyToken returned tokenType unknown', async () => {
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });
    fetchMock.mockResolvedValue({
      text: async () => '<html><script>var arg1="ABC123";</script></html>',
      headers: {
        get: (name: string) => (name.toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : null),
      },
    });

    const site = await db.insert(schema.sites).values({
      name: 'AnyRouter',
      url: 'https://anyrouter.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'session-or-cookie-token',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'unverified',
    });
    expect(fetchMock).toHaveBeenCalled();
  });

  it('uses adapter platformName to skip raw shield detection for newapi alias site platform', async () => {
    adapterPlatformName = 'new-api';
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });
    fetchMock.mockResolvedValue({
      text: async () => '<html><script>var arg1="ABC123";</script></html>',
      headers: {
        get: (name: string) => (name.toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : null),
      },
    });

    const site = await db.insert(schema.sites).values({
      name: 'AnyRouter Alias',
      url: 'https://anyrouter-alias.example.com',
      platform: 'newapi',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'session-or-cookie-token',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'unverified',
    });
    expect(response.json()).not.toMatchObject({
      reason: 'shield-blocked',
    });
    expect(fetchMock).toHaveBeenCalled();
  });

  it('still returns shieldBlocked for non-new-api platforms when challenge html is detected', async () => {
    adapterPlatformName = 'openai';
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });
    fetchMock.mockResolvedValue({
      text: async () => '<html><script>var arg1="ABC123";</script></html>',
      headers: {
        get: (name: string) => (name.toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : null),
      },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Legacy Shielded',
      url: 'https://legacy-shield.example.com',
      platform: 'openai',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'session-or-cookie-token',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'shield-blocked',
    });
    expect(fetchMock).toHaveBeenCalled();
  });

  it('falls back to needsUserId diagnosis when verifyToken hangs', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    verifyTokenMock.mockImplementationOnce(() => new Promise(() => {}));
    fetchMock.mockResolvedValue({
      text: async () => JSON.stringify({ success: false, message: 'missing New-Api-User' }),
      headers: {
        get: (name: string) => (name.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null),
      },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Needs User Id',
      url: 'https://needs-user-id.example.com',
      platform: 'new-api',
    }).returning().get();

    const responsePromise = app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'slow-session-token',
      },
    });

    await vi.waitFor(() => expect(verifyTokenMock).toHaveBeenCalledOnce());
    await vi.advanceTimersByTimeAsync(10_000);
    const response = await responsePromise;

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'needs-user-id',
    });
    expect(fetchMock).toHaveBeenCalled();
    vi.useRealTimers();
  });

  it('适配器已经确认需要用户 ID 时不再重复诊断', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'unknown',
      failureReason: 'needs-user-id',
    });

    const site = await db.insert(schema.sites).values({
      name: 'Needs User Id Fast',
      url: 'https://needs-user-id-fast.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'token-without-user-id',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'needs-user-id',
    });
    expect(verifyTokenMock).toHaveBeenCalledOnce();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('returns invalidUserId when the provided user id does not match the token', async () => {
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });
    fetchMock.mockResolvedValue({
      text: async () => JSON.stringify({ success: false, message: 'user id mismatch' }),
      headers: {
        get: (name: string) => (name.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null),
      },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Wrong User Id',
      url: 'https://wrong-user-id.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'token-with-wrong-user-id',
        platformUserId: 2,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: false, reason: 'invalid-user-id',
    });
    expect(response.json()).not.toMatchObject({
      reason: 'needs-user-id',
    });
    expect(fetchMock).toHaveBeenCalled();
  });

  it.each([
    ['空目录', 200],
    ['模型获取失败', 200],
    ['令牌验证超时（10s）', 200],
    ['空目录', 401],
    ['空目录', 403],
    ['模型获取失败', 401],
  ] as const)('New API 验证 Key 遇到%s，模型接口返回 %s 时优先判断 Key 是否被拒绝', async (failure, status) => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: 'https://panel.example.test', platform: 'new-api',
    }).returning().get();
    const endpoint = 'https://models.example.test';
    const proxyUrl = 'http://proxy.example.test:7890';
    // 同优先级的端点会轮换，失败诊断仍应使用本次读取模型的端点。
    await db.insert(schema.siteApiEndpoints).values([
      { siteId: site.id, url: endpoint, sortOrder: 0 },
      { siteId: site.id, url: 'https://other.example.test', sortOrder: 0 },
    ]).run();
    if (failure === '空目录') getModelsMock.mockResolvedValueOnce([]);
    else getModelsMock.mockRejectedValueOnce(new Error(failure));
    fetchMock.mockImplementation(async (url) => url.endsWith('/v1/models')
      ? Response.json(status === 200 ? { data: [] } : { error: 'invalid_api_key' }, { status })
      : Response.json({ success: false, message: 'Unauthorized, New-Api-User does not match logged in user' }, { status: 401 }));

    const response = await app.inject({
      method: 'POST', url: '/api/account-verifications',
      payload: { siteId: site.id, accessToken: 'fixture-key', credentialMode: 'apikey', proxyUrl },
    });
    expect(getModelsMock).toHaveBeenCalledWith(endpoint, 'fixture-key', undefined, undefined, site);
    expect(response.json()).toMatchObject(status === 200
      ? { verified: false, reason: 'needs-user-id' }
      : { verified: false, reason: 'invalid-access-token' });
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(status === 200
      ? [endpoint + '/v1/models', endpoint + '/api/user/self']
      : [endpoint + '/v1/models']);
    expect(usedProxies.every((proxy) => proxy === proxyUrl)).toBe(true);
    expect(fetchMock.mock.calls.every(([, init]) => init.dispatcher)).toBe(true);
  });

  it('API Key 验证和添加在模型为空且上游返回 401/403 时提示 API Key 无效，正常返回模型时不多发请求', async () => {
    adapterPlatformName = 'openai';
    const site = await db.insert(schema.sites).values({
      name: 'Relay',
      url: 'https://relay.example.test',
      platform: 'openai',
    }).returning().get();

    // 正常返回模型时不发额外探测请求。
    getModelsMock.mockResolvedValueOnce(['gpt-test']);
    const ok = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { siteId: site.id, accessToken: 'sk-valid', credentialMode: 'apikey' },
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toMatchObject({ verified: true, modelCount: 1 });
    expect(fetchMock).not.toHaveBeenCalled();

    // 上游明确返回 401 时提示 API Key 无效。
    getModelsMock.mockResolvedValueOnce([]);
    fetchMock.mockResolvedValueOnce({
      status: 401,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"error":"invalid_api_key"}',
    });
    const invalid = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { siteId: site.id, accessToken: 'sk-bad', credentialMode: 'apikey' },
    });
    expect(invalid.statusCode).toBe(200);
    expect(invalid.json()).toEqual({ verified: false, reason: 'invalid-access-token' });

    // 上游返回 404 或网页防护时仍提示未获取到可用模型。
    getModelsMock.mockResolvedValueOnce([]);
    fetchMock.mockResolvedValueOnce({
      status: 403,
      headers: new Headers({ 'content-type': 'text/html' }),
      text: async () => '<html>challenge</html>',
    });
    const shielded = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { siteId: site.id, accessToken: 'sk-shield', credentialMode: 'apikey' },
    });
    expect(shielded.json()).toEqual({ verified: false, reason: 'unverified' });

    // 添加连接遇到 403 JSON 时同样提示 API Key 无效。
    getModelsMock.mockResolvedValueOnce([]);
    fetchMock.mockResolvedValueOnce({
      status: 403,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"error":"forbidden"}',
    });
    const added = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: { siteId: site.id, accessToken: 'sk-bad', credentialMode: 'apikey' },
    });
    expect(added.statusCode).toBe(422);
    expect(added.json()).toMatchObject({ code: 'invalid-access-token' });
  });
});
