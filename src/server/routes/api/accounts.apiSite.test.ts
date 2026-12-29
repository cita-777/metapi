import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import '../../test-fixtures/undiciMock.js';
import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const verifyTokenMock = vi.fn();
const getModelsMock = vi.fn();

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    verifyToken: (...args: unknown[]) => verifyTokenMock(...args),
    getModels: (...args: unknown[]) => getModelsMock(...args),
  }),
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts api endpoint host selection', { timeout: 15_000 }, () => {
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

    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.siteApiEndpoints).run();
    await db.delete(schema.sites).run();
  });

  it('uses the configured ai endpoint for API key verification', async () => {
    getModelsMock.mockResolvedValueOnce(['gpt-4o-mini']);

    const site = await db.insert(schema.sites).values({
      name: 'Nihao Panel',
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

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: {
        siteId: site.id,
        accessToken: 'sk-nihao',
        credentialMode: 'apikey',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: true, credentialMode: 'apikey',
      modelCount: 1,
    });
    expect(getModelsMock).toHaveBeenCalledWith('https://api.example.com', 'sk-nihao', undefined, undefined, site);
    expect(verifyTokenMock).not.toHaveBeenCalled();
  });

  it('rotates API key verification across configured ai endpoints after a retryable failure', async () => {
    getModelsMock
      .mockRejectedValueOnce(new Error('HTTP 502: temporary upstream failure'))
      .mockResolvedValueOnce(['gpt-4o-mini']);

    const site = await db.insert(schema.sites).values({
      name: 'Nihao Pool',
      url: 'https://console.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    await db.insert(schema.siteApiEndpoints).values([
      {
        siteId: site.id,
        url: 'https://api-a.example.com',
        enabled: true,
        sortOrder: 0,
      },
      {
        siteId: site.id,
        url: 'https://api-b.example.com',
        enabled: true,
        sortOrder: 1,
      },
    ]).run();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: {
        siteId: site.id,
        accessToken: 'sk-rotate',
        credentialMode: 'apikey',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: true, credentialMode: 'apikey',
      modelCount: 1,
    });
    expect(getModelsMock).toHaveBeenNthCalledWith(1, 'https://api-a.example.com', 'sk-rotate', undefined, undefined, site);
    expect(getModelsMock).toHaveBeenNthCalledWith(2, 'https://api-b.example.com', 'sk-rotate', undefined, undefined, site);

    const endpoints = await db.select().from(schema.siteApiEndpoints).all();
    const firstEndpoint = endpoints.find((item) => item.url === 'https://api-a.example.com');
    const secondEndpoint = endpoints.find((item) => item.url === 'https://api-b.example.com');
    expect(firstEndpoint?.cooldownUntil).toBeTruthy();
    expect(firstEndpoint?.lastFailureReason).toContain('HTTP 502');
    expect(secondEndpoint?.lastSelectedAt).toBeTruthy();
  });

  it.each([
    ['读取失败', '目标 API Key 模型获取失败，身份未变更'],
    ['返回空目录', '目标 API Key 未返回可用模型，身份未变更'],
  ])('用 API Key 变更身份时模型目录%s，端点仍按原策略切换并返回 422，原身份不变', async (scenario, message) => {
    const site = await db.insert(schema.sites).values({ name: 'panel', url: 'https://panel.example.test', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'old-session', apiToken: 'sk-old' }).returning().get();
    const token = await db.insert(schema.accountTokens).values({ accountId: account.id, name: 'old', token: 'sk-old', isDefault: true }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'old' }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({ routeId: route.id, accountId: account.id, tokenId: token.id }).returning().get();
    const urls = ['https://first.example.test', 'https://second.example.test'];
    await db.insert(schema.siteApiEndpoints).values(urls.map((url, sortOrder) => ({ siteId: site.id, url, sortOrder }))).run();
    getModelsMock.mockRejectedValueOnce(new Error('HTTP 503: unavailable'));
    if (scenario === '读取失败') getModelsMock.mockRejectedValueOnce(new Error('模型获取失败 private detail sk-target'));
    else getModelsMock.mockResolvedValueOnce([]);

    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.changeIdentity',
      payload: { id: account.id, siteId: site.id, credentialMode: 'apikey', accessToken: 'sk-target', expectedRevision: account.identityRevision, operationKey: randomUUID() },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.data.code).toBe('UNPROCESSABLE_CONTENT');
    expect(getModelsMock.mock.calls.map(([url]) => url)).toEqual(urls);
    expect(getModelsMock.mock.calls.map((call) => call[4])).toEqual([site, site]);
    const [first, second] = await db.select().from(schema.siteApiEndpoints).orderBy(schema.siteApiEndpoints.sortOrder).all();
    expect(first.cooldownUntil).toBeTruthy();
    expect(first.lastFailureReason).toContain('HTTP 503');
    expect(scenario === '读取失败' ? second.lastFailedAt : second.lastSelectedAt).toBeTruthy();
    expect(await db.select().from(schema.accounts).all()).toEqual([account]);
    expect(await db.select().from(schema.accountTokens).all()).toEqual([token]);
    expect(await db.select().from(schema.routeChannels).all()).toEqual([channel]);
    expect(await db.select().from(schema.resourceIdentityOperations).all()).toEqual([]);
  });

  it('新增 API Key 账号时模型获取失败返回 400，账号不入库', async () => {
    const site = await db.insert(schema.sites).values({ name: 'panel', url: 'https://panel.example.test', platform: 'new-api' }).returning().get();
    getModelsMock.mockRejectedValueOnce(new Error('模型获取失败'));
    const response = await app.inject({
      method: 'POST', url: '/api/accounts',
      payload: { siteId: site.id, credentialMode: 'apikey', accessToken: 'sk-target' },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().code).toBe('VERIFICATION_REQUIRED');
    expect(await db.select().from(schema.accounts).all()).toEqual([]);
  });

  it('keeps session verification on the panel host even when api endpoints exist', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session',
      userInfo: { username: 'nihao-user' },
      balance: 12.5,
      apiToken: 'sk-derived',
    });

    const site = await db.insert(schema.sites).values({
      name: 'Nihao Panel',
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

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: {
        siteId: site.id,
        accessToken: 'session-token',
        credentialMode: 'session',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: true, credentialMode: 'session',
    });
    expect(response.body).not.toContain('sk-derived');
    expect(verifyTokenMock).toHaveBeenCalledWith('https://console.example.com', 'session-token', undefined, expect.objectContaining({ signal: expect.any(AbortSignal) }));
    expect(getModelsMock).not.toHaveBeenCalled();
  });

  it('uses the configured ai endpoint when adding an API key connection', async () => {
    getModelsMock.mockResolvedValueOnce(['gpt-4o-mini']);

    const site = await db.insert(schema.sites).values({
      name: 'Nihao Panel',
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

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: {
        siteId: site.id,
        accessToken: 'sk-nihao-create',
        credentialMode: 'apikey',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json()).toMatchObject({ accountId: expect.any(Number), initialization: { status: 'queued' } });
    expect(getModelsMock).toHaveBeenCalledWith('https://api.example.com', 'sk-nihao-create', undefined, undefined, site);
  });

  it('rotates API key account creation across configured ai endpoints after a retryable failure', async () => {
    getModelsMock
      .mockRejectedValueOnce(new Error('HTTP 502: temporary upstream failure'))
      .mockResolvedValueOnce(['gpt-4o-mini']);

    const site = await db.insert(schema.sites).values({
      name: 'Nihao Create Pool',
      url: 'https://console.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    await db.insert(schema.siteApiEndpoints).values([
      {
        siteId: site.id,
        url: 'https://api-create-a.example.com',
        enabled: true,
        sortOrder: 0,
      },
      {
        siteId: site.id,
        url: 'https://api-create-b.example.com',
        enabled: true,
        sortOrder: 1,
      },
    ]).run();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: {
        siteId: site.id,
        accessToken: 'sk-nihao-create-rotate',
        credentialMode: 'apikey',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json()).toMatchObject({ accountId: expect.any(Number), initialization: { status: 'queued' } });
    expect(getModelsMock).toHaveBeenNthCalledWith(1, 'https://api-create-a.example.com', 'sk-nihao-create-rotate', undefined, undefined, site);
    expect(getModelsMock).toHaveBeenNthCalledWith(2, 'https://api-create-b.example.com', 'sk-nihao-create-rotate', undefined, undefined, site);
  });

  it.each([{ accessTokens: ['key-a', 'key-b'] }, { accessToken: 'key-a\nkey-b' }])('拒绝旧批量载荷，不能误建成一个连接', async (payload) => {
    const response = await app.inject({ method: 'POST', url: '/api/accounts', payload: { siteId: 1, credentialMode: 'apikey', ...payload } });
    expect(response.statusCode).toBe(400);
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
  });
});
