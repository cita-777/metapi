import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import '../../test-fixtures/undiciMock.js';
import { resetSnapshots } from '../../test-fixtures/resetSnapshots.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

const verifyTokenMock = vi.fn();
const getModelsMock = vi.fn();
const getApiTokensMock = vi.fn();
const getApiTokenMock = vi.fn();
const getBalanceMock = vi.fn();
// 托管刷新令牌必须尚未过期，否则余额刷新会先向 sub2.example.com 发起真实的会话刷新请求。
const FUTURE_TOKEN_EXPIRES_AT = Date.UTC(2100, 0, 1);

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    verifyToken: (...args: unknown[]) => verifyTokenMock(...args),
    getModels: (...args: unknown[]) => getModelsMock(...args),
    getApiTokens: (...args: unknown[]) => getApiTokensMock(...args),
    getApiToken: (...args: unknown[]) => getApiTokenMock(...args),
    getBalance: (...args: unknown[]) => getBalanceMock(...args),
    describeApiKeyMisuse: (token: string) => (token === 'panel-token' ? '这是站点的访问令牌' : null),
  }),
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts credential mode', { timeout: 15_000 }, () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    await resetSnapshots();
    verifyTokenMock.mockReset();
    getModelsMock.mockReset();
    getApiTokensMock.mockReset();
    getApiTokensMock.mockResolvedValue([]);
    getApiTokenMock.mockReset();
    getApiTokenMock.mockResolvedValue(null);
    getBalanceMock.mockReset();
    getBalanceMock.mockResolvedValue({ balance: 0, used: 0, quota: 0 });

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

  it('uses API-key fast verify path when credentialMode is apikey', async () => {
    verifyTokenMock.mockRejectedValueOnce(new Error('verifyToken should not be called'));
    getModelsMock.mockResolvedValueOnce(['gpt-5-mini', 'gpt-4o-mini']);

    const site = await db.insert(schema.sites).values({
      name: 'Fast Verify Site',
      url: 'https://fast-verify.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: {
        siteId: site.id,
        accessToken: 'sk-fast-verify',
        credentialMode: 'apikey',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      verified: true, credentialMode: 'apikey',
      modelCount: 2,
    });
    expect(getModelsMock).toHaveBeenCalledTimes(1);
    expect(verifyTokenMock).not.toHaveBeenCalled();
  });

  it('把站点访问令牌当成 API Key 时直接说明原因，不请求站点，也不改动连接', async () => {
    const site = await db.insert(schema.sites).values({ name: 'Panel', url: 'https://panel.example.com', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'sk-old', extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();
    const payload = { siteId: site.id, accessToken: 'panel-token', credentialMode: 'apikey' };

    const verified = await app.inject({ method: 'POST', url: '/api/account-verifications', payload });
    const created = await app.inject({ method: 'POST', url: '/api/accounts', payload });
    const updated = await app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: account.id, expectedIdentityRevision: account.identityRevision, apiToken: 'panel-token' } });

    expect(verified.json()).toMatchObject({ verified: false, reason: 'mode-mismatch' });
    expect(created.statusCode).toBe(422);
    expect(created.json().code).toBe('mode-mismatch');
    expect(updated.statusCode).toBe(422);
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ id: account.id, apiToken: 'sk-old' }]);
  });

  it('adds account as proxy-only when credentialMode is apikey', async () => {
    verifyTokenMock.mockRejectedValueOnce(new Error('verifyToken should not be called'));
    getModelsMock.mockResolvedValueOnce(['gpt-4o-mini']);

    const site = await db.insert(schema.sites).values({
      name: 'Proxy Only Site',
      url: 'https://proxy-only.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: {
        siteId: site.id,
        accessToken: 'sk-proxy-only',
        credentialMode: 'apikey',
      },
    });

    expect(response.statusCode).toBe(201);
    expect((await app.inject('/api/accounts?refresh=true')).json().accounts[0].capabilities.proxyOnly).toBe(true);

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]?.accessToken || '').toBe('');
    expect((accounts[0]?.apiToken || '').startsWith('sk-')).toBe(true);
    expect(accounts[0]?.checkinEnabled).toBe(false);

    const accountTokens = await db.select().from(schema.accountTokens).all();
    expect(accountTokens).toHaveLength(0);

    const parsedExtra = JSON.parse(accounts[0]?.extraConfig || '{}') as { credentialMode?: string };
    expect(parsedExtra.credentialMode).toBe('apikey');
  });

  it('rejects malformed verify-token payloads at the route boundary', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/account-verifications',
      payload: { credentialMode: 'auto',
        siteId: '1',
        accessToken: 'sk-fast-verify',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toBe('BAD_REQUEST');
  });

  it('rejects array payloads when adding account', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: [],
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code ?? response.json().error?.data?.code).toBe('BAD_REQUEST');
  });

  it('rejects non-string accessToken when adding account', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Typed Site',
      url: 'https://typed.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code ?? response.json().error?.data?.code).toBe('BAD_REQUEST');
  });

  it('marks apikey connection healthy in account list after model discovery succeeds', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Healthy API Key Site',
      url: 'https://healthy-apikey.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'Wong',
      accessToken: '',
      apiToken: 'sk-healthy-apikey',
      checkinEnabled: false,
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.4',
      available: true,
      latencyMs: 1200,
      checkedAt: '2026-03-07T07:35:00.000Z',
    }).run();

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/accounts',
    });
    expect(listResponse.statusCode).toBe(200);

    const body = listResponse.json() as {
      generatedAt: string;
      accounts: Array<{
        id: number;
        runtimeHealth?: { state?: string; reason?: string };
        capabilities?: { proxyOnly?: boolean };
      }>;
      sites: any[];
    };
    const list = body.accounts;
    expect(list).toHaveLength(1);
    expect(list[0]?.capabilities?.proxyOnly).toBe(true);
    expect(list[0]?.runtimeHealth).toMatchObject({
      state: 'healthy',
      reason: '模型探测成功',
    });
  });

  it('marks codex oauth connection as direct-routed proxy-only connection without checkin/balance capabilities', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Codex Site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      checkinEnabled: false,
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

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      checkedAt: '2026-03-16T12:00:00.000Z',
    }).run();

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/accounts',
    });
    expect(listResponse.statusCode).toBe(200);

    const body = listResponse.json() as {
      generatedAt: string;
      accounts: Array<{
        id: number;
        credentialMode?: string;
        capabilities?: {
          canCheckin?: boolean;
          canRefreshBalance?: boolean;
          proxyOnly?: boolean;
        };
      }>;
      sites: any[];
    };
    const list = body.accounts;
    const item = list.find((entry) => entry.id === account.id);
    expect(item?.credentialMode).toBe('session');
    expect(item?.capabilities).toMatchObject({
      canCheckin: false,
      canRefreshBalance: false,
      proxyOnly: true,
    });
  });

  it('filters OAuth identities per request without narrowing the shared snapshot', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Mixed', url: 'https://mixed.example.com', platform: 'new-api',
    }).returning().get();
    const base = { siteId: site.id, accessToken: 'session' };
    await db.insert(schema.accounts).values([
      { ...base, username: 'regular' },
      { ...base, username: 'key', accessToken: '', apiToken: 'key', extraConfig: JSON.stringify({ credentialMode: 'apikey' }) },
      { ...base, username: 'structured', oauthProvider: 'codex' },
      { ...base, username: 'legacy', extraConfig: JSON.stringify({ oauth: { provider: 'codex' } }) },
    ]).run();

    const list = async (query: string) => {
      const response = await app.inject({ url: `/api/accounts${query}` });
      expect(response.statusCode).toBe(200);
      const data = response.json();
      expect(data.generatedAt).toBeTruthy();
      expect(data.sites).toMatchObject([{ id: site.id, oauthAccountCount: 2 }]);
      return data.accounts.map((account: { username: string }) => account.username).sort();
    };
    const all = ['key', 'legacy', 'regular', 'structured'];
    expect(await list('?refresh=true&includeOauth=false')).toEqual(['key', 'regular']);
    expect(await list('')).toEqual(all);
    expect(await list('?includeOauth=false')).toEqual(['key', 'regular']);
    expect(await list('?includeOauth=true')).toEqual(all);
  });

  it.each(['invalid', '', 'false&includeOauth=true'])('rejects ambiguous includeOauth=%s', async (value) => {
    const response = await app.inject({ url: `/api/accounts?includeOauth=${value}` });
    expect(response.statusCode).toBe(400);
    expect(response.json().code).toBe('BAD_REQUEST');
  });

  it('uses structured oauth columns when listing oauth account capabilities and runtime health', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Structured Codex Site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'structured-oauth@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      checkinEnabled: false,
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-structured-123',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          email: 'structured-oauth@example.com',
          planType: 'team',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      checkedAt: '2026-04-01T12:00:00.000Z',
    }).run();

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/accounts',
    });
    expect(listResponse.statusCode).toBe(200);

    const body = listResponse.json() as {
      generatedAt: string;
      accounts: Array<{
        id: number;
        capabilities?: {
          canCheckin?: boolean;
          canRefreshBalance?: boolean;
          proxyOnly?: boolean;
        };
        runtimeHealth?: {
          state?: string;
          reason?: string;
        };
      }>;
      sites: any[];
    };
    const list = body.accounts;
    const item = list.find((entry) => entry.id === account.id);
    expect(item?.capabilities).toMatchObject({
      canCheckin: false,
      canRefreshBalance: false,
      proxyOnly: true,
    });
    expect(item?.runtimeHealth).toMatchObject({
      state: 'healthy',
      reason: '模型探测成功',
    });
  });

  it('stores managed refresh token for sub2api session account', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session',
      userInfo: { username: 'sub2-user' },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Sub2 Site',
      url: 'https://sub2.example.com',
      platform: 'sub2api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'jwt-access-token',
        refreshToken: 'jwt-refresh-token',
        tokenExpiresAt: FUTURE_TOKEN_EXPIRES_AT,
      },
    });

    expect(response.statusCode).toBe(201);
    const created = (await db.select().from(schema.accounts).all())[0];
    const parsedExtra = JSON.parse(created?.extraConfig || '{}') as {
      credentialMode?: string;
      sub2apiAuth?: {
        refreshToken?: string;
        tokenExpiresAt?: number;
      };
    };
    expect(parsedExtra.credentialMode).toBe('session');
    expect(parsedExtra.sub2apiAuth?.refreshToken).toBe('jwt-refresh-token');
    expect(parsedExtra.sub2apiAuth?.tokenExpiresAt).toBe(FUTURE_TOKEN_EXPIRES_AT);
  });

  it('updates and clears managed refresh token via account update API', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Sub2 Site',
      url: 'https://sub2.example.com',
      platform: 'sub2api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'sub2-user',
      accessToken: 'access-token',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        sub2apiAuth: {
          refreshToken: 'old-refresh-token',
          tokenExpiresAt: 1750000000000,
        },
      }),
    }).returning().get();

    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        refreshToken: 'new-refresh-token',
        tokenExpiresAt: FUTURE_TOKEN_EXPIRES_AT,
      },
    });
    expect(updateResponse.statusCode).toBe(200);

    const updated = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const parsedUpdated = JSON.parse(updated?.extraConfig || '{}') as {
      sub2apiAuth?: { refreshToken?: string; tokenExpiresAt?: number };
    };
    expect(parsedUpdated.sub2apiAuth?.refreshToken).toBe('new-refresh-token');
    expect(parsedUpdated.sub2apiAuth?.tokenExpiresAt).toBe(FUTURE_TOKEN_EXPIRES_AT);

    const clearResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: updated.identityRevision,
        refreshToken: null,
        tokenExpiresAt: null,
      },
    });
    expect(clearResponse.statusCode).toBe(200);

    const cleared = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const parsedCleared = JSON.parse(cleared?.extraConfig || '{}') as {
      sub2apiAuth?: { refreshToken?: string; tokenExpiresAt?: number };
    };
    expect(parsedCleared.sub2apiAuth).toBeUndefined();
  });

  it.each(['new-api', 'sub2api'])('accepts nullable optional fields while replacing a verified %s session', async (platform) => {
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'session', platformUserId: 7, userInfo: { username: 'after-edit' } });
    const site = await db.insert(schema.sites).values({
      name: 'Editable Site',
      url: 'https://editable.example.com',
      platform,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'before-edit',
      accessToken: 'access-token',
      apiToken: 'previous-api-key',
      status: 'active',
      unitCost: 25,
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        platformUserId: 7,
        proxyUrl: 'http://127.0.0.1:7890',
        ...(platform === 'sub2api' ? { sub2apiAuth: { refreshToken: 'previous-refresh', tokenExpiresAt: 1760000000000 } } : {}),
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        username: 'after-edit',
        status: 'disabled',
        checkinEnabled: false,
        unitCost: null,
        accessToken: 'access-token-updated',
        apiToken: null,
        isPinned: false,
        refreshToken: null,
        tokenExpiresAt: null,
        proxyUrl: null,
      },
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(verifyTokenMock).toHaveBeenCalledWith(site.url, 'access-token-updated', 7);
    const updated = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(updated).toMatchObject({
      username: 'after-edit',
      status: 'disabled',
      checkinEnabled: false,
      unitCost: null,
      accessToken: 'access-token-updated',
      apiToken: null,
      isPinned: false,
      identityRevision: 2,
    });
    expect(JSON.parse(updated?.extraConfig || '{}')).not.toHaveProperty('proxyUrl');
    expect(JSON.parse(updated?.extraConfig || '{}')).not.toHaveProperty('sub2apiAuth');
  });

  it.each([
    { patch: {}, expected: 'active' },
    { patch: { status: 'disabled' }, expected: 'disabled' },
  ])('过期 Session 验证新 Token 后按 $patch 保存状态并同步模型', async ({ patch, expected }) => {
    const site = await db.insert(schema.sites).values({
      name: 'Session', url: 'https://session.example.com', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'alice', accessToken: 'old-session', apiToken: 'sk-old', status: 'expired',
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: 7 }),
    }).returning().get();
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' }, apiToken: 'sk-new',
    });
    getModelsMock.mockImplementation(async (_url, key) => key === 'sk-old' ? ['gpt-new'] : []);

    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision, accessToken: 'new-session', ...patch },
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(verifyTokenMock).toHaveBeenCalledWith(site.url, 'new-session', 7);
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({ status: expected, accessToken: 'new-session', apiToken: 'sk-old' });
    const models = await db.select().from(schema.modelAvailability).where(eq(schema.modelAvailability.accountId, account.id)).all();
    expect(models).toMatchObject(expected === 'active' ? [{ modelName: 'gpt-new', available: true }] : []);
    if (expected === 'disabled') expect(getModelsMock).not.toHaveBeenCalled();
  });

  it.each([
    { status: 'active', principal: 7, change: '只改备注', payload: { note: '新备注' } },
    { status: 'disabled', principal: 7, change: '只改名称', payload: { username: 'alice2' } },
    { status: 'active', principal: 7, change: '换同一用户的 Token', payload: { accessToken: 'new-session' } },
    { status: 'disabled', principal: 8, change: '换成另一用户的 Token', payload: { accessToken: 'new-session' } },
  ])('$status 连接$change并省略状态时保留原状态', async ({ status, principal, payload }) => {
    const site = await db.insert(schema.sites).values({
      name: 'Session', url: 'https://session.example.com', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'alice', accessToken: 'old-session', apiToken: 'sk-old', status,
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: 7 }),
    }).returning().get();
    verifyTokenMock.mockResolvedValue({
      tokenType: 'session', platformUserId: principal, userInfo: { username: 'alice' }, apiToken: 'sk-new',
    });
    getModelsMock.mockResolvedValue(['gpt-new']);

    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: account.id, expectedIdentityRevision: account.identityRevision, ...payload },
    });

    expect(response.statusCode, response.body).toBe(200);
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved?.status).toBe(status);
  });

  it('过期 Session 的新 Token 未通过验证时保留原凭据和状态', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Session', url: 'https://session.example.com', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'old-session', apiToken: 'sk-old', status: 'expired',
    }).returning().get();
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });

    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision, accessToken: 'invalid-session', status: 'active' },
    });

    expect(response.statusCode).toBe(400);
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({ status: 'expired', accessToken: 'old-session', apiToken: 'sk-old', identityRevision: 1 });
    expect(getModelsMock).not.toHaveBeenCalled();
  });

  it('rejects a malformed verification response without a server error or credential mutation', async () => {
    const site = await db.insert(schema.sites).values({ name: 'Verify boundary', url: 'https://verify-boundary.example', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'original-session' }).returning().get();
    verifyTokenMock.mockResolvedValueOnce(undefined);
    const response = await app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: account.id, expectedIdentityRevision: account.identityRevision, accessToken: 'replacement-session' } });
    expect(response.statusCode, response.body).toBe(400);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).toMatchObject({ accessToken: 'original-session', identityRevision: 1 });
  });

  it('does not refresh models for pin-only account edits', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Pinned Site',
      url: 'https://pinned.example.com',
      platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pinned-user',
      accessToken: 'access-token',
      status: 'active',
      isPinned: false,
      sortOrder: 0,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        isPinned: true,
        sortOrder: 5,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(getModelsMock).not.toHaveBeenCalled();
    expect(verifyTokenMock).not.toHaveBeenCalled();

    const updated = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(updated?.isPinned).toBe(true);
    expect(updated?.sortOrder).toBe(5);
  });

  it('rejects array payloads when updating account', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Update Site',
      url: 'https://update.example.com',
      platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'update-user',
      accessToken: 'access-token',
      status: 'active',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: [],
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code ?? response.json().error?.data?.code).toBe('BAD_REQUEST');
  });

  it('rejects non-string username when updating account', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Update Site',
      url: 'https://update.example.com',
      platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'update-user',
      accessToken: 'access-token',
      status: 'active',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        username: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code ?? response.json().error?.data?.code).toBe('BAD_REQUEST');
  });
});
