import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../../test-fixtures/tempDb.js';
import '../../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

const verifyTokenMock = vi.fn();
const convergeAccountMutationMock = vi.fn();

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    verifyToken: (...args: unknown[]) => verifyTokenMock(...args),
  }),
}));

// 重绑之后的余额、模型和路由收敛由 accountMutationWorkflow 自己的测试覆盖，这里只检查路由请求了收敛。
vi.mock('../../services/accountMutationWorkflow.js', () => ({
  convergeAccountMutation: (...args: unknown[]) => convergeAccountMutationMock(...args),
  rebuildRoutesBestEffort: vi.fn(),
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts rebind-session api', { timeout: 15_000 }, () => {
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
    convergeAccountMutationMock.mockReset().mockResolvedValue({});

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

  it.each(['PUT', 'POST'] as const)('rejects an old editor revision before a %s credential update', async (method) => {
    const site = await db.insert(schema.sites).values({ name: 'revision', url: 'https://revision.example', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'current', identityRevision: 2 }).returning().get();
    const response = await app.inject({
      method, url: method === 'PUT' ? `/api/accounts/${account.id}/session` : '/api/trpc/accounts.edit',
      payload: { ...(method === 'POST' && { id: account.id }), accessToken: 'late', expectedIdentityRevision: 1, status: 'active' },
    });
    expect(response.statusCode).toBe(409);
    expect(verifyTokenMock).not.toHaveBeenCalled();
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ accessToken: 'current' });
  });

  it('rejects rebinding when token is not verified as session', async () => {
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });

    const site = await db.insert(schema.sites).values({
      name: 'Rebind Site',
      url: 'https://rebind.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fixture_1001',
      accessToken: 'old-access-token',
      status: 'expired',
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: 'new-access-token',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toBe('INVALID_ACCOUNT');

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(latest?.accessToken).toBe('old-access-token');
    expect(latest?.status).toBe('expired');
  });

  it('rejects non-string accessToken payload before session rebind verification', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Rebind Site',
      url: 'https://rebind.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fixture_1001',
      accessToken: 'old-access-token',
      status: 'expired',
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: { value: 'bad-token' },
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toBe('BAD_REQUEST');
    expect(verifyTokenMock).not.toHaveBeenCalled();
  });

  it('returns rebind hint when verify reports invalid access token', async () => {
    verifyTokenMock.mockRejectedValueOnce(new Error('无权进行此操作，access token 无效'));

    const site = await db.insert(schema.sites).values({
      name: 'Rebind Site',
      url: 'https://rebind.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fixture_1001',
      accessToken: 'old-access-token',
      status: 'expired',
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: 'new-access-token',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toBe('INVALID_ACCOUNT');
  });

  it.each([false, true])('换绑停用连接时，身份提交、收敛和最终状态均保持停用（变更身份 %s）', async (identityChanged) => {
    const site = await db.insert(schema.sites).values({ name: 'fixture', url: 'https://rebind.example.test', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'alice', accessToken: 'old-session', status: 'disabled',
      extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId: 42 }),
    }).returning().get();
    const platformUserId = identityChanged ? 43 : 42;
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session', platformUserId, userInfo: { username: identityChanged ? 'bob' : 'alice' },
    });
    const readAccount = () => getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    const duringConvergence: Array<typeof account.status> = [];
    convergeAccountMutationMock.mockImplementation(async () => {
      duringConvergence.push((await readAccount()).status);
      return {};
    });
    const response = await app.inject({
      method: 'PUT', url: `/api/accounts/${account.id}/session`,
      payload: { expectedIdentityRevision: account.identityRevision, accessToken: 'updated-session', platformUserId, status: 'disabled' },
    });

    if (identityChanged) {
      expect(response.statusCode).toBe(422);
      expect(verifyTokenMock).not.toHaveBeenCalled();
      expect(await readAccount()).toMatchObject({ status: 'disabled', accessToken: 'old-session' });
      return;
    }
    expect(response.json()).toMatchObject({ accountId: account.id, status: 'disabled' });
    expect(duringConvergence).toEqual(['disabled']);
    expect(await readAccount()).toMatchObject({ status: 'disabled', accessToken: 'updated-session' });
    expect(convergeAccountMutationMock.mock.calls[0][0].refreshBalance).not.toBe(true);
    expect(convergeAccountMutationMock.mock.calls[0][0].refreshModels).not.toBe(true);
  });

  it.each([undefined, 'expired', null, false])('换绑时拒绝非法 status %s，且不验证凭据', async (status) => {
    const response = await app.inject({
      method: 'PUT', url: '/api/accounts/1/session', payload: { expectedIdentityRevision: 1, accessToken: 'fixture-session', status },
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ code: 'BAD_REQUEST' });
    expect(verifyTokenMock).not.toHaveBeenCalled();
  });

  it('reactivates expired account when session token verification succeeds', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session',
      platformUserId: 1001, userInfo: { username: 'fixture_1002' },
      apiToken: 'sk-rebound-token',
    });

    const site = await db.insert(schema.sites).values({
      name: 'Rebind Site',
      url: 'https://rebind.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fixture_1001',
      accessToken: 'old-access-token',
      status: 'expired',
      extraConfig: JSON.stringify({ platformUserId: 1001 }),
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: 'new-session-token',
      },
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toMatchObject({ accountId: account.id, identityRevision: 2, status: 'active' });
    expect(response.body).not.toContain('sk-rebound-token');

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(latest?.accessToken).toBe('new-session-token');
    expect(latest?.apiToken).toBe('sk-rebound-token');
    expect(latest?.username).toBe('fixture_1002');
    expect(latest?.status).toBe('active');
    expect(convergeAccountMutationMock).toHaveBeenCalledWith(expect.objectContaining({
      accountId: account.id, expectedIdentityRevision: account.identityRevision + 1,
      refreshBalance: true, refreshModels: true, continueOnError: true,
    }));
  });

  it('rejects a verified upstream user that conflicts with the saved identity', async () => {
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'session', platformUserId: 5566, userInfo: { username: 'alice_999' } });
    const site = await db.insert(schema.sites).values({ name: 'Identity Site', url: 'https://identity.example.com', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'alice_999', accessToken: 'old', status: 'expired',
      extraConfig: JSON.stringify({ platformUserId: 123 }),
    }).returning().get();
    const response = await app.inject({ method: 'PUT', url: `/api/accounts/${account.id}/session`, payload: { status: 'active', expectedIdentityRevision: account.identityRevision, accessToken: 'new' } });
    expect(response.statusCode, response.body).toBe(422);
    const stored = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    expect(parseStoredJson(stored.extraConfig)).toHaveProperty('platformUserId', 123);
  });

  it('stores managed sub2api refresh token fields when provided during rebind', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session',
      userInfo: { username: 'sub2_user' },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Sub2 Rebind Site',
      url: 'https://sub2.example.com',
      platform: 'sub2api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'sub2_user',
      accessToken: 'old-access-token',
      status: 'expired',
      extraConfig: JSON.stringify({
        sub2apiAuth: {
          refreshToken: 'old-refresh-token',
          tokenExpiresAt: 1750000000000,
        },
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: 'new-session-token',
        refreshToken: 'new-refresh-token',
        tokenExpiresAt: 1760000000000,
      },
    });

    expect(response.statusCode, response.body).toBe(200);

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const parsedExtra = JSON.parse(String(latest?.extraConfig || '{}')) as {
      sub2apiAuth?: { refreshToken?: string; tokenExpiresAt?: number };
    };
    expect(parsedExtra.sub2apiAuth?.refreshToken).toBe('new-refresh-token');
    expect(parsedExtra.sub2apiAuth?.tokenExpiresAt).toBe(1760000000000);
  });

  it('keeps existing sub2api refresh token when rebind payload refreshToken is omitted', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session',
      userInfo: { username: 'sub2_user' },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Sub2 Rebind Site',
      url: 'https://sub2.example.com',
      platform: 'sub2api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'sub2_user',
      accessToken: 'old-access-token',
      status: 'expired',
      extraConfig: JSON.stringify({
        sub2apiAuth: {
          refreshToken: 'kept-refresh-token',
          tokenExpiresAt: 1750000000000,
        },
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: 'new-session-token',
        tokenExpiresAt: 1760000000000,
      },
    });

    expect(response.statusCode, response.body).toBe(200);

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const parsedExtra = JSON.parse(String(latest?.extraConfig || '{}')) as {
      sub2apiAuth?: { refreshToken?: string; tokenExpiresAt?: number };
    };
    expect(parsedExtra.sub2apiAuth?.refreshToken).toBe('kept-refresh-token');
    expect(parsedExtra.sub2apiAuth?.tokenExpiresAt).toBe(1760000000000);
  });

  it('ignores managed sub2api refresh token fields for non-sub2api rebind', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'session',
      platformUserId: 1001, userInfo: { username: 'fixture_1003' },
    });

    const site = await db.insert(schema.sites).values({
      name: 'Rebind Site',
      url: 'https://rebind.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fixture_1001',
      accessToken: 'old-access-token',
      status: 'expired',
      extraConfig: JSON.stringify({ platformUserId: 1001 }),
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/accounts/${account.id}/session`,
      payload: { status: 'active', expectedIdentityRevision: account.identityRevision,
        accessToken: 'new-session-token',
        refreshToken: 'should-be-ignored',
        tokenExpiresAt: 1760000000000,
      },
    });

    expect(response.statusCode, response.body).toBe(200);

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const parsedExtra = JSON.parse(String(latest?.extraConfig || '{}')) as {
      sub2apiAuth?: { refreshToken?: string; tokenExpiresAt?: number };
      platformUserId?: number;
    };
    expect(parsedExtra.platformUserId).toBe(1001);
    expect(parsedExtra.sub2apiAuth).toBeUndefined();
  });
});
