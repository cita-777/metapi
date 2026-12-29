import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const loginMock = vi.fn();

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    login: (...args: unknown[]) => loginMock(...args),
    getApiToken: async () => null,
    getApiTokens: async () => [],
  }),
}));

vi.mock('../../services/accountMutationWorkflow.js', () => ({
  convergeAccountMutation: vi.fn(async () => ({ modelRefreshResult: null })),
  rebuildRoutesBestEffort: vi.fn(),
}));

// The login guard caps attempts per minute; these cases need more than the cap.
vi.mock('../../middleware/requestRateLimit.js', () => ({
  createRateLimitCheck: () => () => ({ allowed: true, record() {} }),
  resetRequestRateLimitStore: () => undefined,
}));

type DbModule = typeof import('../../db/index.js');
type ExtraConfigModule = typeof import('../../services/accountExtraConfig.js');

describe('accounts login for Sub2API sessions', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let getSub2ApiAuthFromExtraConfig: ExtraConfigModule['getSub2ApiAuthFromExtraConfig'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');
    const extraConfigModule = await import('../../services/accountExtraConfig.js');
    getSub2ApiAuthFromExtraConfig = extraConfigModule.getSub2ApiAuthFromExtraConfig;

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    loginMock.mockReset();

    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  async function createSub2ApiSite() {
    return db.insert(schema.sites).values({
      name: 'Nyro',
      url: 'https://sapi.nyro.lol',
      platform: 'sub2api',
    }).returning().get();
  }

  it('stores the refresh token and expiry returned by the password login', async () => {
    const site = await createSub2ApiSite();
    loginMock.mockResolvedValue({
      success: true,
      accessToken: 'jwt-token',
      refreshToken: 'rt-1',
      tokenExpiresAt: 1_700_000_000_000,
      username: 'alice',
      platformUserId: 42,
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.login',
      payload: {
        siteId: site.id,
        username: 'alice@example.com',
        password: 'secret',
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data;
    expect(body.success).toBe(true);

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0].accessToken).toBe('jwt-token');
    expect(accounts[0].status).toBe('active');
    expect(getSub2ApiAuthFromExtraConfig(accounts[0].extraConfig)).toEqual({
      refreshToken: 'rt-1',
      tokenExpiresAt: 1_700_000_000_000,
    });
  });

  it('rotates the stored refresh token when the same account logs in again', async () => {
    const site = await createSub2ApiSite();
    loginMock.mockResolvedValue({
      success: true,
      accessToken: 'jwt-token-1',
      refreshToken: 'rt-1',
      platformUserId: 42,
    });

    await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.login',
      payload: { siteId: site.id, username: 'alice@example.com', password: 'secret' },
    });

    loginMock.mockResolvedValue({
      success: true,
      accessToken: 'jwt-token-2',
      refreshToken: 'rt-2',
      platformUserId: 42,
    });

    await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.login',
      payload: { siteId: site.id, username: 'alice@example.com', password: 'secret' },
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0].accessToken).toBe('jwt-token-2');
    expect(getSub2ApiAuthFromExtraConfig(accounts[0].extraConfig)?.refreshToken).toBe('rt-2');
  });

  it('reuses the existing row when the site user id already has an account', async () => {
    const site = await createSub2ApiSite();
    loginMock.mockResolvedValue({
      success: true,
      accessToken: 'old-token',
      refreshToken: 'rt-old',
      username: '1129481742',
      platformUserId: 42,
    });

    // An account bound before password login stored the numeric site id.
    await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.login',
      payload: { siteId: site.id, username: '1129481742', password: 'secret' },
    });
    const existing = (await db.select().from(schema.accounts).all())[0];

    loginMock.mockResolvedValue({
      success: true,
      accessToken: 'jwt-token',
      refreshToken: 'rt-1',
      username: '1129481742@qq.com',
      platformUserId: 42,
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.login',
      payload: {
        siteId: site.id,
        username: '1129481742@qq.com',
        password: 'secret',
      },
    });

    expect(response.json().result.data.reusedAccount).toBe(true);

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0].id).toBe(existing.id);
    expect(accounts[0].username).toBe('1129481742');
    expect(accounts[0].accessToken).toBe('jwt-token');
  });

  it('does not create an account when the site rejects the credentials', async () => {
    const site = await createSub2ApiSite();
    loginMock.mockResolvedValue({
      success: false,
      message: 'Sub2API 登录失败：邮箱或密码不正确 (INVALID_CREDENTIALS)',
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.login',
      payload: { siteId: site.id, username: 'alice@example.com', password: 'wrong' },
    });

    expect(response.json().result.data.success).toBe(false);
    expect(response.json().result.data.message).toBe('登录失败');
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
  });
  it('does not reuse a different user based on guessed username digits', async () => {
    const site = await createSub2ApiSite();
    const bob = await db.insert(schema.accounts).values({ siteId: site.id, username: 'bob', accessToken: 'bob-token', extraConfig: JSON.stringify({ platformUserId: 420 }) }).returning().get();
    loginMock.mockResolvedValue({ success: true, accessToken: 'alice-token' });
    const response = await app.inject({ method: 'POST', url: '/api/trpc/accounts.login', payload: { siteId: site.id, username: 'alice_420', password: 'secret' } });
    expect(response.json().result.data).toMatchObject({ success: true, reusedAccount: false });
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, bob.id)).get()).toMatchObject({ username: 'bob', accessToken: 'bob-token' });
    expect(await db.select().from(schema.accounts).all()).toHaveLength(2);
  });

  it('rebinds the explicit custom-named account without creating a duplicate', async () => {
    const site = await createSub2ApiSite();
    const target = await db.insert(schema.accounts).values({ siteId: site.id, username: 'custom display', accessToken: 'old', status: 'expired' }).returning().get();
    loginMock.mockResolvedValue({ success: true, accessToken: 'new', refreshToken: 'new-refresh', platformUserId: 42 });
    const response = await app.inject({ method: 'POST', url: '/api/trpc/accounts.login', payload: { accountId: target.id, expectedIdentityRevision: target.identityRevision, siteId: site.id, username: 'alice@example.com', password: 'secret' } });
    expect(response.json().result.data).toMatchObject({ success: true, reusedAccount: true, accountId: target.id });
    expect(response.body).not.toContain('accessToken');
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, target.id)).get())
      .toMatchObject({ username: 'custom display', status: 'active', accessToken: 'new' });
    expect(await db.select().from(schema.accounts).all()).toHaveLength(1);
  });

  it('rejects a target from a different site before calling upstream', async () => {
    const site = await createSub2ApiSite();
    const other = await db.insert(schema.sites).values({ name: 'other', url: 'https://other.example.test', platform: 'sub2api' }).returning().get();
    const target = await db.insert(schema.accounts).values({ siteId: other.id, accessToken: 'old' }).returning().get();
    const response = await app.inject({ method: 'POST', url: '/api/trpc/accounts.login', payload: { accountId: target.id, expectedIdentityRevision: target.identityRevision, siteId: site.id, username: 'alice', password: 'secret' } });
    expect(response.statusCode).toBe(404);
    expect(loginMock).not.toHaveBeenCalled();
  });

  it('clears an expiry carried by the previous refresh token', async () => {
    const site = await createSub2ApiSite();
    await db.insert(schema.accounts).values({ siteId: site.id, username: 'alice', accessToken: 'old', extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'old-refresh', tokenExpiresAt: 9999999999999 } }) }).run();
    loginMock.mockResolvedValue({ success: true, accessToken: 'new', refreshToken: 'new-refresh' });
    await app.inject({ method: 'POST', url: '/api/trpc/accounts.login', payload: { siteId: site.id, username: 'alice', password: 'secret' } });
    const account = (await db.select().from(schema.accounts).all())[0];
    expect(getSub2ApiAuthFromExtraConfig(account.extraConfig)).toEqual({ refreshToken: 'new-refresh' });
  });

  it('does not overwrite a rebind target edited while login is pending', async () => {
    const site = await createSub2ApiSite();
    const target = await db.insert(schema.accounts).values({ siteId: site.id, username: 'alice', accessToken: 'old' }).returning().get();
    loginMock.mockImplementation(async () => {
      await db.update(schema.accounts).set({ accessToken: 'manually-changed' }).where(eq(schema.accounts.id, target.id)).run();
      return { success: true, accessToken: 'upstream-token' };
    });
    const response = await app.inject({ method: 'POST', url: '/api/trpc/accounts.login', payload: { accountId: target.id, expectedIdentityRevision: target.identityRevision, siteId: site.id, username: 'alice', password: 'secret' } });
    expect(response.statusCode).toBe(409);
    expect((await db.select().from(schema.accounts).where(eq(schema.accounts.id, target.id)).get())?.accessToken).toBe('manually-changed');
  });

});
