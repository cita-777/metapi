import { migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const exchange = vi.hoisted(() => vi.fn());
vi.mock('./providers.js', () => ({
  getOAuthProviderDefinition: (provider: string) =>
    provider === 'fixture'
      ? {
          metadata: { provider: 'fixture', platform: 'fixture' },
          site: { name: 'OAuth fixture', url: 'https://oauth.example.test', platform: 'fixture' },
          loopback: {
            redirectUri: 'http://localhost:9000/callback',
            port: 9000,
            path: '/callback',
          },
          buildAuthorizationUrl: async ({ state }: { state: string }) =>
            `https://oauth.example.test/authorize?state=${state}`,
          exchangeAuthorizationCode: exchange,
        }
      : null,
  listOAuthProviderDefinitions: () => [],
}));
vi.mock('../siteConfigurationService.js', () => ({ invalidateSiteCaches: vi.fn() }));
let database: typeof import('../../db/index.js');
let oauth: typeof import('./service.js');
let sessions: typeof import('./sessionStore.js');
beforeAll(async () => {
  database = await migrateTestDb();
  oauth = await import('./service.js');
  sessions = await import('./sessionStore.js');
});
beforeEach(async () => {
  exchange
    .mockReset()
    .mockResolvedValue({
      accessToken: 'oauth-access-secret',
      refreshToken: 'oauth-refresh-secret',
      accountId: 'fixture-identity',
      email: 'fixture@example.test',
    });
  await database.db.delete(database.schema.resourceIdentityOperations).run();
  await database.db.delete(database.schema.accounts).run();
  await database.db.delete(database.schema.sites).run();
});

async function fixture(subscription = false) {
  const site = await database.db
    .insert(database.schema.sites)
    .values({ name: 'OAuth fixture', url: 'https://oauth.example.test', platform: 'fixture' })
    .returning()
    .get();
  const account = await database.db
    .insert(database.schema.accounts)
    .values({
      siteId: site.id,
      accessToken: 'source-session',
      ...(subscription ? { oauthProvider: 'fixture', oauthAccountKey: 'existing-fixture' } : {}),
      extraConfig: '{"credentialMode":"session","displayName":"Keep display"}',
    })
    .returning()
    .get();
  const start = await oauth.startOauthSession({
    provider: 'fixture',
    identityChange: {
      accountId: account.id,
      siteId: site.id,
      expectedRevision: 1,
      adminToken: 'Bearer admin-a',
    },
  });
  return { site, account, start };
}

describe('OAuth identity preparation', () => {
  it('returns the committed revision for ordinary authorization and keeps it stable after later replacement', async () => {
    const start = await oauth.startOauthSession({
      provider: 'fixture',
      initialStatus: 'disabled',
    });
    const result = await oauth.handleOauthCallback({
      provider: 'fixture',
      state: new URL(start.authorizationUrl).searchParams.get('state')!,
      code: 'ordinary-code',
    });
    expect(result).toMatchObject({ identityRevision: 1 });
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({
      status: 'success',
      identityRevision: 1,
    });
    await expect(oauth.handleOauthCallback({
      provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, error: 'late-error',
    })).rejects.toMatchObject({ statusCode: 409 });
    await database.db
      .update(database.schema.accounts)
      .set({ identityRevision: 2 })
      .where(eq(database.schema.accounts.id, result.accountId))
      .run();
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toMatchObject({ identityRevision: 1 });
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({ status: 'error', code: 'identity_conflict' });
  });

  it('提交已准备的授权时再次核对目标站点', async () => {
    const { account, site, start } = await fixture();
    await oauth.handleOauthCallback({ provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, code: 'code' });
    await database.db.update(database.schema.sites).set({ url: 'https://other.example.test' })
      .where(eq(database.schema.sites.id, site.id)).run();

    await expect(oauth.confirmOauthIdentityChange(start.sessionId, 'Bearer admin-a')).rejects.toMatchObject({ statusCode: 422 });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, account.id)).get())
      .toMatchObject({ accessToken: 'source-session', identityRevision: 1 });
    expect(await database.db.select().from(database.schema.resourceIdentityOperations).all()).toHaveLength(0);
  });

  it('重绑发起后站点地址发生变化时拒绝保存，不创建新的站点', async () => {
    const { db, schema } = database;
    const { account, site } = await fixture(true);
    await db.update(schema.sites).set({ url: site.url + '///' }).where(eq(schema.sites.id, site.id)).run();
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
    await db.update(schema.sites).set({ url: site.url + '/other' }).where(eq(schema.sites.id, site.id)).run();
    await expect(oauth.handleOauthCallback({ provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, code: 'code' }))
      .rejects.toMatchObject({ statusCode: 422 });
    expect(await db.select().from(schema.sites).all()).toHaveLength(1);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ accessToken: 'source-session', identityRevision: 1 });
  });

  it('并发修改同一 OAuth 连接的代理配置时保留两个字段', async () => {
    const start = await oauth.startOauthSession({ provider: 'fixture', initialStatus: 'disabled' });
    const { accountId } = await oauth.handleOauthCallback({ provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, code: 'code' });
    await Promise.all([
      oauth.updateOauthConnectionProxySettings({ accountId, expectedIdentityRevision: 1, proxyUrl: 'http://proxy.example.test:8080' }),
      oauth.updateOauthConnectionProxySettings({ accountId, expectedIdentityRevision: 1, useSystemProxy: true }),
    ]);
    const saved = await database.db.select().from(database.schema.accounts)
      .where(eq(database.schema.accounts.id, accountId)).get();
    expect(JSON.parse(saved.extraConfig)).toMatchObject({ proxyUrl: 'http://proxy.example.test:8080', useSystemProxy: true });
  });

  it('OAuth 发现回滚只还原自动模型，保留用户在发现期间增删的手动模型', async () => {
    const { db, schema } = database;
    const { account } = await fixture(true);
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'original', token: 'original-key', enabled: true,
    }).returning().get();
    await db.insert(schema.modelAvailability).values([
      { accountId: account.id, modelName: 'removed', isManual: true },
      { accountId: account.id, modelName: 'original', isManual: false },
    ]).run();
    const modelService = await import('../modelService.js');
    const refresh = modelService.refreshModelsForAccount;
    const pending = vi.spyOn(modelService, 'refreshModelsForAccount').mockImplementationOnce(async (...args) => {
      const result = await refresh(...args);
      await db.delete(schema.modelAvailability).where(eq(schema.modelAvailability.modelName, 'removed')).run();
      await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'added', isManual: true }).run();
      return result;
    });
    try {
      exchange.mockResolvedValueOnce({ accountId: 'existing-fixture', accessToken: 'fixture-same-identity' });
      const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
      await expect(oauth.handleOauthCallback({ provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, code: 'code' })).rejects.toThrow();
      expect(pending).toHaveBeenCalledOnce();
      const models = await db.select({ name: schema.modelAvailability.modelName }).from(schema.modelAvailability)
        .where(eq(schema.modelAvailability.accountId, account.id)).orderBy(schema.modelAvailability.modelName).all();
      expect(models).toEqual([{ name: 'added' }, { name: 'original' }]);
      expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
        .toMatchObject({ identityRevision: 3, accessToken: 'source-session' });
      expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).get())
        .toMatchObject({ accountIdentityRevision: 3, enabled: true });
    } finally {
      pending.mockRestore();
    }
  });

  it('pins ordinary reauthorization to the account revision captured before the code exchange', async () => {
    const { account } = await fixture(true);
    const start = await oauth.startOauthRebind(account.id, { expectedIdentityRevision: 1 });
    await database.db
      .update(database.schema.accounts)
      .set({ identityRevision: 2, accessToken: 'replacement' })
      .where(eq(database.schema.accounts.id, account.id))
      .run();
    await expect(
      oauth.handleOauthCallback({ provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, code: 'stale-code' }),
    ).rejects.toMatchObject({ statusCode: 409 });
    expect(
      await database.db
        .select()
        .from(database.schema.accounts)
        .where(eq(database.schema.accounts.id, account.id))
        .get(),
    ).toMatchObject({ identityRevision: 2, accessToken: 'replacement' });
  });

  it('普通重绑切换上游身份后，旧授权会话不能覆盖新凭据', async () => {
    const create = await oauth.startOauthSession({ provider: 'fixture', initialStatus: 'disabled' });
    const { accountId } = await oauth.handleOauthCallback({ provider: 'fixture', state: new URL(create.authorizationUrl).searchParams.get('state')!, code: 'create' });
    const rebind = () => oauth.startOauthRebind(accountId, { expectedIdentityRevision: 1 });
    const first = await rebind();
    const stale = await rebind();
    exchange.mockResolvedValueOnce({ accountId: 'fixture-identity', accessToken: 'replacement-token' });
    const result = await oauth.handleOauthCallback({ provider: 'fixture', state: new URL(first.authorizationUrl).searchParams.get('state')!, code: 'replace' });
    expect(result).toMatchObject({ accountId, identityRevision: 2 });
    await expect(oauth.handleOauthCallback({ provider: 'fixture', state: new URL(stale.authorizationUrl).searchParams.get('state')!, code: 'late' }))
      .rejects.toMatchObject({ statusCode: 409 });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, accountId)).get())
      .toMatchObject({ accessToken: 'replacement-token', oauthAccountKey: 'fixture-identity', identityRevision: 2 });
  });

  it('holds credentials server-side until an authenticated explicit commit and preserves account id', async () => {
    const { account, start } = await fixture();
    await oauth.handleOauthCallback({
      provider: 'fixture',
      state: new URL(start.authorizationUrl).searchParams.get('state')!,
      code: 'one-time-code',
    });
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({ status: 'prepared' });
    expect(await oauth.readOauthSession(start.sessionId)).not.toHaveProperty('identityRevision');
    expect(JSON.stringify(await oauth.readOauthSession(start.sessionId))).not.toContain('secret');
    expect(await database.db.select().from(database.schema.accounts).all()).toHaveLength(1);
    expect(
      (
        await database.db
          .select()
          .from(database.schema.accounts)
          .where(eq(database.schema.accounts.id, account.id))
          .get()
      ).accessToken,
    ).toBe('source-session');
    await expect(
      oauth.confirmOauthIdentityChange(start.sessionId, 'Bearer admin-b'),
    ).rejects.toMatchObject({ statusCode: 403 });
    expect(await oauth.confirmOauthIdentityChange(start.sessionId, 'Bearer admin-a')).toMatchObject({
      committed: true,
      resourceId: account.id,
      revision: 2,
    });
    expect(
      await database.db
        .select()
        .from(database.schema.accounts)
        .where(eq(database.schema.accounts.id, account.id))
        .get(),
    ).toMatchObject({
      oauthProvider: 'fixture',
      identityRevision: 2,
      accessToken: 'oauth-access-secret',
    });
    expect(sessions.getOauthSession(new URL(start.authorizationUrl).searchParams.get('state')!)?.preparedExchange).toBeUndefined();
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({
      status: 'success',
      identityRevision: 2,
    });
    await database.db
      .update(database.schema.accounts)
      .set({ identityRevision: 3 })
      .where(eq(database.schema.accounts.id, account.id))
      .run();
    expect(await oauth.confirmOauthIdentityChange(start.sessionId, 'Bearer admin-a')).toMatchObject({
      committed: true,
      resourceId: account.id,
      revision: 2,
    });
    expect(sessions.getOauthSessionSnapshot(start.sessionId)).toMatchObject({ identityRevision: 2 });
    expect(await oauth.readOauthSession(start.sessionId)).toMatchObject({ status: 'error', code: 'identity_conflict' });
  });

  it('rejects expired sessions, revision races and unsupported provider/site pairing without replacement', async () => {
    const { account, site, start } = await fixture();
    await oauth.handleOauthCallback({ provider: 'fixture', state: new URL(start.authorizationUrl).searchParams.get('state')!, code: 'code' });
    await database.db
      .update(database.schema.accounts)
      .set({ identityRevision: 2 })
      .where(eq(database.schema.accounts.id, account.id))
      .run();
    await expect(
      oauth.confirmOauthIdentityChange(start.sessionId, 'Bearer admin-a'),
    ).rejects.toMatchObject({ statusCode: 409 });
    const record = sessions.getOauthSession(new URL(start.authorizationUrl).searchParams.get('state')!);
    if (record) record.expiresAt = '2000-01-01T00:00:00Z';
    await expect(
      oauth.confirmOauthIdentityChange(start.sessionId, 'Bearer admin-a'),
    ).rejects.toMatchObject({ statusCode: 404 });
    await database.db
      .update(database.schema.sites)
      .set({ url: 'https://unrelated.example.test' })
      .where(eq(database.schema.sites.id, site.id))
      .run();
    await expect(
      oauth.startOauthSession({
        provider: 'fixture',
        identityChange: {
          accountId: account.id,
          siteId: site.id,
          expectedRevision: 2,
          adminToken: 'Bearer admin-a',
        },
      }),
    ).rejects.toMatchObject({ statusCode: 422 });
    expect(
      (
        await database.db
          .select()
          .from(database.schema.accounts)
          .where(eq(database.schema.accounts.id, account.id))
          .get()
      ).accessToken,
    ).toBe('source-session');
  });
});
