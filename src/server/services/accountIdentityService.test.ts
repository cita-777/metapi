import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { isAccountTokenModelAllowed, isAccountTokenCurrentIdentity, serializeAccountTokenModelAllowlist } from './accountTokenModelPolicy.js';

const mocks = vi.hoisted(() => ({ models: vi.fn(), verify: vi.fn(), tokens: vi.fn() }));
vi.mock('./platforms/index.js', () => ({ getAdapter: () => ({ getModels: mocks.models, verifyToken: mocks.verify, getApiTokens: mocks.tokens, describeApiKeyMisuse: (token: string) => (token === 'panel-token' ? '这是站点的访问令牌' : null) }) }));
vi.mock('./siteConfigurationService.js', () => ({ invalidateSiteCaches: vi.fn() }));
let database: typeof import('../db/index.js');
let identity: typeof import('./accountIdentityService.js');
let tokenService: typeof import('./accountTokenService.js');
let quota: typeof import('./oauth/quota.js');
beforeAll(async () => {
  database = await migrateTestDb();
  identity = await import('./accountIdentityService.js');
  tokenService = await import('./accountTokenService.js');
  quota = await import('./oauth/quota.js');
});
beforeEach(async () => {
  mocks.models.mockReset().mockResolvedValue(['gpt-new']);
  mocks.verify.mockReset().mockResolvedValue({ tokenType: 'session', userInfo: { username: 'new-user' }, platformUserId: 7, apiToken: 'sk-new-session-token' });
  mocks.tokens.mockReset().mockResolvedValue([]);
  await database.db.delete(database.schema.resourceIdentityOperations).run();
  await database.db.delete(database.schema.accounts).run();
  await database.db.delete(database.schema.sites).run();
  await database.db.delete(database.schema.tokenRoutes).run();
});

async function fixture(status = 'active') {
  const { db, schema } = database;
  const sourceSite = await db.insert(schema.sites).values({ name: 'old', url: 'https://old.example.test', platform: 'new-api' }).returning().get();
  const targetSite = await db.insert(schema.sites).values({ name: 'new', url: 'https://new.example.test', platform: 'new-api' }).returning().get();
  const source = await db.insert(schema.accounts).values({ siteId: sourceSite.id, status, accessToken: 'old-session-secret', apiToken: 'sk-old-token-secret', extraConfig: JSON.stringify({ credentialMode: 'session', displayName: 'Stable name', note: 'Keep note', autoRelogin: { passwordCipher: 'old-password' }, oauth: { refreshToken: 'old-refresh' } }) }).returning().get();
  const token = await db.insert(schema.accountTokens).values({ accountId: source.id, name: 'old-token', token: 'sk-old-token-secret', isDefault: true, modelAllowlist: '["gpt-old"]' }).returning().get();
  const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'gpt-old' }).returning().get();
  const channel = await db.insert(schema.routeChannels).values({ routeId: route.id, accountId: source.id, tokenId: token.id, enabled: true }).returning().get();
  await db.insert(schema.modelAvailability).values({ accountId: source.id, modelName: 'gpt-old', available: true, isManual: true }).run();
  return { sourceSite, targetSite, source, token, channel };
}

describe('resource identity operations', () => {
  it('commits new verified identity once, quarantines old credentials and preserves display metadata', async () => {
    const { source, targetSite, token, channel } = await fixture();
    const input = { siteId: targetSite.id, credentialMode: 'session' as const, accessToken: 'new-session-secret', expectedRevision: 1, operationKey: randomUUID() };
    const result = await identity.changeAccountIdentity(source.id, input);
    expect(result).toMatchObject({ committed: true, resourceId: source.id, revision: 2, quarantinedTokens: 1, disabledChannels: 1, coverage: 'pending' });
    expect(mocks.verify).toHaveBeenCalledWith(targetSite.url, 'new-session-secret', undefined);
    const saved = await getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)));
    expect(saved).toMatchObject({ siteId: targetSite.id, accessToken: 'new-session-secret', status: 'active', identityRevision: 2 });
    expect(parseStoredJson(saved.extraConfig)).toEqual({ displayName: 'Stable name', note: 'Keep note', credentialMode: 'session', platformUserId: 7 });
    const isolated = await getRequiredRow(database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)));
    expect(isolated).toMatchObject({ identityStatus: 'quarantined', enabled: false, isDefault: false, modelAllowlist: '["gpt-old"]' });
    expect(isAccountTokenCurrentIdentity(isolated, saved)).toBe(false);
    expect(await database.db.select().from(database.schema.routeChannels).where(eq(database.schema.routeChannels.id, channel.id)).get()).toMatchObject({ enabled: false });
    expect(await identity.changeAccountIdentity(source.id, input)).toEqual(result);
    expect(mocks.verify).toHaveBeenCalledTimes(1);
    const events = await database.db.select().from(database.schema.resourceIdentityOperations).all();
    expect(events).toHaveLength(1);
    expect(JSON.stringify(events)).not.toContain('secret');
  });

  it.each([
    ['expired', 'active'],
    ['disabled', 'disabled'],
  ])('验证并变更身份后，%s 连接变为 %s，旧模型不可用', async (status, expected) => {
    const { db, schema } = database;
    const { source, targetSite } = await fixture(status);
    const result = await identity.changeAccountIdentity(source.id, {
      siteId: targetSite.id, credentialMode: 'apikey', accessToken: 'sk-new',
      expectedRevision: source.identityRevision, operationKey: randomUUID(),
    });

    expect(result.coverage).toBe('pending');
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, source.id)).get();
    expect(saved).toMatchObject({ status: expected, siteId: targetSite.id, apiToken: 'sk-new', accessToken: '' });
    const models = await db.select().from(schema.modelAvailability).where(eq(schema.modelAvailability.accountId, source.id)).all();
    expect(models).toMatchObject([{ modelName: 'gpt-old', available: false }]);
  });

  it.each([
    ['disabled', 'disabled'],
    ['', 'active'],
  ])('提交已验证身份时，状态 "%s" 使过期连接变为 %s', async (status, expected) => {
    const { db, schema } = database;
    const { source, targetSite } = await fixture('expired');
    await identity.commitVerifiedAccountIdentity(source, targetSite, {
      expectedRevision: source.identityRevision, operationKey: randomUUID(), credentialMode: 'session',
      username: 'alice', accessToken: 'new-session', apiToken: 'sk-new', status,
    });
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, source.id)).get();
    expect(saved).toMatchObject({ status: expected, accessToken: 'new-session', apiToken: 'sk-new' });
  });

  it('keeps source untouched when upstream rejects or a revision changes during verification', async () => {
    const { source, targetSite, token } = await fixture();
    const input = { siteId: targetSite.id, credentialMode: 'apikey' as const, accessToken: 'new-key', expectedRevision: 1, operationKey: randomUUID() };
    mocks.models.mockResolvedValueOnce([]);
    await expect(identity.changeAccountIdentity(source.id, input)).rejects.toMatchObject({ statusCode: 422 });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)).get()).toMatchObject({ accessToken: 'old-session-secret' });
    mocks.models.mockImplementationOnce(async () => { await database.db.update(database.schema.accounts).set({ identityRevision: 2 }).where(eq(database.schema.accounts.id, source.id)).run(); return ['gpt-new']; });
    await expect(identity.changeAccountIdentity(source.id, input)).rejects.toMatchObject({ statusCode: 409 });
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ enabled: true });
  });

  it('目录读取已返回身份错误时保留原错误', async () => {
    const { source, targetSite } = await fixture();
    const error = new identity.ResourceIdentityError(409, '目标站点已变更');
    mocks.models.mockRejectedValueOnce(error);
    await expect(identity.changeAccountIdentity(source.id, {
      siteId: targetSite.id, credentialMode: 'apikey', accessToken: 'sk-test', expectedRevision: 1, operationKey: randomUUID(),
    })).rejects.toBe(error);
  });

  it('凭据不能用时返回站点给出的原因，原连接不变', async () => {
    const { source, targetSite } = await fixture();
    const input = { siteId: targetSite.id, expectedRevision: 1, operationKey: randomUUID() };
    await expect(identity.changeAccountIdentity(source.id, { ...input, credentialMode: 'apikey', accessToken: 'panel-token' }))
      .rejects.toMatchObject({ statusCode: 422, message: '这是站点的访问令牌' });
    expect(mocks.models).not.toHaveBeenCalled();
    mocks.verify.mockRejectedValue(new Error('访问令牌已过期'));
    await expect(identity.changeAccountIdentity(source.id, { ...input, credentialMode: 'session', accessToken: 'expired-token' }))
      .rejects.toMatchObject({ statusCode: 422, message: expect.stringContaining('访问令牌已过期') });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)).get()).toMatchObject({ accessToken: 'old-session-secret' });
  });

  it('requires full ownership proof and repairs both defaults when reassigning a token', async () => {
    const { source, targetSite, token, channel } = await fixture();
    const target = await database.db.insert(database.schema.accounts).values({ siteId: targetSite.id, accessToken: 'target-session', apiToken: 'sk-target-default', extraConfig: '{"credentialMode":"session"}' }).returning().get();
    await database.db.insert(database.schema.accountTokens).values({ accountId: target.id, name: 'target-default', token: 'sk-target-default', isDefault: true }).run();
    const input = { accountId: target.id, token: 'sk-target-owned', expectedRevision: 1, targetIdentityRevision: 1, operationKey: randomUUID() };
    mocks.tokens.mockResolvedValueOnce([{ key: 'sk-target***', name: 'masked' }]);
    await expect(identity.reassignAccountToken(token.id, input)).rejects.toMatchObject({ statusCode: 422 });
    mocks.tokens.mockResolvedValueOnce([{ key: input.token, name: 'owned', enabled: true }]);
    await identity.reassignAccountToken(token.id, input);
    const moved = await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get();
    expect(moved).toMatchObject({ accountId: target.id, revision: 2, isDefault: false, modelAllowlist: '["gpt-old"]' });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)).get()).toMatchObject({ apiToken: null });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, target.id)).get()).toMatchObject({ apiToken: 'sk-target-default' });
    expect(await database.db.select().from(database.schema.routeChannels).where(eq(database.schema.routeChannels.id, channel.id)).get()).toMatchObject({ enabled: false });
    const backup = await import('./backupService.js');
    const exported = await backup.exportBackup('accounts');
    expect((await backup.importBackup(exported as unknown as Record<string, unknown>)).success).toBe(true);
    expect(await database.db.select().from(database.schema.routeChannels).where(eq(database.schema.routeChannels.id, channel.id)).get()).toMatchObject({ accountId: source.id, tokenId: token.id, enabled: false });
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ accountId: target.id, isDefault: false, modelAllowlist: '["gpt-old"]' });
  });

  it('验证期间原连接凭据或配置改变时拒绝替换，保留最新编辑', async () => {
    const { source, targetSite } = await fixture();
    mocks.models.mockImplementation(async () => {
      await database.db.update(database.schema.accounts).set({ extraConfig: '{"displayName":"new edit"}' }).where(eq(database.schema.accounts.id, source.id)).run();
      return ['gpt-new'];
    });
    await expect(identity.changeAccountIdentity(source.id, { operationKey: randomUUID(), expectedRevision: 1, siteId: targetSite.id, credentialMode: 'apikey', accessToken: 'new-key' })).rejects.toMatchObject({ statusCode: 409 });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)).get()).toMatchObject({ identityRevision: 1, accessToken: 'old-session-secret', extraConfig: '{"displayName":"new edit"}' });
  });

  it('令牌归属证明返回前目标身份改变时不修改任何默认关系', async () => {
    const { source, targetSite, token } = await fixture();
    const target = await database.db.insert(database.schema.accounts).values({ siteId: targetSite.id, accessToken: 'target-session' }).returning().get();
    mocks.tokens.mockImplementation(async () => {
      await database.db.update(database.schema.accounts).set({ identityRevision: 2 }).where(eq(database.schema.accounts.id, target.id)).run();
      return [{ name: 'target', key: 'sk-new-token', enabled: true }];
    });
    await expect(identity.reassignAccountToken(token.id, { accountId: target.id, token: 'sk-new-token', expectedRevision: 1, targetIdentityRevision: 1, operationKey: randomUUID() })).rejects.toMatchObject({ statusCode: 409 });
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ accountId: source.id, isDefault: true, token: token.token });
  });

  it('旧 OAuth 请求的额度头和重置提示不会覆盖新身份，同样的响应头可用于新代次', async () => {
    const { source } = await fixture();
    await database.db.update(database.schema.accounts).set({ oauthProvider: 'codex', extraConfig: '{"oauth":{}}' }).where(eq(database.schema.accounts.id, source.id)).run();
    const headers = { 'x-codex-primary-used-percent': '25', 'x-codex-primary-window-minutes': '300' };
    expect(await quota.recordOauthQuotaHeadersSnapshot({ accountId: source.id, expectedIdentityRevision: 1, headers })).not.toBeNull();
    await database.db.update(database.schema.accounts).set({ identityRevision: 2, extraConfig: '{"oauth":{},"displayName":"new identity"}' }).where(eq(database.schema.accounts.id, source.id)).run();
    expect(await quota.recordOauthQuotaHeadersSnapshot({ accountId: source.id, expectedIdentityRevision: 1, headers })).toBeNull();
    expect(await quota.recordOauthQuotaResetHint({ accountId: source.id, expectedIdentityRevision: 1, statusCode: 429, errorText: '{"error":{"type":"usage_limit_reached","resets_in_seconds":600}}' })).toBeNull();
    const before = await getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)));
    expect(parseStoredJson(before.extraConfig)).toEqual({ oauth: {}, displayName: 'new identity' });
    expect(await quota.recordOauthQuotaHeadersSnapshot({ accountId: source.id, expectedIdentityRevision: 2, headers })).not.toBeNull();
    const after = await getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, source.id)));
    expect(parseStoredJson(after.extraConfig)).toMatchObject({ displayName: 'new identity', oauth: { quota: { windows: { fiveHour: { used: 25 } } } } });
  });

  it('rejects stale sync, creates tokens at the current identity generation and preserves local policy', async () => {
    const { source, token } = await fixture();
    await tokenService.syncTokensFromUpstream(source.id, [{ key: token.token, name: 'renamed', enabled: true }], 1);
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ modelAllowlist: '["gpt-old"]' });
    await database.db.update(database.schema.accounts).set({ identityRevision: 2 }).where(eq(database.schema.accounts.id, source.id)).run();
    await expect(tokenService.syncTokensFromUpstream(source.id, [{ key: 'sk-stale' }], 1)).rejects.toThrow('身份已变更');
    await tokenService.syncTokensFromUpstream(source.id, [{ key: 'sk-new' }], 2);
    const tokens = await database.db.select().from(database.schema.accountTokens).all();
    expect(tokens.find((entry) => entry.token === 'sk-new')).toMatchObject({ accountIdentityRevision: 2 });
    expect(tokens.some((entry) => entry.token === 'sk-stale')).toBe(false);
    await tokenService.syncTokensFromUpstream(source.id, [{ key: 'sk-creating', name: 'creating' }], 2, { name: 'creating', modelAllowlist: '["gpt-limited"]', evidence: { returnedKey: 'sk-creating' }, enabled: false });
    const creating = await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.token, 'sk-creating')).get();
    expect(creating).toMatchObject({ modelAllowlist: '["gpt-limited"]', enabled: false, isDefault: false });
  });
});

describe('token model policy', () => {
  it('normalizes API empty lists, keeps case and denies malformed persisted policies', () => {
    expect(serializeAccountTokenModelAllowlist([])).toBeNull();
    expect(serializeAccountTokenModelAllowlist([' A ', 'A', 'a'])).toBe('["A","a"]');
    expect(isAccountTokenModelAllowed(null, 'unseen')).toBe(true);
    expect(isAccountTokenModelAllowed('["A"]', 'A')).toBe(true);
    expect(isAccountTokenModelAllowed('["A"]', 'a')).toBe(false);
    expect(isAccountTokenModelAllowed('{broken', 'A')).toBe(false);
    expect(isAccountTokenModelAllowed('[]', 'A')).toBe(false);
  });
});
