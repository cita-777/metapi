import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ verify: vi.fn(), listed: vi.fn(), models: vi.fn(), balance: vi.fn(), rebuild: vi.fn() }));
vi.mock('./platforms/index.js', () => ({ getAdapter: () => ({ verifyToken: mocks.verify, getApiTokens: mocks.listed }) }));
vi.mock('./modelService.js', () => ({ refreshModelsForAccount: mocks.models }));
vi.mock('./balanceService.js', () => ({ refreshBalance: mocks.balance }));
vi.mock('./routeRefreshWorkflow.js', () => ({ rebuildRoutesOnly: mocks.rebuild, rebuildRoutesBestEffort: mocks.rebuild }));
vi.mock('./siteConfigurationService.js', () => ({ invalidateSiteCaches: vi.fn() }));

let database: typeof import('../db/index.js');
let credentials: typeof import('./accountCredentialUpdateService.js');
let updates: typeof import('./accountUpdateWorkflow.js');
let tokens: typeof import('./accountTokenService.js');
beforeAll(async () => {
  database = await migrateTestDb();
  credentials = await import('./accountCredentialUpdateService.js');
  updates = await import('./accountUpdateWorkflow.js');
  tokens = await import('./accountTokenService.js');
});
beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.resourceIdentityOperations).run(); await db.delete(schema.accounts).run(); await db.delete(schema.sites).run(); await db.delete(schema.tokenRoutes).run();
  mocks.verify.mockReset().mockResolvedValue({ tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' } });
  mocks.listed.mockReset().mockResolvedValue([]);
  mocks.models.mockReset().mockResolvedValue({ status: 'success', refreshed: true });
  mocks.balance.mockReset().mockResolvedValue(null); mocks.rebuild.mockReset().mockResolvedValue(true);
});

async function fixture(mode = 'session') {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'local', url: 'https://credential.example', platform: 'new-api' }).returning().get();
  const account = await db.insert(schema.accounts).values({ siteId: site.id, username: 'alice', accessToken: mode === 'session' ? 'old-session' : '', apiToken: 'sk-old', extraConfig: JSON.stringify({ credentialMode: mode, platformUserId: 7, note: 'keep', autoRelogin: { passwordCipher: 'old-secret' } }) }).returning().get();
  const token = await db.insert(schema.accountTokens).values({ accountId: account.id, name: 'restricted', token: 'sk-old', isDefault: true, modelAllowlist: '["only-model"]' }).returning().get();
  const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'only-model' }).returning().get();
  const channel = await db.insert(schema.routeChannels).values({ routeId: route.id, accountId: account.id, tokenId: token.id }).returning().get();
  return { site, account, token, channel };
}

describe('manual credential generation and ownership', () => {
  it('rotates the same verified principal while retaining token policy and rejecting stale sync', async () => {
    const { account, site, token, channel } = await fixture();
    const result = await credentials.updateAccountSessionCredentials(account, site, { accessToken: 'new-session' });
    expect(result.account).toMatchObject({ accessToken: 'new-session', identityRevision: 2 });
    expect(result.identityChanged).toBe(false);
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ accountIdentityRevision: 2, revision: 2, modelAllowlist: '["only-model"]', enabled: true, isDefault: true });
    expect(await database.db.select().from(database.schema.routeChannels).where(eq(database.schema.routeChannels.id, channel.id)).get()).toMatchObject({ enabled: true });
    expect(mocks.models).toHaveBeenCalledWith(account.id, { expectedIdentityRevision: 2 });
    await expect(tokens.syncTokensFromUpstream(account.id, [{ name: 'late', key: 'sk-late' }], 1)).rejects.toThrow('身份已变更');
  });

  it('只更换同一账号的凭据时，不换掉正在使用的 Key', async () => {
    const { account, site, token } = await fixture();
    mocks.verify.mockResolvedValueOnce({ tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' }, apiToken: 'sk-other' });
    const result = await credentials.updateAccountSessionCredentials(account, site, { accessToken: 'new-session' });
    expect(result.account).toMatchObject({ accessToken: 'new-session', apiToken: 'sk-old' });
    expect(await tokens.getPreferredAccountToken(account.id)).toMatchObject({ id: token.id, token: 'sk-old', isDefault: true });
  });

  it('用户主动换成的 Key 与待补全令牌的打码值相同时，仍然使用用户填写的 Key', async () => {
    const { account, site } = await fixture();
    const { db, schema } = database;
    const pending = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'Later', token: 'sk-same***tail', valueStatus: 'masked_pending', source: 'created_disabled', enabled: false, modelAllowlist: '["chosen"]',
    }).returning().get();
    const result = await credentials.updateAccountSessionCredentials(account, site, { accessToken: 'new-session', updates: { apiToken: 'sk-same-mine-tail' } });
    expect(result.account.apiToken).toBe('sk-same-mine-tail');
    expect(await tokens.getPreferredAccountToken(account.id)).toMatchObject({ token: 'sk-same-mine-tail', isDefault: true });
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, pending.id)).get())
      .toMatchObject({ token: 'sk-same***tail', source: 'created_disabled', enabled: false, modelAllowlist: '["chosen"]' });
  });

  it.each(['upstreamTokens', 'preferredApiToken'])('后台初始化用 %s 导入令牌时，要等正在新建的令牌写完', async (from) => {
    const { account } = await fixture();
    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const fresh = [{ name: 'Fresh', key: 'sk-fresh-full-key', enabled: true }];
    let background: Promise<unknown> | undefined;
    await tokens.withAccountTokenSyncLock(account.id, async () => {
      background = convergeAccountMutation({
        accountId: account.id, continueOnError: true, ...(from === 'upstreamTokens' ? { upstreamTokens: fresh } : { preferredApiToken: 'sk-fresh-full-key' }),
      });
      // 让出执行机会：没有排队时，后台导入会在这里先写入。
      for (let turn = 0; turn < 50; turn += 1) await new Promise((resolve) => setImmediate(resolve));
      await tokens.syncTokensFromUpstream(account.id, fresh, undefined, { name: 'Fresh', modelAllowlist: '["chosen"]', keepDisabled: true });
    });
    await background;
    const rows = await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.token, 'sk-fresh-full-key')).all();
    expect(rows).toMatchObject([{ enabled: false, modelAllowlist: '["chosen"]' }]);
  });

  it.each([
    ['当前 Key 还在站点上', ['sk-other', 'old'], false],
    ['列表里有打码的 Key', ['sk-other', 'sk-new***tail'], false],
    ['可能还有下一页', Array.from({ length: 10 }, (_, index) => `sk-${index}`), false],
    ['没读到列表', [], false],
    ['完整列表里已经没有当前 Key', ['sk-other'], true],
  ])('更换凭据时%s', async (_name, keys, replaced) => {
    const { account, site } = await fixture();
    mocks.verify.mockResolvedValueOnce({ tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' }, apiToken: 'sk-other' });
    mocks.listed.mockResolvedValueOnce(keys.map((key) => ({ name: 'key', key })));
    const result = await credentials.updateAccountSessionCredentials(account, site, { accessToken: 'new-session' });
    const expected = replaced ? 'sk-other' : 'sk-old';
    expect(result.account.apiToken).toBe(expected);
    expect(await tokens.getPreferredAccountToken(account.id)).toMatchObject({ token: expected });
  });

  it('原来没有 Key 时，用站点返回的补上', async () => {
    const { account, site, token } = await fixture();
    const { db, schema } = database;
    await db.delete(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).run();
    const empty = await db.update(schema.accounts).set({ apiToken: null }).where(eq(schema.accounts.id, account.id)).returning().get();
    mocks.verify.mockResolvedValueOnce({ tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' }, apiToken: 'sk-found' });
    const result = await credentials.updateAccountSessionCredentials(empty, site, { accessToken: 'new-session' });
    expect(result).toMatchObject({ apiTokenFound: true, account: { apiToken: 'sk-found' } });
  });

  it('站点说明了验证失败的原因时返回 400，原凭据不变', async () => {
    const { account, site } = await fixture();
    mocks.verify.mockRejectedValueOnce(new Error('访问令牌已过期，请在站点重新创建'));
    await expect(credentials.updateAccountSessionCredentials(account, site, { accessToken: 'expired' }))
      .rejects.toMatchObject({ statusCode: 400, message: '访问令牌已过期，请在站点重新创建' });
    expect((await database.db.select().from(database.schema.accounts).get()).accessToken).toBe('old-session');
  });

  it('isolates a different verified principal and does not carry the old API token or login password', async () => {
    const { account, site, token, channel } = await fixture();
    mocks.verify.mockResolvedValueOnce({ tokenType: 'session', platformUserId: 8, userInfo: { username: 'bob' } });
    const result = await credentials.updateAccountSessionCredentials(account, site, { accessToken: 'bob-session' });
    expect(result.account).toMatchObject({ username: 'bob', apiToken: null, identityRevision: 2 });
    expect(JSON.parse(result.account.extraConfig)).toEqual({ credentialMode: 'session', platformUserId: 8, displayName: '', note: 'keep' });
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ enabled: false, isDefault: false, identityStatus: 'quarantined' });
    expect(await database.db.select().from(database.schema.routeChannels).where(eq(database.schema.routeChannels.id, channel.id)).get()).toMatchObject({ enabled: false, tokenId: token.id });
  });

  it.each(['metadata', 'credentials', 'disabled'] as const)('rejects a late verification after a concurrent %s change', async (kind) => {
    const { account, site } = await fixture();
    mocks.verify.mockImplementationOnce(async () => {
      const patch = kind === 'metadata' ? { extraConfig: '{"note":"new edit"}' } : kind === 'credentials' ? { accessToken: 'newer-session', identityRevision: 2 } : { status: 'disabled' };
      await database.db.update(database.schema.accounts).set(patch).where(eq(database.schema.accounts.id, account.id)).run();
      return { tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' } };
    });
    await expect(credentials.updateAccountSessionCredentials(account, site, { accessToken: 'late-session', reactivate: true })).rejects.toMatchObject({ statusCode: 409 });
    const saved = await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, account.id)).get();
    expect(saved.accessToken).not.toBe('late-session');
    if (kind === 'metadata') expect(saved.extraConfig).toBe('{"note":"new edit"}');
    if (kind === 'disabled') expect(saved.status).toBe('disabled');
    expect(mocks.models).not.toHaveBeenCalled();
  });

  it('keeps an API key token policy and stable id when its credential is replaced', async () => {
    const { account, token } = await fixture('apikey');
    const result = await updates.applyAccountUpdateWorkflow({ accountId: account.id, expectedAccount: account, updates: { apiToken: 'sk-replaced' }, refreshModels: true });
    expect(result.account).toMatchObject({ identityRevision: 2, apiToken: 'sk-replaced' });
    expect(await tokens.getPreferredAccountToken(account.id)).toMatchObject({ id: token.id, token: 'sk-replaced', accountIdentityRevision: 2, modelAllowlist: '["only-model"]', isDefault: true });
  });

  it('does not persist credentials verified against a site URL that changed in flight', async () => {
    const { account, site } = await fixture();
    mocks.verify.mockImplementationOnce(async () => {
      await database.db.update(database.schema.sites).set({ url: 'https://replacement.example' }).where(eq(database.schema.sites.id, site.id)).run();
      return { tokenType: 'session', platformUserId: 7, userInfo: { username: 'alice' } };
    });
    await expect(credentials.updateAccountSessionCredentials(account, site, { accessToken: 'late-session' })).rejects.toMatchObject({ statusCode: 409 });
    expect((await database.db.select().from(database.schema.accounts).get()).accessToken).toBe(account.accessToken);
  });

  it('does not make a disabled credential the default during convergence', async () => {
    const { account, token } = await fixture();
    await database.db.update(database.schema.accountTokens).set({ enabled: false }).where(eq(database.schema.accountTokens.id, token.id)).run();
    expect(await tokens.ensureDefaultTokenForAccount(account.id, token.token)).toBeNull();
    expect(await database.db.select().from(database.schema.accountTokens).where(eq(database.schema.accountTokens.id, token.id)).get()).toMatchObject({ enabled: false, isDefault: false });
    expect(await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, account.id)).get()).toMatchObject({ apiToken: null });
    expect(await tokens.getPreferredAccountToken(account.id)).toBeNull();
    const alternative = await tokens.ensureDefaultTokenForAccount(account.id, 'sk-alternative');
    expect(alternative).toEqual(expect.any(Number));
    expect(await tokens.ensureDefaultTokenForAccount(account.id, token.token)).toBe(alternative);
    expect(await tokens.getPreferredAccountToken(account.id)).toMatchObject({ id: alternative });
  });

  it('rejects changing the legacy OAuth identity through ordinary metadata', async () => {
    const { account } = await fixture();
    await expect(updates.applyAccountUpdateWorkflow({ accountId: account.id, expectedAccount: account, updates: { extraConfig: '{"credentialMode":"session","platformUserId":7,"oauth":{"provider":"codex","accountId":"different-user"}}' }, refreshModels: false })).rejects.toMatchObject({ statusCode: 409 });
    expect((await database.db.select().from(database.schema.accounts).get()).extraConfig).toBe(account.extraConfig);
  });
});
