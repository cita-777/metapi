import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach, vi } from 'vitest';
import { and, eq, sql } from 'drizzle-orm';
import { mergeAccountExtraConfig } from '../../services/accountExtraConfig.js';

const getApiTokensMock = vi.fn();
const getApiTokenMock = vi.fn();
const createApiTokenMock = vi.fn();
const getUserGroupsMock = vi.fn();
const deleteApiTokenMock = vi.fn();

function emptyListBeforeCreation() {
  getApiTokensMock.mockResolvedValueOnce([]);
}

type AccountTokenServiceModule = typeof import('../../services/accountTokenService.js');

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    getApiTokens: (...args: unknown[]) => getApiTokensMock(...args),
    getApiToken: (...args: unknown[]) => getApiTokenMock(...args),
    createApiToken: (...args: unknown[]) => createApiTokenMock(...args),
    getUserGroups: (...args: unknown[]) => getUserGroupsMock(...args),
    deleteApiToken: (...args: unknown[]) => deleteApiTokenMock(...args),
  }),
}));

type DbModule = typeof import('../../db/index.js');

describe('account tokens sync routes with site status', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let maskToken: AccountTokenServiceModule['maskToken'];
  let ensureDefaultTokenForAccount: AccountTokenServiceModule['ensureDefaultTokenForAccount'];
  let seedId = 0;

  const nextSeed = () => {
    seedId += 1;
    return seedId;
  };

  const seedAccount = async (input: { siteStatus?: 'active' | 'disabled'; accountStatus?: string; accessToken?: string | null }) => {
    const id = nextSeed();
    const site = await db.insert(schema.sites).values({
      name: `site-${id}`,
      url: `https://site-${id}.example.com`,
      platform: 'new-api',
    }).returning().get();
    if (input.siteStatus === 'disabled') {
      await db.run(sql`update sites set status = 'disabled' where id = ${site.id}`);
    }

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: `user-${id}`,
      accessToken: input.accessToken ?? `access-token-${id}`,
      status: input.accountStatus ?? 'active',
    }).returning().get();

    return { site, account };
  };

  beforeAll(async () => {
    vi.resetModules();
    vi.resetModules();

    ({ db, schema } = await migrateTestDb());
    const accountTokenServiceModule = await import('../../services/accountTokenService.js');
    const routesModule = await import('./accountTokens.js');
    maskToken = accountTokenServiceModule.maskToken;
    ensureDefaultTokenForAccount = accountTokenServiceModule.ensureDefaultTokenForAccount;

    app = await createRouteApp(routesModule.accountTokensRoutes);
  });

  beforeEach(async () => {
    getApiTokensMock.mockReset();
    getApiTokenMock.mockReset();
    createApiTokenMock.mockReset();
    getUserGroupsMock.mockReset();
    deleteApiTokenMock.mockReset();
    seedId = 0;

    await db.delete(schema.accountTokens).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it.each([
    { masked: false, localEnabled: false, upstreamEnabled: true },
    { masked: true, localEnabled: false, upstreamEnabled: true },
    { masked: false, localEnabled: true, upstreamEnabled: false },
    { masked: true, localEnabled: true, upstreamEnabled: false },
  ])('preserves local state when sync returns $upstreamEnabled with masking $masked', async ({ masked, localEnabled, upstreamEnabled }) => {
    const { account } = await seedAccount({});
    const value = 'sk-locally-disabled-1234';
    await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'paid-key', token: value,
      tokenGroup: 'paid', enabled: localEnabled, isDefault: true,
    }).run();
    getApiTokensMock.mockResolvedValue([{ name: 'paid-key', key: masked ? maskToken(value) : value, tokenGroup: 'paid', enabled: upstreamEnabled }]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });

    expect(response.statusCode).toBe(200);
    const token = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).get();
    expect(token).toMatchObject({ name: 'paid-key', token: value, tokenGroup: 'paid', enabled: localEnabled });
  });

  it.each(['expired', 'quota_exhausted'] as const)('同步时移除失效默认令牌的资格，保留用户手动停用选择（%s）', async (unavailableReason) => {
    const { account } = await seedAccount({});
    await db.insert(schema.accountTokens).values([
      { accountId: account.id, name: 'previous', token: 'fixture-previous', enabled: true, isDefault: true },
      { accountId: account.id, name: 'disabled', token: 'fixture-disabled', enabled: false },
      { accountId: account.id, name: 'next', token: 'fixture-next', enabled: true },
    ]).run();
    getApiTokensMock.mockResolvedValue([
      { name: 'previous', key: 'fixture-previous', enabled: false, unavailableReason },
      { name: 'disabled', key: 'fixture-disabled', enabled: true },
      { name: 'next', key: 'fixture-next', enabled: true },
    ]);
    const response = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(response.statusCode).toBe(200);
    const rows = await db.select().from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id)).orderBy(schema.accountTokens.id).all();
    expect(rows).toMatchObject([
      { name: 'previous', enabled: false, isDefault: false },
      { name: 'disabled', enabled: false, isDefault: false },
      { name: 'next', enabled: true, isDefault: true },
    ]);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ apiToken: 'fixture-next' });
  });

  it.each([
    ['expired', false], ['expired', true], ['quota_exhausted', false], ['quota_exhausted', true],
  ] as const)('上游 %s 恢复后仅重新启用原本可用的令牌，打码匹配 %s', async (unavailableReason, masked) => {
    const { account } = await seedAccount({});
    const previous = 'fixture-previous-0011';
    const disabled = 'fixture-disabled-0022';
    const added = 'fixture-added-0033';
    await db.insert(schema.accountTokens).values([
      { accountId: account.id, name: 'previous', token: previous, enabled: true, isDefault: true },
      { accountId: account.id, name: 'disabled', token: disabled, enabled: false },
    ]).run();
    const sync = async (state: Record<string, unknown>) => {
      getApiTokensMock.mockResolvedValue([
        { name: 'previous', key: masked ? maskToken(previous) : previous, ...state },
        { name: 'disabled', key: masked ? maskToken(disabled) : disabled, ...state },
        { name: 'added', key: added, ...state },
      ]);
      const result = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
      expect(result.statusCode).toBe(200);
      return db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all();
    };
    for (const state of [
      { enabled: false, unavailableReason }, { enabled: false, unavailableReason },
      {}, { enabled: true, availabilityInferred: true }, { enabled: false },
    ]) {
      const rows: Array<typeof schema.accountTokens.$inferSelect> = await sync(state);
      expect(rows).toHaveLength(3);
      expect(rows.every((row) => !row.enabled && !row.isDefault)).toBe(true);
    }
    // 账号刷新维护默认项时只得到一个 Key，没有确认其状态。
    expect(await ensureDefaultTokenForAccount(account.id, previous, { source: 'legacy' })).toBeNull();
    getApiTokensMock.mockResolvedValue([]);
    getApiTokenMock.mockResolvedValue(previous);
    await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect((await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).apiToken).toBeNull();
    expect(await sync({ enabled: true })).toMatchObject([
      { token: previous, enabled: true, isDefault: true },
      { token: disabled, enabled: false, isDefault: false },
      { token: added, enabled: false, isDefault: false },
    ]);
    expect((await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).apiToken).toBe(previous);
  });

  it.each(['single', 'batch', 'replace'])('暂停期间手动停用或换值会取消自动恢复（%s）', async (action) => {
    const { account } = await seedAccount({});
    const key = 'fixture-user-override';
    const [row] = await db.insert(schema.accountTokens).values({
      accountId: account.id, token: key, name: 'old', enabled: true,
    }).returning().all();
    const sync = async (value: string, enabled: boolean) => {
      getApiTokensMock.mockResolvedValue([{ key: value, name: 'old', enabled, ...(!enabled && { unavailableReason: 'expired' }) }]);
      expect((await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` })).statusCode).toBe(200);
    };
    await sync(key, false);
    const changed = action === 'replace' ? 'fixture-different-credential' : key;
    const result = action === 'batch'
      ? await app.inject({ method: 'POST', url: '/api/account-tokens/batch', payload: { ids: [row.id], action: 'disable' } })
      : await app.inject({ method: 'PUT', url: `/api/account-tokens/${row.id}`, payload: action === 'replace' ? { token: changed } : { enabled: false } });
    expect(result.statusCode).toBe(200);
    await sync(changed, true);
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ enabled: false, isDefault: false, token: changed }]);
  });

  it('不接受通过创建或编辑令牌声明自动恢复资格', async () => {
    const { account } = await seedAccount({});
    const token = 'fixture-manual-recovery';
    const source = 'sync_unavailable';
    const create = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: account.id, token, enabled: false, source },
    });
    expect(create.statusCode).toBe(200);
    const id = create.json().id;
    expect((await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, id)).get()).source).not.toBe(source);
    const edit = await app.inject({ method: 'PUT', url: `/api/account-tokens/${id}`, payload: { source } });
    expect(edit.statusCode).toBe(200);
    getApiTokensMock.mockResolvedValue([{ key: token, name: 'manual', enabled: true }]);
    await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ id, enabled: false, isDefault: false }]);
  });

  it('同名同组的打码值有多个上游候选时保留暂停状态，唯一匹配后再恢复', async () => {
    const { account } = await seedAccount({});
    const key = 'fixture-shared-0001';
    const record = { key: maskToken(key), tokenGroup: 'pool', name: 'one' };
    await db.insert(schema.accountTokens).values({ accountId: account.id, name: record.name, token: key, tokenGroup: record.tokenGroup, enabled: true }).run();
    const url = `/api/account-tokens/sync/${account.id}`;
    const unavailable = { ...record, enabled: false, unavailableReason: 'quota_exhausted' };
    const active = { ...record, enabled: true };
    for (const tokens of [[unavailable], [unavailable, active], [active]]) {
      getApiTokensMock.mockResolvedValueOnce(tokens);
      expect((await app.inject({ method: 'POST', url })).statusCode).toBe(200);
      const expected = tokens.length === 1 && tokens[0] === active;
      expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ token: key, enabled: expected, isDefault: expected }]);
    }
  });

  it('恢复不替换其他默认令牌，旧身份或隔离令牌不能借当前身份恢复', async () => {
    const { account } = await seedAccount({});
    const { syncTokensFromUpstream } = await import('../../services/accountTokenService.js');
    await db.insert(schema.accountTokens).values([
      { accountId: account.id, name: 'main', token: 'fixture-main', enabled: true, isDefault: true },
      { accountId: account.id, name: 'other', token: 'fixture-other', enabled: true },
      { accountId: account.id, name: 'old', token: 'fixture-old', enabled: false, source: 'sync_unavailable', accountIdentityRevision: 2 },
      { accountId: account.id, name: 'isolated', token: 'fixture-isolated', enabled: false, source: 'sync_unavailable', identityStatus: 'quarantined' },
    ]).run();
    const active = { name: 'other', key: 'fixture-other', enabled: true };
    await syncTokensFromUpstream(account.id, [{ ...active, enabled: false, unavailableReason: 'quota_exhausted' }], 1);
    await expect(syncTokensFromUpstream(account.id, [active], 2)).rejects.toThrow('账号身份已变更');
    await syncTokensFromUpstream(account.id, [active], 1);
    expect(await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all()).toMatchObject([
      { enabled: true, isDefault: true }, { enabled: true, isDefault: false },
      { enabled: false, isDefault: false }, { enabled: false, isDefault: false },
    ]);
  });

  it.each([{ enabled: false }, { enabled: false, unavailableReason: 'expired' }])('首次同步时就不可用的打码记录 %o，后来补全也不能自动启用', async (initial) => {
    const { account } = await seedAccount({});
    const url = `/api/account-tokens/sync/${account.id}`;
    const key = 'fixture-added-disabled';
    getApiTokensMock.mockResolvedValueOnce([{ key: maskToken(key), name: 'first', ...initial }]);
    await app.inject({ method: 'POST', url });
    getApiTokensMock.mockResolvedValueOnce([{ key, name: 'first', enabled: true }]);
    await app.inject({ method: 'POST', url });
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([
      { token: key, enabled: false, isDefault: false, valueStatus: 'ready' },
    ]);
  });

  it('上游新建回执不能把首次读取时已无额度的记录启用', async () => {
    const { account } = await seedAccount({});
    createApiTokenMock.mockResolvedValue({ key: 'fixture-new' });
    emptyListBeforeCreation();
    getApiTokensMock.mockResolvedValue([{ key: 'fixture-new', name: 'new', enabled: false, unavailableReason: 'quota_exhausted' }]);
    const create = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: account.id, name: 'new', enabled: true },
    });
    expect(create.statusCode).toBe(409);
    expect(create.json()).toMatchObject({ committed: true, createdViaUpstream: true });
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ enabled: false, isDefault: false }]);
  });

  it('keeps a disabled token name and group while clearing its invalid default during account refresh', async () => {
    const { account } = await seedAccount({});
    const value = 'sk-preferred-token-1234';
    await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'upstream-key', token: value,
      tokenGroup: 'paid', enabled: false, isDefault: true,
    }).run();

    await ensureDefaultTokenForAccount(account.id, value, { name: 'default', source: 'sync' });

    const token = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).get();
    expect(token).toMatchObject({ name: 'upstream-key', tokenGroup: 'paid', enabled: false, isDefault: false });
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).toMatchObject({ apiToken: null });
  });

  it('returns the committed token revision and owner from a management update without revealing its value', async () => {
    const { account } = await seedAccount({});
    const token = await db.insert(schema.accountTokens).values({ accountId: account.id, name: 'Before', token: 'private-token-value', revision: 4 }).returning().get();
    const response = await app.inject({ method: 'PUT', url: `/api/account-tokens/${token.id}?view=management`, payload: { name: 'After' } });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toEqual({ success: true, id: token.id, accountId: account.id, revision: 5 });
    expect(response.body).not.toContain('private-token-value');
  });

  it('returns skipped for single-account sync when site is disabled', async () => {
    const { account } = await seedAccount({ siteStatus: 'disabled' });

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: false,
      status: 'skipped',
      reason: 'site_disabled',
    });
    expect(getApiTokensMock).not.toHaveBeenCalled();
    expect(getApiTokenMock).not.toHaveBeenCalled();
  });

  it.each([null, '', '  ', 'sk-***'])('returns skipped when the single Key fallback has no complete value (%s)', async (fallback) => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    getApiTokensMock.mockResolvedValue([]);
    getApiTokenMock.mockResolvedValue(fallback);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: false,
      status: 'skipped',
      reason: 'no_upstream_tokens',
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows.length).toBe(0);
  });

  it('stores masked upstream token values as masked_pending placeholders', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    getApiTokensMock.mockResolvedValue([
      { name: 'masked-only', key: 'sk-abc***xyz', enabled: true },
    ]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: true,
      status: 'synced',
      reason: 'upstream_masked_tokens',
      maskedPending: 1,
      pendingTokenIds: [expect.any(Number)],
      total: 1,
      created: 1,
      updated: 0,
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]).toMatchObject({
      name: 'masked-only',
      token: 'sk-abc***xyz',
      source: 'sync',
      enabled: false,
      isDefault: false,
    });
    expect((tokenRows[0] as any).valueStatus).toBe('masked_pending');

    const owner = await db.select()
      .from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();
    expect(owner?.apiToken ?? null).toBeNull();

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/account-tokens',
    });
    expect(listResponse.statusCode).toBe(200);
    expect(listResponse.json()).toMatchObject([
      expect.objectContaining({
        id: tokenRows[0].id,
        valueStatus: 'masked_pending',
      }),
    ]);
  });

  it('reuses an existing ready token when upstream only returns the matching masked token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const fullToken = 'sk-real-token-1234';
    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-only',
      token: fullToken,
      source: 'manual',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
      valueStatus: 'ready' as any,
    }).run();

    getApiTokensMock.mockResolvedValue([
      { name: 'masked-only', key: maskToken(fullToken), enabled: true, tokenGroup: 'default' },
    ]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: true,
      status: 'synced',
      created: 0,
      updated: 1,
      maskedPending: 0,
      total: 1,
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]).toMatchObject({
      name: 'masked-only',
      token: fullToken,
      source: 'sync',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
    });
    expect((tokenRows[0] as any).valueStatus).toBe('ready');
  });

  it('removes matching masked_pending placeholders after reusing a ready token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const fullToken = 'sk-real-token-1234';
    const maskedToken = maskToken(fullToken);

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-only',
      token: fullToken,
      source: 'manual',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
      valueStatus: 'ready' as any,
    }).run();
    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-only',
      token: maskedToken,
      source: 'sync',
      enabled: false,
      isDefault: false,
      tokenGroup: 'default',
      valueStatus: 'masked_pending' as any,
    }).run();

    getApiTokensMock.mockResolvedValue([
      { name: 'masked-only', key: maskedToken, enabled: true, tokenGroup: 'default' },
    ]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: true,
      status: 'synced',
      created: 0,
      updated: 1,
      maskedPending: 0,
      total: 1,
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]).toMatchObject({
      name: 'masked-only',
      token: fullToken,
      source: 'sync',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
    });
    expect((tokenRows[0] as any).valueStatus).toBe('ready');
  });

  it('does not reuse a different ready token when another logical token shares the same masked value', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const firstFullToken = 'sk-real-token-1234';
    const secondFullToken = 'sk-real-zzzzz-1234';
    const sharedMaskedToken = maskToken(firstFullToken);

    expect(maskToken(secondFullToken)).toBe(sharedMaskedToken);

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'first-token',
      token: firstFullToken,
      source: 'manual',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
      valueStatus: 'ready' as any,
    }).run();
    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'second-token',
      token: sharedMaskedToken,
      source: 'sync',
      enabled: false,
      isDefault: false,
      tokenGroup: 'default',
      valueStatus: 'masked_pending' as any,
    }).run();

    getApiTokensMock.mockResolvedValue([
      { name: 'second-token', key: sharedMaskedToken, enabled: true, tokenGroup: 'default' },
    ]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: true,
      status: 'synced',
      created: 0,
      updated: 1,
      maskedPending: 1,
      total: 2,
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows).toHaveLength(2);
    expect(tokenRows.find((row) => row.token === firstFullToken)).toMatchObject({
      name: 'first-token',
      token: firstFullToken,
      source: 'manual',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
    });
    const maskedRow = tokenRows.find((row) => row.name === 'second-token');
    expect(maskedRow).toMatchObject({
      token: sharedMaskedToken,
      source: 'sync',
      enabled: false,
      isDefault: false,
      tokenGroup: 'default',
    });
    expect((maskedRow as any)?.valueStatus).toBe('masked_pending');
  });

  it('keeps fully ambiguous short masks as masked_pending instead of reusing a ready token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const fullToken = 'sk-abcd';
    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'short-token',
      token: fullToken,
      source: 'manual',
      enabled: true,
      isDefault: true,
      tokenGroup: 'default',
      valueStatus: 'ready' as any,
    }).run();

    getApiTokensMock.mockResolvedValue([
      { name: 'short-token', key: maskToken(fullToken), enabled: true, tokenGroup: 'default' },
    ]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: true,
      status: 'synced',
      reason: 'upstream_masked_tokens',
      created: 1,
      updated: 0,
      maskedPending: 1,
      total: 2,
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows).toHaveLength(2);
    expect(tokenRows.find((row) => row.token === fullToken)).toBeDefined();
    const maskedRow = tokenRows.find((row) => row.token === 'sk-***');
    expect(maskedRow).toMatchObject({
      name: 'short-token',
      source: 'sync',
      enabled: false,
      isDefault: false,
      tokenGroup: 'default',
    });
    expect((maskedRow as any)?.valueStatus).toBe('masked_pending');
  });

  it('rejects sync and token management for apikey connections', async () => {
    const { account } = await seedAccount({ siteStatus: 'active', accessToken: '' });
    await db.update(schema.accounts)
      .set({
        apiToken: 'sk-proxy-only',
        checkinEnabled: false,
        extraConfig: mergeAccountExtraConfig(null, { credentialMode: 'apikey' }),
      })
      .where(eq(schema.accounts.id, account.id))
      .run();

    const syncResponse = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });
    expect(syncResponse.statusCode).toBe(400);
    expect(syncResponse.json()).toMatchObject({
      success: false,
      message: 'API Key 连接不支持同步账号令牌',
    });

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'should-fail',
      },
    });
    expect(createResponse.statusCode).toBe(400);
    expect(createResponse.json()).toMatchObject({
      success: false,
      message: 'API Key 连接不支持创建账号令牌',
    });

    const groupsResponse = await app.inject({
      method: 'GET',
      url: `/api/account-tokens/groups/${account.id}`,
    });
    expect(groupsResponse.statusCode).toBe(400);
    expect(groupsResponse.json()).toMatchObject({
      success: false,
      message: 'API Key 连接不支持拉取账号令牌分组',
    });
  });

  it('hides legacy mirrored tokens for apikey connections from list API', async () => {
    const { account } = await seedAccount({ siteStatus: 'active', accessToken: '' });
    await db.update(schema.accounts)
      .set({
        apiToken: 'sk-hidden-legacy',
        checkinEnabled: false,
        extraConfig: mergeAccountExtraConfig(null, { credentialMode: 'apikey' }),
      })
      .where(eq(schema.accounts.id, account.id))
      .run();

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-hidden-legacy',
      enabled: true,
      isDefault: true,
    }).run();

    const response = await app.inject({
      method: 'GET',
      url: '/api/account-tokens',
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual([]);
  });

  it('sync-all skips disabled-site accounts and syncs active-site accounts', async () => {
    const disabled = await seedAccount({ siteStatus: 'disabled' });
    const active = await seedAccount({ siteStatus: 'active' });

    getApiTokensMock.mockResolvedValue([
      { name: 'default', key: 'sk-synced-token', enabled: true },
    ]);

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens/sync-all',
      payload: { wait: true },
    });

    expect(response.statusCode).toBe(200);

    const body = response.json() as {
      success: boolean;
      summary: {
        total: number;
        synced: number;
        skipped: number;
        failed: number;
      };
      results: Array<{ accountId: number; status: string; reason?: string; synced?: boolean }>;
    };

    expect(body.success).toBe(true);
    expect(body.summary).toMatchObject({
      total: 2,
      synced: 1,
      skipped: 1,
      failed: 0,
    });

    const skipped = body.results.find((item) => item.accountId === disabled.account.id);
    const synced = body.results.find((item) => item.accountId === active.account.id);

    expect(skipped).toMatchObject({
      accountId: disabled.account.id,
      status: 'skipped',
      reason: 'site_disabled',
    });
    expect(synced).toMatchObject({
      accountId: active.account.id,
      status: 'synced',
      synced: true,
    });

    const syncedDefaultToken = await db.select()
      .from(schema.accountTokens)
      .where(and(eq(schema.accountTokens.accountId, active.account.id), eq(schema.accountTokens.isDefault, true)))
      .get();
    expect(syncedDefaultToken?.token).toBe('sk-synced-token');
  });

  it('rejects non-boolean wait when syncing all account tokens', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens/sync-all',
      payload: {
        wait: 'true',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({
      success: false,
      message: '等待参数无效，应为布尔值',
    });
  });

  it.each(['', '?view=management'])('rejects a disabled default without changing the existing default %s', async (view) => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const [existing, secondary] = await db.insert(schema.accountTokens).values([
      { accountId: account.id, name: 'default', token: 'first', enabled: true, isDefault: true },
      { accountId: account.id, name: 'secondary', token: 'second', enabled: false, isDefault: false },
    ]).returning().all();
    const updateUrl = `/api/account-tokens/${secondary.id}${view}`;
    for (const payload of [{ isDefault: true }, { enabled: false, isDefault: true }]) {
      const result = await app.inject({ method: 'PUT', url: updateUrl, payload });
      expect(result.statusCode).toBe(400);
    }
    const create = await app.inject({
      method: 'POST', url: `/api/account-tokens${view}`,
      payload: { accountId: account.id, token: 'third', enabled: false, isDefault: true },
    });
    expect(create.statusCode).toBe(400);
    const tokens = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all();
    expect(tokens).toHaveLength(2);
    expect(tokens.filter((token) => token.isDefault).map((token) => token.id)).toEqual([existing.id]);
  });

  it('returns the refreshed default state after creating the first manual token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'manual-default',
        token: 'sk-manual-default-token',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      token: expect.objectContaining({
        name: 'manual-default',
        isDefault: true,
        enabled: true,
      }),
    });
  });

  it('alternates management and legacy writes on the same token without revealing credentials in the management receipt', async () => {
    const { account } = await seedAccount({});
    const create = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: account.id, name: 'Shared', token: 'sk-shared-secret', modelAllowlist: ['model-a'] },
    });
    expect(create.statusCode, create.body).toBe(200);
    const { id, revision } = create.json();
    expect(create.json()).toMatchObject({ success: true, accountId: account.id, revision: 1 });
    expect(create.body).not.toContain('sk-shared-secret');

    const legacy = await app.inject({ method: 'PUT', url: `/api/account-tokens/${id}`, payload: { name: 'Legacy' } });
    expect(legacy.json()).toMatchObject({ success: true, token: { id, name: 'Legacy', token: 'sk-shared-secret', revision: revision + 1 } });
    const stale = await app.inject({
      method: 'PUT', url: `/api/account-tokens/${id}?view=management`,
      payload: { name: 'Stale', expectedRevision: revision, accountId: account.id },
    });
    expect(stale.statusCode).toBe(409);
    const wrongOwner = await app.inject({
      method: 'PUT', url: `/api/account-tokens/${id}?view=management`,
      payload: { name: 'Moved', accountId: account.id + 1 },
    });
    expect(wrongOwner.statusCode).toBe(409);
    const reread = await app.inject({ url: `/api/account-tokens?accountId=${account.id}` });
    expect(reread.json()).toMatchObject([{ id, name: 'Legacy', revision: revision + 1, modelAllowlist: ['model-a'] }]);
    expect(reread.body).not.toContain('sk-shared-secret');
  });

  it('returns the token created by this upstream sync, independently of the current default or a concurrent local creation', async () => {
    const { account } = await seedAccount({});
    await db.insert(schema.accountTokens).values({
      accountId: account.id, token: 'sk-existing-default', name: 'Original', enabled: true, isDefault: true,
    }).run();
    emptyListBeforeCreation();
    createApiTokenMock.mockImplementationOnce(async () => {
      await db.insert(schema.accountTokens).values({
        accountId: account.id, token: 'sk-independent-local', name: 'Requested', enabled: true, source: 'manual',
      }).run();
      return { key: 'sk-created-on-site' };
    });
    getApiTokensMock.mockResolvedValueOnce([{ name: 'Requested', key: 'sk-created-on-site', enabled: true }]);
    const created = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: account.id, name: 'Requested', modelAllowlist: ['chosen'] },
    });
    expect(created.statusCode, created.body).toBe(200);
    expect(created.json()).toMatchObject({ success: true, createdViaUpstream: true, accountId: account.id, revision: 1 });
    expect(created.body).not.toContain('sk-');
    const saved = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, created.json().id)).get();
    expect(saved).toMatchObject({ token: 'sk-created-on-site', modelAllowlist: '["chosen"]', enabled: true });
    const independent = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.token, 'sk-independent-local')).get();
    expect(independent).toMatchObject({ modelAllowlist: null, enabled: true });
  });

  it.each(['', '?view=management'])('创建回执的完整 Key 可核对唯一可见掩码，后续同步不改变停用和限制（%s）', async (view) => {
    const { account } = await seedAccount({});
    const key = 'sk-real-SYNTHETIC-tail';
    const item = { name: 'Requested', tokenGroup: 'team', enabled: true };
    getApiTokensMock.mockResolvedValueOnce([]).mockResolvedValueOnce([{ ...item, key: 'rea***tail' }]);
    createApiTokenMock.mockResolvedValueOnce({ key });
    const response = await app.inject({
      method: 'POST', url: `/api/account-tokens${view}`,
      payload: { accountId: account.id, name: item.name, group: item.tokenGroup, enabled: false, modelAllowlist: ['picked'] },
    });
    expect(response.statusCode, response.body).toBe(200);
    const id = response.json().id ?? response.json().token.id;
    getApiTokensMock.mockResolvedValueOnce([{ ...item, key: key.slice(3) }]);
    const sync = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(sync.statusCode).toBe(200);
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all()).toMatchObject([
      { id, enabled: false, isDefault: false, modelAllowlist: '["picked"]' },
    ]);
    expect((await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).apiToken).toBeNull();
    const output = JSON.stringify([response.json(), sync.json(), await db.select().from(schema.events).all()]);
    expect(output).not.toContain(key.slice(3));
    expect(output).not.toContain(account.accessToken);
    expect(createApiTokenMock).toHaveBeenCalledOnce();
  });

  it.each(['', '?view=management'].flatMap((view) => ['空清单', '只有其他令牌', '读取失败'].map((scenario) => ({ view, scenario }))))(
    '完整创建回执遇到$scenario 时，保留限制但不报告创建 ID（$view）', async ({ view, scenario }) => {
      const { account } = await seedAccount({});
      const created = { name: 'Requested', key: 'sk-created-SYNTHETIC-late', enabled: true };
      const old = { name: 'Other', key: 'sk-existing', enabled: true };
      await db.insert(schema.accountTokens).values({ accountId: account.id, name: old.name, token: old.key, isDefault: true }).run();
      emptyListBeforeCreation();
      createApiTokenMock.mockResolvedValueOnce({ key: created.key });
      if (scenario === '读取失败') getApiTokensMock.mockRejectedValueOnce(new Error(`${created.key} ${account.accessToken}`));
      else getApiTokensMock.mockResolvedValueOnce(scenario === '空清单' ? [] : [old]);
      const response = await app.inject({
        method: 'POST', url: `/api/account-tokens${view}`,
        payload: { accountId: account.id, name: created.name, enabled: false, modelAllowlist: ['picked'] },
      });
      expect(response.statusCode).toBe(scenario === '只有其他令牌' ? 409 : 502);
      expect(response.json()).toMatchObject({ success: false, committed: true, createdViaUpstream: true });
      expect(response.json()).not.toHaveProperty('id');
      expect(response.json()).not.toHaveProperty('token');
      expect(getApiTokenMock).not.toHaveBeenCalled();
      getApiTokensMock.mockResolvedValueOnce([old, { ...created, key: created.key.slice(3) }]);
      const sync = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
      expect(sync.statusCode).toBe(200);
      const rows = await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all();
      expect(rows).toMatchObject([
        { token: old.key, enabled: true, isDefault: true, modelAllowlist: null },
        { token: created.key, enabled: false, isDefault: false, modelAllowlist: '["picked"]' },
      ]);
      const outputs = JSON.stringify([response.json(), sync.json(), await db.select().from(schema.events).all()]);
      for (const marker of [created.key.slice(3), account.accessToken]) expect(outputs).not.toContain(marker);
      expect(createApiTokenMock).toHaveBeenCalledOnce();
    },
  );

  it.each(['', '?view=management'])('令牌回读期间站点变更，完整回执和回读条目都不能写入（%s）', async (view) => {
    const { account } = await seedAccount({});
    emptyListBeforeCreation();
    createApiTokenMock.mockResolvedValueOnce({ key: 'sk-created-SYNTHETIC' });
    getApiTokensMock.mockImplementationOnce(async () => {
      await db.update(schema.sites).set({ url: 'https://changed.example.test' }).run();
      return [{ name: 'Other', key: 'sk-other' }];
    });
    const response = await app.inject({
      method: 'POST', url: `/api/account-tokens${view}`,
      payload: { accountId: account.id, name: 'Requested', enabled: false },
    });
    expect(response.json()).toMatchObject({ success: false, committed: true, createdViaUpstream: true });
    expect(await db.select().from(schema.accountTokens).all()).toEqual([]);
  });

  it.each(['', '?view=management'])('从旧连接发起的创建在上游写入前被拒绝（%s）', async (view) => {
    const { account } = await seedAccount({});
    const response = await app.inject({
      method: 'POST', url: `/api/account-tokens${view}`,
      payload: { accountId: account.id, expectedIdentityRevision: account.identityRevision + 1, enabled: false },
    });
    expect(response.statusCode).toBe(409);
    expect(getApiTokensMock).not.toHaveBeenCalled();
    expect(createApiTokenMock).not.toHaveBeenCalled();
  });

  it.each(['', '?view=management'])('无定向策略且无法确认新项时，报告上游创建和清单同步成功，不捏造本地 ID（%s）', async (view) => {
    const { account } = await seedAccount({});
    const found = { name: 'Requested', key: 'sk-found-SYNTHETIC', enabled: true };
    getApiTokensMock.mockResolvedValueOnce([]).mockResolvedValueOnce([found]);
    createApiTokenMock.mockResolvedValueOnce(true);
    const response = await app.inject({
      method: 'POST', url: `/api/account-tokens${view}`, payload: { accountId: account.id, name: found.name },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ success: true, committed: true, createdViaUpstream: true, synced: true, local: 'unconfirmed' });
    expect(response.json()).not.toHaveProperty('id');
    expect(response.json()).not.toHaveProperty('token');
    expect(response.body).not.toContain(found.key);
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all())
      .toMatchObject([{ token: found.key, enabled: true, modelAllowlist: null }]);
    expect(createApiTokenMock).toHaveBeenCalledOnce();
  });

  it.each(['', '?view=management'].flatMap((view) => [false, true].map((failed) => ({ view, failed }))))(
    '只有受理标记且清单不完整，普通同步和单 Key 回退不能绕过停用或模型范围（$view，回读失败 $failed）', async ({ view, failed }) => {
      const { account } = await seedAccount({});
      const item = { name: 'Requested', key: 'sk-delayed-SYNTHETIC', enabled: true };
      getApiTokensMock.mockResolvedValueOnce([{ name: 'old', key: 'sk-old***' }]);
      createApiTokenMock.mockResolvedValueOnce(true);
      if (failed) getApiTokensMock.mockRejectedValueOnce(new Error(account.accessToken));
      else getApiTokensMock.mockResolvedValueOnce([item]);
      const policy = failed ? { enabled: false } : { modelAllowlist: ['picked'] };
      const response = await app.inject({
        method: 'POST', url: `/api/account-tokens${view}`, payload: { accountId: account.id, name: item.name, group: 'team', ...policy },
      });
      expect(response.statusCode).toBe(failed ? 502 : 409);
      expect(response.json()).toMatchObject({
        success: false, committed: true, createdViaUpstream: true, synced: !failed, local: 'unconfirmed',
        message: expect.stringContaining('核对后补全令牌'),
      });
      expect(response.json()).not.toHaveProperty('id');
      expect(response.json()).not.toHaveProperty('token');
      getApiTokenMock.mockResolvedValue(item.key);
      for (const list of [[], [item], [{ ...item, tokenGroup: 'team' }]]) {
        // 刷新模型覆盖范围也可能再次读取同一份列表。
        getApiTokensMock.mockResolvedValue(list);
        const synced = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
        expect(synced.json()).toMatchObject({ success: true, synced: true, created: 0 });
        if (list.length) expect(synced.json()).toMatchObject({ reason: 'deferred_tokens', deferred: 1 });
        expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{
          name: item.name, enabled: false, isDefault: false, valueStatus: 'masked_pending', modelAllowlist: failed ? null : '["picked"]',
        }]);
        expect((await db.select().from(schema.accounts).get()).apiToken).toBeNull();
      }
      const pending = await db.select().from(schema.accountTokens).get();
      const partial = await app.inject({
        method: 'PUT', url: `/api/account-tokens/${pending.id}?view=management`,
        payload: { token: 'sk-partial***', source: 'manual', expectedRevision: pending.revision },
      });
      expect(partial.json()).toMatchObject({ success: true, id: pending.id });
      expect(await ensureDefaultTokenForAccount(account.id, item.key, { source: 'sync' })).toBeNull();
      const filled = await app.inject({
        method: 'PUT', url: `/api/account-tokens/${pending.id}?view=management`,
        payload: { token: item.key, expectedRevision: partial.json().revision },
      });
      expect(filled.json()).toMatchObject({ success: true, id: pending.id });
      getApiTokensMock.mockResolvedValue([{ ...item, tokenGroup: 'team' }, { name: 'Other', key: 'sk-another-SYNTHETIC', enabled: true }]);
      await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
      expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{
        id: pending.id, valueStatus: 'ready', enabled: false, isDefault: false, modelAllowlist: failed ? null : '["picked"]',
      }, { name: 'Other', enabled: true, isDefault: true, modelAllowlist: null }]);
      expect(createApiTokenMock).toHaveBeenCalledOnce();
      const outputs = JSON.stringify([response.json(), filled.json(), await db.select().from(schema.events).all()]);
      for (const marker of [account.accessToken, item.key]) expect(outputs).not.toContain(marker);
    },
  );

  it('leaves ambiguous or masked upstream creations disabled', async () => {
    const { account } = await seedAccount({});
    createApiTokenMock.mockResolvedValue(true);
    emptyListBeforeCreation();
    getApiTokensMock.mockResolvedValueOnce([
      { name: 'Shared', key: 'sk-first-witness', enabled: true },
      { name: 'Shared', key: 'sk-second-witness', enabled: true },
    ]);
    const create = (name: string) => app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: account.id, name, modelAllowlist: ['chosen'], enabled: true },
    });
    const ambiguous = await create('Shared');
    expect(ambiguous.statusCode).toBe(409);
    expect(ambiguous.json()).toMatchObject({ success: false, committed: true, createdViaUpstream: true });
    emptyListBeforeCreation();
    getApiTokensMock.mockResolvedValueOnce([{ name: 'Masked', key: 'sk-mask***tail', enabled: true }]);
    const masked = await create('Masked');
    expect(masked.statusCode, masked.body).toBe(409);
    expect(masked.json()).toMatchObject({ committed: true, createdViaUpstream: true });
    expect(masked.body).not.toContain('sk-mask');
    const tokens = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all();
    expect(tokens).toMatchObject(['Shared', 'Masked'].map((name) => ({
      name, enabled: false, isDefault: false, valueStatus: 'masked_pending', modelAllowlist: '["chosen"]',
    })));
  });

  it.each([
    [false, '?view=management', false],
    [false, '', false],
    [true, '?view=management', true],
  ])('创建时 enabled=%s（%s），先读到打码的 Key，之后读到完整 Key 时 enabled=%s', async (requested, view, expected) => {
    const { account } = await seedAccount({});
    createApiTokenMock.mockResolvedValue({ key: 'sk-mask-full-tail' });
    emptyListBeforeCreation();
    const masked = [{ name: 'Later', key: 'sk-mask***tail', enabled: true }];
    getApiTokensMock.mockResolvedValueOnce(masked);
    const created = await app.inject({
      method: 'POST', url: `/api/account-tokens${view}`,
      payload: { accountId: account.id, name: 'Later', enabled: requested },
    });
    expect(created.statusCode, created.body).toBe(200);
    const id = created.json().id ?? created.json().token.id;

    const sync = async (tokens: unknown[]) => {
      getApiTokensMock.mockResolvedValueOnce(tokens);
      const synced = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
      expect(synced.statusCode, synced.body).toBe(200);
      return db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, id)).get();
    };
    expect(await sync(masked)).toMatchObject({ token: 'sk-mask-full-tail', enabled: expected, valueStatus: 'ready' });
    expect(await sync([{ name: 'Later', key: 'sk-mask-full-tail', enabled: true }]))
      .toMatchObject({ token: 'sk-mask-full-tail', valueStatus: 'ready', enabled: expected, source: 'sync' });
  });

  it('创建停用的令牌时，同步写入那一刻就记下停用；同时发现的其他令牌不受影响', async () => {
    const { account } = await seedAccount({});
    createApiTokenMock.mockResolvedValue({ key: 'sk-mask-full-tail' });
    emptyListBeforeCreation();
    // 没有填名称时，站点上用的是 metapi。
    getApiTokensMock.mockResolvedValueOnce([
      { name: 'metapi', key: 'sk-mask***tail', enabled: true },
      { name: 'Other', key: 'sk-othe***rest', enabled: true },
    ]);
    const created = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management', payload: { accountId: account.id, enabled: false },
    });
    expect(created.statusCode, created.body).toBe(200);
    const read = () => db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all();
    expect(await read()).toMatchObject([
      { name: 'metapi', source: 'created_disabled', enabled: false },
      { name: 'Other', source: 'sync', enabled: false },
    ]);

    getApiTokensMock.mockResolvedValueOnce([
      { name: 'metapi', key: 'sk-mask-full-tail', enabled: true },
      { name: 'Other', key: 'sk-othe-full-rest', enabled: true },
    ]);
    await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(await read()).toMatchObject([
      { token: 'sk-mask-full-tail', enabled: false, isDefault: false },
      { token: 'sk-othe-full-rest', enabled: true, isDefault: true },
    ]);
  });

  it.each([{ enabled: false }, { modelAllowlist: ['chosen'] }, {}])('新建令牌的选项 %o 只用在这个令牌上，同时发现的其他令牌按站点状态导入', async (options) => {
    const { account } = await seedAccount({});
    createApiTokenMock.mockResolvedValue({ key: 'sk-wanted-full' });
    emptyListBeforeCreation();
    getApiTokensMock.mockResolvedValueOnce([
      { name: 'Other', key: 'sk-other-full', enabled: true },
      { name: 'Off', key: 'sk-off-full', enabled: false },
      { name: 'Wanted', key: 'sk-wanted-full', enabled: true },
    ]);
    const created = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management', payload: { accountId: account.id, name: 'Wanted', ...options },
    });
    expect(created.statusCode, created.body).toBe(200);
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all()).toMatchObject([
      { name: 'Other', enabled: true, modelAllowlist: null },
      { name: 'Off', enabled: false, modelAllowlist: null },
      { id: created.json().id, name: 'Wanted', enabled: options.enabled ?? true, modelAllowlist: options.modelAllowlist ? '["chosen"]' : null },
    ]);
  });

  it.each([{ name: 'Wanted' }, {}])('站点列表里找不到新建的令牌（%o）时，前置清单里已有的令牌沿用上游状态', async (requested) => {
    const { account } = await seedAccount({});
    createApiTokenMock.mockResolvedValue(true);
    const upstream = [
      { name: 'First', key: 'sk-first-full', enabled: true },
      { name: 'Second', key: 'sk-seco***tail', enabled: true },
    ];
    getApiTokensMock.mockResolvedValueOnce(upstream);
    const read = () => db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all();
    getApiTokensMock.mockResolvedValueOnce(upstream);
    const created = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management', payload: { accountId: account.id, ...requested, enabled: false, modelAllowlist: ['chosen'] },
    });
    expect(created.statusCode).toBe(409);
    const expected = [
      { name: 'First', enabled: true, modelAllowlist: null, source: 'sync' },
      { name: 'Second', enabled: false, modelAllowlist: null, source: 'sync' },
      { name: requested.name ?? 'metapi', enabled: false, modelAllowlist: '["chosen"]', valueStatus: 'masked_pending' },
    ];
    expect(await read()).toMatchObject(expected);

    getApiTokensMock.mockResolvedValueOnce(upstream);
    await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(await read()).toMatchObject(expected);
  });

  describe('同名同分组有多个令牌时', () => {
    const seedPending = async (accountId: number, token: string, source: string, modelAllowlist: string | null = null) => db.insert(schema.accountTokens).values({
      accountId, name: 'Same', tokenGroup: 'vip', token, valueStatus: 'masked_pending', source, enabled: false, modelAllowlist,
    }).returning().get();
    const sync = async (accountId: number, keys: string[]) => {
      getApiTokensMock.mockResolvedValueOnce(keys.map((key) => ({ name: 'Same', tokenGroup: 'vip', key, enabled: true })));
      const response = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${accountId}` });
      expect(response.statusCode, response.body).toBe(200);
      return db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, accountId)).all();
    };

    it.each([
      ['先列出另一个', ['sk-bbbb-full-2222', 'sk-aaaa-full-1111']],
      ['先列出它自己', ['sk-aaaa-full-1111', 'sk-bbbb-full-2222']],
    ])('停用选择和模型范围留给打码值对得上的那个（%s）', async (_name, keys) => {
      const { account } = await seedAccount({});
      const pending = await seedPending(account.id, 'sk-aaaa***1111', 'created_disabled', '["chosen"]');
      const rows = await sync(account.id, keys);
      expect(rows).toHaveLength(2);
      expect(rows.find((row) => row.id === pending.id)).toMatchObject({ token: 'sk-aaaa-full-1111', enabled: false, modelAllowlist: '["chosen"]' });
      expect(rows.find((row) => row.id !== pending.id)).toMatchObject({ token: 'sk-bbbb-full-2222', enabled: true, modelAllowlist: null });
    });

    it('两个打码值不同的令牌各占一行，不互相覆盖', async () => {
      const { account } = await seedAccount({});
      const pending = await seedPending(account.id, 'sk-aaaa***1111', 'created_disabled');
      const rows = await sync(account.id, ['sk-bbbb***2222', 'sk-aaaa***1111']);
      expect(rows).toMatchObject([
        { id: pending.id, token: 'sk-aaaa***1111', source: 'created_disabled' },
        { token: 'sk-bbbb***2222', source: 'sync' },
      ]);
    });

    it('打码值看不出是哪一个时不猜，保留待补全的行', async () => {
      const { account } = await seedAccount({});
      const pending = await seedPending(account.id, 'sk-***', 'created_disabled');
      expect(await sync(account.id, ['sk-aaaa-full-1111', 'sk-bbbb-full-2222'])).toMatchObject([
        { id: pending.id, token: 'sk-***', valueStatus: 'masked_pending', source: 'created_disabled', enabled: false },
      ]);
    });

    it('没有停用选择和模型范围时，哪一个都可以补全', async () => {
      const { account } = await seedAccount({});
      await seedPending(account.id, 'sk-***', 'sync');
      expect(await sync(account.id, ['sk-aaaa-full-1111', 'sk-bbbb-full-2222'])).toMatchObject([
        { token: 'sk-aaaa-full-1111', enabled: true }, { token: 'sk-bbbb-full-2222', enabled: true },
      ]);
    });
  });

  it('站点新建令牌迟迟没有结果时，同步和再次新建不会一直等，也不会抢先执行', async () => {
    const { account } = await seedAccount({});
    const { withAccountTokenSyncLock } = await import('../../services/accountTokenService.js');
    let finish = () => {};
    const stalled = withAccountTokenSyncLock(account.id, () => new Promise<void>((resolve) => { finish = resolve; }));
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const synced = app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` }).then((response) => response);
      const created = app.inject({ method: 'POST', url: '/api/account-tokens', payload: { accountId: account.id, name: 'Next' } }).then((response) => response);
      while (vi.getTimerCount() < 2) await new Promise((resolve) => setImmediate(resolve));
      await vi.advanceTimersByTimeAsync(15_000);
      expect((await synced).json()).toMatchObject({ success: false, message: '这个账号正在新建或同步令牌，请稍后再试' });
      expect((await created).statusCode).toBe(409);
      expect((await created).json()).toEqual({ success: false, message: '这个账号正在新建或同步令牌，本次没有新建，请稍后再试' });
    } finally {
      vi.useRealTimers();
      finish();
    }
    await stalled;
    // 放弃等待的操作之后也不会补跑，队列照常可用。
    expect(await withAccountTokenSyncLock(account.id, async () => 'next')).toBe('next');
    expect(createApiTokenMock).not.toHaveBeenCalled();
    expect(getApiTokensMock).not.toHaveBeenCalled();
  });

  it.each([
    ['Paid', 'vip', 'sk-same***tail'],
    ['default', 'default', 'sk-same***'],
    ['token-2', null, 'sk-***'],
  ] as const)('单 Key 回退遇到 %s 的打码记录时不另建令牌，保留手动停用和模型限制', async (name, tokenGroup, masked) => {
    const { account } = await seedAccount({});
    const pending = await db.insert(schema.accountTokens).values({
      accountId: account.id, name, tokenGroup, token: masked, valueStatus: 'masked_pending',
      source: 'created_disabled', enabled: false, modelAllowlist: '["chosen"]',
    }).returning().get();
    const value = 'same-full-tail';
    const url = `/api/account-tokens/sync/${account.id}`;
    getApiTokensMock.mockResolvedValue([]);
    getApiTokenMock.mockResolvedValue(value);
    const result = await app.inject({ method: 'POST', url });
    expect(result.statusCode).toBe(200);
    expect(result.json()).toMatchObject({ created: 0, defaultTokenId: null });
    const expectedPending = [{ ...pending, updatedAt: expect.any(String) }];
    expect(await db.select().from(schema.accountTokens).all()).toEqual(expectedPending);
    expect(await ensureDefaultTokenForAccount(account.id, value, { name: 'default', source: 'sync' })).toBeNull();
    expect(await db.select().from(schema.accountTokens).all()).toEqual(expectedPending);
    expect((await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).apiToken).toBeNull();

    getApiTokensMock.mockResolvedValueOnce([{ name, tokenGroup, key: value, enabled: true }]);
    expect((await app.inject({ method: 'POST', url })).statusCode).toBe(200);
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{
      id: pending.id, name, tokenGroup, token: value, enabled: false, isDefault: false, modelAllowlist: '["chosen"]',
    }]);
  });

  it('单 Key 回退不绕过已有完整 Key 的来源、启停及分组，未命中时仍可导入新值', async () => {
    const { account } = await seedAccount({});
    const url = `/api/account-tokens/sync/${account.id}`;
    const existing = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'Paid', tokenGroup: 'vip', token: 'sk-same-full-tail',
      source: 'manual', enabled: false, modelAllowlist: '["chosen"]',
    }).returning().get();
    getApiTokensMock.mockResolvedValue([]);
    for (const value of ['same-full-tail', existing.token]) {
      getApiTokenMock.mockResolvedValue(value);
      await app.inject({ method: 'POST', url });
      expect(await db.select().from(schema.accountTokens).all()).toEqual([{ ...existing, updatedAt: expect.any(String) }]);
      expect(await ensureDefaultTokenForAccount(account.id, value, { name: 'default', source: 'sync' })).toBeNull();
    }
    getApiTokenMock.mockResolvedValue('different-full-code');
    await app.inject({ method: 'POST', url });
    expect(await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all()).toMatchObject([
      { id: existing.id, name: 'Paid', tokenGroup: 'vip', token: existing.token, enabled: false, modelAllowlist: '["chosen"]' },
      { token: 'different-full-code', enabled: true, isDefault: true },
    ]);
  });

  it('单 Key 回退不能在多个可能占位中猜测，也不能跳过已有模型限制', async () => {
    const { account } = await seedAccount({});
    const pending = await db.insert(schema.accountTokens).values([
      { accountId: account.id, name: 'A', token: 'sk-same***tail', valueStatus: 'masked_pending', source: 'sync', enabled: false, modelAllowlist: '["chosen"]' },
      { accountId: account.id, name: 'B', token: 'sk-same***tail', valueStatus: 'masked_pending', source: 'created_disabled', enabled: false },
    ]).returning().all();
    getApiTokensMock.mockResolvedValue([]);
    getApiTokenMock.mockResolvedValue('sk-same-other-tail');
    const result = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(result.statusCode).toBe(200);
    expect(await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all()).toEqual(
      pending.map((item: typeof schema.accountTokens.$inferSelect) => ({ ...item, updatedAt: expect.any(String) })),
    );
  });

  it.each(['default', 'token-2'])('未声明状态且仅有自动名称 %s 时，不把潜在匹配的待补全项导入为启用副本', async (name) => {
    const { account } = await seedAccount({});
    const pending = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'paid', tokenGroup: 'vip', token: 'sk-same***tail',
      valueStatus: 'masked_pending', source: 'created_disabled', enabled: false, modelAllowlist: '["chosen"]',
    }).returning().get();
    getApiTokensMock.mockResolvedValue([{ name, key: 'sk-same-full-tail', enabled: true, availabilityInferred: true }]);
    const result = await app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` });
    expect(result.json()).toMatchObject({ created: 0, defaultTokenId: null });
    expect(await db.select().from(schema.accountTokens).all()).toEqual([{ ...pending, updatedAt: expect.any(String) }]);
  });

  it('只知道完整 Key、认不出是哪一个待补全令牌时，不写入也不改动原来那一行', async () => {
    const { account } = await seedAccount({});
    const pending = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'Later', token: 'sk-same***tail', valueStatus: 'masked_pending', source: 'created_disabled', enabled: false, modelAllowlist: '["chosen"]',
    }).returning().get();
    const { ensureDefaultTokenForAccount } = await import('../../services/accountTokenService.js');
    expect(await ensureDefaultTokenForAccount(account.id, 'sk-same-other-tail', { source: 'sync' })).toBeNull();
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all()).toEqual([pending]);
  });

  it('在站点新建令牌后，别的同步要等带着停用选择的那次写完', async () => {
    const { account } = await seedAccount({});
    const upstream = [{ name: 'Fresh', key: 'sk-fresh-full-key', enabled: true }];
    getApiTokensMock.mockImplementation(async () => (createApiTokenMock.mock.calls.length ? upstream : []));
    let other: Promise<unknown> | undefined;
    emptyListBeforeCreation();
    createApiTokenMock.mockImplementationOnce(async () => {
      other = app.inject({ method: 'POST', url: `/api/account-tokens/sync/${account.id}` }).then((response) => response.json());
      // 让出执行机会：没有排队时，另一次同步会在这里先把新令牌导入。
      for (let turn = 0; turn < 50; turn += 1) await new Promise((resolve) => setImmediate(resolve));
      return { key: upstream[0].key };
    });
    const created = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: account.id, name: 'Fresh', enabled: false, modelAllowlist: ['chosen'] },
    });
    expect(created.statusCode, created.body).toBe(200);
    await other;
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all())
      .toMatchObject([{ id: created.json().id, enabled: false, modelAllowlist: '["chosen"]' }]);
  });

  it('creates token via upstream api and syncs into local store when manual token is omitted', async () => {
    const { account, site } = await seedAccount({ siteStatus: 'active' });
    createApiTokenMock.mockResolvedValue(true);
    emptyListBeforeCreation();
    getApiTokensMock.mockResolvedValue([
      { name: 'created-from-upstream', key: 'sk-created-upstream-token', enabled: true },
    ]);

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'created-from-upstream',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.body).not.toContain('sk-created-upstream-token');
    expect(response.json()).toMatchObject({
      success: true,
      createdViaUpstream: true,
      synced: true,
      status: 'synced',
    });
    expect(createApiTokenMock).toHaveBeenCalledTimes(1);
    expect(createApiTokenMock.mock.calls[0][0]).toBe(site.url);
    expect(createApiTokenMock.mock.calls[0][1]).toBe(account.accessToken);

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();

    expect(tokenRows.length).toBe(1);
    expect(tokenRows[0].name).toBe('created-from-upstream');
    expect(tokenRows[0].token).toBe('sk-created-upstream-token');
    expect(tokenRows[0].source).toBe('sync');
  });

  it('passes token creation options to upstream adapter', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    createApiTokenMock.mockResolvedValue(true);
    emptyListBeforeCreation();
    getApiTokensMock.mockResolvedValue([
      { name: 'custom-token', tokenGroup: 'vip', key: 'sk-created-upstream-token', enabled: true },
    ]);

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'custom-token',
        group: 'vip',
        unlimitedQuota: false,
        remainQuota: 123456,
        expiredTime: 2_000_000_000,
        allowIps: '1.1.1.1,2.2.2.2',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.body).not.toContain('sk-created-upstream-token');
    expect(createApiTokenMock).toHaveBeenCalledTimes(1);
    expect(createApiTokenMock.mock.calls[0][3]).toMatchObject({
      name: 'custom-token',
      group: 'vip',
      unlimitedQuota: false,
      remainQuota: 123456,
      expiredTime: 2_000_000_000,
      allowIps: '1.1.1.1,2.2.2.2',
    });
  });

  it('rejects non-string token payload when creating manual account token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        token: { value: 'bad-token' },
      },
    });

    expect(response.statusCode).toBe(400);
    expect((response.json() as { message?: string }).message).toContain('令牌内容');
  });

  it('rejects non-boolean unlimitedQuota payload when creating upstream account token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'typed-token',
        unlimitedQuota: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect((response.json() as { message?: string }).message).toContain('不限额度');
    expect(createApiTokenMock).not.toHaveBeenCalled();
  });

  it('returns 400 when limited token misses remainQuota', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'bad-token',
        unlimitedQuota: false,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({
      success: false,
      message: '有限额度令牌必须填写 remainQuota',
    });
    expect(createApiTokenMock).not.toHaveBeenCalled();
  });

  it('returns 502 when upstream token creation fails', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    createApiTokenMock.mockResolvedValue(false);

    const response = await app.inject({
      method: 'POST',
      url: '/api/account-tokens',
      payload: {
        accountId: account.id,
        name: 'created-from-upstream',
      },
    });

    expect(response.statusCode).toBe(502);
    expect(response.json()).toMatchObject({
      success: false,
      message: '站点创建令牌失败',
    });
  });

  it('fetches account token groups from upstream', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    getUserGroupsMock.mockResolvedValue(['default', 'vip']);

    const response = await app.inject({
      method: 'GET',
      url: `/api/account-tokens/groups/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      groups: ['default', 'vip'],
    });
    expect(getUserGroupsMock).toHaveBeenCalledTimes(1);
  });

  it('deletes upstream token before removing local token', async () => {
    const { account, site } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'upstream-token',
      token: 'sk-upstream-token',
      source: 'sync',
      enabled: true,
      isDefault: false,
    }).returning().get();
    deleteApiTokenMock.mockResolvedValue(true);

    const response = await app.inject({
      method: 'DELETE',
      url: `/api/account-tokens/${token.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(deleteApiTokenMock).toHaveBeenCalledTimes(1);
    expect(deleteApiTokenMock.mock.calls[0][0]).toBe(site.url);
    expect(deleteApiTokenMock.mock.calls[0][1]).toBe(account.accessToken);
    expect(deleteApiTokenMock.mock.calls[0][2]).toBe('sk-upstream-token');

    const removed = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).get();
    expect(removed).toBeUndefined();
  });

  it('keeps local token when upstream deletion fails', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'upstream-token',
      token: 'sk-upstream-token',
      source: 'sync',
      enabled: true,
      isDefault: false,
    }).returning().get();
    deleteApiTokenMock.mockResolvedValue(false);

    const response = await app.inject({
      method: 'DELETE',
      url: `/api/account-tokens/${token.id}`,
    });

    expect(response.statusCode).toBe(502);
    expect(response.json()).toMatchObject({
      success: false,
      message: '站点删除令牌失败，本地未删除',
    });

    const existing = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).get();
    expect(existing).toBeDefined();
  });

  it('rejects retrieving token value when stored token is masked', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-token',
      token: 'sk-mask***tail',
      source: 'sync',
      enabled: true,
      isDefault: false,
      valueStatus: 'masked_pending' as any,
    }).returning().get();

    const response = await app.inject({
      method: 'GET',
      url: `/api/account-tokens/${token.id}/value`,
    });

    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({
      success: false,
    });
  });

  it('upgrades an existing masked_pending placeholder when upstream later returns the full token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-only',
      token: 'sk-abc***xyz',
      source: 'sync',
      enabled: false,
      isDefault: false,
      tokenGroup: 'default',
      valueStatus: 'masked_pending' as any,
    }).run();

    getApiTokensMock.mockResolvedValue([
      { name: 'masked-only', key: 'sk-real-token-1234', enabled: true, tokenGroup: 'default' },
    ]);
    getApiTokenMock.mockResolvedValue(null);

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/sync/${account.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      synced: true,
      status: 'synced',
      total: 1,
      created: 0,
      updated: 1,
    });

    const tokenRows = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.accountId, account.id))
      .all();
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]).toMatchObject({
      name: 'masked-only',
      token: 'sk-real-token-1234',
      enabled: true,
    });
    expect((tokenRows[0] as any).valueStatus).toBe('ready');
  });

  it('does not allow setting a masked_pending placeholder as default', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-token',
      token: 'sk-mask***tail',
      source: 'sync',
      enabled: false,
      isDefault: false,
      valueStatus: 'masked_pending' as any,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: `/api/account-tokens/${token.id}/default`,
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({
      success: false,
      message: expect.stringContaining('待补全令牌'),
    });
  });

  it('promotes a masked_pending placeholder to ready when a full token is saved', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-token',
      token: 'sk-mask***tail',
      source: 'sync',
      enabled: false,
      isDefault: false,
      valueStatus: 'masked_pending' as any,
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/account-tokens/${token.id}`,
      payload: {
        token: 'sk-real-token-updated',
        enabled: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      token: expect.objectContaining({
        id: token.id,
        enabled: true,
        valueStatus: 'ready',
      }),
    });

    const latest = await db.select()
      .from(schema.accountTokens)
      .where(eq(schema.accountTokens.id, token.id))
      .get();
    expect(latest).toMatchObject({
      token: 'sk-real-token-updated',
      enabled: true,
    });
    expect((latest as any)?.valueStatus).toBe('ready');
  });

  it('returns the refreshed default state after promoting an existing token to default', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default-token',
      token: 'sk-default-token',
      source: 'manual',
      enabled: true,
      isDefault: true,
    }).run();
    const secondary = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'secondary-token',
      token: 'sk-secondary-token',
      source: 'manual',
      enabled: true,
      isDefault: false,
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/account-tokens/${secondary.id}`,
      payload: {
        isDefault: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      success: true,
      token: expect.objectContaining({
        id: secondary.id,
        isDefault: true,
      }),
    });
  });

  it('rejects non-string name payload when updating account token', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'typed-token',
      token: 'sk-real-token',
      source: 'manual',
      enabled: true,
      isDefault: false,
    }).returning().get();

    const response = await app.inject({
      method: 'PUT',
      url: `/api/account-tokens/${token.id}`,
      payload: {
        name: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect((response.json() as { message?: string }).message).toContain('令牌名称');
  });

  it('删除期间 Key 被同步换掉时不删本地，提示重新读取', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'changing', token: 'sk-before', enabled: true, source: 'sync',
    }).returning().get();
    deleteApiTokenMock.mockImplementationOnce(async () => {
      await db.update(schema.accountTokens).set({ token: 'sk-after' }).where(eq(schema.accountTokens.id, token.id)).run();
      return true;
    });
    const response = await app.inject({ method: 'DELETE', url: `/api/account-tokens/${token.id}` });
    expect(response.json()).toMatchObject({ success: false, message: '令牌已被另一操作变更，请重新读取' });
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).get()).toMatchObject({ token: 'sk-after' });
  });

  it('deletes masked_pending placeholders locally without calling upstream delete', async () => {
    const { account } = await seedAccount({ siteStatus: 'active' });
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'masked-token',
      token: 'sk-mask***tail',
      source: 'sync',
      enabled: false,
      isDefault: false,
      valueStatus: 'masked_pending' as any,
    }).returning().get();

    const response = await app.inject({
      method: 'DELETE',
      url: `/api/account-tokens/${token.id}`,
    });

    expect(response.statusCode).toBe(200);
    expect(deleteApiTokenMock).not.toHaveBeenCalled();
    const removed = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).get();
    expect(removed).toBeUndefined();
  });
});
