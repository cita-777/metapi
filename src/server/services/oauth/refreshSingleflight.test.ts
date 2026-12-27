import { migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq, sql } from 'drizzle-orm';
import { beforeAll, expect, it, vi } from 'vitest';

const refresh = vi.hoisted(() => vi.fn());
vi.mock('./providers.js', () => ({
  getOAuthProviderDefinition: () => ({ refreshAccessToken: refresh }),
  listOAuthProviderDefinitions: () => [],
}));
let database: typeof import('../../db/index.js');
let service: typeof import('./refreshSingleflight.js');
beforeAll(async () => {
  database = await migrateTestDb();
  service = await import('./refreshSingleflight.js');
});

it('deduplicates only within the same identity and prevents old refresh results from overwriting a replacement', async () => {
  const { db, schema } = database;
  const site = await db
    .insert(schema.sites)
    .values({ name: 'fixture', url: 'https://refresh.invalid', platform: 'codex' })
    .returning()
    .get();
  const account = await db
    .insert(schema.accounts)
    .values({
      siteId: site.id,
      accessToken: 'old',
      oauthProvider: 'codex',
      extraConfig: '{"oauth":{"refreshToken":"old-refresh"}}',
    })
    .returning()
    .get();
  const started = Promise.withResolvers<void>();
  const old = Promise.withResolvers<{ accessToken: string }>();
  refresh.mockImplementation(({ refreshToken }: { refreshToken: string }) => {
    if (refreshToken === 'old-refresh') {
      started.resolve();
      return old.promise;
    }
    return Promise.resolve({ accessToken: 'new-fresh' });
  });
  const first = service
    .refreshOauthAccessTokenSingleflight(account.id, 1)
    .catch((error: unknown) => error);
  await started.promise;
  const duplicate = service
    .refreshOauthAccessTokenSingleflight(account.id, 1)
    .catch((error: unknown) => error);
  await new Promise<void>((resolve) => setImmediate(resolve));
  expect(refresh).toHaveBeenCalledTimes(1);
  await db
    .update(schema.accounts)
    .set({
      identityRevision: 2,
      accessToken: 'replacement',
      extraConfig: '{"oauth":{"refreshToken":"new-refresh"}}',
    })
    .where(eq(schema.accounts.id, account.id))
    .run();
  expect(await service.refreshOauthAccessTokenSingleflight(account.id, 2)).toMatchObject({
    accessToken: 'new-fresh',
    identityRevision: 2,
  });
  expect(refresh).toHaveBeenCalledTimes(2);
  old.resolve({ accessToken: 'stale' });
  expect(await first).toBeInstanceOf(Error);
  expect(await duplicate).toBeInstanceOf(Error);
  expect(
    await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get(),
  ).toMatchObject({ identityRevision: 2, accessToken: 'new-fresh' });
  await expect(service.refreshOauthAccessTokenSingleflight(account.id, 1)).rejects.toThrow(
    '身份已变更',
  );
  expect(refresh).toHaveBeenCalledTimes(2);
});

it.each([
  ['expired', false, 'fresh', 'active'],
  ['expired', true, 'fresh', 'expired'],
  ['disabled', false, 'fresh', 'disabled'],
  ['expired', false, 'replacement', 'expired'],
] as const)('额度换新时另一调用加入（%s，保留状态 %s，最终令牌 %s），状态为 %s', async (status, preserveStatus, token, expected) => {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({
    name: 'shared', url: `https://shared-${status}-${preserveStatus}-${token}.invalid`, platform: 'codex',
  }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, status, accessToken: 'old', oauthProvider: 'codex',
    extraConfig: JSON.stringify({ oauth: { refreshToken: 'one-time' } }),
  }).returning().get();
  const started = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<{ accessToken: string }>();
  if (token === 'replacement') {
    // 模拟同代次凭据在恢复状态前已被替换。
    await db.run(sql`CREATE TEMP TRIGGER replace_access AFTER UPDATE OF access_token ON accounts
      WHEN NEW.access_token = 'fresh' BEGIN UPDATE accounts SET access_token = 'replacement' WHERE id = NEW.id; END`);
  }
  refresh.mockClear().mockImplementationOnce(() => {
    started.resolve();
    return finish.promise;
  });
  const quota = service.refreshOauthAccessTokenSingleflight(account.id, account.identityRevision, { preserveStatus: true });
  await started.promise;
  const joined = service.refreshOauthAccessTokenSingleflight(account.id, account.identityRevision,
    preserveStatus ? { preserveStatus: true } : undefined);
  await new Promise<void>((resolve) => setImmediate(resolve));
  finish.resolve({ accessToken: 'fresh' });
  try {
    const results = await Promise.all([quota, joined]);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(results[1]).toEqual(results[0]);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ status: expected, accessToken: token, identityRevision: account.identityRevision });
  } finally {
    if (token === 'replacement') await db.run(sql`DROP TRIGGER replace_access`);
  }
});

it('同代次刷新凭据时保留新到的额度和用户停用状态', async () => {
  const { db, schema } = database;
  const site = await db.insert(schema.sites)
    .values({ name: 'quota', url: 'https://quota.invalid', platform: 'codex' }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, accessToken: 'session', oauthProvider: 'codex',
    extraConfig: JSON.stringify({ oauth: { refreshToken: 'refresh' } }),
  }).returning().get();
  const { recordOauthQuotaHeadersSnapshot } = await import('./quota.js');
  refresh.mockImplementationOnce(async () => {
    const quota = await recordOauthQuotaHeadersSnapshot({
      accountId: account.id, expectedIdentityRevision: account.identityRevision,
      headers: { 'x-codex-primary-used-percent': '25', 'x-codex-primary-window-minutes': '300' },
    });
    expect(quota?.windows.fiveHour.used).toBe(25);
    await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, account.id)).run();
    return { accessToken: 'fresh', refreshToken: 'rotated' };
  });
  await service.refreshOauthAccessTokenSingleflight(account.id, account.identityRevision);
  const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
  expect(saved).toMatchObject({ status: 'disabled', accessToken: 'fresh', identityRevision: account.identityRevision });
  expect(JSON.parse(saved.extraConfig).oauth).toMatchObject({
    refreshToken: 'rotated', quota: { windows: { fiveHour: { used: 25 } } },
  });
});
