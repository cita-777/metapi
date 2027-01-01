import { getRequiredRow, migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq, sql } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { maskedAccountTokenSchema } from '../../shared/keyAdminContracts.js';
import type { ApiTokenInfo } from './platforms/base.js';

let database: typeof import('../db/index.js');
let service: typeof import('./accountTokenAdminService.js');

const upstream = vi.hoisted(() => ({
  getApiTokens: vi.fn(), getApiToken: vi.fn(), verifyToken: vi.fn(), createApiToken: vi.fn(), deleteApiToken: vi.fn(),
  refresh: vi.fn(), rebuild: vi.fn(),
}));
vi.mock('./platforms/index.js', () => ({ getAdapter: () => upstream }));
vi.mock('./modelService.js', () => ({ refreshModelsForAccount: upstream.refresh }));
vi.mock('./routeRefreshWorkflow.js', () => ({ rebuildRoutesOnly: upstream.rebuild }));
vi.mock('./tokenRouter.js', () => ({ invalidateTokenRouterCache: vi.fn() }));

const session = 'session-SYNTHETIC-71af';
const secret = 'sk-test-SYNTHETIC-88d1';
const other = 'sk-test-SYNTHETIC-02b8';
const owner = { accountId: 11, expectedIdentityRevision: 3 };
const target = { ...owner, id: 17, expectedRevision: 2 };

async function targets(...ids: number[]) {
  const rows = await service.listAdminAccountTokens();
  return ids.map(id => ({ ...owner, id, expectedRevision: rows.find(row => row.id === id)?.revision ?? 1 }));
}

beforeAll(async () => {
  database = await migrateTestDb();
  service = await import('./accountTokenAdminService.js');
});
beforeEach(async () => {
  const { db, schema } = database;
  vi.resetAllMocks();
  upstream.refresh.mockResolvedValue({ status: 'success' });
  upstream.getApiTokens.mockResolvedValue([]);
  await db.delete(schema.events).run();
  await db.delete(schema.resourceIdentityOperations).run();
  await db.delete(schema.sites).run();
  await db.insert(schema.sites).values({
    id: 1, platform: 'new-api', name: 'Panel', url: 'https://panel.example.test',
  }).run();
  await db.insert(schema.accounts).values({ id: 11, siteId: 1, username: 'owner', identityRevision: 3, accessToken: session }).run();
  await db.insert(schema.accountTokens).values([
    { id: 16, accountId: 11, accountIdentityRevision: 3, token: other, name: 'first', isDefault: true },
    { id: 17, accountId: 11, accountIdentityRevision: 3, token: secret, name: 'chosen', tokenGroup: 'paid', revision: 2 },
    { id: 18, accountId: 11, accountIdentityRevision: 3, token: 'sk-off-fixture', name: 'off', tokenGroup: 'trial', enabled: false },
  ]).run();
});
afterEach(() => { vi.restoreAllMocks(); });

const readOwner = () => getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, owner.accountId)));

function beforeCreation(tokens: ApiTokenInfo[] = []) {
  upstream.getApiTokens.mockResolvedValueOnce(tokens);
}

describe('账号令牌的身份和默认选择', () => {
  it('同步事件在当天的消息列表中按发生时间排序，无需重启', async ({ onTestFinished }) => {
    const { db, schema } = database;
    const { listEvents } = await import('./messageRecordService.js');
    vi.useFakeTimers({ toFake: ['Date'] });
    onTestFinished(() => { vi.useRealTimers(); });
    vi.setSystemTime(new Date('2026-03-08T08:00:00.500Z'));
    await service.syncAdminAccountTokens(owner);
    await db.insert(schema.events).values({ type: 'status', title: 'later', createdAt: '2026-03-08 09:00:00' }).run();
    expect(await listEvents({})).toMatchObject({ items: [{ title: 'later' }, { type: 'token' }] });
  });

  it('保留指定的默认令牌和手动停用项，只有上游提供分组时才采用新分组', async () => {
    await service.setAdminDefaultToken(target);
    upstream.getApiTokens.mockResolvedValueOnce([
      { key: other, name: 'first', enabled: true },
      { key: secret, name: 'chosen', enabled: true },
      { key: 'sk-off-fixture', name: 'off', tokenGroup: 'updated', enabled: true },
    ]);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', defaultTokenId: 17, created: 0, updated: 3 });
    upstream.getApiToken.mockResolvedValueOnce(secret);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', defaultTokenId: 17 });
    expect(await service.listAdminAccountTokens()).toMatchObject([
      { id: 16, isDefault: false }, { id: 17, isDefault: true, name: 'chosen', tokenGroup: 'paid' },
      { id: 18, enabled: false, isDefault: false, tokenGroup: 'updated' },
    ]);
    expect((await readOwner()).apiToken).toBe(secret);
    expect(upstream.refresh).toHaveBeenCalledWith(11, { expectedIdentityRevision: 3 });
  });

  it('重复选择和同步保留默认凭据与停用策略，只有改名的令牌需要写入', async () => {
    const { db, schema } = database;
    await service.setAdminDefaultToken(target);
    await db.update(schema.accountTokens).set({ modelAllowlist: '["limited"]' }).where(eq(schema.accountTokens.id, 18)).run();
    const tokens = [
      { key: other, name: 'first' },
      { key: secret, name: 'chosen' },
      { key: 'sk-off-fixture', name: 'off', enabled: true },
    ];
    upstream.getApiTokens.mockResolvedValue(tokens);
    await service.syncAdminAccountTokens(owner);
    await db.run(sql`create trigger reject_same_token before update on account_tokens
      when old.name = new.name begin select raise(abort, 'unexpected token write'); end`);
    await db.run(sql`create trigger reject_same_key before update of api_token on accounts
      begin select raise(abort, 'unexpected credential write'); end`);
    try {
      await service.setAdminDefaultToken(target);
      const receipt = { status: 'synced', created: 0, updated: 3, defaultTokenId: 17 };
      expect(await service.syncAdminAccountTokens(owner)).toMatchObject(receipt);
      upstream.getApiTokens.mockResolvedValueOnce([{ key: other, name: 'renamed' }, ...tokens.slice(1)]);
      expect(await service.syncAdminAccountTokens(owner)).toMatchObject(receipt);
      expect(await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all()).toMatchObject([
        { name: 'renamed', isDefault: false },
        { id: 17, tokenGroup: 'paid', isDefault: true },
        { id: 18, enabled: false, modelAllowlist: '["limited"]' },
      ]);
      expect((await readOwner()).apiToken).toBe(secret);
    } finally {
      await db.run(sql`drop trigger reject_same_token`);
      await db.run(sql`drop trigger reject_same_key`);
    }
  });

  it('令牌未变时也要纠正大小写不同的账号凭据、重复及空值默认标记', async () => {
    const { db, schema } = database;
    await db.update(schema.accounts).set({ apiToken: other.toUpperCase() }).where(eq(schema.accounts.id, 11)).run();
    await db.update(schema.accountTokens).set({ isDefault: null }).where(eq(schema.accountTokens.id, 17)).run();
    await db.update(schema.accountTokens).set({ isDefault: true }).where(eq(schema.accountTokens.id, 18)).run();
    upstream.getApiTokens.mockResolvedValueOnce([{ key: other, name: 'first' }]);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', defaultTokenId: 16 });
    const rows = await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all();
    expect(rows).toMatchObject([{ isDefault: true }, { isDefault: false }, { isDefault: false }]);
    expect((await readOwner()).apiToken).toBe(other);
  });

  it('改名后上游只返回掩码且省略分组，仍按原记录暂停与恢复，不夺回默认项', async () => {
    await service.setAdminDefaultToken(target);
    const name = 'renamed';
    const masked = { name, key: 'sk-tes***88d1' };
    upstream.getApiTokens.mockResolvedValueOnce([{ name, key: secret }])
      .mockResolvedValueOnce([{ ...masked, unavailableReason: 'expired', enabled: false }])
      .mockResolvedValueOnce([{ ...masked, enabled: true }]);
    await service.syncAdminAccountTokens(owner);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({
      created: 0, updated: 1, maskedPending: 0, defaultTokenId: 16,
    });
    expect((await service.listAdminAccountTokens())[1]).toMatchObject({
      id: 17, name, tokenGroup: 'paid', enabled: false, isDefault: false, source: 'sync_unavailable',
    });
    expect((await readOwner()).apiToken).toBe(other);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created: 0, updated: 1, defaultTokenId: 16 });
    expect((await service.listAdminAccountTokens())[1]).toMatchObject({ id: 17, tokenGroup: 'paid', enabled: true });
  });

  it.each(['掩码在前', '完整值在前'])('完整 Key 改名时，旧名的过期掩码不能停用默认令牌（%s）', async (order) => {
    await service.setAdminDefaultToken(target);
    await service.maintainAccountTokens({ targets: await targets(16), action: 'disable' });
    const renamed = { name: 'renamed', key: secret, enabled: true, availabilityInferred: true };
    const expired = { name: 'chosen', key: 'sk-tes***88d1', enabled: false, unavailableReason: 'expired' };
    upstream.getApiTokens.mockResolvedValueOnce(order === '掩码在前' ? [expired, renamed] : [renamed, expired]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({
      status: 'synced', created: 1, updated: 1, maskedPending: 1, defaultTokenId: 17,
    });
    const tokens = await service.listAdminAccountTokens();
    expect(tokens.find((row) => row.id === 17)).toMatchObject({
      name: 'renamed', tokenGroup: 'paid', valueStatus: 'ready', enabled: true, isDefault: true,
    });
    expect(tokens.find((row) => row.name === 'chosen')).toMatchObject({
      valueStatus: 'masked_pending', enabled: false, isDefault: false,
    });
    expect((await readOwner()).apiToken).toBe(secret);
  });

  it('完整 Key 只差 sk- 前缀时沿用原值，同名过期掩码不产生重复行或改写默认项', async () => {
    await service.setAdminDefaultToken(target);
    upstream.getApiTokens.mockResolvedValueOnce([
      { name: 'chosen', key: secret.slice(3), tokenGroup: 'paid', enabled: true },
      { name: 'chosen', key: 'sk-tes***88d1', enabled: false, unavailableReason: 'expired' },
    ]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({
      created: 0, updated: 1, maskedPending: 0, defaultTokenId: 17,
    });
    expect((await service.listAdminAccountTokens()).filter((row) => row.name === 'chosen')).toMatchObject([
      { id: 17, enabled: true, isDefault: true, valueStatus: 'ready' },
    ]);
    expect((await readOwner()).apiToken).toBe(secret);
  });

  it('另一把完整 Key 也匹配过期掩码时，首次和后续同步均不暂停原默认项', async () => {
    const { db, schema } = database;
    await service.setAdminDefaultToken(target);
    const second = { name: 'chosen', key: 'tes-second-88d1', tokenGroup: 'paid', enabled: true };
    const expired = { name: 'chosen', key: 'sk-tes***88d1', enabled: false, unavailableReason: 'expired' };
    upstream.getApiTokens.mockResolvedValueOnce([second, { ...expired, tokenGroup: 'paid' }])
      .mockResolvedValueOnce([expired, { ...second, key: 'sk-' + second.key }]);

    for (const created of [1, 0]) {
      expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created, maskedPending: 0, defaultTokenId: 17 });
      expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.name, 'chosen'))
        .orderBy(schema.accountTokens.id).all()).toMatchObject([
        { id: 17, token: secret, enabled: true, isDefault: true },
        { token: second.key, enabled: true, isDefault: false },
      ]);
      expect((await readOwner()).apiToken).toBe(secret);
    }
  });

  it('上游明确区分两个同名令牌的分组时，过期掩码只暂停对应分组的令牌', async () => {
    const { db, schema } = database;
    await service.setAdminDefaultToken(target);
    await db.insert(schema.accountTokens).values({
      id: 19, accountId: 11, accountIdentityRevision: 3, name: 'chosen', tokenGroup: 'trial', token: 'sk-tes-second-88d1',
    }).run();
    upstream.getApiTokens.mockResolvedValueOnce([
      { name: 'chosen', key: 'sk-tes***88d1', tokenGroup: 'trial', enabled: false, unavailableReason: 'expired' },
      { name: 'chosen', key: secret, tokenGroup: 'paid' },
    ]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created: 0, updated: 2, defaultTokenId: 17 });
    const tokens = await service.listAdminAccountTokens();
    expect(tokens.find((row) => row.id === 17)).toMatchObject({ enabled: true, isDefault: true });
    expect(tokens.find((row) => row.id === 19)).toMatchObject({ enabled: false, source: 'sync_unavailable' });
    expect((await readOwner()).apiToken).toBe(secret);
  });

  it.each([
    ['过期项在前', '过期项'], ['启用项在前', '过期项'],
    ['过期项在前', '启用项'], ['启用项在前', '启用项'],
  ])('上游两条掩码都匹配唯一默认令牌时保持启用和默认选择（%s，%s省略分组）', async (order, missing) => {
    await service.setAdminDefaultToken(target);
    await service.maintainAccountTokens({ targets: await targets(16), action: 'disable' });
    const masked = { name: 'chosen', key: 'sk-tes***88d1' };
    const enabled = { ...masked, enabled: true, tokenGroup: missing === '启用项' ? undefined : 'paid' };
    const expired = { ...masked, enabled: false, unavailableReason: 'expired', tokenGroup: missing === '过期项' ? undefined : 'paid' };
    upstream.getApiTokens.mockResolvedValueOnce(order === '过期项在前' ? [expired, enabled] : [enabled, expired]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({
      status: 'synced', created: 0, updated: 0, maskedPending: 0, defaultTokenId: 17,
    });
    expect((await service.listAdminAccountTokens())[1]).toMatchObject({
      id: 17, tokenGroup: 'paid', enabled: true, isDefault: true,
    });
    expect((await readOwner()).apiToken).toBe(secret);
  });

  it.each([true, false])('省略分组且完全打码的上游项也不能排除，保留默认令牌（过期项在前 %s）', async (expiredFirst) => {
    await service.setAdminDefaultToken(target);
    const expired = { name: 'chosen', key: 'sk-tes***88d1', tokenGroup: 'paid', enabled: false, unavailableReason: 'expired' };
    const hidden = { name: 'chosen', key: 'sk-***', enabled: true };
    upstream.getApiTokens.mockResolvedValueOnce(expiredFirst ? [expired, hidden] : [hidden, expired]);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ defaultTokenId: 17 });
    expect((await readOwner()).apiToken).toBe(secret);
  });

  it.each([true, false].flatMap((expiredFirst) => [true, false].map((full) => ({ full, expiredFirst }))))(
    '明确分组的过期项可按完整值或不同后缀判定时只暂停目标（完整值 $full，过期项在前 $expiredFirst）', async ({ full, expiredFirst }) => {
      await service.setAdminDefaultToken(target);
      await database.db.update(database.schema.accountTokens).set({ name: 'chosen' })
        .where(eq(database.schema.accountTokens.id, 16)).run();
      const expired = { name: 'chosen', tokenGroup: 'paid', key: full ? secret : 'sk-test***88d1', enabled: false, unavailableReason: 'expired' };
      const active = { name: 'chosen', key: full ? 'tes•••88d1' : 'tes•••02b8', enabled: true };
      upstream.getApiTokens.mockResolvedValueOnce(expiredFirst ? [expired, active] : [active, expired]);
      expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created: 0, updated: full ? 1 : 2, defaultTokenId: 16 });
      expect((await service.listAdminAccountTokens()).slice(0, 2)).toMatchObject([
        { id: 16, enabled: true, isDefault: true },
        { id: 17, enabled: false, isDefault: false, source: 'sync_unavailable' },
      ]);
      expect((await readOwner()).apiToken).toBe(other);
    },
  );

  it('省略分组的掩码也匹配待补全项时，不暂停或恢复另一个分组的默认令牌', async () => {
    const { db, schema } = database;
    await service.setAdminDefaultToken(target);
    await service.maintainAccountTokens({ targets: await targets(16), action: 'disable' });
    const masked = { name: 'chosen', key: 'sk-tes***88d1' };
    await db.insert(schema.accountTokens).values({
      id: 19, accountId: 11, accountIdentityRevision: 3, name: masked.name, tokenGroup: 'chosen',
      token: masked.key, enabled: false, valueStatus: 'masked_pending', source: 'sync',
    }).run();
    const expired = { ...masked, unavailableReason: 'expired', enabled: false };
    upstream.getApiTokens.mockResolvedValueOnce([expired])
      .mockResolvedValueOnce([{ ...expired, tokenGroup: 'paid' }])
      .mockResolvedValueOnce([{ ...masked, enabled: true }]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created: 0, updated: 0, defaultTokenId: 17 });
    expect((await readOwner()).apiToken).toBe(secret);
    const candidates = async () => (await service.listAdminAccountTokens()).filter((row) => row.name === masked.name);
    const pending = { id: 19, tokenGroup: 'chosen', enabled: false, valueStatus: 'masked_pending', source: 'sync' };
    expect(await candidates()).toMatchObject([{ id: 17, tokenGroup: 'paid', enabled: true, isDefault: true }, pending]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ updated: 1, defaultTokenId: null });
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created: 0, updated: 0, defaultTokenId: null });
    expect(await candidates()).toMatchObject([{ id: 17, enabled: false, source: 'sync_unavailable' }, pending]);
  });

  it.each([
    { token: 'sk-tes***d1', group: 'paid', ambiguous: true },
    { token: 'test-S•••d1', group: 'paid', ambiguous: true },
    { token: 'sk-te***-88d1', group: 'paid', ambiguous: true },
    { token: 'sk-***', group: 'paid', ambiguous: true },
    { token: 'sk-tes***88d1', group: undefined, ambiguous: true },
    { token: 'sk-tes***d1', group: 'trial', ambiguous: false },
    { token: 'sk-tex***d1', group: 'paid', ambiguous: false },
    { token: 'sk-tes***d2', group: 'paid', ambiguous: false },
  ])('导入的待补全项与上游过期掩码按可见前后缀和分组排除歧义（%#）', async ({ token, group, ambiguous }) => {
    await service.setAdminDefaultToken(target);
    await service.maintainAccountTokens({ targets: await targets(16), action: 'disable' });
    const pending = await service.saveAdminAccountToken({
      ...owner, token, name: 'chosen', group, enabled: false, modelAllowlist: ['limited'],
    });
    upstream.getApiTokens.mockResolvedValueOnce([
      { name: 'chosen', key: 'test**********88d1', tokenGroup: 'paid', unavailableReason: 'expired', enabled: false },
    ]);

    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ created: 0, defaultTokenId: ambiguous ? 17 : null });
    const tokens = await service.listAdminAccountTokens();
    expect(tokens.find((row) => row.id === 17)).toMatchObject({ enabled: ambiguous, isDefault: ambiguous });
    expect((await readOwner()).apiToken).toBe(ambiguous ? secret : null);
    expect(tokens.find((row) => row.id === pending.id))
      .toMatchObject({ enabled: false, valueStatus: 'masked_pending', modelAllowlist: ['limited'] });
  });

  it('同组的待补全项也能造成歧义，保留默认令牌和待补全项上的模型限制', async () => {
    const { db, schema } = database;
    await service.setAdminDefaultToken(target);
    const masked = { name: 'chosen', key: 'sk-tes***88d1', tokenGroup: 'paid' };
    await db.insert(schema.accountTokens).values({
      id: 19, accountId: 11, accountIdentityRevision: 3, name: masked.name, tokenGroup: masked.tokenGroup,
      token: masked.key, enabled: false, valueStatus: 'masked_pending', source: 'sync', modelAllowlist: '["limited"]',
    }).run();
    upstream.getApiTokens.mockResolvedValueOnce([{ ...masked, enabled: false, unavailableReason: 'expired' }])
      .mockResolvedValueOnce([{ ...masked, enabled: true }]);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ updated: 0, defaultTokenId: 17 });
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ updated: 0, defaultTokenId: 17 });
    expect((await service.listAdminAccountTokens()).find((row) => row.id === 19))
      .toMatchObject({ enabled: false, valueStatus: 'masked_pending', modelAllowlist: ['limited'] });
  });

  it('省略分组时不能按名称推断分组来挑选两个同名同掩码的完整令牌', async () => {
    const { db, schema } = database;
    await db.insert(schema.accountTokens).values({
      id: 19, accountId: 11, accountIdentityRevision: 3, name: 'chosen', tokenGroup: 'chosen', token: 'sk-tes-ambiguous-88d1',
    }).run();
    const masked = { name: 'chosen', key: 'sk-tes***88d1', unavailableReason: 'expired', enabled: false };
    upstream.getApiTokens.mockResolvedValueOnce([masked]).mockResolvedValueOnce([{ ...masked, tokenGroup: 'paid' }]);
    await service.syncAdminAccountTokens(owner);
    const enabled = async () => (await service.listAdminAccountTokens())
      .filter((row) => row.id === 17 || row.id === 19).map((row) => row.enabled);
    expect(await enabled()).toEqual([true, true]);
    await service.syncAdminAccountTokens(owner);
    expect(await enabled()).toEqual([false, true]);
  });

  it('过期身份、旧版令牌和停用令牌均不能设为默认或写回', async () => {
    const stale = { ...owner, expectedIdentityRevision: 2 };
    await expect(service.setAdminDefaultToken({ ...target, ...stale })).rejects.toMatchObject({ code: 'conflict' });
    await expect(service.setAdminDefaultToken({ ...target, expectedRevision: 1 })).rejects.toMatchObject({ code: 'conflict' });
    await expect(service.setAdminDefaultToken({ ...owner, id: 18, expectedRevision: 1 })).rejects.toMatchObject({ code: 'disabled' });
    await expect(service.saveAdminAccountToken({ ...stale, token: secret })).rejects.toMatchObject({ code: 'conflict' });
    expect(await service.syncAdminAccountTokens(stale)).toMatchObject({ status: 'failed', reason: 'conflict', coverage: null });
    expect(upstream.getApiTokens).not.toHaveBeenCalled();
    expect(await service.listAdminAccountTokens()).toMatchObject([{ isDefault: true }, { isDefault: false }, { enabled: false }]);
  });

  it('旧账号字段落后于手动选择时，恢复默认项采用锁内仍然可用的选择', async () => {
    const { db, schema } = database;
    await service.setAdminDefaultToken(target);
    await db.update(schema.accounts).set({
      apiToken: other, accessToken: '', extraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).run();
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', defaultTokenId: 17 });
    expect((await readOwner()).apiToken).toBe(secret);
    expect(upstream.getApiTokens).not.toHaveBeenCalled();
  });

  it.each(['identity', 'site'])('上游返回前变更 %s，拒绝旧结果且不启动刷新', async (change) => {
    upstream.getApiTokens.mockImplementationOnce(async () => {
      if (change === 'identity') await database.db.update(database.schema.accounts).set({ identityRevision: 4 }).run();
      else await database.db.update(database.schema.sites).set({ url: 'https://changed.example.test' }).run();
      return [{ name: 'late', key: 'sk-too-late' }];
    });
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'failed', reason: 'conflict', coverage: null });
    expect(await service.listAdminAccountTokens()).toHaveLength(3);
    expect(upstream.refresh).not.toHaveBeenCalled();
  });

  it('全量同步只读取仍活跃的连接，跳过停用站点和管理 Key，重建一次', async () => {
    await database.db.insert(database.schema.sites).values([
      { id: 2, platform: 'openrouter', name: 'managed', url: 'https://openrouter.ai' },
      { id: 3, platform: 'new-api', name: 'off', url: 'https://offline.example.test', status: 'disabled' },
    ]).run();
    await database.db.insert(database.schema.accounts).values([
      { id: 12, siteId: 1, status: 'disabled', accessToken: session },
      { id: 13, siteId: 2, accessToken: session },
      { id: 14, siteId: 3, accessToken: session },
    ]).run();
    upstream.getApiTokens.mockResolvedValueOnce([{ key: secret, name: 'chosen', tokenGroup: 'paid' }]);
    expect(await service.syncAllAdminAccountTokens()).toMatchObject({
      results: [
        { accountId: 11, status: 'synced' }, { accountId: 13, status: 'skipped', reason: 'metadata_only' },
        { accountId: 14, status: 'skipped', reason: 'site_disabled' },
      ],
      coverage: { refresh: [{ accountId: 11, status: 'success' }], rebuild: 'success' },
    });
    expect(upstream.getApiTokens).toHaveBeenCalledTimes(1);
    expect(upstream.rebuild).toHaveBeenCalledTimes(1);
    const controller = new AbortController();
    controller.abort();
    expect((await service.syncAllAdminAccountTokens(controller.signal)).results.map((row) => row.status)).toEqual(Array(3).fill('cancelled'));
    expect(upstream.getApiTokens).toHaveBeenCalledTimes(1);
  });

  it('等同步锁时取消，轮到这个连接后不读取、不写入、不重建，后续单独同步仍可进行', async () => {
    const tokens = await import('./accountTokenService.js');
    const { db, schema } = database;
    const controller = new AbortController();
    upstream.getApiTokens.mockResolvedValue([{ key: 'sk-waiting', name: 'later' }]);
    let batch!: ReturnType<typeof service.syncAllAdminAccountTokens>;
    await tokens.withAccountTokenSyncLock(owner.accountId, async () => {
      const queued = vi.spyOn(tokens, 'withAccountTokenSyncLock');
      batch = service.syncAllAdminAccountTokens(controller.signal);
      await vi.waitFor(() => expect(queued).toHaveBeenCalledWith(owner.accountId, expect.any(Function)));
      controller.abort();
    });
    expect(await batch).toEqual({
      results: [{ accountId: owner.accountId, status: 'cancelled' }], coverage: { refresh: [], rebuild: null },
    });
    expect(upstream.getApiTokens).not.toHaveBeenCalled();
    expect(upstream.getApiToken).not.toHaveBeenCalled();
    expect(upstream.refresh).not.toHaveBeenCalled();
    expect(upstream.rebuild).not.toHaveBeenCalled();
    expect(await db.select().from(schema.events).all()).toEqual([]);
    expect(await service.listAdminAccountTokens()).toHaveLength(3);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', created: 1 });
    expect(upstream.getApiTokens).toHaveBeenCalledOnce();
  });

  it('批量同步取消时保留已开始的导入，只为实际写入的连接刷新覆盖范围', async () => {
    const tokens = await import('./accountTokenService.js');
    const { db, schema } = database;
    await db.insert(schema.accounts).values({ id: 12, siteId: 1, accessToken: 'second-session' }).run();
    const controller = new AbortController();
    let batch!: ReturnType<typeof service.syncAllAdminAccountTokens>;
    await tokens.withAccountTokenSyncLock(owner.accountId, async () => {
      const started = new Promise<void>((resolve) => {
        upstream.getApiTokens.mockImplementationOnce(async () => {
          controller.abort();
          resolve();
          return [{ name: 'started', key: 'sk-started' }];
        });
      });
      batch = service.syncAllAdminAccountTokens(controller.signal);
      await started;
    });
    expect(await batch).toMatchObject({
      results: [{ accountId: 11, status: 'cancelled' }, { accountId: 12, status: 'synced', created: 1 }],
      coverage: { refresh: [{ accountId: 12, status: 'success' }], rebuild: 'success' },
    });
    expect(upstream.getApiTokens).toHaveBeenCalledOnce();
    expect(upstream.refresh).toHaveBeenCalledOnce();
    expect(upstream.rebuild).toHaveBeenCalledOnce();
    expect(await service.listAdminAccountTokens({ accountId: 12 })).toMatchObject([{ name: 'started', enabled: true }]);
  });

  it('令牌归属验证使用目标身份代次并复用已提交登记，不覆盖目标的默认选择', async () => {
    await database.db.insert(database.schema.accounts).values({ id: 12, siteId: 1, accessToken: 'second-session', identityRevision: 4 }).run();
    await database.db.insert(database.schema.accountTokens).values({
      id: 19, accountId: 12, accountIdentityRevision: 4, name: 'other', token: 'sk-other-default', isDefault: true,
    }).run();
    const input = {
      id: 17, expectedRevision: 2, accountId: 12, targetIdentityRevision: 4,
      token: secret, operationKey: '33bc8167-6949-473e-8866-586548ada5c6',
    };
    await expect(service.reassignAdminAccountToken({ ...input, targetIdentityRevision: 3 })).rejects.toMatchObject({ code: 'conflict' });
    expect(upstream.getApiTokens).not.toHaveBeenCalled();
    upstream.getApiTokens.mockResolvedValueOnce([{ key: secret, tokenGroup: 'moved', name: 'target' }]);
    const receipt = await service.reassignAdminAccountToken(input);
    expect(receipt).toMatchObject({ committed: true, id: 17, revision: 3, coverage: 'pending' });
    expect(await service.reassignAdminAccountToken(input)).toEqual(receipt);
    expect(upstream.getApiTokens).toHaveBeenCalledTimes(1);
    expect(await service.listAdminAccountTokens({ accountId: 12 })).toMatchObject([
      { id: 17, accountIdentityRevision: 4, isDefault: false, tokenGroup: 'moved' },
      { id: 19, isDefault: true },
    ]);
    expect(JSON.stringify(await database.db.select().from(database.schema.resourceIdentityOperations).all())).not.toContain(secret);
  });

  it('令牌写入与默认项一起回滚，不发布保存回执', async () => {
    await database.db.run(sql`create trigger reject_default before update of api_token on accounts begin select raise(abort, 'rejected'); end`);
    try {
      await expect(service.saveAdminAccountToken({ ...owner, token: 'sk-new-fixture', isDefault: true })).rejects.toMatchObject({ code: 'unconfirmed' });
      expect(await service.listAdminAccountTokens()).toMatchObject([{ isDefault: true }, { isDefault: false }, { isDefault: false }]);
      expect(upstream.refresh).not.toHaveBeenCalled();
    } finally {
      await database.db.run(sql`drop trigger reject_default`);
    }
  });

  it('模型和路由刷新失败不撤回写入，单独恢复不再新建令牌', async () => {
    upstream.refresh.mockRejectedValueOnce(new Error(secret));
    upstream.rebuild.mockRejectedValueOnce(new Error(session));
    const saved = await service.saveAdminAccountToken({ ...owner, token: 'sk-new-fixture', name: 'fresh', enabled: false, group: 'test' });
    expect(saved).toMatchObject({ committed: true, accountId: 11, coverage: { refresh: [{ status: 'failed' }], rebuild: 'failed' } });
    expect(await service.refreshAdminTokenCoverage(owner)).toEqual({ refresh: [{ accountId: 11, status: 'success' }], rebuild: 'success' });
    expect((await service.listAdminAccountTokens()).filter((row) => row.name === 'fresh')).toMatchObject([
      { id: saved.id, enabled: false, tokenGroup: 'test' },
    ]);
    expect(upstream.getApiTokens).not.toHaveBeenCalled();
    expect(JSON.stringify(saved)).not.toContain(secret);
    expect(JSON.stringify(saved)).not.toContain(session);
  });

  it('上游已创建但读取失败，只允许通过同步核对；未确认的上游提交不会在服务内重试', async () => {
    const input = { ...owner, name: 'Requested', group: 'team', unlimitedQuota: false, remainQuota: 500 };
    upstream.createApiToken.mockResolvedValueOnce(true);
    beforeCreation();
    upstream.getApiTokens.mockRejectedValueOnce(new Error(session));
    expect(await service.createAdminUpstreamToken(input)).toEqual({
      committed: true, accountId: 11, id: null, local: 'unconfirmed', synced: false, coverage: null,
    });
    expect(upstream.refresh).not.toHaveBeenCalled();
    upstream.getApiTokens.mockResolvedValueOnce([{ name: input.name, tokenGroup: 'team', key: 'sk-remote-fixture' }]);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', created: 1 });
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
    upstream.createApiToken.mockRejectedValueOnce(new Error(session));
    await expect(service.createAdminUpstreamToken(input)).rejects.toMatchObject({ code: 'unconfirmed' });
    expect(upstream.createApiToken).toHaveBeenCalledTimes(2);
    expect(upstream.getApiTokens).toHaveBeenCalledTimes(4);
  });

  it('托管 Key 已创建但本地事务失败时返回脱敏名称和清理指引，保留登记且不重发', async () => {
    const { db, schema } = database;
    await db.update(schema.sites).set({ platform: 'openrouter' }).run();
    await db.update(schema.accounts).set({ apiToken: other }).run();
    upstream.verifyToken.mockResolvedValue({ tokenType: 'session' });
    upstream.createApiToken.mockResolvedValueOnce({ key: secret, hash: 'fixture-hash' });
    const input = { ...owner, creationId: '72339b81-11a8-43d8-b324-fc3b886544aa', name: 'report-' + other };
    await db.run(sql`create trigger fail_local before insert on account_tokens begin select raise(abort, 'private-storage-detail'); end`);
    try {
      const saved = await service.createAdminUpstreamToken(input);
      expect(saved).toMatchObject({
        committed: true, accountId: 11, id: null, local: 'unconfirmed', coverage: null,
        keyName: 'report-***', message: expect.stringContaining('请到 OpenRouter 核对并移除该 Key'),
      });
      const state = JSON.stringify([saved, await db.select().from(schema.resourceIdentityOperations).all()]);
      for (const marker of [secret, session, other, 'private-storage-detail']) expect(state).not.toContain(marker);
      await expect(service.createAdminUpstreamToken(input)).rejects.toMatchObject({
        code: 'unconfirmed', message: expect.stringContaining('已提交过本次操作'),
      });
      expect(upstream.createApiToken).toHaveBeenCalledOnce();
      expect(upstream.refresh).not.toHaveBeenCalled();
      expect(await service.listAdminAccountTokens()).toHaveLength(3);
    } finally {
      await db.run(sql`drop trigger fail_local`);
    }
  });

  it('任意上游错误不能伪造托管 Key 已创建的回执', async () => {
    await database.db.update(database.schema.sites).set({ platform: 'openrouter' }).run();
    upstream.verifyToken.mockResolvedValueOnce({ tokenType: 'session' });
    upstream.createApiToken.mockRejectedValueOnce(new Error(`OpenRouter 已创建模型 Key「${secret}」，本地保存失败或连接身份已变化，请到 OpenRouter 核对并移除该 Key`));
    const failure = await service.createAdminUpstreamToken({
      ...owner, creationId: 'a6e874b5-a297-4465-93d0-54bb1403b7fb',
    }).catch((error: Error) => error);
    expect(failure).toMatchObject({ code: 'unconfirmed' });
    expect(String(failure)).not.toContain(secret);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it('创建前读清单期间换绑时不提交旧身份的创建请求', async () => {
    upstream.getApiTokens.mockImplementationOnce(async () => {
      await database.db.update(database.schema.accounts).set({ identityRevision: 4 }).run();
      return [];
    });
    await expect(service.createAdminUpstreamToken(owner)).rejects.toMatchObject({ code: 'conflict' });
    expect(upstream.createApiToken).not.toHaveBeenCalled();
  });

  it.each(['不完整', '前读失败', '回读失败', '空清单', '仅有并发新项', '回读已改名'])('受理后无法确定归属时，后续同步不放开限制或认领其他人的同名项（%s）', async (scenario) => {
    const label = { name: 'Requested', tokenGroup: 'team', enabled: true };
    const prior = { ...label, key: other };
    const concurrent = { ...label, key: 'sk-concurrent-fixture' };
    const delayed = { ...label, key: 'sk-delayed-fixture' };
    const renamed = { ...delayed, name: 'Renamed', tokenGroup: 'moved' };
    if (scenario === '前读失败') upstream.getApiTokens.mockRejectedValueOnce(new Error(session));
    else beforeCreation(scenario === '不完整' ? [{ ...prior, key: 'sk-***' }] : [prior]);
    upstream.createApiToken.mockResolvedValueOnce(true);
    if (scenario === '回读失败') upstream.getApiTokens.mockRejectedValueOnce(new Error(session));
    else if (scenario === '回读已改名') upstream.getApiTokens.mockResolvedValueOnce([renamed]);
    else upstream.getApiTokens.mockResolvedValueOnce(scenario === '空清单' ? [] : [prior, concurrent]);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: label.name, group: label.tokenGroup, enabled: false, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({
      committed: true, local: 'unconfirmed', id: null, synced: scenario !== '回读失败' && scenario !== '空清单',
    });
    for (const list of [[concurrent], [delayed, concurrent, prior], [prior, delayed], [renamed]]) {
      upstream.getApiTokens.mockResolvedValueOnce(list);
      expect(await service.syncAdminAccountTokens(owner)).toMatchObject({
        status: 'synced', defaultTokenId: 16, deferred: list.filter((item) => item !== prior).length,
      });
      const rows = await database.db.select().from(database.schema.accountTokens).all();
      expect(rows.filter((row) => row.token === delayed.key || row.token === concurrent.key)).toEqual([]);
      expect(rows.find((row) => row.id === 16)).toMatchObject({ enabled: true, isDefault: true, modelAllowlist: null });
      expect(rows.filter((row) => row.modelAllowlist)).toMatchObject([
        { name: label.name, tokenGroup: 'team', valueStatus: 'masked_pending', enabled: false, isDefault: false, modelAllowlist: '["picked"]' },
      ]);
    }
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it('前一次受理待核实时，已有项和另一次完整回执仍能同步，新的前置清单不能放开旧限制', async () => {
    upstream.createApiToken.mockResolvedValueOnce(true);
    await service.createAdminUpstreamToken({ ...owner, name: 'Requested', enabled: false });
    const delayed = { name: 'Requested', key: 'sk-delayed-fixture', enabled: true };
    const next = { ...delayed, key: 'sk-next-fixture' };
    beforeCreation([delayed]);
    upstream.createApiToken.mockResolvedValueOnce({ key: next.key });
    upstream.getApiTokens.mockResolvedValueOnce([next, delayed, { name: 'Renamed', key: other }]);
    const result = await service.createAdminUpstreamToken({ ...owner, name: next.name, modelAllowlist: ['next'] });
    expect(result).toMatchObject({ committed: true, synced: true, local: 'saved', enabled: true });
    const rows = await service.listAdminAccountTokens();
    expect(rows[0]).toMatchObject({ name: 'Renamed', enabled: true, isDefault: true });
    expect(rows.slice(3)).toMatchObject([
      { name: delayed.name, valueStatus: 'masked_pending', enabled: false, modelAllowlist: null },
      { id: result.id, valueStatus: 'ready', enabled: true, modelAllowlist: ['next'] },
    ]);
    expect(upstream.createApiToken).toHaveBeenCalledTimes(2);
  });

  it('创建时明确指定分组但站点缺少分组，不能把同名项当成无限制的新令牌启用', async () => {
    beforeCreation();
    upstream.createApiToken.mockResolvedValueOnce(true);
    upstream.getApiTokens.mockResolvedValueOnce([{ name: 'Requested', key: 'sk-unknown-group', enabled: true }]);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: 'Requested', group: 'team', enabled: false, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({ committed: true, id: null, local: 'unconfirmed' });
    expect((await service.listAdminAccountTokens()).some((row) => row.name === 'Requested' && row.enabled)).toBe(false);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it('待补全的创建只保护原身份，不能阻止新身份同步同名同组的完整令牌', async () => {
    const { db, schema } = database;
    upstream.createApiToken.mockResolvedValueOnce(true);
    expect(await service.createAdminUpstreamToken({ ...owner, name: 'Requested', group: 'team', modelAllowlist: ['picked'] }))
      .toMatchObject({ committed: true, synced: false, local: 'unconfirmed' });
    await db.update(schema.accounts).set({ identityRevision: 4, accessToken: 'replacement' }).run();
    upstream.getApiTokens.mockResolvedValueOnce([{ name: 'Requested', tokenGroup: 'team', key: 'sk-other-identity', enabled: true }]);
    expect(await service.syncAdminAccountTokens({ ...owner, expectedIdentityRevision: 4 })).toMatchObject({ created: 1 });
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.name, 'Requested'))
      .orderBy(schema.accountTokens.id).all()).toMatchObject([
      { accountIdentityRevision: 3, enabled: false, valueStatus: 'masked_pending', modelAllowlist: '["picked"]' },
      { accountIdentityRevision: 4, enabled: true, isDefault: true, modelAllowlist: null },
    ]);
  });

  it.each([
    { policy: {}, discover: true },
    { policy: { enabled: false }, discover: false },
    { policy: { enabled: true }, discover: false },
    { policy: { isDefault: true }, discover: false },
    { policy: { isDefault: false }, discover: false },
    { policy: { modelAllowlist: ['picked'] }, discover: false },
    { policy: { modelAllowlist: null }, discover: false },
  ])('创建前清单不完整且只有受理回执时，未指定本地策略才普通导入同名项（%#）', async ({ policy, discover }) => {
    const found = { name: 'Requested', tokenGroup: 'team', key: 'sk-found', enabled: true };
    beforeCreation([{ name: 'Other', key: 'sk-old***' }, { name: 'Previous', key: 'sk-another' }]);
    upstream.createApiToken.mockResolvedValueOnce(true);
    upstream.getApiTokens.mockResolvedValueOnce([found, { ...found, name: 'Other', key: 'sk-another' }]);
    expect(await service.createAdminUpstreamToken({ ...owner, name: found.name, group: found.tokenGroup, ...policy }))
      .toMatchObject({ committed: true, local: 'unconfirmed', id: null });
    const rows = await service.listAdminAccountTokens();
    const matching = rows.filter((row) => row.name === found.name && row.valueStatus === 'ready');
    expect(matching).toMatchObject(discover ? [{ enabled: true, isDefault: false, modelAllowlist: null }] : []);
    expect(rows.find((row) => row.name === 'Other')).toMatchObject({ enabled: true, isDefault: false, modelAllowlist: null });
    expect((await readOwner()).apiToken).toBe(other);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it('站点只确认受理，同名旧令牌尚未导入时不能认作刚创建的令牌', async () => {
    const old = { name: 'Requested', tokenGroup: 'team', enabled: true, key: 'sk-existing-only' };
    beforeCreation([old]);
    upstream.createApiToken.mockResolvedValueOnce(true);
    upstream.getApiTokens.mockResolvedValueOnce([{ ...old, key: old.key.slice(3) }]);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: old.name, group: old.tokenGroup, isDefault: true, modelAllowlist: ['picked'],
    });
    expect(result).toEqual({ committed: true, accountId: 11, id: null, local: 'unconfirmed', synced: true, coverage: null });
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
    expect(upstream.refresh).not.toHaveBeenCalled();
    const tokens = await service.listAdminAccountTokens();
    expect(tokens.find((row) => row.id === 16)).toMatchObject({ isDefault: true });
    expect(tokens.filter((row) => row.name === old.name)).toMatchObject([
      { valueStatus: 'ready', enabled: true, isDefault: false, modelAllowlist: null },
      { valueStatus: 'masked_pending', enabled: false, isDefault: false, modelAllowlist: ['picked'] },
    ]);
  });

  it.each([true, false])('同名同组有多条新入库记录时只应用到能核对的新 Key（写入返回完整值 %s）', async (returned) => {
    const old = { name: 'Requested', tokenGroup: 'team', enabled: true, key: 'sk-existing-only' };
    const created = { ...old, key: 'sk-created-fixture' };
    beforeCreation([old]);
    upstream.createApiToken.mockResolvedValueOnce(returned ? { key: created.key.slice(3) } : true);
    upstream.getApiTokens.mockResolvedValueOnce([old, created]);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: old.name, group: old.tokenGroup, isDefault: true, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({ committed: true, synced: true, local: returned ? 'saved' : 'unconfirmed' });
    expect(JSON.stringify(result)).not.toContain(created.key.slice(3));
    expect((await service.listAdminAccountTokens()).slice(3)).toMatchObject([
      { enabled: true, isDefault: false, modelAllowlist: null },
      returned
        ? { id: result.id, enabled: true, isDefault: true, modelAllowlist: ['picked'] }
        : { valueStatus: 'masked_pending', enabled: false, isDefault: false, modelAllowlist: ['picked'] },
    ]);
    expect((await readOwner()).apiToken).toBe(returned ? created.key : other);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it.each([true, false])('创建回执有完整值，唯一兼容掩码沿用本次的启用、默认和模型范围（启用 %s）', async (enabled) => {
    const created = { name: 'Requested', tokenGroup: 'team', key: 'sk-created-SYNTHETIC-tail', enabled: true };
    beforeCreation();
    upstream.createApiToken.mockResolvedValueOnce({ key: created.key });
    upstream.getApiTokens.mockResolvedValueOnce([{ ...created, key: 'crea•••tail' }]);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: created.name, group: created.tokenGroup, enabled, isDefault: enabled, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({ committed: true, local: 'saved' });
    const check = async () => {
      expect((await service.listAdminAccountTokens()).slice(3)).toMatchObject([{
        id: result.id, enabled, isDefault: enabled, valueStatus: 'ready', modelAllowlist: ['picked'],
      }]);
      expect((await readOwner()).apiToken).toBe(enabled ? created.key : other);
    };
    await check();
    upstream.getApiTokens.mockResolvedValueOnce([{ ...created, key: created.key.slice(3) }]);
    expect(await service.syncAdminAccountTokens(owner)).toMatchObject({ status: 'synced', created: 0 });
    await check();
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
    const outputs = JSON.stringify([result, await service.listAdminAccountTokens(), await database.db.select().from(database.schema.events).all()]);
    for (const marker of [session, created.key.slice(3)]) expect(outputs).not.toContain(marker);
  });

  it.each(['旧清单', '本地'].flatMap((source) => [true, false].map((first) => ({ source, first }))))(
    '旧项改名或换组不能证明掩码属于回执，保留原默认（$source，掩码在前 $first）', async ({ source, first }) => {
      const { db, schema } = database;
      const old = { name: 'Old', tokenGroup: 'old-group', key: 'sk-created-OLD-tail', enabled: true };
      const masked = { name: 'Requested', tokenGroup: 'team', key: 'sk-cre***tail', enabled: true };
      const unrelated = { name: 'chosen', key: secret, enabled: true, tokenGroup: 'paid' };
      const key = 'sk-created-NEW-tail';
      if (source === '本地') {
        await db.update(schema.accountTokens).set({ name: old.name, tokenGroup: old.tokenGroup, token: old.key })
          .where(eq(schema.accountTokens.id, 16)).run();
      }
      beforeCreation(source === '旧清单' ? [old] : []);
      upstream.createApiToken.mockResolvedValueOnce({ key });
      upstream.getApiTokens.mockResolvedValueOnce(first ? [masked, unrelated] : [unrelated, masked]);
      const result = await service.createAdminUpstreamToken({
        ...owner, name: masked.name, group: masked.tokenGroup, isDefault: true, modelAllowlist: ['picked'],
      });
      expect(result).toMatchObject({ committed: true, local: 'unconfirmed', id: null });
      const rows = await db.select().from(schema.accountTokens).all();
      expect(rows.find((row) => row.token === key)).toMatchObject({ enabled: false, isDefault: false, modelAllowlist: '["picked"]' });
      expect(rows.find((row) => row.id === 16)).toMatchObject({ enabled: true, isDefault: true, modelAllowlist: null });
      expect((await readOwner()).apiToken).toBe(source === '本地' ? old.key : other);
      expect(upstream.createApiToken).toHaveBeenCalledOnce();
    },
  );

  it.each(['空清单', '只有其他令牌', '读取失败', '同名旧项'])('完整创建回执在回读%s时保留限制，后续普通同步不启用', async (scenario) => {
    const created = { name: 'Requested', key: 'sk-created-SYNTHETIC-late', enabled: true };
    const old = { ...created, name: scenario === '同名旧项' ? created.name : 'Other', key: 'sk-existing' };
    const listed = scenario === '同名旧项' || scenario === '只有其他令牌' ? [old] : [];
    beforeCreation(scenario === '同名旧项' ? [old] : []);
    upstream.createApiToken.mockResolvedValueOnce({ key: created.key });
    if (scenario === '读取失败') upstream.getApiTokens.mockRejectedValueOnce(new Error(session));
    else upstream.getApiTokens.mockResolvedValueOnce(listed);
    expect(await service.createAdminUpstreamToken({ ...owner, name: created.name, enabled: false, modelAllowlist: ['picked'] }))
      .toEqual({ committed: true, accountId: 11, local: 'unconfirmed', id: null, synced: listed.length > 0, coverage: null });
    expect(upstream.getApiToken).not.toHaveBeenCalled();
    expect(upstream.refresh).not.toHaveBeenCalled();
    upstream.getApiTokens.mockResolvedValueOnce([...listed, created]);
    const synced = await service.syncAdminAccountTokens(owner);
    const { db, schema } = database;
    const rows = await db.select().from(schema.accountTokens).all();
    expect(rows.filter((row) => row.token === created.key)).toMatchObject([
      { name: created.name, enabled: false, isDefault: false, modelAllowlist: '["picked"]' },
    ]);
    if (listed.length) expect(rows.find((row) => row.token === old.key)).toMatchObject({ enabled: true, isDefault: false, modelAllowlist: null });
    expect(synced).toMatchObject({ status: 'synced', created: 0, defaultTokenId: 16 });
    expect((await readOwner()).apiToken).toBe(other);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it.each([
    { policy: { enabled: false }, expected: [{ enabled: false, isDefault: false, modelAllowlist: null }] },
    { policy: { isDefault: true, modelAllowlist: ['picked'] }, expected: [{ enabled: false, isDefault: false, modelAllowlist: ['picked'] }] },
    { policy: {}, expected: [] },
  ])('回读为空时只保留完整回执上的明确限制，不改变默认项（%#）', async ({ policy, expected }) => {
    beforeCreation();
    upstream.createApiToken.mockResolvedValueOnce({ key: 'sk-created-SYNTHETIC' });
    expect(await service.createAdminUpstreamToken({ ...owner, name: 'Requested', ...policy }))
      .toMatchObject({ committed: true, local: 'unconfirmed', id: null });
    const rows = await service.listAdminAccountTokens();
    expect(rows.slice(3)).toMatchObject(expected);
    expect(rows.find((row) => row.isDefault)?.id).toBe(16);
  });

  it.each(['已在上游', '已在本地', '旧版账号默认值', '回读仍是旧值'])('已存在的完整值不能套用创建限制（%s）', async (scenario) => {
    const old = { name: 'first', key: scenario === '已在本地' ? other : 'sk-old-SYNTHETIC', enabled: true };
    if (scenario === '旧版账号默认值') await database.db.update(database.schema.accounts).set({ apiToken: old.key }).run();
    beforeCreation(scenario === '已在上游' || scenario === '回读仍是旧值' ? [old] : []);
    upstream.createApiToken.mockResolvedValueOnce({ key: old.key.slice(3) });
    upstream.getApiTokens.mockResolvedValueOnce(scenario === '回读仍是旧值' ? [old] : []);
    expect(await service.createAdminUpstreamToken({ ...owner, name: 'Requested', enabled: false, modelAllowlist: ['picked'] }))
      .toMatchObject({ committed: true, local: 'unconfirmed', id: null });
    const rows = await service.listAdminAccountTokens();
    expect(rows).toHaveLength(scenario === '回读仍是旧值' ? 4 : 3);
    expect(rows.find((row) => row.id === 16)).toMatchObject({ name: 'first', enabled: true, isDefault: true });
    expect(rows.some((row) => row.modelAllowlist || row.name === 'Requested')).toBe(false);
    if (scenario === '旧版账号默认值') expect((await readOwner()).apiToken).toBe(old.key);
  });

  it.each(['站点', '身份', '会话'])('创建后回读期间更换%s，不向新连接写入完整回执和策略', async (change) => {
    const { db, schema } = database;
    beforeCreation();
    upstream.createApiToken.mockResolvedValueOnce({ key: 'sk-created-SYNTHETIC' });
    upstream.getApiTokens.mockImplementationOnce(async () => {
      if (change === '站点') await db.update(schema.sites).set({ url: 'https://changed.example.test' }).run();
      else await db.update(schema.accounts).set(change === '身份' ? { identityRevision: 4 } : { accessToken: 'replacement' }).run();
      return [];
    });
    expect(await service.createAdminUpstreamToken({ ...owner, name: 'Requested', enabled: false }))
      .toMatchObject({ committed: true, local: 'unconfirmed', id: null });
    expect(await db.select().from(schema.accountTokens).all()).toHaveLength(3);
  });

  it.each([true, false])('完整值优先于同名掩码，旧占位的停用选择和模型范围不转移（掩码在前 %s）', async (maskFirst) => {
    const label = { name: 'Requested', group: 'team' };
    const pending = await service.saveAdminAccountToken({ ...owner, ...label, token: 'sk-old***tail', enabled: false, modelAllowlist: ['old'] });
    beforeCreation([{ name: 'Old', tokenGroup: 'old-group', key: 'sk-created-OLD-tail' }]);
    const key = 'sk-created-SYNTHETIC-tail';
    upstream.createApiToken.mockResolvedValueOnce({ key });
    const list = [
      { name: label.name, tokenGroup: label.group, key: 'sk-cre***tail', enabled: false, unavailableReason: 'expired' },
      { name: label.name, tokenGroup: label.group, key: key.slice(3), enabled: true },
    ];
    upstream.getApiTokens.mockResolvedValueOnce(maskFirst ? list : list.reverse());
    const result = await service.createAdminUpstreamToken({ ...owner, ...label, isDefault: true, modelAllowlist: ['picked'] });
    expect(result).toMatchObject({ committed: true, local: 'saved' });
    expect((await service.listAdminAccountTokens()).slice(3)).toMatchObject([
      { id: pending.id, valueStatus: 'masked_pending', enabled: false, modelAllowlist: ['old'] },
      { id: result.id, enabled: true, isDefault: true, modelAllowlist: ['picked'] },
    ]);
  });

  it.each(['多个掩码', '另一完整值也兼容', '旧清单有兼容项', '完全打码'])('完整回执遇到%s时不能认领其他项，下一次清单补全后仍守住新令牌的停用和限制', async (scenario) => {
    const created = { name: 'Requested', tokenGroup: 'team', key: 'sk-created-SYNTHETIC-tail', enabled: true };
    const another = { ...created, key: 'sk-created-OTHER-tail' };
    const masked = { ...created, key: 'sk-cre***tail' };
    beforeCreation(scenario === '旧清单有兼容项' ? [another] : []);
    upstream.createApiToken.mockResolvedValueOnce({ key: created.key });
    const listed = [scenario === '完全打码' ? { ...created, key: 'sk-***' } : masked];
    if (scenario === '多个掩码') listed.push({ ...created, key: 'crea******ail' });
    if (scenario === '另一完整值也兼容') listed.push(another);
    upstream.getApiTokens.mockResolvedValueOnce(listed);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: created.name, group: created.tokenGroup, enabled: false, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({ committed: true, id: null, local: 'unconfirmed' });
    upstream.getApiTokens.mockResolvedValueOnce([another, created]);
    await service.syncAdminAccountTokens(owner);
    const { db, schema } = database;
    const rows = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.name, created.name)).all();
    expect(rows.filter((row) => row.token === created.key)).toMatchObject([
      { enabled: false, isDefault: false, modelAllowlist: '["picked"]' },
    ]);
    expect(rows.find((row) => row.token === another.key)).toMatchObject({ enabled: true, isDefault: false, modelAllowlist: null });
    expect((await readOwner()).apiToken).toBe(other);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it.each([true, false])('创建后只看到掩码时保留限制和停用选择，无法启用时不报已完成（启用 %s）', async (enabled) => {
    const masked = [{ name: 'Requested', key: 'sk-cre***ture', enabled: true }];
    beforeCreation();
    upstream.createApiToken.mockResolvedValueOnce(true);
    upstream.getApiTokens.mockResolvedValueOnce(masked);
    const result = await service.createAdminUpstreamToken({
      ...owner, name: 'Requested', enabled, isDefault: enabled, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({ committed: true, synced: true, local: 'unconfirmed', id: null, coverage: null });
    expect((await service.listAdminAccountTokens()).at(-1)).toMatchObject({
      valueStatus: 'masked_pending', enabled: false, isDefault: false, modelAllowlist: ['picked'],
    });
    upstream.getApiTokens.mockResolvedValueOnce([{ name: 'Requested', key: 'sk-created-fixture', enabled: true }]);
    await service.syncAdminAccountTokens(owner);
    expect((await service.listAdminAccountTokens()).slice(3)).toMatchObject([{
      valueStatus: 'masked_pending', enabled: false, isDefault: false, modelAllowlist: ['picked'],
    }]);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it('明确回执已入库但额度耗尽时，报告实际 ID 和停用状态', async () => {
    const key = 'sk-remote-fixture';
    beforeCreation();
    upstream.createApiToken.mockResolvedValueOnce({ key });
    upstream.getApiTokens.mockResolvedValueOnce([{ name: 'Requested', key, enabled: false, unavailableReason: 'quota_exhausted' }]);
    const result = await service.createAdminUpstreamToken({ ...owner, name: 'Requested', isDefault: true });
    expect(result).toMatchObject({ committed: true, synced: true, local: 'saved', id: expect.any(Number), enabled: false });
    expect((await service.listAdminAccountTokens()).at(-1)).toMatchObject({ id: result.id, enabled: false, isDefault: false });
    expect((await readOwner()).apiToken).toBe(other);
  });

  it.each([true, false])('上游创建 enabled=%s 后，仅对唯一匹配的新记录应用用户选择，刷新异常不改创建结果', async (enabled) => {
    upstream.createApiToken.mockResolvedValueOnce({ key: 'sk-remote-fixture' });
    beforeCreation();
    upstream.getApiTokens.mockResolvedValueOnce([
      { name: 'Requested', tokenGroup: 'team', key: 'sk-remote-fixture', enabled: true },
      { name: 'Requested', tokenGroup: 'other', key: 'sk-unrelated-fixture', enabled: true },
    ]);
    upstream.refresh.mockResolvedValueOnce({ status: 'failed', errorMessage: session });
    const result = await service.createAdminUpstreamToken({
      ...owner, name: 'Requested', group: 'team', enabled, isDefault: enabled, modelAllowlist: ['picked'],
    });
    expect(result).toMatchObject({ committed: true, local: 'saved', coverage: { refresh: [{ status: 'failed' }] } });
    expect(JSON.stringify(result)).not.toContain(session);
    expect((await service.listAdminAccountTokens()).slice(3)).toMatchObject([
      { id: result.id, enabled, isDefault: enabled, tokenGroup: 'team', modelAllowlist: ['picked'] },
      { enabled: true, isDefault: false, tokenGroup: 'other', modelAllowlist: null },
    ]);
    expect(upstream.createApiToken).toHaveBeenCalledOnce();
  });

  it('批量停用默认项后修复默认选择，隔离项与待补全项不能启用，删除结果不明不重试', async () => {
    await database.db.insert(database.schema.accountTokens).values([
      { id: 21, accountId: 11, accountIdentityRevision: 3, name: 'masked', token: 'sk-***', enabled: false },
      { id: 22, accountId: 11, accountIdentityRevision: 2, name: 'past', token: 'sk-past', enabled: false },
    ]).run();
    expect(await service.maintainAccountTokens({ targets: await targets(16, 99, 16), action: 'disable' })).toMatchObject({
      outcomes: [{ id: 16, status: 'updated' }, { id: 99, status: 'failed', code: 'not_found' }],
    });
    expect((await readOwner()).apiToken).toBe(secret);
    expect(await service.maintainAccountTokens({ targets: await targets(16, 17, 21, 22), action: 'enable' })).toMatchObject({
      outcomes: [{ id: 16, status: 'updated' }, { id: 17, status: 'unchanged' },
        { id: 21, status: 'failed', code: 'masked_pending' }, { id: 22, status: 'failed', code: 'conflict' }],
    });
    upstream.deleteApiToken.mockRejectedValueOnce(new Error(secret));
    expect((await service.maintainAccountTokens({ targets: await targets(17, 17), action: 'delete' })).outcomes).toMatchObject([{ id: 17, status: 'unconfirmed' }]);
    expect(upstream.deleteApiToken).toHaveBeenCalledTimes(1);
    expect((await readOwner()).apiToken).toBe(secret);
  });
});

it('脱敏列表、错误、事件和控制台不出现凭据，明文只在明确授权下读取，拒绝过期或受管身份', async () => {
  const writes = (['log', 'info', 'error', 'warn', 'debug'] as const).map((method) => vi.spyOn(console, method).mockImplementation(() => {}));
  const access = { canReadSecret: vi.fn(() => true), preventCaching: vi.fn() };
  const { db, schema } = database;
  await db.update(schema.accountTokens).set({ name: 'echo ' + secret, tokenGroup: session }).where(eq(schema.accountTokens.id, 17)).run();
  const list = await service.listAdminAccountTokens();
  expect(list[1]).toMatchObject({ tokenMasked: expect.stringContaining('***'), account: { identityRevision: 3 } });
  expect(maskedAccountTokenSchema.safeParse({ ...list[1], token: secret }).success).toBe(false);
  expect(await service.readAccountTokenSecret(target, access)).toEqual({ id: 17, value: secret });
  expect(access.preventCaching).toHaveBeenCalledOnce();
  access.canReadSecret.mockReturnValueOnce(true).mockReturnValueOnce(false);
  await expect(service.readAccountTokenSecret(target, access)).rejects.toMatchObject({ code: 'forbidden' });
  await expect(service.readAccountTokenSecret({ ...target, expectedIdentityRevision: 2 }, access)).rejects.toMatchObject({ code: 'conflict' });
  upstream.getApiTokens.mockRejectedValueOnce(new Error(session + secret));
  const failed = await service.syncAdminAccountTokens(owner);
  expect(failed).toMatchObject({ reason: 'upstream_failed' });
  await database.db.update(database.schema.sites).set({ platform: 'openrouter' }).run();
  await expect(service.readAccountTokenSecret(target, access)).rejects.toMatchObject({ code: 'unsupported' });
  const observed = JSON.stringify([list, failed, await database.db.select().from(database.schema.events).all(),
    writes.map((spy) => spy.mock.calls), access.canReadSecret.mock.calls]);
  for (const marker of [secret, session, other]) expect(observed).not.toContain(marker);
});
