import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { adminAccountSchemas } from '../../shared/adminAccountSchemas.js';

const mocks = vi.hoisted(() => ({
  login: vi.fn(), catalog: vi.fn(), verify: vi.fn(), balance: vi.fn(), models: vi.fn(), rebuild: vi.fn(), queue: vi.fn(),
  getApiToken: vi.fn(), getApiTokens: vi.fn(),
}));
vi.mock('./platforms/index.js', () => ({
  getAdapter: () => ({
    platformName: 'new-api', login: mocks.login, verifyToken: mocks.verify, getModels: mocks.catalog,
    getApiToken: mocks.getApiToken, getApiTokens: mocks.getApiTokens,
  }),
}));
vi.mock('./modelService.js', () => ({ refreshModelsForAccount: mocks.models }));
vi.mock('./balanceService.js', () => ({ refreshBalance: mocks.balance }));
vi.mock('./routeRefreshWorkflow.js', () => ({ rebuildRoutesOnly: mocks.rebuild, rebuildRoutesBestEffort: mocks.rebuild }));
vi.mock('./siteConfigurationService.js', () => ({ invalidateSiteCaches: vi.fn() }));
vi.mock('./backgroundTaskService.js', () => ({ startBackgroundTask: mocks.queue }));

let database: typeof import('../db/index.js');
let accounts: typeof import('./accountSessionService.js');
let siteId: number;
beforeAll(async () => {
  database = await migrateTestDb();
  accounts = await import('./accountSessionService.js');
});
const verified = { tokenType: 'session', platformUserId: 42, userInfo: { username: 'fixture' } };
beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.sites).run();
  const site = await db.insert(schema.sites).values({
    name: 'fixture', platform: 'new-api', url: 'https://panel.example.test', customHeaders: '{"key":"header-secret"}',
  }).returning().get();
  siteId = site.id;
  mocks.login.mockReset();
  mocks.getApiToken.mockReset().mockResolvedValue(null);
  mocks.getApiTokens.mockReset().mockResolvedValue([]);
  mocks.catalog.mockReset().mockResolvedValue(['fixture-model']);
  mocks.verify.mockReset().mockResolvedValue(verified);
  mocks.queue.mockReset().mockReturnValue({ task: { id: 'task' }, reused: false });
  mocks.balance.mockReset().mockRejectedValue(new Error('access-secret'));
  mocks.models.mockReset().mockResolvedValue({ status: 'success', refreshed: true });
  mocks.rebuild.mockReset().mockResolvedValue(true);
});
const createBody = () => ({ siteId, accessToken: 'access-secret', credentialMode: 'session' as const, platformUserId: 42 });
const replaceBody = { accessToken: 'replacement-secret', status: 'active' as const, expectedIdentityRevision: 1 };
async function fixture(status = 'active') {
  const { db, schema } = database;
  return db.insert(schema.accounts).values({
    siteId, accessToken: 'original', status, username: 'fixture', extraConfig: '{"platformUserId":42}',
  }).returning().get();
}
describe('管理端会话保存与初始化', () => {
  it('验证不回显会话、关联 Key 或上游错误，也不允许利用代理参数跳过原用户核对', async () => {
    const account = await fixture();
    const body = { ...createBody(), accountId: account.id, proxyUrl: null };
    await expect(accounts.verifyAccount({ ...body, platformUserId: 43 })).resolves.toEqual({ verified: false, reason: 'invalid-user-id' });
    expect(mocks.verify).not.toHaveBeenCalled();
    mocks.verify.mockResolvedValueOnce({ ...verified, platformUserId: 43 });
    await expect(accounts.verifyAccount(body)).resolves.toEqual({ verified: false, reason: 'invalid-user-id' });
    mocks.verify.mockResolvedValueOnce({ ...verified, apiToken: 'secret', balance: { balance: 2 } });
    const result = await accounts.verifyAccount(body);
    expect(adminAccountSchemas.verifyAccount.response.parse(result)).toEqual({
      verified: true, credentialMode: 'session', platformUserId: 42, username: 'fixture', balanceUsd: 2,
    });
    mocks.verify.mockRejectedValueOnce(new Error('access-secret'));
    await expect(accounts.verifyAccount(body)).resolves.toEqual({ verified: false, reason: 'unverified' });
    await expect(accounts.verifyAccount({ ...createBody(), credentialMode: 'apikey' })).resolves.toEqual({
      verified: true, credentialMode: 'apikey', models: ['fixture-model'], modelCount: 1,
    });
    expect(mocks.catalog).toHaveBeenCalledOnce();
    expect(await database.db.select().from(database.schema.accounts).all()).toEqual([account]);
  });

  it('登录换绑先核对目标代次，显式目标和同名登录都不能覆盖另一平台用户', async () => {
    const { loginAndPersistAccount } = await import('./accountLoginWorkflow.js');
    const account = await fixture();
    const input = { siteId, username: 'fixture', password: 'password-secret' };
    mocks.login.mockResolvedValue({ success: true, accessToken: 'another', platformUserId: 43 });
    await expect(loginAndPersistAccount({ ...input, accountId: account.id, expectedIdentityRevision: 2 }))
      .rejects.toMatchObject({ statusCode: 409 });
    expect(mocks.login).not.toHaveBeenCalled();
    for (const request of [{ ...input, accountId: account.id, expectedIdentityRevision: 1 }, input]) {
      await expect(loginAndPersistAccount(request)).rejects.toMatchObject({ statusCode: 409 });
      expect(mocks.getApiToken).not.toHaveBeenCalled();
      expect(mocks.getApiTokens).not.toHaveBeenCalled();
    }
    expect(mocks.login).toHaveBeenCalledTimes(2);
    expect(await database.db.select().from(database.schema.accounts).all()).toEqual([account]);
  });

  it('过期代次在请求上游前拒绝，验证期间再次变化也不能写回', async () => {
    const account = await fixture();
    const { db, schema } = database;
    await expect(accounts.replaceAccountSession(account.id, { ...replaceBody, expectedIdentityRevision: 2 }))
      .rejects.toMatchObject({ statusCode: 409 });
    expect(mocks.verify).not.toHaveBeenCalled();
    mocks.verify.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'newer' }).where(eq(schema.accounts.id, account.id)).run();
      return verified;
    });
    await expect(accounts.replaceAccountSession(account.id, replaceBody)).rejects.toMatchObject({ statusCode: 409 });
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ identityRevision: 2, accessToken: 'newer' });
    expect(mocks.models).not.toHaveBeenCalled();
  });

  it('新建时核对填写的用户，换绑时同时核对已绑定的用户', async () => {
    const account = await fixture();
    await expect(accounts.createAccount({ ...createBody(), platformUserId: 43 })).rejects.toMatchObject({ reason: 'invalid-user-id' });
    mocks.verify.mockResolvedValue({ ...verified, platformUserId: 43 });
    await expect(accounts.replaceAccountSession(account.id, replaceBody)).rejects.toMatchObject({ reason: 'invalid-user-id' });
    await expect(accounts.replaceAccountSession(account.id, { ...replaceBody, platformUserId: 43 }))
      .rejects.toMatchObject({ reason: 'invalid-user-id' });
    expect(await database.db.select().from(database.schema.accounts).all()).toEqual([account]);
    expect(mocks.queue).not.toHaveBeenCalled();
  });

  it('首次余额刷新失败仍返回保存的 ID 和代次，继续模型与路由刷新', async () => {
    const result = await accounts.createAccount(createBody());
    expect(adminAccountSchemas.createAccount.response.parse(result)).toMatchObject({
      identityRevision: 1, initialization: { status: 'queued', taskId: 'task', reused: false },
    });
    const initialize = mocks.queue.mock.calls[0][1];
    const report = await initialize();
    expect(report).toMatchObject({ accountId: result.accountId, initialization: { status: 'failed', failedSteps: ['balance'] } });
    expect(JSON.stringify([result, report])).not.toContain('secret');
    expect(mocks.models).toHaveBeenCalledOnce();
    expect(mocks.rebuild).toHaveBeenCalledOnce();
    expect(await database.db.select().from(database.schema.accounts).all()).toMatchObject([{ id: result.accountId }]);
  });

  it('上游令牌列表为空时，默认令牌保存失败仍须单独报告，账号保留', async () => {
    const tokens = await import('./accountTokenService.js');
    const save = vi.spyOn(tokens, 'ensureDefaultTokenForAccount').mockRejectedValueOnce(new Error('token-secret'));
    mocks.balance.mockResolvedValueOnce({ balance: 1 });
    try {
      const saved = await accounts.createAccount({ ...createBody(), apiToken: 'key-secret', skipModelFetch: true });
      expect(saved).toMatchObject({ identityRevision: 1, initialization: { status: 'queued' } });
      const report = await mocks.queue.mock.calls[0][1]();
      expect(mocks.getApiTokens).toHaveBeenCalledOnce();
      expect(save).toHaveBeenCalledOnce();
      expect(report).toMatchObject({
        accountId: saved.accountId, refreshedBalance: true, initialization: { status: 'failed', failedSteps: ['tokens'] },
      });
      expect(JSON.stringify([saved, report])).not.toContain('secret');
      expect(mocks.models).not.toHaveBeenCalled();
      expect(mocks.rebuild).not.toHaveBeenCalled();
      expect(await database.db.select().from(database.schema.accounts).all()).toMatchObject([{ id: saved.accountId }]);
    } finally {
      save.mockRestore();
    }
  });

  it('调度失败只报告初始化失败，不把已保存的账号误报为创建失败', async () => {
    mocks.queue.mockImplementationOnce(() => { throw new Error('queue-secret'); });
    const result = await accounts.createAccount(createBody());
    expect(result).toMatchObject({ identityRevision: 1, initialization: { status: 'failed', failedSteps: ['schedule'] } });
    expect(JSON.stringify(result)).not.toContain('secret');
    expect(await database.db.select().from(database.schema.accounts).all()).toMatchObject([{ id: result.accountId }]);
  });

  it('凭据提交后另一次手动停用优先，回执不沿用原请求的启用状态', async () => {
    const { db, schema } = database;
    const account = await fixture();
    mocks.balance.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, account.id)).run();
      return { balance: 1 };
    });
    expect(await accounts.replaceAccountSession(account.id, replaceBody))
      .toMatchObject({ status: 'disabled', identityRevision: 2 });
  });

  it('停用换绑仍单独报告路由重建失败，不触发余额和模型刷新', async () => {
    const account = await fixture();
    mocks.rebuild.mockResolvedValueOnce(false);
    const saved = await accounts.replaceAccountSession(account.id, { ...replaceBody, status: 'disabled' });
    expect(saved).toEqual({
      accountId: account.id, identityRevision: 2, status: 'disabled',
      initialization: { status: 'failed', failedSteps: ['routes'] },
    });
    expect(mocks.rebuild).toHaveBeenCalledOnce();
    expect(mocks.balance).not.toHaveBeenCalled();
    expect(mocks.models).not.toHaveBeenCalled();
    expect(await database.db.select().from(database.schema.accounts).get())
      .toMatchObject({ identityRevision: 2, status: 'disabled', accessToken: replaceBody.accessToken });
  });

  it.each(['disabled', 'active'] as const)('按选择换绑为 %s，失败的刷新不能掩盖已提交的凭据', async (status) => {
    const account = await fixture('disabled');
    const result = await accounts.replaceAccountSession(account.id, { ...replaceBody, status });
    expect(adminAccountSchemas.replaceAccountSession.response.parse(result)).toEqual({
      accountId: account.id, identityRevision: 2, status,
      initialization: status === 'disabled' ? { status: 'skipped' } : { status: 'failed', failedSteps: ['balance'] },
    });
    expect(mocks.models).toHaveBeenCalledTimes(Number(status === 'active'));
    expect(mocks.balance).toHaveBeenCalledTimes(Number(status === 'active'));
    expect(await database.db.select().from(database.schema.accounts).get())
      .toMatchObject({ identityRevision: 2, status, accessToken: replaceBody.accessToken });
  });
});
