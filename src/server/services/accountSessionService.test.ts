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
async function fixture(status = 'active', username = 'fixture', platformUserId = 42) {
  const { db, schema } = database;
  return db.insert(schema.accounts).values({
    siteId, accessToken: 'original', status, username, extraConfig: JSON.stringify({ platformUserId }),
  }).returning().get();
}
describe('管理端会话保存与初始化', () => {
  it('只识别创建操作的类型和结果，不能通过相同文案伪造回执', async () => {
    const { DuplicateModelKeyCreation, ManagedModelKeySaveError } = await import('./managedModelKeyService.js');
    const { OpenRouterCreationError } = await import('./platforms/openrouter.js');
    const { DEFAULT_API_TOKEN_NAME } = await import('./platforms/base.js');
    const cases = [
      [new DuplicateModelKeyCreation(), 409, 'CREATION_CONFLICT'],
      [new OpenRouterCreationError(), 409, 'CREATION_UNCONFIRMED'],
      [new OpenRouterCreationError(403), 400, 'CREATION_REJECTED'],
      [new ManagedModelKeySaveError(DEFAULT_API_TOKEN_NAME), 409, 'MODEL_KEY_CREATED'],
      [new ManagedModelKeySaveError(DEFAULT_API_TOKEN_NAME, 'identity_changed'), 409, 'MODEL_KEY_CREATED'],
    ] as const;
    for (const [error, status, code] of cases) {
      expect(accounts.accountFailure(error)).toEqual({ status, body: { code, message: error.message } });
      const unrelated = new Error(error.message);
      expect(() => accounts.accountFailure(unrelated)).toThrow(unrelated);
    }
    const unexpected = new ManagedModelKeySaveError('private fixture');
    expect(() => accounts.accountFailure(unexpected)).toThrow(unexpected);
  });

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

  it.each(['fixture_843', 'fixture_842', 'fixture'])('登录未返回用户 ID 时，%s 不能凭旧绑定或用户名覆盖连接', async (username) => {
    const { loginAndPersistAccount } = await import('./accountLoginWorkflow.js');
    const account = await fixture('active', username, 842);
    const input = { siteId, username, password: 'fixture-password' };
    mocks.login.mockResolvedValue({ success: true, accessToken: 'another', refreshToken: 'another-refresh' });
    for (const request of [{ ...input, accountId: account.id, expectedIdentityRevision: 1 }, input]) {
      await expect(loginAndPersistAccount(request)).rejects.toMatchObject({ statusCode: 409 });
    }
    expect(mocks.getApiToken).not.toHaveBeenCalled();
    expect(mocks.getApiTokens).not.toHaveBeenCalled();
    expect(await database.db.select().from(database.schema.accounts).all()).toEqual([account]);
  });

  it('登录明确返回原用户 ID 时，按该 ID 读取令牌并轮换凭据，忽略用户名末尾的数字', async () => {
    const { loginAndPersistAccount } = await import('./accountLoginWorkflow.js');
    const account = await fixture('active', 'fixture_843', 842);
    mocks.login.mockResolvedValue({ success: true, accessToken: 'renewed', platformUserId: 842 });
    await expect(loginAndPersistAccount({
      siteId, accountId: account.id, username: 'fixture_843', password: 'fixture-password', expectedIdentityRevision: 1,
    })).resolves.toMatchObject({ success: true, account: { id: account.id, accessToken: 'renewed', identityRevision: 2 } });
    expect(mocks.getApiToken).toHaveBeenCalledWith(expect.any(String), 'renewed', 842);
    expect(mocks.getApiTokens).toHaveBeenCalledWith(expect.any(String), 'renewed', 842);
  });

  it('旧平台登录没有用户 ID 时，用户名提示只用于读取，不会导致下次同名登录被当成已绑定用户', async () => {
    const { loginAndPersistAccount } = await import('./accountLoginWorkflow.js');
    const input = { siteId, username: 'fixture_843', password: 'fixture-password' };
    mocks.login.mockResolvedValueOnce({ success: true, accessToken: 'first' })
      .mockResolvedValueOnce({ success: true, accessToken: 'second' });
    await expect(loginAndPersistAccount(input)).resolves.toMatchObject({ success: true, reusedAccount: false });
    await expect(loginAndPersistAccount(input)).resolves.toMatchObject({ success: true, reusedAccount: true });
    expect(mocks.getApiTokens).toHaveBeenLastCalledWith(expect.any(String), 'second', 843);
    const rows = await database.db.select().from(database.schema.accounts).all();
    expect(rows).toMatchObject([{ accessToken: 'second' }]);
    expect(JSON.parse(rows[0]!.extraConfig!)).not.toHaveProperty('platformUserId');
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
      expect(mocks.queue.mock.calls[0][0].warningMessage({ result: report })).toContain('默认令牌未保存');
      expect(JSON.stringify([saved, report])).not.toContain('secret');
      expect(mocks.models).not.toHaveBeenCalled();
      expect(mocks.rebuild).not.toHaveBeenCalled();
      expect(await database.db.select().from(database.schema.accounts).all()).toMatchObject([{ id: saved.accountId }]);
    } finally {
      save.mockRestore();
    }
  });

  it.each(['sk-fixture***tail', 'sk-fixture•••tail'])('上游清单为空且跳过模型发现时，不将打码的默认令牌 %s 报告为保存成功', async (apiToken) => {
    const { db, schema } = database;
    mocks.balance.mockResolvedValueOnce({ balance: 1 });
    const saved = await accounts.createAccount({ ...createBody(), apiToken, skipModelFetch: true });
    const report = await mocks.queue.mock.calls[0][1]();
    expect(report).toMatchObject({
      accountId: saved.accountId, refreshedBalance: true, initialization: { status: 'failed', failedSteps: ['tokens'] },
    });
    expect(mocks.models).not.toHaveBeenCalled();
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ id: saved.accountId, apiToken: null }]);
    expect(await db.select().from(schema.accountTokens).all()).toEqual([]);
  });

  it.each(['同步取得', '已有可用', '已停用', '其他代次', '空白值'] as const)('默认令牌打码时，只认当前身份可用的完整令牌（%s）', async (kind) => {
    const { db, schema } = database;
    mocks.balance.mockResolvedValueOnce({ balance: 1 });
    const saved = await accounts.createAccount({ ...createBody(), apiToken: 'sk-fixture***tail', skipModelFetch: true });
    if (kind === '同步取得') {
      mocks.getApiTokens.mockResolvedValueOnce([{ name: 'default', key: 'full-secret', enabled: true }]);
    } else {
      await db.insert(schema.accountTokens).values({
        accountId: saved.accountId, name: 'saved', token: kind === '空白值' ? ' ' : 'full-secret', enabled: kind !== '已停用',
        accountIdentityRevision: kind === '其他代次' ? 2 : 1,
      }).run();
    }
    const [options, initialize] = mocks.queue.mock.calls[0];
    const result = await initialize();
    const usable = kind === '同步取得' || kind === '已有可用';
    expect(result.initialization).toEqual(usable ? { status: 'completed' } : { status: 'failed', failedSteps: ['tokens'] });
    expect(options.warningMessage({ result })).toEqual(usable ? '' : expect.stringContaining('默认令牌未保存'));
    expect(JSON.stringify(result)).not.toContain('secret');
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ enabled: kind !== '已停用' }]);
  });

  it.each(['只有占位', '已有可用', '手动停用', '模型发现补全'] as const)('首次验证没有默认 Key，后台清单只返回掩码（%s）', async (kind) => {
    const { db, schema } = database;
    mocks.balance.mockResolvedValueOnce({ balance: 1 });
    const saved = await accounts.createAccount({ ...createBody(), skipModelFetch: kind !== '模型发现补全' });
    const accountId = saved.accountId;
    const key = 'sk-fixture-secret-tail';
    mocks.getApiTokens.mockResolvedValueOnce([{ name: 'default', key: 'sk-fix***tail', enabled: true }]);
    if (kind === '已有可用' || kind === '手动停用') {
      await db.insert(schema.accountTokens).values({ accountId, name: 'default', token: key, enabled: kind === '已有可用' }).run();
    } else if (kind === '模型发现补全') {
      mocks.models.mockImplementationOnce(async () => {
        await (await import('./accountTokenService.js')).syncTokensFromUpstream(accountId, [{ name: 'default', key }], 1);
        return { status: 'success', refreshed: true };
      });
    }
    const [options, initialize] = mocks.queue.mock.calls[0];
    const result = await initialize();
    const warning = kind === '只有占位';
    expect(result.initialization).toEqual(warning ? { status: 'failed', failedSteps: ['tokens'] } : { status: 'completed' });
    expect(options.warningMessage({ result })).toEqual(warning ? expect.stringContaining('默认令牌未保存') : '');
    expect(JSON.stringify(result)).not.toContain('secret');
    const enabled = kind === '已有可用' || kind === '模型发现补全';
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ id: accountId, apiToken: enabled ? key : null });
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ enabled, isDefault: enabled }]);
  });

  it('停用换绑时，站点只返回掩码也会报告令牌失败，不把占位写成账号默认 Key', async () => {
    const { db, schema } = database;
    const account = await fixture('disabled');
    mocks.verify.mockResolvedValueOnce({ ...verified, apiToken: 'sk-fixture***tail' });
    const saved = await accounts.replaceAccountSession(account.id, { ...replaceBody, status: 'disabled' });
    expect(saved).toMatchObject({
      accountId: account.id, status: 'disabled', initialization: { status: 'failed', failedSteps: ['tokens'] },
    });
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ accessToken: replaceBody.accessToken, apiToken: null });
    expect(await db.select().from(schema.accountTokens).all()).toEqual([]);
  });

  it('初始化保留用户已停用的完整令牌，不另建默认项或误报保存失败', async () => {
    const { db, schema } = database;
    mocks.balance.mockResolvedValueOnce({ balance: 1 });
    const apiToken = 'fixture-key';
    const saved = await accounts.createAccount({ ...createBody(), apiToken, skipModelFetch: true });
    const disabled = await db.insert(schema.accountTokens).values({
      accountId: saved.accountId, name: 'user-disabled', token: apiToken, enabled: false,
    }).returning().get();
    const [options, initialize] = mocks.queue.mock.calls[0];
    const result = await initialize();
    expect(result).toMatchObject({ initialization: { status: 'completed' } });
    expect(options.warningMessage({ result })).toBe('');
    expect(await db.select().from(schema.accountTokens).all()).toEqual([disabled]);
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
