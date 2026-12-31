import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const login = vi.hoisted(() => vi.fn());
vi.mock('./platforms/index.js', () => ({ getAdapter: () => ({ login, getApiToken: async () => null, getApiTokens: async () => [] }) }));
vi.mock('./accountMutationWorkflow.js', () => ({ convergeAccountMutation: async () => ({ modelRefreshResult: null }) }));
let database: typeof import('../db/index.js');
let workflow: typeof import('./accountLoginWorkflow.js');
beforeAll(async () => {
  database = await migrateTestDb();
  workflow = await import('./accountLoginWorkflow.js');
});
beforeEach(async () => {
  login.mockReset();
  await database.db.delete(database.schema.accounts).run();
  await database.db.delete(database.schema.sites).run();
});

async function fixture() {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'login fixture', url: 'https://login.example.test', platform: 'sub2api' }).returning().get();
  const account = await db.insert(schema.accounts).values({ siteId: site.id, username: 'display name', accessToken: 'old', checkinEnabled: true,
    extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'previous-session', tokenExpiresAt: 9999999999999 } }) }).returning().get();
  return { site, account, input: { siteId: site.id, accountId: account.id, username: 'login@example.test', password: 'fixture-password' } };
}

describe('account login persistence', () => {
  it('persists the initial display order, pin and unit cost on password creation', async () => {
    const { site } = await fixture();
    login.mockResolvedValue({ success: true, accessToken: 'new-session' });
    expect(await workflow.loginAndPersistAccount({ siteId: site.id, username: 'new-user', password: 'fixture', isPinned: true, sortOrder: 8, unitCost: 0.5 })).toMatchObject({ success: true, account: { isPinned: true, sortOrder: 8, unitCost: 0.5 } });
  });
  it('preserves a scheduled check-in opt-out made while rebind awaits upstream', async () => {
    const { account, input } = await fixture();
    login.mockImplementation(async () => {
      await database.db.update(database.schema.accounts).set({ checkinEnabled: false }).where(eq(database.schema.accounts.id, account.id)).run();
      return { success: true, accessToken: 'new' };
    });
    const result = await workflow.loginAndPersistAccount(input);
    expect(result).toMatchObject({ success: true, account: { checkinEnabled: false, accessToken: 'new' } });
  });

  it('drops the old refresh credential when the replacement login returns access only', async () => {
    const { input } = await fixture();
    login.mockResolvedValue({ success: true, accessToken: 'new' });
    const result = await workflow.loginAndPersistAccount(input);
    expect(result.success).toBe(true);
    const saved = await getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, input.accountId)));
    expect(parseStoredJson(saved.extraConfig)).not.toHaveProperty('sub2apiAuth');
  });

  it('重绑期间账号身份已替换时保留新凭据并返回登录冲突', async () => {
    const { account, input } = await fixture();
    const { db, schema } = database;
    login.mockImplementation(async () => {
      await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement' })
        .where(eq(schema.accounts.id, account.id)).run();
      return { success: true, accessToken: 'late-login' };
    });
    const pending = workflow.loginAndPersistAccount(input);
    await expect(pending).rejects.toBeInstanceOf(workflow.AccountLoginError);
    await expect(pending).rejects.toMatchObject({ statusCode: 409 });
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ identityRevision: 2, accessToken: 'replacement' });
  });

  it('旧身份的自动重登成功后不能覆盖替换账号的会话', async () => {
    const { account, site } = await fixture();
    const { db, schema } = database;
    const { encryptAccountPassword } = await import('./accountCredentialService.js');
    const { tryAutoRelogin } = await import('./accountAutoRelogin.js');
    const extraConfig = JSON.stringify({
      autoRelogin: { username: 'old-user', passwordCipher: encryptAccountPassword('fixture') },
    });
    await db.update(schema.accounts).set({ extraConfig }).where(eq(schema.accounts.id, account.id)).run();
    login.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set({ identityRevision: 2, accessToken: 'replacement', extraConfig: null })
        .where(eq(schema.accounts.id, account.id)).run();
      return { success: true, accessToken: 'late-session', platformUserId: 7 };
    });
    await expect(tryAutoRelogin({ ...account, extraConfig }, site)).resolves.toBeNull();
    expect(login).toHaveBeenCalledOnce();
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ accessToken: 'replacement', identityRevision: 2, extraConfig: null });
  });
});
