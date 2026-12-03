import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const login = vi.hoisted(() => vi.fn());
vi.mock('./platforms/index.js', () => ({ getAdapter: () => ({ login, getApiToken: async () => null, getApiTokens: async () => [] }) }));
vi.mock('./accountMutationWorkflow.js', () => ({ convergeAccountMutation: async () => {} }));
let database: typeof import('../db/index.js');
let workflow: typeof import('./accountLoginWorkflow.js');
let directory: string;
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'metapi-account-login-'));
  vi.stubEnv('DB_TYPE', 'sqlite'); vi.stubEnv('DB_URL', ''); vi.stubEnv('DATA_DIR', directory);
  await import('../db/migrate.js');
  database = await import('../db/index.js');
  workflow = await import('./accountLoginWorkflow.js');
});
beforeEach(async () => {
  login.mockReset();
  await database.db.delete(database.schema.accounts).run();
  await database.db.delete(database.schema.sites).run();
});
afterAll(async () => {
  await database?.closeDbConnections(); vi.unstubAllEnvs();
  if (directory) rmSync(directory, { recursive: true, force: true });
});

async function fixture() {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'login fixture', url: 'https://login.example.test', platform: 'sub2api' }).returning().get();
  const account = await db.insert(schema.accounts).values({ siteId: site.id, username: 'display name', accessToken: 'old', checkinEnabled: true,
    extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'previous-session', tokenExpiresAt: 9999999999999 } }) }).returning().get();
  return { site, account, input: { siteId: site.id, accountId: account.id, username: 'login@example.test', password: 'fixture-password' } };
}

describe('account login persistence', () => {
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
    const saved = await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, input.accountId)).get();
    expect(JSON.parse(saved.extraConfig).sub2apiAuth).toBeUndefined();
  });
});
