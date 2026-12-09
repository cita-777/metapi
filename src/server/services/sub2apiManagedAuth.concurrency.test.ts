import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createServer } from 'node:http';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');
let db: DbModule['db'];
let schema: DbModule['schema'];
let refresh: typeof import('./sub2apiManagedAuth.js')['refreshSub2ApiManagedSession'];
let onRefresh: () => Promise<void> = async () => {};
const server = createServer((_req, res) => {
  void onRefresh().then(() => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, data: { access_token: 'fresh', refresh_token: 'rotated', expires_in: 3600 } }));
  }).catch(() => { res.writeHead(500).end(); });
});
let url = '';

beforeAll(async () => {
  ({ db, schema } = await migrateTestDb());
  ({ refreshSub2ApiManagedSession: refresh } = await import('./sub2apiManagedAuth.js'));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('missing local test listener');
  url = `http://127.0.0.1:${address.port}`;
});
beforeEach(async () => { onRefresh = async () => {}; await db.delete(schema.accounts).run(); await db.delete(schema.sites).run(); });
afterAll(async () => { await new Promise<void>((resolve) => server.close(() => resolve())); });

async function fixture() {
  const site = await db.insert(schema.sites).values({ name: 'local refresh fixture', url, platform: 'sub2api' }).returning().get();
  const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'old', status: 'active', extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'refresh' } }) }).returning().get();
  return { site, account, currentAccessToken: account.accessToken, currentExtraConfig: account.extraConfig };
}

describe('managed refresh persistence', () => {
  it('accepts the current credential after a previous refresh with the original account snapshot', async () => {
    const input = await fixture();
    const first = await refresh(input);
    await expect(refresh({ ...input, currentAccessToken: first.accessToken, currentExtraConfig: first.extraConfig }))
      .resolves.toMatchObject({ accessToken: 'fresh' });
  });
  it('preserves a concurrent disable and unrelated account configuration', async () => {
    const input = await fixture();
    onRefresh = async () => {
      await db.update(schema.accounts).set({ status: 'disabled', extraConfig: JSON.stringify({ proxyUrl: 'http://localhost:8080', sub2apiAuth: { refreshToken: 'refresh' } }) }).where(eq(schema.accounts.id, input.account.id)).run();
    };
    await refresh(input);
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.account.id)).get();
    expect(saved).toMatchObject({ status: 'disabled', accessToken: 'fresh' });
    expect(JSON.parse(saved!.extraConfig!)).toMatchObject({ proxyUrl: 'http://localhost:8080', sub2apiAuth: { refreshToken: 'rotated' } });
  });

  it('discards an old identity refresh even when the rebound account uses the same credentials', async () => {
    const input = await fixture();
    onRefresh = async () => {
      await db.update(schema.accounts).set({ identityRevision: input.account.identityRevision + 1 })
        .where(eq(schema.accounts.id, input.account.id)).run();
    };
    await expect(refresh(input)).rejects.toThrow('credentials changed');
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.account.id)).get();
    expect(saved).toMatchObject({ accessToken: input.currentAccessToken, extraConfig: input.currentExtraConfig });
  });

  it.each(['accessToken', 'refreshToken'])('does not overwrite replaced %s credentials', async (field) => {
    const input = await fixture();
    onRefresh = async () => {
      await db.update(schema.accounts).set(field === 'accessToken' ? { accessToken: 'manual' } : { extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'manual' } }) }).where(eq(schema.accounts.id, input.account.id)).run();
    };
    await expect(refresh(input)).rejects.toThrow('credentials changed');
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.account.id)).get();
    expect(saved!.accessToken).toBe(field === 'accessToken' ? 'manual' : 'old');
    if (field === 'refreshToken') expect(JSON.parse(saved!.extraConfig!).sub2apiAuth.refreshToken).toBe('manual');
  });
});
