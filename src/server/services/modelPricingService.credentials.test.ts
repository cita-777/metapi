import { getRequiredRow, migrateTestDb } from '../test-fixtures/tempDb.js';
import { createServer } from 'node:http';
import { eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, expect, it, vi } from 'vitest';

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let site: typeof database.schema.sites.$inferSelect;
const modelName = 'vendor/text';
const rates = new Map([['Bearer first', 2], ['Bearer second', 3], ['Bearer other', 4]]);
let reads = 0;
const server = createServer((request, response) => {
  reads++;
  const ratio = rates.get(request.headers.authorization ?? '');
  response.end(JSON.stringify({ data: ratio ? [{ model_name: modelName, model_ratio: ratio }] : [] }));
});

beforeAll(async () => {
  database = await migrateTestDb();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('无法启动回环测试服务');
  site = await database.db.insert(database.schema.sites).values({
    name: '回环', url: `http://127.0.0.1:${address.port}`, platform: 'openai',
  }).returning().get();
});
afterEach(() => { vi.restoreAllMocks(); });
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

it.each(['手动改 Key', '自动重登'])('%s 后新行立即按新价结算，旧请求和其他账号仍用原价', async (action) => {
  const { db, schema: { accounts } } = database;
  const pricing = await import('./modelPricingService.js');
  const { encryptAccountPassword } = await import('./accountCredentialService.js');
  const manual = action === '手动改 Key';
  const account = await db.insert(accounts).values({
    siteId: site.id, accessToken: manual ? '' : 'first', apiToken: manual ? 'first' : null,
    extraConfig: manual ? null : JSON.stringify({ autoRelogin: { username: 'test', passwordCipher: encryptAccountPassword('test') } }),
  }).returning().get();
  const other = await db.insert(accounts).values({ siteId: site.id, accessToken: 'other' }).returning().get();
  const input = { site, account, modelName, promptTokens: 1_000_000 };
  reads = 0;
  expect(await pricing.estimateProxyCost(input)).toBe(4);
  expect(await pricing.estimateProxyCost({ ...input, account: other })).toBe(8);
  if (manual) {
    const { persistAccountUpdates } = await import('./accountUpdateWorkflow.js');
    await persistAccountUpdates({ accountId: account.id, updates: { apiToken: 'second' }, refreshModels: false });
  } else {
    const adapter = (await import('./platforms/index.js')).getAdapter(site.platform)!;
    vi.spyOn(adapter, 'login').mockResolvedValue({ success: true, accessToken: 'second' });
    await (await import('./accountAutoRelogin.js')).tryAutoRelogin(account, site);
  }
  const current = await getRequiredRow(db.select().from(accounts).where(eq(accounts.id, account.id)));
  expect(current.identityRevision).toBe(account.identityRevision + Number(manual));
  const next = { ...input, account: current };
  expect(pricing.getCachedModelRoutingReferenceCost(next)).toBeNull();
  expect(await pricing.estimateProxyCost(next)).toBe(6);
  expect((await pricing.buildProxyBillingDetails(next))?.breakdown.totalCost).toBe(6);
  expect(pricing.getCachedModelRoutingReferenceCost(next)).toBe(6);
  expect(await pricing.estimateProxyCost(input)).toBe(4);
  expect(await pricing.estimateProxyCost({ ...input, account: other })).toBe(8);
  expect(reads).toBe(3);
});
