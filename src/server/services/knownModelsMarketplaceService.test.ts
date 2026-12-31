import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { expect, it } from 'vitest';

it('目录按账号合并手工和令牌发现结果，不让手工记录绕过令牌限制', async () => {
  const { db, schema } = await migrateTestDb();
  const site = await db.insert(schema.sites).values({
    name: 'Model source', url: 'https://catalog.invalid', platform: 'new-api',
  }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, accessToken: '', apiToken: 'fixture-primary',
  }).returning().get();
  const tokens = await db.insert(schema.accountTokens).values([
    { accountId: account.id, name: 'primary', token: 'fixture-primary', enabled: false },
    { accountId: account.id, name: 'duplicate', token: 'fixture-primary', enabled: true },
    { accountId: account.id, name: 'restricted', token: 'fixture-other', modelAllowlist: '["Chat"]' },
  ]).returning().all();
  await db.insert(schema.modelAvailability).values([
    { accountId: account.id, modelName: 'Chat', isManual: true, available: false, latencyMs: 50 },
    { accountId: account.id, modelName: 'chat', isManual: true, available: true },
  ]).run();
  await db.insert(schema.tokenModelAvailability).values([
    { tokenId: tokens[2]!.id, modelName: 'Chat', available: true, latencyMs: 80 },
    { tokenId: tokens[2]!.id, modelName: 'chat', available: true },
  ]).run();

  const { getKnownModelsMarketplace } = await import('./knownModelsMarketplaceService.js');
  const models = await getKnownModelsMarketplace(false);
  expect(models).toHaveLength(2);
  expect(models.find(model => model.name === 'Chat')).toMatchObject({
    availability: 'connected', accountCount: 1, tokenCount: 1, avgLatency: 50,
    sources: ['token-discovery', 'manual'], accounts: [{ available: true, tokens: [{ available: true }] }],
  });
  expect(models.find(model => model.name === 'chat')).toMatchObject({
    availability: 'unavailable', accounts: [{ available: false, tokens: [{ available: false }] }],
  });

  const addDefault = async (name: string) => {
    await db.insert(schema.accountTokens).values({
      accountId: account.id, name, token: 'fixture-primary', isDefault: true,
    }).run();
    return (await getKnownModelsMarketplace(false)).find(model => model.name === 'chat')?.availability;
  };
  expect(await addDefault('chosen')).toBe('connected');
  expect(await addDefault('conflicting')).toBe('unavailable');

  const oauth = await db.insert(schema.accounts).values({
    siteId: site.id, oauthProvider: 'codex', accessToken: 'oauth-access', apiToken: 'model-key',
  }).returning().get();
  await db.insert(schema.accountTokens).values([
    { accountId: oauth.id, name: 'old', token: 'model-key' },
    { accountId: oauth.id, name: 'default', token: 'model-key', isDefault: true, modelAllowlist: '["other"]' },
  ]).run();
  await db.insert(schema.modelAvailability).values({ accountId: oauth.id, modelName: 'model-a', available: true }).run();
  const direct = (await getKnownModelsMarketplace(false)).find(model => model.name === 'model-a');
  expect(direct).toMatchObject({ availability: 'connected', accounts: [{ id: oauth.id, available: true }] });
});
