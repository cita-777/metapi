import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

let database: typeof import('../db/index.js');
let sites: typeof import('./siteConfigurationService.js');
beforeAll(async () => {
  database = await migrateTestDb();
  sites = await import('./siteConfigurationService.js');
});
beforeEach(async () => {
  await database.db.delete(database.schema.sites).run();
  await database.db.delete(database.schema.events).run();
});

describe('OAuth 站点开关与账号开关相互独立', () => {
  it.each(['编辑', '批量', '授权站点'] as const)('%s 启停和重复恢复都不改变手动停用、启用或过期的账号', async (entry) => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'shared', platform: 'claude', url: 'https://api.anthropic.com',
    }).returning().get();
    const accounts = await db.insert(schema.accounts).values([
      { siteId: site.id, status: 'active', oauthProvider: 'claude', accessToken: 'active' },
      { siteId: site.id, status: 'disabled', oauthProvider: 'claude', accessToken: 'manual' },
      { siteId: site.id, status: 'disabled', extraConfig: '{"oauth":{"provider":"claude"}}', accessToken: 'legacy' },
      { siteId: site.id, status: 'expired', accessToken: 'ordinary' },
    ]).returning().all();
    expect(await sites.updateSiteConfiguration(site.id, { status: 'disabled' }, true)).toMatchObject({ reason: 'conflict' });
    for (const status of ['disabled', 'active'] as const) {
      const result = entry === '编辑' ? await sites.updateSiteConfiguration(site.id, { status })
        : entry === '批量' ? await sites.batchUpdateSiteConfigurations([site.id], status === 'active' ? 'enable' : 'disable')
        : await sites.updateOauthProviderSite(site.id, { status });
      if ('items' in result) expect(result.items[0].write).toBe('updated');
      else expect(result.success).toBe(true);
      expect(await db.select().from(schema.sites).get()).toMatchObject({ status });
      expect(await db.select().from(schema.accounts).orderBy(schema.accounts.id).all()).toEqual(accounts);
    }
    expect(await sites.updateOauthProviderSite(site.id, { status: 'active' })).toMatchObject({ success: true });
    const events = await db.select().from(schema.events).all();
    expect(events).toHaveLength(2);
    expect(events.every(({ message }) => message?.includes('账号状态不变'))).toBe(true);
  });

  it('普通站点即使使用同名平台也不能按授权站点恢复', async () => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'ordinary', platform: 'claude', url: 'https://other.example.test', status: 'disabled',
    }).returning().get();
    expect(await sites.updateOauthProviderSite(site.id, { status: 'active' })).toMatchObject({ reason: 'conflict' });
    expect(await db.select().from(schema.sites).get()).toMatchObject({ status: 'disabled' });
  });

  it.each(['编辑', '批量'] as const)('%s 启停非内置的共享站点时保留订阅和普通账号的全部字段', async (entry) => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'shared', platform: 'openai', url: 'https://shared.example.test',
    }).returning().get();
    const accounts = await db.insert(schema.accounts).values([
      { siteId: site.id, status: 'active', accessToken: 'subscription', oauthProvider: 'codex' },
      { siteId: site.id, status: 'disabled', accessToken: 'manual' },
      { siteId: site.id, status: 'active', accessToken: 'ordinary' },
    ]).returning().all();
    expect(await sites.updateOauthProviderSite(site.id, { status: 'active' })).toMatchObject({ reason: 'conflict' });
    for (const status of ['disabled', 'active'] as const) {
      const result = entry === '编辑' ? await sites.updateSiteConfiguration(site.id, { status })
        : await sites.batchUpdateSiteConfigurations([site.id], status === 'active' ? 'enable' : 'disable');
      if ('items' in result) expect(result.items[0].write).toBe('updated');
      else expect(result.success).toBe(true);
      expect(await db.select().from(schema.sites).get()).toMatchObject({ status });
      expect(await db.select().from(schema.accounts).orderBy(schema.accounts.id).all()).toEqual(accounts);
    }
  });
});

describe('账号快照', () => {
  it.each([
    ['https://api.deepseek.com/v1', -1.5, { cny: 14.5, cnyPerUsd: 7.25, usd: -3.5 }],
    ['https://api.moonshot.cn/v1', 1, { cny: 7.25, cnyPerUsd: 7.25 }],
  ] as const)('按已换算的美元展示 %s，未刷新保留未知，排除订阅时仍保留站点', async (url, balance, balanceConversion) => {
    const { db, schema } = database;
    const { listAccounts, listBalanceConversions } = await import('./accountSessionService.js');
    const [official, subscription] = await db.insert(schema.sites).values([
      { name: 'official', url, platform: 'openai', customHeaders: '{"key":"header-secret"}' },
      { name: 'subscription', url: 'https://api.anthropic.com', platform: 'claude' },
    ]).returning().all();
    await db.insert(schema.accounts).values([
      {
        siteId: official.id, status: 'disabled', accessToken: '', apiToken: 'api-secret', balance,
        lastBalanceRefresh: '2026-01-01T00:00:00.000Z',
        extraConfig: JSON.stringify({ credentialMode: 'apikey', balanceConversion, proxyUrl: 'http://proxy-secret@example.test' }),
      },
      { siteId: official.id, status: 'expired', accessToken: 'access-secret', balance: 999 },
      { siteId: subscription.id, status: 'active', oauthProvider: 'claude', accessToken: 'oauth-secret' },
    ]).run();
    const page = await listAccounts({ includeOauth: false, refresh: true });
    expect(page.accounts).toHaveLength(2);
    expect(page.accounts).toEqual(expect.arrayContaining([
      expect.objectContaining({ status: 'disabled', balanceUsd: balance, balanceUsedUsd: null, hasProxy: true }),
      expect.objectContaining({ status: 'expired', balanceUsd: null, identityRevision: 1 }),
    ]));
    expect(page.sites.find((site) => site.id === subscription.id)?.oauthAccountCount).toBe(1);
    await expect(listBalanceConversions({ generatedAt: page.generatedAt })).resolves.toMatchObject([
      { id: page.accounts.find(account => account.status === 'disabled')!.id, identityRevision: 1, conversion: balanceConversion },
    ]);
    await expect(listBalanceConversions({ generatedAt: 'stale' })).resolves.toEqual([]);
    expect(JSON.stringify(page)).not.toMatch(/secret|cny|balanceConversion|apiToken|accessToken|customHeaders/);
  });
});
