import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../db/index.js');
type RetentionModule = typeof import('./proxyLogRetentionService.js');

describe('proxyLogRetentionService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let cleanupExpiredProxyLogs: RetentionModule['cleanupExpiredProxyLogs'];
  let getProxyLogRetentionCutoffUtc: RetentionModule['getProxyLogRetentionCutoffUtc'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const retentionModule = await import('./proxyLogRetentionService.js');
    cleanupExpiredProxyLogs = retentionModule.cleanupExpiredProxyLogs;
    getProxyLogRetentionCutoffUtc = retentionModule.getProxyLogRetentionCutoffUtc;
  });

  beforeEach(async () => {
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  async function seedAccount(platform = 'new-api') {
    const site = await db.insert(schema.sites).values({
      name: `retention-site-${platform}`,
      url: `https://retention-${platform}.example.com`,
      platform,
      status: 'active',
    }).returning().get();

    return await db.insert(schema.accounts).values({
      siteId: site.id,
      username: `retention-${platform}`,
      accessToken: `access-${platform}`,
      apiToken: `api-${platform}`,
      status: 'active',
    }).returning().get();
  }

  it('deletes proxy logs older than retention days', async () => {
    withConfig({ proxyLogRetentionDays: 7 });
    const account = await seedAccount('new-api');

    await db.insert(schema.proxyLogs).values([
      {
        accountId: account.id,
        modelRequested: 'gpt-4o-mini',
        status: 'success',
        createdAt: '2026-02-20 12:00:00',
      },
      {
        accountId: account.id,
        modelRequested: 'gpt-4o-mini',
        status: 'success',
        createdAt: '2026-03-01 12:00:00',
      },
    ]).run();

    const result = await cleanupExpiredProxyLogs(Date.parse('2026-03-04T00:00:00Z'));
    expect(result.deleted).toBe(1);

    const rows = await db.select().from(schema.proxyLogs).all();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.createdAt).toBe('2026-03-01 12:00:00');
  });

  it('skips cleanup when retention is disabled', async () => {
    withConfig({ proxyLogRetentionDays: 0 });
    const account = await seedAccount('new-api');

    await db.insert(schema.proxyLogs).values({
      accountId: account.id,
      modelRequested: 'gpt-4o-mini',
      status: 'success',
      createdAt: '2026-01-01 00:00:00',
    }).run();

    const cutoff = getProxyLogRetentionCutoffUtc(Date.parse('2026-03-04T00:00:00Z'));
    expect(cutoff).toBeNull();

    const result = await cleanupExpiredProxyLogs(Date.parse('2026-03-04T00:00:00Z'));
    expect(result.deleted).toBe(0);

    const rows = await db.select().from(schema.proxyLogs).all();
    expect(rows).toHaveLength(1);
  });
});
