import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../db/index.js');
type CleanupModule = typeof import('./logCleanupService.js');

describe('logCleanupService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let cleanupConfiguredLogs: CleanupModule['cleanupConfiguredLogs'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const cleanupModule = await import('./logCleanupService.js');
    cleanupConfiguredLogs = cleanupModule.cleanupConfiguredLogs;
  });

  beforeEach(async () => {
    await db.delete(schema.events).run();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();

    withConfig({
      logCleanupUsageLogsEnabled: false,
      logCleanupProgramLogsEnabled: false,
      logCleanupRetentionDays: 30,
    });
  });

  async function seedAccount() {
    const site = await db.insert(schema.sites).values({
      name: 'cleanup-site',
      url: 'https://cleanup.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    return await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'cleanup-user',
      accessToken: 'cleanup-access-token',
      apiToken: 'cleanup-api-token',
      status: 'active',
    }).returning().get();
  }

  it('cleans usage logs and program logs older than retention days', async () => {
    const account = await seedAccount();

    await db.insert(schema.proxyLogs).values([
      {
        accountId: account.id,
        modelRequested: 'gpt-4.1-mini',
        status: 'success',
        createdAt: '2026-02-01 08:00:00',
      },
      {
        accountId: account.id,
        modelRequested: 'gpt-4.1-mini',
        status: 'success',
        createdAt: '2026-03-10 08:00:00',
      },
    ]).run();

    await db.insert(schema.events).values([
      {
        type: 'status',
        title: 'old event',
        message: 'cleanup me',
        createdAt: '2026-02-01 08:00:00',
      },
      {
        type: 'status',
        title: 'new event',
        message: 'keep me',
        createdAt: '2026-03-10 08:00:00',
      },
    ]).run();

    const result = await cleanupConfiguredLogs({
      usageLogsEnabled: true,
      programLogsEnabled: true,
      retentionDays: 7,
      nowMs: Date.parse('2026-03-12T00:00:00Z'),
    });

    expect(result.enabled).toBe(true);
    expect(result.usageLogsDeleted).toBe(1);
    expect(result.programLogsDeleted).toBe(1);
    expect(result.totalDeleted).toBe(2);

    const remainingProxyLogs = await db.select().from(schema.proxyLogs).all();
    const remainingEvents = await db.select().from(schema.events).all();
    expect(remainingProxyLogs).toHaveLength(1);
    expect(remainingProxyLogs[0]?.createdAt).toBe('2026-03-10 08:00:00');
    expect(remainingEvents).toHaveLength(1);
    expect(remainingEvents[0]?.title).toBe('new event');
  });

  it('skips cleanup when no target is enabled', async () => {
    const account = await seedAccount();

    await db.insert(schema.proxyLogs).values({
      accountId: account.id,
      modelRequested: 'gpt-4.1-mini',
      status: 'success',
      createdAt: '2026-01-01 08:00:00',
    }).run();
    await db.insert(schema.events).values({
      type: 'status',
      title: 'still here',
      createdAt: '2026-01-01 08:00:00',
    }).run();

    const result = await cleanupConfiguredLogs({
      usageLogsEnabled: false,
      programLogsEnabled: false,
      retentionDays: 7,
      nowMs: Date.parse('2026-03-12T00:00:00Z'),
    });

    expect(result.enabled).toBe(false);
    expect(result.totalDeleted).toBe(0);
    expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(1);
    expect(await db.select().from(schema.events).all()).toHaveLength(1);
  });
});
