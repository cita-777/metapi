import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

let database: typeof import('../db/index.js');
let projector: typeof import('../services/usageAggregationService.js');
let cleanup: typeof import('../services/logCleanupService.js');
let app: FastifyInstance;
beforeAll(async () => {
  database = await migrateTestDb();
  projector = await import('../services/usageAggregationService.js');
  cleanup = await import('../services/logCleanupService.js');
  app = await createRouteApp((await import('./index.js')).registerAdminRpc);
});
beforeEach(async () => {
  const { db, schema } = database;
  await db.run(sql`DROP TRIGGER IF EXISTS fail_usage_clear`);
  await cleanup.clearUsageData();
  await db.delete(schema.accounts).run(); await db.delete(schema.sites).run(); await db.delete(schema.tokenRoutes).run(); await db.delete(schema.settings).run();
});
afterAll(async () => { await projector?.stopUsageAggregationProjectorScheduler(); });

async function fixture() {
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'retained', url: 'https://retained.example', platform: 'new-api' }).returning().get();
  const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'secret', balanceUsed: 8 }).returning().get();
  const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'model-one' }).returning().get();
  const channel = await db.insert(schema.routeChannels).values({ accountId: account.id, routeId: route.id, successCount: 2, failCount: 1, totalCost: 8 }).returning().get();
  await db.insert(schema.proxyLogs).values({ accountId: account.id, channelId: channel.id, status: 'success', modelActual: 'model-one', estimatedCost: 8, totalTokens: 4000, accessTypeSnapshot: 'account' }).run();
  return { account, channel };
}

async function expectUsageCleared() {
  const { db, schema } = database;
  for (const table of [schema.proxyLogs, schema.insightDayUsage, schema.siteDayUsage, schema.siteHourUsage, schema.modelDayUsage, schema.analyticsProjectionCheckpoints, schema.adminSnapshots]) {
    expect(await db.select().from(table).all()).toHaveLength(0);
  }
  expect(await db.select().from(schema.settings).where(eq(schema.settings.key, 'insight_raw_retained_from')).get()).toBeUndefined();
}

describe('explicit usage maintenance', () => {
  it('clears raw and retained usage together, preserving resources and projecting only fresh requests afterward', async () => {
    const { db, schema } = database;
    const { account, channel } = await fixture();
    await projector.runUsageAggregationProjectionPass();
    expect(await db.select().from(schema.insightDayUsage).all()).toHaveLength(1);
    await db.insert(schema.settings).values([{ key: 'insight_raw_retained_from', value: '"2026-01-01"' }, { key: 'workspace_name', value: '"Keep workspace"' }]).run();
    await db.insert(schema.adminSnapshots).values({ namespace: 'dashboard-insights', snapshotKey: 'all', payload: '{}', generatedAt: '2026-01-01', expiresAt: '2099-01-01', staleUntil: '2099-01-02' }).run();
    const response = await app.inject({ method: 'POST', url: '/api/trpc/settings.maintain', payload: { action: 'clear-usage', confirmed: true } });
    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({ action: 'clear-usage', deletedProxyLogs: 1 });
    await expectUsageCleared();
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ id: account.id, balanceUsed: 0 });
    expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ id: channel.id, successCount: 0, failCount: 0, totalCost: 0 });
    expect(await db.select().from(schema.settings).where(eq(schema.settings.key, 'workspace_name')).get()).toMatchObject({ value: '"Keep workspace"' });
    await db.insert(schema.proxyLogs).values({ accountId: account.id, status: 'success', modelActual: 'model-one', estimatedCost: 1, totalTokens: 20, accessTypeSnapshot: 'account' }).run();
    await projector.runUsageAggregationProjectionPass();
    expect(await db.select().from(schema.insightDayUsage).all()).toMatchObject([{ successCount: 1, estimatedCost: 1, totalTokens: 20 }]);
  });

  it('waits for an already running projector so its old batch cannot repopulate cleared data', async () => {
    await fixture();
    const projecting = projector.runUsageAggregationProjectionPass();
    const clearing = cleanup.clearUsageData();
    await Promise.all([projecting, clearing]);
    await expectUsageCleared();
  });

  it('rolls back raw logs and counters when clearing a later aggregate fails', async () => {
    const { db, schema } = database;
    await fixture();
    await projector.runUsageAggregationProjectionPass();
    await db.run(sql`CREATE TRIGGER fail_usage_clear BEFORE DELETE ON insight_day_usage BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
    const response = await app.inject({ method: 'POST', url: '/api/trpc/settings.maintain', payload: { action: 'clear-usage', confirmed: true } });
    expect(response.statusCode).toBe(500);
    expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(1);
    expect(await db.select().from(schema.insightDayUsage).all()).toHaveLength(1);
    expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ successCount: 2, totalCost: 8 });
  });

  it('refuses to clear while another instance owns the projection lease', async () => {
    const { db, schema } = database;
    await fixture();
    await db.insert(schema.analyticsProjectionCheckpoints).values({ projectorKey: 'usage-aggregates-v1', leaseOwner: 'another-instance', leaseToken: 'held', leaseExpiresAt: '2099-01-01T00:00:00.000Z' }).run();
    try {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/settings.maintain', payload: { action: 'clear-usage', confirmed: true } });
      expect(response.statusCode).toBe(409);
      expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(1);
      expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ successCount: 2, totalCost: 8 });
    } finally {
      await db.update(schema.analyticsProjectionCheckpoints).set({ leaseOwner: null, leaseToken: null, leaseExpiresAt: null }).run();
    }
  });
});
