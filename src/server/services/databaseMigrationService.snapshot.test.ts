import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { createTempDir } from '../test-fixtures/tempDir.js';
import Database from 'better-sqlite3';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { expect, it } from 'vitest';

it('copies identity revisions, policies, OAuth links and retained insight buckets with their checkpoint', async () => {
  const { db, schema, switchRuntimeDatabase } = await migrateTestDb();
  const { migrateCurrentDatabase } = await import('./databaseMigrationService.js');
  const day = '2026-01-03';
  const routing = JSON.stringify({ preset: 'stable' });
  const source = JSON.stringify({ accountId: 2, siteId: 1, accountIdentityRevision: 7 });
  await db.insert(schema.sites).values({ id: 1, name: 'site', url: 'https://site.test', platform: 'codex' }).run();
  await db.insert(schema.accounts).values({ id: 2, siteId: 1, accessToken: 'session', identityRevision: 7, oauthProvider: 'codex' }).run();
  await db.insert(schema.accountTokens).values({
    id: 3, accountId: 2, name: 'old', token: 'retired', modelAllowlist: '["model"]',
    revision: 9, identityStatus: 'quarantined', accountIdentityRevision: 6,
  }).run();
  await db.insert(schema.resourceIdentityOperations).values({
    operationKey: 'fixture-op', resourceId: 2, resourceType: 'account', expectedRevision: 6,
    beforeIdentity: '{}', afterIdentity: '{}', result: '{"revision":7}',
  }).run();
  await db.insert(schema.tokenRoutes).values({ id: 4, modelPattern: 'model', routingConfig: routing }).run();
  await db.insert(schema.oauthRouteUnits).values({ id: 5, siteId: 1, provider: 'codex', name: 'pool' }).run();
  await db.insert(schema.oauthRouteUnitMembers).values({ unitId: 5, accountId: 2 }).run();
  await db.insert(schema.routeChannels).values({ routeId: 4, accountId: 2, oauthRouteUnitId: 5, sortOrder: 11 }).run();
  await db.insert(schema.insightDayUsage).values({ localDay: day, model: 'model', successCount: 12 }).run();
  await db.insert(schema.analyticsProjectionCheckpoints).values({
    projectorKey: 'routing-insights-v1', lastProxyLogId: 42, leaseToken: 'source-worker',
  }).run();
  await db.insert(schema.proxyLogs).values({ accountId: 2, sourceSnapshot: source, terminationReason: 'timeout', accessTypeSnapshot: 'oauth' }).run();
  // 源库已投影过 42 号日志，随后保留期清理删掉了它。
  await db.insert(schema.proxyLogs).values({ id: 42, status: 'success' }).run();
  await db.delete(schema.proxyLogs).where(eq(schema.proxyLogs.id, 42)).run();
  await db.insert(schema.checkinLogs).values({ accountId: 2, status: 'success', identitySnapshot: source }).run();
  const connectionString = join(createTempDir('metapi-migration-target-'), 'target.sqlite');
  const target = { dialect: 'sqlite', connectionString, overwrite: true };

  await migrateCurrentDatabase(target);
  const summary = await migrateCurrentDatabase(target);
  expect(summary.rows).toMatchObject({ accounts: 1, accountTokens: 1, resourceIdentityOperations: 1, insightDayUsage: 1 });
  const copy = new Database(connectionString, { readonly: true });
  try {
    expect(copy.prepare('SELECT identity_revision, oauth_provider FROM accounts').get()).toEqual({ identity_revision: 7, oauth_provider: 'codex' });
    expect(copy.prepare('SELECT revision, identity_status, account_identity_revision, model_allowlist FROM account_tokens').get())
      .toEqual({ revision: 9, identity_status: 'quarantined', account_identity_revision: 6, model_allowlist: '["model"]' });
    expect(copy.prepare('SELECT result FROM resource_identity_operations WHERE operation_key = ?').pluck().get('fixture-op')).toBe('{"revision":7}');
    expect(copy.prepare('SELECT c.sort_order, m.account_id, r.routing_config FROM route_channels c JOIN oauth_route_unit_members m ON c.oauth_route_unit_id = m.unit_id JOIN token_routes r ON c.route_id = r.id').get())
      .toEqual({ sort_order: 11, account_id: 2, routing_config: routing });
    expect(copy.prepare('SELECT termination_reason, access_type_snapshot, source_snapshot FROM proxy_logs').get())
      .toEqual({ termination_reason: 'timeout', access_type_snapshot: 'oauth', source_snapshot: source });
    expect(copy.prepare('SELECT identity_snapshot FROM checkin_logs').pluck().get()).toBe(source);
    expect(copy.prepare('SELECT success_count FROM insight_day_usage WHERE local_day = ?').pluck().get(day)).toBe(12);
    expect(copy.prepare('SELECT lease_token FROM analytics_projection_checkpoints').get())
      .toEqual({ lease_token: null });
    expect(copy.pragma('foreign_key_check')).toEqual([]);
  } finally {
    copy.close();
  }
  await switchRuntimeDatabase('sqlite', connectionString);
  await db.insert(schema.proxyLogs).values({ status: 'success', modelActual: 'new-after-migration' }).run();
  const { runUsageAggregationProjectionPass } = await import('./usageAggregationService.js');
  await runUsageAggregationProjectionPass();
  await runUsageAggregationProjectionPass();
  expect(await db.select().from(schema.insightDayUsage).where(eq(schema.insightDayUsage.model, 'new-after-migration')).get())
    .toMatchObject({ successCount: 1 });
  expect(await db.select().from(schema.insightDayUsage).all()).toHaveLength(2);
});
