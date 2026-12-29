import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq, sql } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');
type ConfigModule = typeof import('../config.js');

describe('settings factory reset api', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let config: ConfigModule['config'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const configModule = await import('../config.js');
    const { registerAdminRpc } = await import('./index.js');

    config = configModule.config;

    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.analyticsProjectionCheckpoints).run();
    await db.delete(schema.proxyVideoTasks).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.sites).run();
    await db.delete(schema.downstreamApiKeys).run();
    await db.delete(schema.events).run();
    await db.delete(schema.settings).run();

    withConfig({
      authToken: 'before-reset-token',
      dbType: 'sqlite',
      dbUrl: '',
      dbSsl: true,
      systemProxyUrl: 'http://127.0.0.1:7890',
    });
  });

  it('恢复出厂遇到统计租约冲突时返回 409，保留数据并提示重试', async () => {
    const checkpoint = {
      projectorKey: 'usage-aggregates-v1', leaseToken: 'held', leaseOwner: 'other', leaseExpiresAt: '2099-01-01T00:00:00.000Z',
    };
    await db.insert(schema.analyticsProjectionCheckpoints).values(checkpoint).run();
    await db.insert(schema.proxyLogs).values({ status: 'success' }).run();
    try {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/settings.maintain', payload: { action: 'factory-reset', confirmed: true } });
      expect(response.statusCode).toBe(409);
      expect(response.json().error.data).toMatchObject({ code: 'CONFLICT' });
      expect(await db.select().from(schema.analyticsProjectionCheckpoints).get()).toMatchObject(checkpoint);
      expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(1);
    } finally {
      await db.delete(schema.analyticsProjectionCheckpoints).run();
    }
  });

  it('写回基础设置失败时回滚，错误响应不包含批量写入的凭据', async () => {
    await db.insert(schema.settings).values({ key: 'workspace_name', value: '"before"' }).run();
    await db.run(sql`CREATE TRIGGER block_reset BEFORE INSERT ON settings
      WHEN new.key = 'db_type' BEGIN SELECT RAISE(ABORT, 'private-driver-detail'); END`);
    try {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/settings.maintain', payload: { action: 'factory-reset', confirmed: true } });
      expect(response.statusCode).toBe(500);
      expect(response.body).not.toMatch(/before-reset-token|private-driver-detail|INSERT INTO/i);
      expect(await db.select().from(schema.settings).all()).toEqual([{ key: 'workspace_name', value: '"before"' }]);
    } finally { await db.run(sql`DROP TRIGGER block_reset`); }
  });

  it('clears business data while preserving infrastructure settings', async () => {
    const siteInsert = await db.insert(schema.sites).values({
      name: 'Reset Me',
      url: 'https://reset.example.com',
      platform: 'new-api',
      status: 'disabled',
    }).run();
    const siteId = Number(siteInsert.lastInsertRowid);

    const accountInsert = await db.insert(schema.accounts).values({
      siteId,
      accessToken: 'session-token',
      status: 'expired',
    }).run();
    const accountId = Number(accountInsert.lastInsertRowid);

    const tokenInsert = await db.insert(schema.accountTokens).values({
      accountId,
      name: 'Reset token',
      token: 'token-value',
    }).run();
    const tokenId = Number(tokenInsert.lastInsertRowid);

    const routeInsert = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-*',
      enabled: true,
    }).run();
    const routeId = Number(routeInsert.lastInsertRowid);

    await db.insert(schema.routeChannels).values({
      routeId,
      accountId,
      tokenId,
      enabled: true,
    }).run();
    await db.insert(schema.modelAvailability).values({
      accountId,
      modelName: 'gpt-4.1',
      available: true,
    }).run();
    await db.insert(schema.tokenModelAvailability).values({
      tokenId,
      modelName: 'gpt-4.1',
      available: true,
    }).run();
    await db.insert(schema.checkinLogs).values({
      accountId,
      status: 'success',
      message: 'ok',
    }).run();
    await db.insert(schema.proxyLogs).values({
      accountId,
      status: 'success',
      modelRequested: 'gpt-4.1',
    }).run();
    await db.insert(schema.proxyVideoTasks).values({
      publicId: 'public-video-1',
      upstreamVideoId: 'upstream-video-1',
      siteUrl: 'https://reset.example.com',
      tokenValue: 'session-token',
    }).run();
    await db.insert(schema.downstreamApiKeys).values({
      name: 'Downstream',
      key: 'downstream-key',
    }).run();
    await db.insert(schema.events).values({
      type: 'status',
      title: 'Before reset',
      message: 'should be gone',
      level: 'warning',
    }).run();
    await db.insert(schema.settings).values([
      { key: 'auth_token', value: JSON.stringify('before-reset-token') },
      { key: 'db_type', value: JSON.stringify('postgres') },
      { key: 'db_url', value: JSON.stringify('postgres://user:pass@127.0.0.1:5432/metapi') },
      { key: 'db_ssl', value: JSON.stringify(true) },
      { key: 'system_proxy_url', value: JSON.stringify('http://127.0.0.1:7890') },
      { key: 'insight_raw_retained_from', value: JSON.stringify('2026-01-01') },
    ]).run();
    await db.insert(schema.insightDayUsage).values({ localDay: '2026-01-01', model: 'retained-model', successCount: 17 }).run();
    await db.insert(schema.analyticsProjectionCheckpoints).values([
      { projectorKey: 'routing-insights-v1', lastProxyLogId: 123 },
      { projectorKey: 'usage-aggregates-v1', lastProxyLogId: 123 },
    ]).run();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.maintain', payload: { action: 'factory-reset', confirmed: true },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toEqual({ action: 'factory-reset' });
    expect(config.authToken).toBe('before-reset-token');
    expect(config.dbType).toBe('sqlite');
    expect(config.dbUrl).toBe('');
    expect(config.dbSsl).toBe(false);
    expect(config.systemProxyUrl).toBe('http://127.0.0.1:7890');

    const sites = await db.select().from(schema.sites).all();
    expect(sites.map((site) => site.name)).toEqual([
      'OpenAI 官方',
      'Claude 官方',
      'Gemini 官方',
      'CLIProxyAPI',
    ]);

    const authTokenSetting = await db.select().from(schema.settings).where(eq(schema.settings.key, 'auth_token')).get();
    const dbTypeSetting = await db.select().from(schema.settings).where(eq(schema.settings.key, 'db_type')).get();
    const dbUrlSetting = await db.select().from(schema.settings).where(eq(schema.settings.key, 'db_url')).get();
    const dbSslSetting = await db.select().from(schema.settings).where(eq(schema.settings.key, 'db_ssl')).get();
    const systemProxySetting = await db.select().from(schema.settings).where(eq(schema.settings.key, 'system_proxy_url')).get();
    expect(authTokenSetting?.value).toBe(JSON.stringify('before-reset-token'));
    expect(dbTypeSetting?.value).toBe(JSON.stringify('sqlite'));
    expect(dbUrlSetting?.value).toBe(JSON.stringify(''));
    expect(dbSslSetting?.value).toBe(JSON.stringify(false));
    expect(systemProxySetting?.value).toBe(JSON.stringify('http://127.0.0.1:7890'));

    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    expect(await db.select().from(schema.accountTokens).all()).toHaveLength(0);
    expect(await db.select().from(schema.tokenRoutes).all()).toHaveLength(0);
    expect(await db.select().from(schema.routeChannels).all()).toHaveLength(0);
    expect(await db.select().from(schema.modelAvailability).all()).toHaveLength(0);
    expect(await db.select().from(schema.tokenModelAvailability).all()).toHaveLength(0);
    expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(0);
    expect(await db.select().from(schema.proxyVideoTasks).all()).toHaveLength(0);
    expect(await db.select().from(schema.checkinLogs).all()).toHaveLength(0);
    expect(await db.select().from(schema.downstreamApiKeys).all()).toHaveLength(0);
    expect(await db.select().from(schema.events).all()).toHaveLength(0);
    expect(await db.select().from(schema.insightDayUsage).all()).toHaveLength(0);
    const checkpoints = await db.select().from(schema.analyticsProjectionCheckpoints).all();
    // 重启后的保留期调度可创建新的空检查点，但不能复活清理前的 cursor。
    expect(checkpoints.every((row) => row.lastProxyLogId === 0 && row.watermarkCreatedAt === null)).toBe(true);
    expect(await db.select().from(schema.settings).where(eq(schema.settings.key, 'insight_raw_retained_from')).get()).toBeUndefined();
  });
});
