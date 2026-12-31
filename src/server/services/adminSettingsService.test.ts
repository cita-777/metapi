import { dataDir, migrateTestDb } from '../test-fixtures/tempDb.js';
import { fetchMock } from '../test-fixtures/undiciMock.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import Database from 'better-sqlite3';
import { join } from 'node:path';
import { sql } from 'drizzle-orm';
import { beforeAll, beforeEach, afterEach, expect, it, vi } from 'vitest';
import { config } from '../config.js';

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let settings: typeof import('./adminSettingsService.js');
let databaseOps: typeof import('./adminDatabaseService.js');
let backup: typeof import('./adminBackupService.js');
const client = '127.0.0.1';

beforeAll(async () => {
  database = await migrateTestDb();
  settings = await import('./adminSettingsService.js');
  databaseOps = await import('./adminDatabaseService.js');
  backup = await import('./adminBackupService.js');
});
beforeEach(async () => {
  fetchMock.mockReset();
  const { db, schema } = database;
  for (const table of [schema.settings, schema.sites, schema.events, schema.analyticsProjectionCheckpoints, schema.tokenRoutes, schema.proxyLogs]) {
    await db.delete(table).run();
  }
  withConfig({ ...config, workspaceName: 'before', smtpPass: 'private-password', protocolRoutingMode: 'strict' });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

async function failSetting(key: string, run: () => Promise<void>) {
  const { db } = database;
  await db.run(sql.raw(`CREATE TRIGGER block_setting BEFORE INSERT ON settings
    WHEN new.key = '${key}' BEGIN SELECT RAISE(ABORT, 'private-driver-detail'); END`));
  try { await run(); } finally { await db.run(sql`DROP TRIGGER block_setting`); }
}

it('运行设置拒绝未知字段、无效组合和把当前管理员锁在外面的白名单', async () => {
  for (const patch of [
    { authToken: 'private' }, { routingWeights: { extra: 1 } }, { proxyGlobalConcurrencyLimit: true },
    { telegramEnabled: true, telegramBotToken: 'private' }, { adminIpAllowlist: ['192.0.2.1'] },
    { clearSecrets: ['proxyToken'] }, { clearSecrets: ['smtpPass'], smtpPass: 'private' },
  ]) {
    await expect(settings.saveAdminSettings({ workspaceName: 'after', ...patch }, client)).rejects.toMatchObject({ statusCode: 400 });
  }
  expect(config.workspaceName).toBe('before');
  expect(await database.db.select().from(database.schema.settings).all()).toHaveLength(0);
});

it('持久化整批成功后才改内存。空秘密保持原值，清除必须显式指定', async () => {
  const { db, schema } = database;
  await failSetting('smtp_pass', async () => {
    await expect(settings.saveAdminSettings({ workspaceName: 'after', smtpPass: 'new-password' }, client))
      .rejects.toMatchObject({ statusCode: 500, message: expect.not.stringContaining('private') });
  });
  expect(await db.select().from(schema.settings).all()).toHaveLength(0);
  expect(config.workspaceName).toBe('before');
  const saved = await settings.saveAdminSettings({ workspaceName: 'after', smtpPass: '' }, client);
  expect(saved.persistedFields).toEqual(['workspaceName']);
  expect(config.smtpPass).toBe('private-password');
  expect(config.protocolRoutingMode).toBe('strict');
  expect(JSON.stringify(saved)).not.toContain(config.smtpPass);
  await settings.saveAdminSettings({ clearSecrets: ['smtpPass'] }, client);
  expect(config.smtpPass).toBe('');
});

it('生效失败保留待应用项，只重试调度效果', async () => {
  const scheduler = await import('./checkinScheduler.js');
  withConfig({ checkinEnabled: true });
  const apply = vi.spyOn(scheduler, 'updateCheckinSchedule').mockImplementationOnce(() => { throw new Error(); }).mockImplementation(() => {});
  const saved = await settings.saveAdminSettings({ checkinEnabled: false }, client);
  expect(saved.application).toMatchObject({ state: 'pending', pendingFields: ['checkinEnabled'] });
  await failSetting('checkin_enabled', async () => {
    await expect(settings.applyPendingSettings({})).resolves.toMatchObject({ success: true, pendingFields: [] });
  });
  expect(apply).toHaveBeenCalledTimes(2);
  expect(await database.db.select().from(database.schema.events).all()).toHaveLength(1);
});

it('数据库选择三项一起回滚，失败不切库、不写成功事件，成功后仅标记重启', async () => {
  const { db, schema } = database;
  const original = { dialect: 'sqlite', connectionString: join(dataDir, 'original.db'), ssl: false };
  const next = { dialect: 'mysql', connectionString: 'mysql://user:private@localhost/test?password=private', ssl: true };
  const state = await databaseOps.saveRuntimeDatabase(original);
  await failSetting('db_ssl', async () => {
    await expect(databaseOps.saveRuntimeDatabase(next)).rejects.toMatchObject({ statusCode: 500, message: expect.not.stringContaining('private') });
  });
  expect(await databaseOps.readRuntimeDatabase()).toEqual(state);
  expect(await db.select().from(schema.events).all()).toHaveLength(1);
  const saved = await databaseOps.saveRuntimeDatabase(next);
  expect(saved).toMatchObject({ active: { dialect: 'sqlite' }, saved: { dialect: 'mysql', ssl: true }, restartRequired: true });
  expect(await databaseOps.readRuntimeDatabase()).toEqual(saved);
  expect(JSON.stringify([saved, await db.select().from(schema.events).all()])).not.toContain('private');
  expect(config.dbUrl).toBe('');
});

it('连接与迁移只用隔离 SQLite。拒绝错误方言、无效覆盖和再次覆盖非空目标', async () => {
  const target = { dialect: 'sqlite', connectionString: join(dataDir, 'copy.db') };
  await expect(databaseOps.saveRuntimeDatabase({ ...target, connectionString: 'mysql://localhost/example' })).rejects.toMatchObject({ statusCode: 400 });
  await expect(databaseOps.migrateRuntimeDatabase({ ...target, overwrite: 'false' })).rejects.toMatchObject({ statusCode: 400 });
  expect(await databaseOps.testRuntimeDatabase(target)).toMatchObject({ dialect: 'sqlite' });
  await settings.saveAdminSettings({ workspaceName: 'migrated' }, client);
  const input = { ...target, overwrite: false };
  expect(await databaseOps.migrateRuntimeDatabase(input)).toMatchObject({ rows: { settings: 1 } });
  await expect(databaseOps.migrateRuntimeDatabase(input)).rejects.toMatchObject({ statusCode: 409 });
  await expect(databaseOps.migrateRuntimeDatabase(target)).rejects.toMatchObject({ statusCode: 409 });
  await expect(databaseOps.migrateRuntimeDatabase({
    ...target, overwrite: true, connectionString: 'file://' + join(dataDir, 'hub.db'),
  })).rejects.toMatchObject({ statusCode: 409 });
  expect((await databaseOps.readRuntimeDatabase()).saved).toBeNull();
});

it('跨库重置在目标库写入失败时恢复原连接，两个临时库都保留原有业务行', async () => {
  const { db, schema, switchRuntimeDatabase } = database;
  const { performFactoryReset } = await import('./factoryResetService.js');
  const target = join(dataDir, 'reset-failure.db');
  await db.insert(schema.sites).values({ name: 'source', url: 'https://example.test', platform: 'new-api' }).run();
  try {
    await switchRuntimeDatabase('sqlite', target, false);
    await db.insert(schema.sites).values({ name: 'target', url: 'https://example.test', platform: 'new-api' }).run();
    await switchRuntimeDatabase('sqlite', '', false);
    await db.run(sql`CREATE TEMP TABLE source_connection AS SELECT 1 AS connected`);
    vi.stubEnv('DB_URL', target);
    const seed = vi.fn(async () => { throw new Error('seed failed'); });
    await expect(performFactoryReset({ ensureDefaultSitesSeeded: seed })).rejects.toThrow('seed failed');
    expect(seed).toHaveBeenCalledTimes(1);
    expect(config.dbUrl).toBe('');
    expect(await db.get(sql`SELECT connected FROM source_connection`)).toEqual([1]);
    expect(await db.select().from(schema.sites).get()).toMatchObject({ name: 'source' });
    await switchRuntimeDatabase('sqlite', target, false);
    expect(await db.select().from(schema.sites).get()).toMatchObject({ name: 'target' });
  } finally {
    await switchRuntimeDatabase('sqlite', '', false);
  }
});

it.each([false, true])('目标提交后原库清理失败，运行配置仍随目标生效且不重复初始化（调度失败 %s）', async (failSchedule) => {
  const { db, schema, switchRuntimeDatabase } = database;
  const seed = await import('./defaultSiteSeedService.js');
  const payload = await import('./payloadRules.js');
  const scheduler = await import('./checkinScheduler.js');
  const balance = vi.spyOn(scheduler, 'updateBalanceRefreshCron');
  if (failSchedule) balance.mockImplementationOnce(() => { throw new Error('private'); });
  const invalidate = vi.spyOn(await import('./siteProxy.js'), 'invalidateSiteProxyCache');
  payload.setLegacyPayloadSites([1]);
  const once = vi.spyOn(seed, 'ensureDefaultSitesSeeded');
  const target = join(dataDir, `reset-partial-${failSchedule}.db`);
  vi.stubEnv('DB_URL', target);
  vi.stubEnv('PROXY_LOG_RETENTION_DAYS', '0');
  vi.stubEnv('WORKSPACE_NAME', 'after');
  vi.stubEnv('BALANCE_REFRESH_CRON', '30 1 * * *');
  vi.stubEnv('CHECKIN_SCHEDULE_MODE', 'interval');
  await db.insert(schema.sites).values({ name: 'source', url: 'https://example.test', platform: 'new-api' }).run();
  await db.run(sql`CREATE TRIGGER deny_clear BEFORE DELETE ON sites BEGIN SELECT RAISE(ABORT, 'private'); END`);
  try {
    const reset = settings.runAdminMaintenance({ action: 'factory-reset', confirmed: true });
    await expect(reset).rejects.toMatchObject({ statusCode: 500, message: expect.stringMatching(/^目标库已重置(?!.*private).*原库/) });
    await expect(reset).rejects.toMatchObject({
      message: failSchedule ? expect.stringContaining('调度') : expect.not.stringContaining('调度'),
    });
    expect(once).toHaveBeenCalledTimes(1);
    expect(config).toMatchObject({ dbUrl: target, workspaceName: 'after', smtpPass: '', checkinScheduleMode: 'interval' });
    expect(payload.isLegacyPayloadSite(1)).toBe(false);
    expect(balance).toHaveBeenCalledExactlyOnceWith('30 1 * * *');
    expect(invalidate).toHaveBeenCalledOnce();
    expect(await db.select().from(schema.sites).all()).toHaveLength(4);
  } finally {
    payload.setLegacyPayloadSites([]);
    await switchRuntimeDatabase('sqlite', '', false);
    await db.run(sql`DROP TRIGGER deny_clear`);
  }
  expect(await db.select().from(schema.sites).get()).toMatchObject({ name: 'source' });
});

it('跨库重置只连接目标一次，即使无法再次连接，也在目标工作并完整清理原库', async () => {
  const { db, schema, switchRuntimeDatabase } = database;
  const { performFactoryReset } = await import('./factoryResetService.js');
  const { runUsageAggregationProjectionPass } = await import('./usageAggregationService.js');
  const target = join(dataDir, 'reset-once.db');
  vi.stubEnv('DB_URL', target);
  await db.insert(schema.sites).values({ name: 'source', url: 'https://example.test', platform: 'new-api' }).run();
  await db.insert(schema.proxyLogs).values({ status: 'success' }).run();
  let targetConnections = 0;
  let projection: ReturnType<typeof runUsageAggregationProjectionPass> | undefined;
  const connect = vi.fn<typeof switchRuntimeDatabase>(async (...args) => {
    if (args[1] === target && ++targetConnections > 1) throw new Error('unavailable');
    // 切换前到达的投影要等重置结束，不能把原库日志读进来。
    projection = runUsageAggregationProjectionPass();
    await new Promise<void>((resolve) => setImmediate(resolve));
    return switchRuntimeDatabase(...args);
  });
  try {
    await performFactoryReset({ switchRuntimeDatabase: connect });
    expect(await projection).toMatchObject({ processedLogs: 0, watermarkId: 0 });
    expect(connect).toHaveBeenCalledOnce();
    expect(config.dbUrl).toBe(target);
    expect(await db.select().from(schema.sites).all()).toHaveLength(4);
  } finally {
    await switchRuntimeDatabase('sqlite', '', false);
  }
  expect(await db.select().from(schema.sites).all()).toHaveLength(0);
  expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(0);
  expect(await db.select().from(schema.settings).all()).toEqual(expect.arrayContaining([
    { key: 'auth_token', value: JSON.stringify(config.authToken) },
    { key: 'db_url', value: '""' },
  ]));
});

it('目标初始化期间原库租约被接管，保留原库数据和新租约，继续使用已提交的目标', async () => {
  const { db, schema, switchRuntimeDatabase } = database;
  const { performFactoryReset } = await import('./factoryResetService.js');
  const { ensureDefaultSitesSeeded } = await import('./defaultSiteSeedService.js');
  const target = join(dataDir, 'reset-lease.db');
  vi.stubEnv('DB_URL', target);
  await db.insert(schema.sites).values({ name: 'source', url: 'https://example.test', platform: 'new-api' }).run();
  const source = new Database(join(dataDir, 'hub.db'), { fileMustExist: true });
  try {
    const seed = vi.fn(async (tx?: typeof db) => {
      source.exec("UPDATE analytics_projection_checkpoints SET lease_token = 'other', lease_expires_at = '2099-01-01T00:00:00.000Z'");
      return ensureDefaultSitesSeeded(tx);
    });
    await expect(performFactoryReset({ ensureDefaultSitesSeeded: seed })).rejects.toMatchObject({
      statusCode: 500, message: expect.stringContaining('目标库已重置'),
    });
    expect(seed).toHaveBeenCalledOnce();
    expect(config.dbUrl).toBe(target);
    expect(await db.select().from(schema.sites).all()).toHaveLength(4);
    expect(source.prepare('SELECT name FROM sites').all()).toEqual([{ name: 'source' }]);
    expect(source.prepare('SELECT lease_token FROM analytics_projection_checkpoints').get()).toEqual({ lease_token: 'other' });
  } finally {
    source.close();
    await switchRuntimeDatabase('sqlite', '', false);
  }
});

it.each(['switch', 'migration', 'seed'])('恢复出厂在 %s 失败时保留同库数据和登录凭据，不重放', async (phase) => {
  const { db, schema } = database;
  const { performFactoryReset } = await import('./factoryResetService.js');
  await db.insert(schema.sites).values({ name: 'keep', url: 'https://example.test', platform: 'new-api' }).run();
  await db.insert(schema.settings).values({ key: 'auth_token', value: '"fixture-token"' }).run();
  const fail = () => { throw new Error('fixture failure'); };
  const switchRuntimeDatabase = vi.fn(database.switchRuntimeDatabase);
  if (phase === 'switch') switchRuntimeDatabase.mockImplementationOnce(fail);
  if (phase === 'migration') vi.spyOn(await import('../db/sqliteMigrations.js'), 'runSqliteMigrations').mockImplementationOnce(fail);
  const ensureDefaultSitesSeeded = vi.fn(async () => fail());
  await expect(performFactoryReset({ switchRuntimeDatabase, ensureDefaultSitesSeeded })).rejects.toThrow('fixture failure');
  expect(switchRuntimeDatabase).toHaveBeenCalledTimes(1);
  expect(ensureDefaultSitesSeeded).toHaveBeenCalledTimes(phase === 'seed' ? 1 : 0);
  expect(await db.select().from(schema.settings).all()).toEqual([{ key: 'auth_token', value: '"fixture-token"' }]);
  expect(await db.select().from(schema.sites).get()).toMatchObject({ name: 'keep' });
  expect(config.workspaceName).toBe('before');
});

it('维护命令要求确认，统计租约冲突不会触发重置', async () => {
  const { db, schema } = database;
  const input = { action: 'factory-reset' };
  await expect(settings.runAdminMaintenance(input)).rejects.toMatchObject({ statusCode: 400 });
  await db.insert(schema.analyticsProjectionCheckpoints).values({
    projectorKey: 'usage-aggregates-v1', leaseToken: 'held', leaseOwner: 'other', leaseExpiresAt: '2099-01-01T00:00:00.000Z',
  }).run();
  await expect(settings.runAdminMaintenance({ ...input, confirmed: true })).rejects.toMatchObject({ statusCode: 409 });
  expect(config.workspaceName).toBe('before');
});

it('清理缓存失败时事务回滚且不调度，提交后重建入队失败也保留删除计数', async () => {
  const { db, schema } = database;
  const workflow = await import('./routeRefreshWorkflow.js');
  const queue = vi.spyOn(workflow, 'queueModelRefreshAndRouteRebuild').mockImplementation(() => { throw new Error('private'); });
  const { lastInsertRowid: siteId } = await db.insert(schema.sites).values({ name: 'fixture', url: 'https://example.test', platform: 'new-api' }).run();
  const { lastInsertRowid: accountId } = await db.insert(schema.accounts).values({ siteId, accessToken: 'fixture' }).run();
  await db.insert(schema.modelAvailability).values({ accountId, modelName: 'fixture' }).run();
  await db.insert(schema.tokenRoutes).values({ modelPattern: 'fixture' }).run();
  await db.run(sql`CREATE TRIGGER deny_clear BEFORE DELETE ON token_routes BEGIN SELECT RAISE(ABORT, 'private'); END`);
  const input = { action: 'clear-cache', confirmed: true };
  try {
    await expect(settings.runAdminMaintenance(input)).rejects.toMatchObject({ statusCode: 500 });
    expect(queue).not.toHaveBeenCalled();
    expect(await db.select().from(schema.modelAvailability).all()).toHaveLength(1);
  } finally { await db.run(sql`DROP TRIGGER deny_clear`); }
  expect(await settings.runAdminMaintenance(input)).toMatchObject({ deletedModelAvailability: 1, deletedTokenRoutes: 1, rebuild: null });
  expect(queue).toHaveBeenCalledTimes(1);
});

it('同一时间只能执行一条维护命令，清理统计只写一次事件', async () => {
  const { db, schema } = database;
  await db.insert(schema.proxyLogs).values({ status: 'success' }).run();
  const input = { action: 'clear-usage', confirmed: true };
  const first = settings.runAdminMaintenance(input);
  await expect(settings.runAdminMaintenance(input)).rejects.toMatchObject({ statusCode: 409 });
  expect(await first).toMatchObject({ deletedProxyLogs: 1 });
  expect(await db.select().from(schema.events).all()).toHaveLength(1);
});

it('导入在提交前检查两个段，导出和回执隔离管理员令牌及选库字段', async () => {
  const { db, schema } = database;
  const { upsertSetting } = await import('../db/upsertSetting.js');
  await upsertSetting('auth_token', 'private');
  await upsertSetting('db_url', 'private');
  await expect(backup.exportAdminBackup({ type: 'unknown' })).rejects.toMatchObject({ statusCode: 400 });
  const file = await backup.exportAdminBackup({ type: 'all' });
  expect(JSON.stringify(file)).not.toContain('private');
  await db.insert(schema.sites).values({ name: 'keep', url: 'https://example.test', platform: 'new-api' }).run();
  for (const preferences of [{ settings: 'bad' }, { settings: [{ key: 'smtp_port', value: -1 }] }]) {
    await expect(backup.importAdminBackup({ data: { ...file, preferences } })).rejects.toMatchObject({ statusCode: 400 });
    expect(await db.select().from(schema.sites).get()).toMatchObject({ name: 'keep' });
  }
  const result = await backup.importAdminBackup({ data: {
    timestamp: 123, type: 'preferences', preferences: { settings: [
      { key: 'auth_token', value: 'blocked' }, { key: 'DB_URL', value: 'blocked' }, { key: 'smtp_pass', value: 'private-import' },
    ] },
  } });
  expect(result.committedSections).toEqual(['preferences']);
  expect(config.smtpPass).toBe('private-import');
  expect(config.protocolRoutingMode).toBe('strict');
  expect(JSON.stringify(result)).not.toContain('private');
  expect(JSON.stringify(await db.select().from(schema.settings).all())).not.toContain('blocked');
});

it('账号段已提交时，设置段失败保留明确回执并只触发一次刷新', async () => {
  const workflow = await import('./routeRefreshWorkflow.js');
  const queue = vi.spyOn(workflow, 'queueModelRefreshAndRouteRebuild').mockImplementation(() => { throw new Error('private-driver-detail'); });
  const data = await backup.exportAdminBackup({});
  await failSetting('balance_cny_per_usd', async () => {
    const result = await backup.importAdminBackup({ data });
    expect(result).toMatchObject({
      outcome: 'partial', committedSections: ['accounts'], sectionResults: { accounts: 'committed', preferences: 'failed' }, routeRefresh: null,
    });
    expect(JSON.stringify(result)).not.toContain('private-driver-detail');
  });
  expect(queue).toHaveBeenCalledTimes(1);
});

it('WebDAV 写失败不会重发，远端错误正文不进入同步状态', async () => {
  const put = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('private-password', { status: 502 }));
  const saved = await backup.saveAdminWebdav({
    enabled: true, fileUrl: 'http://127.0.0.1/backup', username: 'admin', password: 'private-password', exportType: 'preferences',
  });
  expect(saved.config.hasPassword).toBe(true);
  await expect(backup.exportAdminWebdav({
    fileUrl: saved.config.fileUrl, username: saved.config.username, exportType: saved.config.exportType,
  })).rejects.toMatchObject({ statusCode: 500 });
  expect(put).toHaveBeenCalledTimes(1);
  expect(put.mock.calls[0][1]).toMatchObject({ method: 'PUT', redirect: 'error' });
  const state = await backup.readAdminWebdav();
  expect(state.state.lastError).toContain('502');
  expect(JSON.stringify([saved, state])).not.toContain('private-password');
  expect((await backup.saveAdminWebdav({ clearPassword: true })).config.hasPassword).toBe(false);
});

it('WebDAV 上传已成功时，本地状态写入失败不会造成第二次 PUT', async () => {
  const put = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(null, { status: 201 }));
  await expect(backup.saveAdminWebdav({ enabled: true, fileUrl: 'invalid' })).rejects.toMatchObject({ statusCode: 400 });
  const target = { fileUrl: 'http://127.0.0.1/backup', username: '', exportType: 'preferences' };
  await backup.saveAdminWebdav({ ...target, enabled: true, password: 'private' });
  expect((await backup.saveAdminWebdav({ password: '' })).config.hasPassword).toBe(true);
  await failSetting('backup_webdav_state_v1', async () => {
    await expect(backup.exportAdminWebdav(target)).resolves.toMatchObject({ exportType: 'preferences', stateSaved: false });
  });
  expect(put).toHaveBeenCalledTimes(1);
});

it('WebDAV 导入只读一次，时间戳写入失败仍回传已提交段，隔离密码和原始配置', async () => {
  const target = { fileUrl: 'http://127.0.0.1/backup', username: '', exportType: 'all' };
  await backup.saveAdminWebdav({ ...target, enabled: true, password: 'private' });
  const get = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({
    timestamp: 123, type: 'preferences', preferences: { settings: [{ key: 'smtp_pass', value: 'private' }] },
  }));
  await failSetting('backup_webdav_state_v1', async () => {
    const result = await backup.importAdminWebdav(target);
    expect(result).toMatchObject({ committedSections: ['preferences'], warningCount: 1 });
    expect(JSON.stringify(result)).not.toMatch(/private|appliedSettings/);
  });
  expect(config.smtpPass).toBe('private');
  expect(get).toHaveBeenCalledTimes(1);
  expect(get.mock.calls[0][1]).toMatchObject({ method: 'GET', redirect: 'error' });
});

it('系统代理连接测试区分可达和 HTTP 成功，嵌套错误与返回值不暴露代理凭据', async () => {
  withConfig({ systemProxyUrl: 'http://user:private@127.0.0.1:8080' });
  await expect(settings.testSystemProxy({ proxyUrl: 'invalid' })).rejects.toMatchObject({ statusCode: 400 });
  fetchMock.mockResolvedValueOnce(new Response(null, { status: 503 }));
  const result = await settings.testSystemProxy({});
  expect(result).toMatchObject({ reachable: true, ok: false, statusCode: 503 });
  expect(JSON.stringify(result)).not.toContain('private');
  fetchMock.mockRejectedValueOnce(new Error('fetch failed', { cause: new Error('ECONNREFUSED private') }));
  await expect(settings.testSystemProxy({})).rejects.toMatchObject({ statusCode: 502, message: expect.stringMatching(/连接被拒绝(?!.*private)/) });
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

it('只向指定通知渠道发一次，部分成功和未配置要单独报告', async () => {
  const notify = await import('./notifyService.js');
  const send = vi.spyOn(notify, 'sendNotification').mockResolvedValue({
    attempted: 2, succeeded: 1, failed: 1, failedChannels: ['smtp'], channels: [], throttled: false,
  });
  await expect(settings.testNotification({ channel: 'invalid' })).rejects.toMatchObject({ statusCode: 400 });
  expect(await settings.testNotification({})).toMatchObject({ success: false, anySucceeded: true });
  send.mockResolvedValue({ attempted: 0, succeeded: 0, failed: 0, failedChannels: [], channels: [], throttled: false });
  expect(await settings.testNotification({ channel: 'smtp' })).toMatchObject({ success: false, anySucceeded: false });
  expect(send).toHaveBeenLastCalledWith(expect.any(String), expect.any(String), 'info', {
    channels: ['smtp'], bypassThrottle: true, manualTest: true,
  });
  expect(send).toHaveBeenCalledTimes(2);
});
