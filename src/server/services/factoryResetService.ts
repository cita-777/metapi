import { setLegacyPayloadSites } from './payloadRules.js';
import { buildConfig, config } from '../config.js';
import { db, schema, switchRuntimeDatabase } from '../db/index.js';
import { upsertSetting } from '../db/upsertSetting.js';
import { AdminOperationError } from './adminOperationGuard.js';
import { updateBalanceRefreshCron, updateCheckinCron, updateLogCleanupSettings } from './checkinScheduler.js';
import { ensureDefaultSitesSeeded } from './defaultSiteSeedService.js';
import { invalidateOriginalContentSites } from './originalContentSites.js';
import { startProxyLogRetentionService } from './proxyLogRetentionService.js';
import { isCurrentDatabase } from './runtimeDatabaseIdentity.js';
import { invalidateSiteProxyCache } from './siteProxy.js';
import { clearUsageAggregationData, runWithUsageAggregationMaintenance } from './usageAggregationService.js';

export const FACTORY_RESET_ADMIN_TOKEN = 'change-me-admin-token';

type FactoryResetDependencies = {
  switchRuntimeDatabase?: typeof switchRuntimeDatabase;
  runSqliteMigrations?: () => Promise<void> | void;
  ensureDefaultSitesSeeded?: typeof ensureDefaultSitesSeeded;
};

type PreservedInfrastructureState = {
  authToken: string;
  proxyToken: string;
  systemProxyUrl: string;
  dbType: 'sqlite' | 'mysql' | 'postgres';
  dbUrl: string;
  dbSsl: boolean;
};

async function clearAllBusinessData(tx: typeof db) {
  await tx.delete(schema.routeChannels).run();
  await tx.delete(schema.tokenModelAvailability).run();
  await tx.delete(schema.modelAvailability).run();
  await tx.delete(schema.proxyLogs).run();
  await clearUsageAggregationData(tx);
  await tx.delete(schema.proxyVideoTasks).run();
  await tx.delete(schema.proxyFiles).run();
  await tx.delete(schema.checkinLogs).run();
  await tx.delete(schema.resourceIdentityOperations).run();
  await tx.delete(schema.accountTokens).run();
  await tx.delete(schema.accounts).run();
  await tx.delete(schema.tokenRoutes).run();
  await tx.delete(schema.sites).run();
  await tx.delete(schema.downstreamApiKeys).run();
  await tx.delete(schema.events).run();
  await tx.delete(schema.settings).run();
}

function captureInfrastructureState(): PreservedInfrastructureState {
  return {
    authToken: config.authToken,
    proxyToken: config.proxyToken,
    systemProxyUrl: config.systemProxyUrl,
    dbType: config.dbType,
    dbUrl: config.dbUrl,
    dbSsl: config.dbSsl,
  };
}

function shouldPreserveExternalRuntime(state: PreservedInfrastructureState): boolean {
  return state.dbType !== 'sqlite' && !!state.dbUrl.trim();
}

function initialRuntimeConfig(preserved: PreservedInfrastructureState) {
  const baseline = buildConfig(process.env);
  baseline.authToken = preserved.authToken || baseline.authToken || FACTORY_RESET_ADMIN_TOKEN;
  baseline.proxyToken = preserved.proxyToken || baseline.proxyToken;
  baseline.systemProxyUrl = preserved.systemProxyUrl || baseline.systemProxyUrl;
  if (shouldPreserveExternalRuntime(preserved)) {
    baseline.dbType = preserved.dbType;
    baseline.dbUrl = preserved.dbUrl;
    baseline.dbSsl = preserved.dbSsl;
  }
  baseline.logCleanupConfigured = false;
  baseline.logCleanupUsageLogsEnabled = baseline.proxyLogRetentionDays > 0;
  baseline.logCleanupProgramLogsEnabled = false;
  baseline.logCleanupRetentionDays = Math.max(1, Math.trunc(baseline.proxyLogRetentionDays || baseline.logCleanupRetentionDays || 30));
  return baseline;
}

function restartRuntimeSchedulers() {
  updateCheckinCron(config.checkinCron);
  updateBalanceRefreshCron(config.balanceRefreshCron);
  updateLogCleanupSettings({
    cronExpr: config.logCleanupCron,
    usageLogsEnabled: config.logCleanupUsageLogsEnabled,
    programLogsEnabled: config.logCleanupProgramLogsEnabled,
    retentionDays: config.logCleanupRetentionDays,
  });
  startProxyLogRetentionService();
  invalidateSiteProxyCache();
}

async function restoreInfrastructureSettings(tx: typeof db, state: PreservedInfrastructureState) {
  await upsertSetting('auth_token', state.authToken || FACTORY_RESET_ADMIN_TOKEN, tx);
  await upsertSetting('proxy_token', state.proxyToken, tx);
  await upsertSetting('system_proxy_url', state.systemProxyUrl, tx);
  await upsertSetting('db_type', state.dbType, tx);
  await upsertSetting('db_url', state.dbUrl, tx);
  await upsertSetting('db_ssl', state.dbSsl, tx);
}

async function runDefaultSqliteMigrations() {
  const migrateModule = await import('../db/migrate.js');
  migrateModule.runSqliteMigrations();
}

export async function performFactoryReset(deps: FactoryResetDependencies = {}): Promise<void> {
  const switchRuntimeDatabaseImpl = deps.switchRuntimeDatabase ?? switchRuntimeDatabase;
  const runSqliteMigrationsImpl = deps.runSqliteMigrations ?? runDefaultSqliteMigrations;
  const ensureDefaultSitesSeededImpl = deps.ensureDefaultSitesSeeded ?? ensureDefaultSitesSeeded;
  const preserved = captureInfrastructureState();

  const next = initialRuntimeConfig(preserved);
  const sameDatabase = isCurrentDatabase(next.dbType, next.dbUrl);
  const connect = (state: PreservedInfrastructureState) => switchRuntimeDatabaseImpl(state.dbType, state.dbUrl, state.dbSsl);
  // 先检查原库租约。目标库未完成连接、迁移、恢复凭据和默认站点前，不能清空原库。
  await runWithUsageAggregationMaintenance(async () => {});
  await connect(next);
  try {
    if (next.dbType === 'sqlite') await runSqliteMigrationsImpl();
    await runWithUsageAggregationMaintenance(async (tx) => {
      await clearAllBusinessData(tx);
      await restoreInfrastructureSettings(tx, next);
      await ensureDefaultSitesSeededImpl(tx);
    });
  } catch (error) {
    if (!sameDatabase) await connect(preserved);
    throw error;
  }

  if (!sameDatabase) {
    // 自定义 SQLite 切回环境默认库时，两库无法共享事务。清原库和重连都不能重放目标库的提交。
    try {
      await connect(preserved);
      try {
        await runWithUsageAggregationMaintenance(async (tx) => {
          await clearAllBusinessData(tx);
          await restoreInfrastructureSettings(tx, preserved);
        });
      } finally {
        await connect(next);
      }
    } catch {
      throw new AdminOperationError('OPERATION_FAILED', '目标库已重置，请核实原库清理结果和当前连接');
    }
  }
  Object.assign(config, next);
  invalidateOriginalContentSites();
  setLegacyPayloadSites([]);
  restartRuntimeSchedulers();
}
