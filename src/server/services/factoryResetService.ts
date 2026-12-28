import { setLegacyPayloadSites } from './payloadRules.js';
import { buildConfig, config } from '../config.js';
import { db, schema, switchRuntimeDatabase } from '../db/index.js';
import { AdminOperationError } from './adminOperationGuard.js';
import { updateBalanceRefreshCron, updateCheckinSchedule, updateLogCleanupSettings } from './checkinScheduler.js';
import { ensureDefaultSitesSeeded } from './defaultSiteSeedService.js';
import { invalidateOriginalContentSites } from './originalContentSites.js';
import { startProxyLogRetentionService } from './proxyLogRetentionService.js';
import { isCurrentDatabase } from './runtimeDatabaseIdentity.js';
import { invalidateSiteProxyCache } from './siteProxy.js';
import { clearUsageAggregationData, serializeUsageAggregationMaintenance } from './usageAggregationService.js';

export const FACTORY_RESET_ADMIN_TOKEN = 'change-me-admin-token';

type FactoryResetDependencies = {
  switchRuntimeDatabase?: typeof switchRuntimeDatabase;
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
  updateCheckinSchedule({
    mode: config.checkinScheduleMode, cronExpr: config.checkinCron, intervalHours: config.checkinIntervalHours,
  });
  updateBalanceRefreshCron(config.balanceRefreshCron);
  updateLogCleanupSettings({
    cronExpr: config.logCleanupCron,
    usageLogsEnabled: config.logCleanupUsageLogsEnabled,
    programLogsEnabled: config.logCleanupProgramLogsEnabled,
    retentionDays: config.logCleanupRetentionDays,
  });
  startProxyLogRetentionService();
}

async function restoreInfrastructureSettings(tx: typeof db, state: PreservedInfrastructureState) {
  // 两边都已在本事务清空 settings，直接写入，避免用目标库方言判断原库的冲突语法。
  try {
    await tx.insert(schema.settings).values([
      { key: 'auth_token', value: JSON.stringify(state.authToken || FACTORY_RESET_ADMIN_TOKEN) },
      { key: 'proxy_token', value: JSON.stringify(state.proxyToken) },
      { key: 'system_proxy_url', value: JSON.stringify(state.systemProxyUrl) },
      { key: 'db_type', value: JSON.stringify(state.dbType) },
      { key: 'db_url', value: JSON.stringify(state.dbUrl) },
      { key: 'db_ssl', value: JSON.stringify(state.dbSsl) },
    ]).run();
  } catch {
    // Drizzle 的错误消息包含整批参数，不能把凭据带到返回错误消息的 HTTP 入口。
    throw new AdminOperationError('OPERATION_FAILED', '写入基础设置失败，请核实重置结果');
  }
}

export async function performFactoryReset(deps: FactoryResetDependencies = {}): Promise<void> {
  const switchRuntimeDatabaseImpl = deps.switchRuntimeDatabase ?? switchRuntimeDatabase;
  const ensureDefaultSitesSeededImpl = deps.ensureDefaultSitesSeeded ?? ensureDefaultSitesSeeded;
  await serializeUsageAggregationMaintenance(async (maintain) => {
    const preserved = captureInfrastructureState();
    const next = initialRuntimeConfig(preserved);
    const sameDatabase = isCurrentDatabase(next.dbType, next.dbUrl, next.dbSsl);
    // 先检查原库租约，初始化目标时不长时间占有原库写锁。
    await maintain(async () => {});

    // switchRuntimeDatabase 在调用这里之前已经完成契约检查和迁移。
    const initializeTarget = () => maintain(async (tx) => {
      await clearAllBusinessData(tx);
      await restoreInfrastructureSettings(tx, next);
      await ensureDefaultSitesSeededImpl(tx);
    });

    // 此后目标已提交。运行配置必须随目标生效，原库清理另行报告，不能重放重置。
    const activateTarget = async (source?: typeof db) => {
      Object.assign(config, next);
      invalidateOriginalContentSites();
      setLegacyPayloadSites([]);
      invalidateSiteProxyCache();
      const warnings: string[] = [];
      try { restartRuntimeSchedulers(); } catch { warnings.push('调度未完全生效，请重启服务'); }

      if (source) {
        try {
          await maintain(async (tx) => {
            await clearAllBusinessData(tx);
            await restoreInfrastructureSettings(tx, preserved);
          }, { database: source, dialect: 'sqlite' });
        } catch {
          warnings.push('请核实原库清理结果');
        }
      }
      if (warnings.length) {
        throw new AdminOperationError('OPERATION_FAILED', `目标库已重置，${warnings.join('。')}`);
      }
    };

    if (sameDatabase) {
      await switchRuntimeDatabaseImpl(next.dbType, next.dbUrl, next.dbSsl);
      await initializeTarget();
      await activateTarget();
    } else {
      await switchRuntimeDatabaseImpl(next.dbType, next.dbUrl, next.dbSsl, { initializeTarget, retireSource: activateTarget });
    }
  });
}
