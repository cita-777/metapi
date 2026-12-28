import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { upsertSetting } from '../db/upsertSetting.js';
import { updateBalanceRefreshCron, updateCheckinSchedule, updateLogCleanupSettings } from './checkinScheduler.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { invalidateSiteProxyCache } from './siteProxy.js';
import { stopProxyLogRetentionService } from './proxyLogRetentionService.js';
import { startModelAvailabilityProbeScheduler, stopModelAvailabilityProbeScheduler } from './modelAvailabilityProbeService.js';
import { startBackgroundTask, waitForBackgroundTaskCompletion } from './backgroundTaskService.js';
import * as routeRefreshWorkflow from './routeRefreshWorkflow.js';
import { getRuntimeSettingsView, getPersistedRuntimeSettingsView, prepareRuntimeSettings, prepareImportedRuntimeSettings, type RuntimeEffect, type RuntimeSettingChange } from './runtimeSettingRegistry.js';

const pendingEffects = new Map<RuntimeEffect, string[]>();
const effects: Record<RuntimeEffect, () => void | Promise<void>> = {
  checkin: () => updateCheckinSchedule({ mode: config.checkinScheduleMode, cronExpr: config.checkinCron, intervalHours: config.checkinIntervalHours }),
  balance: () => updateBalanceRefreshCron(config.balanceRefreshCron),
  cleanup: () => {
    config.logCleanupConfigured = true;
    updateLogCleanupSettings({ cronExpr: config.logCleanupCron, usageLogsEnabled: config.logCleanupUsageLogsEnabled, programLogsEnabled: config.logCleanupProgramLogsEnabled, retentionDays: config.logCleanupRetentionDays });
    stopProxyLogRetentionService();
  },
  proxy: () => invalidateSiteProxyCache(),
  probe: () => {
    if (config.modelAvailabilityProbeEnabled) { startModelAvailabilityProbeScheduler(); return; }
    stopModelAvailabilityProbeScheduler();
  },
  routes: async () => {
    const { task } = startBackgroundTask({ type: 'maintenance', title: '全局模型策略变更后重建路由', dedupeKey: 'refresh-models-and-rebuild-routes' }, async () => routeRefreshWorkflow.refreshModelsAndRebuildRoutes());
    const finished = await waitForBackgroundTaskCompletion(task.id);
    if (!finished || finished.status !== 'succeeded') throw new Error('全局模型策略已保存，路由重建失败');
  },
};

export async function applyRuntimeSettingChanges(changes: RuntimeSettingChange[]) {
  for (const change of changes) change.apply();
  const requestedEffects = [...new Set(changes.flatMap((change) => change.effect ? [change.effect] : []))];
  for (const effect of requestedEffects) {
    try {
      await effects[effect]();
      pendingEffects.delete(effect);
    } catch {
      pendingEffects.set(effect, [...new Set([...(pendingEffects.get(effect) ?? []), ...changes.filter((change) => change.effect === effect).map((change) => change.field)])]);
    }
  }
  const pendingFields = [...pendingEffects.values()].flat();
  return {
    state: pendingFields.length === 0 ? 'applied' as const : 'pending' as const,
    appliedFields: changes.map((change) => change.field).filter((field) => !pendingFields.includes(field)),
    pendingFields,
    restartRequired: pendingFields.length > 0,
  };
}

export async function applyImportedRuntimeSettings(rows: Array<{ key: string; value: unknown }>) {
  return applyRuntimeSettingChanges(prepareImportedRuntimeSettings(rows));
}

export async function readRuntimeSettings(currentAdminIp = '') {
  const pendingFields = [...pendingEffects.values()].flat();
  const values = getRuntimeSettingsView(currentAdminIp);
  const persistedValues = getPersistedRuntimeSettingsView(await db.select().from(schema.settings).all());
  const effectiveValues = Object.fromEntries(Object.entries(values).map(([key,value]) => [key,pendingFields.includes(key) ? null : value]));
  return { ...values, persistedValues, effectiveValues, pendingFields, restartRequired: pendingFields.length > 0 };
}

const writeQueue = { current: Promise.resolve() };

export function saveRuntimeSettings(input: unknown, currentAdminIp: string) {
  return serializeRuntimeSettingsWrite(async () => {
    const changes = prepareRuntimeSettings(input, { currentAdminIp });
    await db.transaction(async (tx: typeof db) => {
      for (const change of changes) await upsertSetting(change.key, change.value, tx);
    });
    const rows = await db.select().from(schema.settings).all();
    const persisted = new Map<string, string | null>(rows.map((row) => [row.key, row.value]));
    const readBack = changes.map((change) => ({ key: change.key, value: JSON.parse(persisted.get(change.key) ?? 'null') as unknown }));
    const application = await applyImportedRuntimeSettings(readBack);
    if (changes.length > 0) {
      try {
        await db.insert(schema.events).values({
          type: 'status',
          title: '运行时设置已更新',
          message: `已更新：${changes.map((change) => change.label).join('、')}`,
          relatedType: 'settings',
          level: application.state === 'applied' ? 'info' : 'warning',
          createdAt: formatUtcSqlDateTime(new Date()),
        }).run();
      } catch { /* 事件记录失败不撤销已提交设置。 */ }
    }
    return {
      ...await readRuntimeSettings(currentAdminIp),
      success: application.state === 'applied',
      persistedFields: changes.map((change) => change.field),
      application,
      message: application.state === 'applied' ? '运行时设置已更新' : '设置已保存，部分运行应用失败；请重试应用或重启服务',
    };
  });
}

export function serializeRuntimeSettingsWrite<T>(operation: () => Promise<T>): Promise<T> {
  const result = writeQueue.current.then(operation);
  writeQueue.current = result.then(() => undefined, () => undefined);
  return result;
}

export function commitImportedRuntimeSettings(rows: Array<{ key: string; value: unknown }>) {
  return serializeRuntimeSettingsWrite(async () => {
    const changes = prepareImportedRuntimeSettings(rows);
    const normalized = new Map(changes.map((change) => [change.key, change.value]));
    const appliedSettings = rows.map((row) => ({ key: row.key, value: normalized.has(row.key) ? normalized.get(row.key) : row.value }));
    await db.transaction(async (tx: typeof db) => {
      for (const row of appliedSettings) await upsertSetting(row.key, row.value, tx);
    });
    const application = await applyRuntimeSettingChanges(changes);
    return { appliedSettings, application };
  });
}

export function retryPendingRuntimeSettings() {
  return serializeRuntimeSettingsWrite(async () => {
    const effectsToRetry = [...pendingEffects.keys()];
    for (const effect of effectsToRetry) {
      try { await effects[effect](); pendingEffects.delete(effect); } catch { /* 保留待生效字段供用户重试。 */ }
    }
    const view = await readRuntimeSettings();
    return { ...view, success: view.pendingFields.length === 0, message: view.pendingFields.length === 0 ? '运行设置已生效' : '设置仍有运行应用失败，请重试或重启服务' };
  });
}
