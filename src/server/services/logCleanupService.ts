import { clearUsageAggregationData, runUsageAggregationProjectionPass, runWithUsageAggregationMaintenance } from './usageAggregationService.js';
import { getInsightProjectionState } from './insightDayProjection.js';
import { upsertSetting } from '../db/upsertSetting.js';
import { and, lt, lte } from 'drizzle-orm';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { normalizeLogCleanupRetentionDays } from '../shared/logCleanupRetentionDays.js';

const DAY_MS = 24 * 60 * 60 * 1000;

export type LogCleanupOptions = {
  usageLogsEnabled?: boolean;
  programLogsEnabled?: boolean;
  retentionDays?: number;
  nowMs?: number;
};

export type LogCleanupResult = {
  enabled: boolean;
  usageLogsEnabled: boolean;
  programLogsEnabled: boolean;
  retentionDays: number;
  cutoffUtc: string | null;
  usageLogsDeleted: number;
  programLogsDeleted: number;
  totalDeleted: number;
};

export function getLogCleanupCutoffUtc(retentionDays: number, nowMs = Date.now()): string | null {
  const normalizedDays = normalizeLogCleanupRetentionDays(retentionDays);
  return formatUtcSqlDateTime(new Date(nowMs - normalizedDays * DAY_MS));
}

export async function cleanupUsageLogs(retentionDays: number, nowMs = Date.now()): Promise<{
  retentionDays: number;
  cutoffUtc: string | null;
  deleted: number;
}> {
  const normalizedDays = normalizeLogCleanupRetentionDays(retentionDays);
  const cutoffUtc = getLogCleanupCutoffUtc(normalizedDays, nowMs);
  if (!cutoffUtc) {
    return {
      retentionDays: normalizedDays,
      cutoffUtc: null,
      deleted: 0,
    };
  }

  await runUsageAggregationProjectionPass();
  const deleted = await runWithUsageAggregationMaintenance(async () => {
    const projection = await getInsightProjectionState();
    if (!projection.complete) throw new Error('统计投影尚未追上日志，暂缓清理以保留历史覆盖');
    const result = await db.delete(schema.proxyLogs)
      .where(and(lt(schema.proxyLogs.createdAt, cutoffUtc), lte(schema.proxyLogs.id, projection.lastId)))
      .run();
    if (result.changes > 0) await upsertSetting('insight_raw_retained_from', cutoffUtc);
    return result.changes;
  });
  return {
    retentionDays: normalizedDays,
    cutoffUtc,
    deleted,
  };
}

export async function clearUsageData(): Promise<{ deletedProxyLogs: number }> {
  return runWithUsageAggregationMaintenance(() => db.transaction(async (tx) => {
    const deletedProxyLogs = (await tx.delete(schema.proxyLogs).run()).changes;
    await clearUsageAggregationData(tx);
    await tx.update(schema.routeChannels).set({
      successCount: 0, failCount: 0, totalLatencyMs: 0, totalCost: 0,
      lastUsedAt: null, lastSelectedAt: null, lastFailAt: null,
      consecutiveFailCount: 0, cooldownLevel: 0, cooldownUntil: null,
    }).run();
    await tx.update(schema.accounts).set({ balanceUsed: 0, updatedAt: new Date().toISOString() }).run();
    return { deletedProxyLogs };
  }));
}

export async function cleanupProgramLogs(retentionDays: number, nowMs = Date.now()): Promise<{
  retentionDays: number;
  cutoffUtc: string | null;
  deleted: number;
}> {
  const normalizedDays = normalizeLogCleanupRetentionDays(retentionDays);
  const cutoffUtc = getLogCleanupCutoffUtc(normalizedDays, nowMs);
  if (!cutoffUtc) {
    return {
      retentionDays: normalizedDays,
      cutoffUtc: null,
      deleted: 0,
    };
  }

  const deleted = (
    await db.delete(schema.events)
      .where(lt(schema.events.createdAt, cutoffUtc))
      .run()
  ).changes;

  return {
    retentionDays: normalizedDays,
    cutoffUtc,
    deleted,
  };
}

export async function cleanupConfiguredLogs(options: LogCleanupOptions = {}): Promise<LogCleanupResult> {
  const usageLogsEnabled = options.usageLogsEnabled ?? config.logCleanupUsageLogsEnabled;
  const programLogsEnabled = options.programLogsEnabled ?? config.logCleanupProgramLogsEnabled;
  const retentionDays = normalizeLogCleanupRetentionDays(
    options.retentionDays ?? config.logCleanupRetentionDays,
    config.logCleanupRetentionDays,
  );
  const nowMs = options.nowMs ?? Date.now();
  const enabled = usageLogsEnabled || programLogsEnabled;
  const cutoffUtc = enabled ? getLogCleanupCutoffUtc(retentionDays, nowMs) : null;

  if (!enabled || !cutoffUtc) {
    return {
      enabled: false,
      usageLogsEnabled,
      programLogsEnabled,
      retentionDays,
      cutoffUtc,
      usageLogsDeleted: 0,
      programLogsDeleted: 0,
      totalDeleted: 0,
    };
  }

  const usageResult = usageLogsEnabled
    ? await cleanupUsageLogs(retentionDays, nowMs)
    : { deleted: 0 };
  const programResult = programLogsEnabled
    ? await cleanupProgramLogs(retentionDays, nowMs)
    : { deleted: 0 };

  return {
    enabled: true,
    usageLogsEnabled,
    programLogsEnabled,
    retentionDays,
    cutoffUtc,
    usageLogsDeleted: usageResult.deleted,
    programLogsDeleted: programResult.deleted,
    totalDeleted: usageResult.deleted + programResult.deleted,
  };
}
