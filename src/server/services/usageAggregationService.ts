import assert from 'node:assert/strict';
import { errorMessage } from '../shared/errors.js';
import { and, asc, eq, gt, gte, inArray, isNull, lte, or, sql, type Column } from 'drizzle-orm';
import { INSIGHT_PROJECTOR_KEY, projectInsightDaysUnderUsageLease, resetInsightProjectionFromDay, type InsightLog } from './insightDayProjection.js';
import { randomUUID } from 'node:crypto';
import { hostname } from 'node:os';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { fallbackTokenCost } from './modelPricingService.js';
import { parseProxySourceSnapshot } from './proxySourceSnapshot.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import {
  getResolvedTimeZone,
  toLocalDayKeyFromStoredUtc,
  toLocalDayStartUtcFromStoredUtc,
  toLocalHourStartUtcFromStoredUtc,
  type StoredUtcDateTimeInput,
} from './localTimeService.js';
import { clearSnapshotCache } from './snapshotCacheService.js';

export const USAGE_PROJECTOR_KEY = 'usage-aggregates-v1';
const PROJECTION_BATCH_SIZE = 1_000;
const PROJECTION_MAX_BATCHES_PER_PASS = 120;
const PROJECTION_INTERVAL_MS = 5_000;
const PROJECTION_LEASE_MS = 10 * 60_000;

type ProjectionCheckpointRow = typeof schema.analyticsProjectionCheckpoints.$inferSelect;
type ProjectionLease = {
  owner: string;
  token: string;
  expiresAt: string;
};

type ProjectionPassOptions = {
  maxBatches?: number;
};

type ProxyLogProjectionRow = {
  id: number;
  createdAt: StoredUtcDateTimeInput;
  status: string | null;
  latencyMs: number | null;
  totalTokens: number | null;
  estimatedCost: number | null;
  modelActual: string | null;
  modelRequested: string | null;
  siteId: number | null;
};

type SiteDayUsageDeltaRow = {
  localDay: string;
  siteId: number;
  totalCalls: number;
  successCalls: number;
  failedCalls: number;
  totalTokens: number;
  totalSummarySpend: number;
  totalSiteSpend: number;
  totalLatencyMs: number;
  latencyCount: number;
};

type SiteHourUsageDeltaRow = {
  bucketStartUtc: string;
  siteId: number;
  totalCalls: number;
  successCalls: number;
  failedCalls: number;
  totalTokens: number;
  totalSummarySpend: number;
  totalSiteSpend: number;
  totalLatencyMs: number;
  latencyCount: number;
};

type ModelDayUsageDeltaRow = {
  localDay: string;
  siteId: number;
  model: string;
  totalCalls: number;
  successCalls: number;
  failedCalls: number;
  totalTokens: number;
  totalSpend: number;
  totalLatencyMs: number;
  latencyCount: number;
};

export type ProjectionPassResult = {
  processedLogs: number;
  watermarkId: number;
  recomputed: boolean;
};

let projectionTimer: ReturnType<typeof setInterval> | null = null;
let projectionInFlight: Promise<ProjectionPassResult> | null = null;
let maintenanceInFlight: Promise<void> | null = null;

function emptyCheckpoint(): ProjectionCheckpointRow {
  return {
    projectorKey: USAGE_PROJECTOR_KEY,
    timeZone: getResolvedTimeZone(),
    lastProxyLogId: 0,
    watermarkCreatedAt: null,
    recomputeFromId: null,
    recomputeRequestedAt: null,
    recomputeReason: null,
    recomputeStartedAt: null,
    recomputeCompletedAt: null,
    leaseOwner: null,
    leaseToken: null,
    leaseExpiresAt: null,
    lastProjectedAt: null,
    lastSuccessfulAt: null,
    lastError: null,
    createdAt: null,
    updatedAt: null,
  };
}

function normalizeNonNegativeInt(value: unknown): number {
  const numeric = Number(value || 0);
  if (!Number.isFinite(numeric) || numeric <= 0) return 0;
  return Math.round(numeric);
}

function normalizeNonNegativeFloat(value: unknown): number {
  const numeric = Number(value || 0);
  if (!Number.isFinite(numeric) || numeric <= 0) return 0;
  return numeric;
}

function resolveModelName(row: ProxyLogProjectionRow): string {
  return (row.modelActual || row.modelRequested || 'unknown').trim() || 'unknown';
}

function clearAnalyticsSnapshots() {
  clearSnapshotCache('site-stats');
  clearSnapshotCache('dashboard-summary');
  clearSnapshotCache('dashboard-insights');
}

function buildProjectionLeaseOwner() {
  const host = (hostname() || process.env.HOSTNAME || 'local').trim() || 'local';
  return `${host}:${process.pid}`;
}

function buildProjectionLeaseExpiry(nowMs = Date.now()) {
  return new Date(nowMs + PROJECTION_LEASE_MS).toISOString();
}

async function readProjectionCheckpoint(): Promise<ProjectionCheckpointRow> {
  const row = await db
    .select()
    .from(schema.analyticsProjectionCheckpoints)
    .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, USAGE_PROJECTOR_KEY))
    .get();
  return row || emptyCheckpoint();
}

async function ensureProjectionCheckpointExists() {
  const nowIso = new Date().toISOString();
  const values = {
    projectorKey: USAGE_PROJECTOR_KEY,
    timeZone: getResolvedTimeZone(),
    lastProxyLogId: 0,
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  if (runtimeDbDialect === 'mysql') {
    await (db.insert(schema.analyticsProjectionCheckpoints).values(values) as any)
      .onDuplicateKeyUpdate({
        set: {
          projectorKey: sql`${schema.analyticsProjectionCheckpoints.projectorKey}`,
        },
      })
      .run();
    return;
  }

  await (db.insert(schema.analyticsProjectionCheckpoints).values(values) as any)
    .onConflictDoNothing({
      target: schema.analyticsProjectionCheckpoints.projectorKey,
    })
    .run();
}

async function tryAcquireProjectionLease(): Promise<ProjectionLease | null> {
  await ensureProjectionCheckpointExists();
  const nowIso = new Date().toISOString();
  const lease: ProjectionLease = {
    owner: buildProjectionLeaseOwner(),
    token: randomUUID(),
    expiresAt: buildProjectionLeaseExpiry(),
  };

  const result = await db
    .update(schema.analyticsProjectionCheckpoints)
    .set({
      leaseOwner: lease.owner,
      leaseToken: lease.token,
      leaseExpiresAt: lease.expiresAt,
      updatedAt: nowIso,
    })
    .where(
      and(
        eq(schema.analyticsProjectionCheckpoints.projectorKey, USAGE_PROJECTOR_KEY),
        or(
          isNull(schema.analyticsProjectionCheckpoints.leaseExpiresAt),
          lte(schema.analyticsProjectionCheckpoints.leaseExpiresAt, nowIso),
        ),
      ),
    )
    .run();

  return result.changes > 0 ? lease : null;
}

async function releaseProjectionLease(
  lease: ProjectionLease,
  options?: { error?: unknown },
) {
  const nowIso = new Date().toISOString();
  await db
    .update(schema.analyticsProjectionCheckpoints)
    .set({
      leaseOwner: null,
      leaseToken: null,
      leaseExpiresAt: null,
      lastError: options?.error ? errorMessage(options.error) : null,
      updatedAt: nowIso,
    })
    .where(
      and(
        eq(schema.analyticsProjectionCheckpoints.projectorKey, USAGE_PROJECTOR_KEY),
        eq(schema.analyticsProjectionCheckpoints.leaseToken, lease.token),
      ),
    )
    .run();
}

async function writeProjectionCheckpoint(
  tx: typeof db,
  checkpoint: Partial<ProjectionCheckpointRow> & { lastProxyLogId: number },
) {
  const nowIso = new Date().toISOString();
  const values = {
    projectorKey: USAGE_PROJECTOR_KEY,
    timeZone: checkpoint.timeZone ?? getResolvedTimeZone(),
    lastProxyLogId: Math.max(0, Math.trunc(checkpoint.lastProxyLogId)),
    watermarkCreatedAt: checkpoint.watermarkCreatedAt ?? null,
    recomputeFromId: checkpoint.recomputeFromId ?? null,
    recomputeRequestedAt: checkpoint.recomputeRequestedAt ?? null,
    recomputeReason: checkpoint.recomputeReason ?? null,
    recomputeStartedAt: checkpoint.recomputeStartedAt ?? null,
    recomputeCompletedAt: checkpoint.recomputeCompletedAt ?? null,
    leaseOwner: checkpoint.leaseOwner ?? null,
    leaseToken: checkpoint.leaseToken ?? null,
    leaseExpiresAt: checkpoint.leaseExpiresAt ?? null,
    lastProjectedAt: checkpoint.lastProjectedAt ?? nowIso,
    lastSuccessfulAt: checkpoint.lastSuccessfulAt ?? nowIso,
    lastError: checkpoint.lastError ?? null,
    createdAt: checkpoint.createdAt ?? nowIso,
    updatedAt: nowIso,
  };

  if (runtimeDbDialect === 'mysql') {
    await (tx.insert(schema.analyticsProjectionCheckpoints).values(values) as any)
      .onDuplicateKeyUpdate({
        set: {
          timeZone: values.timeZone,
          lastProxyLogId: values.lastProxyLogId,
          watermarkCreatedAt: values.watermarkCreatedAt,
          recomputeFromId: values.recomputeFromId,
          recomputeRequestedAt: values.recomputeRequestedAt,
          recomputeReason: values.recomputeReason,
          recomputeStartedAt: values.recomputeStartedAt,
          recomputeCompletedAt: values.recomputeCompletedAt,
          leaseOwner: values.leaseOwner,
          leaseToken: values.leaseToken,
          leaseExpiresAt: values.leaseExpiresAt,
          lastProjectedAt: values.lastProjectedAt,
          lastSuccessfulAt: values.lastSuccessfulAt,
          lastError: values.lastError,
          updatedAt: values.updatedAt,
        },
      })
      .run();
    return;
  }

  await (tx.insert(schema.analyticsProjectionCheckpoints).values(values) as any)
    .onConflictDoUpdate({
      target: schema.analyticsProjectionCheckpoints.projectorKey,
      set: {
        timeZone: values.timeZone,
        lastProxyLogId: values.lastProxyLogId,
        watermarkCreatedAt: values.watermarkCreatedAt,
        recomputeFromId: values.recomputeFromId,
        recomputeRequestedAt: values.recomputeRequestedAt,
        recomputeReason: values.recomputeReason,
        recomputeStartedAt: values.recomputeStartedAt,
        recomputeCompletedAt: values.recomputeCompletedAt,
        leaseOwner: values.leaseOwner,
        leaseToken: values.leaseToken,
        leaseExpiresAt: values.leaseExpiresAt,
        lastProjectedAt: values.lastProjectedAt,
        lastSuccessfulAt: values.lastSuccessfulAt,
        lastError: values.lastError,
        updatedAt: values.updatedAt,
      },
    })
    .run();
}

type UsageLog = InsightLog & Pick<typeof schema.proxyLogs.$inferSelect, 'accountId' | 'channelId'> & { siteId: number | null };

/** 有来源快照时按请求发出时的站点计量。关联已解除时仍可入账，站点已删除时不套用现在的账号。 */
export async function fetchProjectionBatch(afterId: number, limit: number, database = db, throughId?: number) {
  const rows: UsageLog[] = await database
    .select({
      id: schema.proxyLogs.id,
      accountId: schema.proxyLogs.accountId,
      channelId: schema.proxyLogs.channelId,
      accessTypeSnapshot: schema.proxyLogs.accessTypeSnapshot,
      terminationReason: schema.proxyLogs.terminationReason,
      promptTokens: schema.proxyLogs.promptTokens,
      completionTokens: schema.proxyLogs.completionTokens,
      sourceSnapshot: schema.proxyLogs.sourceSnapshot,
      createdAt: schema.proxyLogs.createdAt,
      status: schema.proxyLogs.status,
      latencyMs: schema.proxyLogs.latencyMs,
      totalTokens: schema.proxyLogs.totalTokens,
      estimatedCost: schema.proxyLogs.estimatedCost,
      modelActual: schema.proxyLogs.modelActual,
      modelRequested: schema.proxyLogs.modelRequested,
      siteId: schema.sites.id,
    })
    .from(schema.proxyLogs)
    .leftJoin(schema.accounts, eq(schema.proxyLogs.accountId, schema.accounts.id))
    .leftJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(gt(schema.proxyLogs.id, afterId), throughId === undefined ? undefined : lte(schema.proxyLogs.id, throughId)))
    .orderBy(asc(schema.proxyLogs.id))
    .limit(limit)
    .all();

  const sources = rows.map((row) => parseProxySourceSnapshot(row.sourceSnapshot));
  const moved = new Set<number>();
  sources.forEach((source, i) => {
    if (source && rows[i].siteId !== source.siteId) moved.add(source.siteId);
  });
  const existing = new Map<number, string>();
  if (moved.size > 0) {
    const sites = await database.select({ id: schema.sites.id, platform: schema.sites.platform })
      .from(schema.sites).where(inArray(schema.sites.id, [...moved])).all();
    for (const site of sites) existing.set(site.id, normalizePlatformAlias(site.platform));
  }
  return rows.map((row, i) => {
    const source = sources[i];
    const currentSiteId = row.siteId;
    const siteId = !source || source.siteId === currentSiteId ? currentSiteId
      : existing.get(source.siteId) === normalizePlatformAlias(source.platform) ? source.siteId : null;
    return { ...row, currentSiteId, siteId, source };
  });
}

export function createUsageBuckets() {
  return {
    siteDayMap: new Map<string, SiteDayUsageDeltaRow>(),
    siteHourMap: new Map<string, SiteHourUsageDeltaRow>(),
    modelDayMap: new Map<string, ModelDayUsageDeltaRow>(),
  };
}

export function accumulateUsageRows(buckets: ReturnType<typeof createUsageBuckets>, rows: ProxyLogProjectionRow[]) {
  const { siteDayMap, siteHourMap, modelDayMap } = buckets;

  for (const row of rows) {
    const siteId = typeof row.siteId === 'number' && row.siteId > 0 ? row.siteId : null;
    if (!siteId) continue;

    const localDay = toLocalDayKeyFromStoredUtc(row.createdAt);
    const bucketStartUtc = toLocalHourStartUtcFromStoredUtc(row.createdAt);
    if (!localDay || !bucketStartUtc) continue;

    const status = row.status?.trim().toLowerCase();
    const isSuccess = status === 'success';
    const totalTokens = normalizeNonNegativeInt(row.totalTokens);
    const latencyMs = normalizeNonNegativeInt(row.latencyMs);
    const latencyCount = latencyMs > 0 ? 1 : 0;
    const measured = normalizeNonNegativeFloat(row.estimatedCost);
    // 汇总和模型统计使用统一的 token 估价。站点成本保留目录计价的兜底口径。
    const spend = measured || totalTokens / 500_000;
    const siteSpend = measured || fallbackTokenCost(totalTokens);
    const model = resolveModelName(row);

    const siteDayKey = `${localDay}:${siteId}`;
    const siteDay = siteDayMap.get(siteDayKey) || {
      localDay,
      siteId,
      totalCalls: 0,
      successCalls: 0,
      failedCalls: 0,
      totalTokens: 0,
      totalSummarySpend: 0,
      totalSiteSpend: 0,
      totalLatencyMs: 0,
      latencyCount: 0,
    };
    siteDay.totalCalls += 1;
    siteDay.successCalls += isSuccess ? 1 : 0;
    siteDay.failedCalls += isSuccess ? 0 : 1;
    siteDay.totalTokens += totalTokens;
    siteDay.totalSummarySpend += spend;
    siteDay.totalSiteSpend += siteSpend;
    siteDay.totalLatencyMs += latencyMs;
    siteDay.latencyCount += latencyCount;
    siteDayMap.set(siteDayKey, siteDay);

    const siteHourKey = `${bucketStartUtc}:${siteId}`;
    const siteHour = siteHourMap.get(siteHourKey) || {
      bucketStartUtc,
      siteId,
      totalCalls: 0,
      successCalls: 0,
      failedCalls: 0,
      totalTokens: 0,
      totalSummarySpend: 0,
      totalSiteSpend: 0,
      totalLatencyMs: 0,
      latencyCount: 0,
    };
    siteHour.totalCalls += 1;
    siteHour.successCalls += isSuccess ? 1 : 0;
    siteHour.failedCalls += isSuccess ? 0 : 1;
    siteHour.totalTokens += totalTokens;
    siteHour.totalSummarySpend += spend;
    siteHour.totalSiteSpend += siteSpend;
    siteHour.totalLatencyMs += latencyMs;
    siteHour.latencyCount += latencyCount;
    siteHourMap.set(siteHourKey, siteHour);

    const modelDayKey = `${localDay}:${siteId}:${model}`;
    const modelDay = modelDayMap.get(modelDayKey) || {
      localDay,
      siteId,
      model,
      totalCalls: 0,
      successCalls: 0,
      failedCalls: 0,
      totalTokens: 0,
      totalSpend: 0,
      totalLatencyMs: 0,
      latencyCount: 0,
    };
    modelDay.totalCalls += 1;
    modelDay.successCalls += isSuccess ? 1 : 0;
    modelDay.failedCalls += isSuccess ? 0 : 1;
    modelDay.totalTokens += totalTokens;
    modelDay.totalSpend += spend;
    modelDay.totalLatencyMs += latencyMs;
    modelDay.latencyCount += latencyCount;
    modelDayMap.set(modelDayKey, modelDay);
  }

}

const commonUsageMetrics = [
  'totalCalls', 'successCalls', 'failedCalls', 'totalTokens', 'totalLatencyMs', 'latencyCount',
] as const;
export const siteUsageMetrics = [...commonUsageMetrics, 'totalSummarySpend', 'totalSiteSpend'] as const;
export const modelUsageMetrics = [...commonUsageMetrics, 'totalSpend'] as const;

type UsageTable = typeof schema.siteDayUsage | typeof schema.siteHourUsage | typeof schema.modelDayUsage;

async function upsertUsageRows<Key extends string, Metric extends string>(
  tx: typeof db,
  updatedAt: string,
  input: {
    table: UsageTable & Record<Key | Metric, Column>;
    rows: Array<Record<Key, string | number> & Record<Metric, number>>;
    conflictKeys: Key[];
    metrics: readonly Metric[];
  },
) {
  const { table, rows, conflictKeys, metrics } = input;
  const target = conflictKeys.map((key) => table[key]);
  for (const row of rows) {
    const insert = tx.insert(table).values({ ...row, updatedAt });
    const set = {
      ...Object.fromEntries(metrics.map((field) => [field, sql`${table[field]} + ${row[field]}`])),
      updatedAt,
    };
    if (runtimeDbDialect === 'mysql') {
      await insert.onDuplicateKeyUpdate({ set }).run();
    } else {
      await insert.onConflictDoUpdate({ target, set }).run();
    }
  }
}

async function applyProjectionBatch(
  checkpoint: ProjectionCheckpointRow,
  rows: ProxyLogProjectionRow[],
): Promise<ProjectionCheckpointRow> {
  const lastRow = rows.at(-1);
  assert(lastRow);

  const delta = createUsageBuckets();
  accumulateUsageRows(delta, rows);
  const updatedAt = new Date().toISOString();
  const nextCheckpoint = {
    ...checkpoint,
    lastProxyLogId: lastRow.id,
    watermarkCreatedAt:
      typeof lastRow.createdAt === 'string'
        ? lastRow.createdAt
        : String(lastRow.createdAt || ''),
    recomputeFromId: checkpoint.recomputeFromId ?? null,
    recomputeRequestedAt: checkpoint.recomputeRequestedAt ?? null,
    leaseExpiresAt: checkpoint.leaseToken ? buildProjectionLeaseExpiry() : checkpoint.leaseExpiresAt,
    lastProjectedAt: updatedAt,
    lastSuccessfulAt: updatedAt,
    lastError: null,
    createdAt: checkpoint.createdAt ?? updatedAt,
  };

  await db.transaction(async (tx) => {
    await upsertUsageRows(tx, updatedAt, {
      table: schema.siteDayUsage, rows: [...delta.siteDayMap.values()],
      conflictKeys: ['localDay', 'siteId'], metrics: siteUsageMetrics,
    });
    await upsertUsageRows(tx, updatedAt, {
      table: schema.siteHourUsage, rows: [...delta.siteHourMap.values()],
      conflictKeys: ['bucketStartUtc', 'siteId'], metrics: siteUsageMetrics,
    });
    await upsertUsageRows(tx, updatedAt, {
      table: schema.modelDayUsage, rows: [...delta.modelDayMap.values()],
      conflictKeys: ['localDay', 'siteId', 'model'], metrics: modelUsageMetrics,
    });
    await writeProjectionCheckpoint(tx, nextCheckpoint);
  });

  clearAnalyticsSnapshots();
  return {
    ...checkpoint,
    ...nextCheckpoint,
    updatedAt,
  };
}

async function applyPendingRecompute(checkpoint: ProjectionCheckpointRow) {
  const recomputeFromId = normalizeNonNegativeInt(checkpoint.recomputeFromId);
  if (recomputeFromId <= 0) return checkpoint;

  const affectedRow = await db
    .select({
      id: schema.proxyLogs.id,
      createdAt: schema.proxyLogs.createdAt,
    })
    .from(schema.proxyLogs)
    .where(gte(schema.proxyLogs.id, recomputeFromId))
    .orderBy(asc(schema.proxyLogs.id))
    .get();

  if (!affectedRow) {
    const nextCheckpoint = {
      ...checkpoint,
      recomputeFromId: null,
      recomputeRequestedAt: null,
      leaseExpiresAt: checkpoint.leaseToken ? buildProjectionLeaseExpiry() : checkpoint.leaseExpiresAt,
      lastProjectedAt: new Date().toISOString(),
    };
    await db.transaction(async (tx) => {
      await writeProjectionCheckpoint(tx, nextCheckpoint);
    });
    return { ...checkpoint, ...nextCheckpoint };
  }

  const affectedDay = toLocalDayKeyFromStoredUtc(affectedRow.createdAt);
  const affectedDayStartUtc = toLocalDayStartUtcFromStoredUtc(affectedRow.createdAt);
  if (!affectedDay || !affectedDayStartUtc) {
    throw new Error('Failed to resolve recompute boundary for usage aggregates');
  }

  const restartRow = await db
    .select({
      id: schema.proxyLogs.id,
      createdAt: schema.proxyLogs.createdAt,
    })
    .from(schema.proxyLogs)
    .where(gte(schema.proxyLogs.createdAt, affectedDayStartUtc))
    .orderBy(asc(schema.proxyLogs.id))
    .get();

  const restartFromId = restartRow?.id || affectedRow.id;
  const nextCheckpoint = {
    ...checkpoint,
    lastProxyLogId: Math.max(0, restartFromId - 1),
    watermarkCreatedAt: null,
    recomputeFromId: null,
    recomputeRequestedAt: null,
    leaseExpiresAt: checkpoint.leaseToken ? buildProjectionLeaseExpiry() : checkpoint.leaseExpiresAt,
    lastProjectedAt: new Date().toISOString(),
  };

  await db.transaction(async (tx) => {
    await tx.delete(schema.siteDayUsage).where(gte(schema.siteDayUsage.localDay, affectedDay)).run();
    await tx.delete(schema.siteHourUsage).where(gte(schema.siteHourUsage.bucketStartUtc, affectedDayStartUtc)).run();
    await tx.delete(schema.modelDayUsage).where(gte(schema.modelDayUsage.localDay, affectedDay)).run();
    await resetInsightProjectionFromDay(tx, affectedDay, nextCheckpoint.lastProxyLogId);
    await writeProjectionCheckpoint(tx, nextCheckpoint);
  });

  clearAnalyticsSnapshots();
  return { ...checkpoint, ...nextCheckpoint };
}

async function runUsageAggregationProjectionPassImpl(
  options: ProjectionPassOptions = {},
): Promise<ProjectionPassResult> {
  const lease = await tryAcquireProjectionLease();
  if (!lease) {
    const checkpoint = await readProjectionCheckpoint();
    return {
      processedLogs: 0,
      watermarkId: checkpoint.lastProxyLogId,
      recomputed: false,
    };
  }

  try {
    let checkpoint: ProjectionCheckpointRow = {
      ...(await readProjectionCheckpoint()),
      leaseOwner: lease.owner,
      leaseToken: lease.token,
      leaseExpiresAt: lease.expiresAt,
    };
    const hadPendingRecompute = normalizeNonNegativeInt(checkpoint.recomputeFromId) > 0;
    if (hadPendingRecompute) {
      checkpoint = await applyPendingRecompute(checkpoint);
    }

    let processedLogs = 0;
    const maxBatches = Math.max(
      1,
      Math.trunc(options.maxBatches || PROJECTION_MAX_BATCHES_PER_PASS),
    );

    for (let index = 0; index < maxBatches; index += 1) {
      const rows = await fetchProjectionBatch(checkpoint.lastProxyLogId, PROJECTION_BATCH_SIZE);
      if (rows.length <= 0) {
        break;
      }

      checkpoint = await applyProjectionBatch(checkpoint, rows);
      processedLogs += rows.length;

      if (rows.length < PROJECTION_BATCH_SIZE) {
        break;
      }
    }

    await projectInsightDaysUnderUsageLease(maxBatches);
    await releaseProjectionLease(lease);
    return {
      processedLogs,
      watermarkId: checkpoint.lastProxyLogId,
      recomputed: hadPendingRecompute,
    };
  } catch (error) {
    await releaseProjectionLease(lease, { error });
    throw error;
  }
}

export async function runUsageAggregationProjectionPass(
  options: ProjectionPassOptions = {},
): Promise<ProjectionPassResult> {
  while (maintenanceInFlight) await maintenanceInFlight;
  if (projectionInFlight) {
    return projectionInFlight;
  }

  projectionInFlight = runUsageAggregationProjectionPassImpl(options).finally(() => {
    projectionInFlight = null;
  });
  return projectionInFlight;
}

/** 清空和保留期清理共用投影租约，避免已经读取的旧批次在删除后回写。 */
export function runWithUsageAggregationMaintenance<T>(operation: () => Promise<T>): Promise<T> {
  const previousMaintenance = maintenanceInFlight;
  const previousProjection = projectionInFlight;
  const result = (async () => {
    await previousMaintenance;
    try { await previousProjection; } catch { /* 已结束的失败投影不阻止用户清理数据。 */ }
    const lease = await tryAcquireProjectionLease();
    if (!lease) {
      const error = new Error('统计投影正在其他实例运行，请稍后重试清理');
      Object.assign(error, { statusCode: 409 });
      throw error;
    }
    try {
      const value = await operation();
      clearSnapshotCache();
      return value;
    } finally {
      await releaseProjectionLease(lease);
    }
  })();
  const settled = result.then(() => undefined, () => undefined);
  maintenanceInFlight = settled;
  void settled.then(() => { if (maintenanceInFlight === settled) maintenanceInFlight = null; });
  return result;
}

/** 调用方必须持有维护租约，并与原始日志删除处于同一事务。 */
export async function clearUsageAggregationData(database: typeof db) {
  await database.delete(schema.siteDayUsage).run();
  await database.delete(schema.siteHourUsage).run();
  await database.delete(schema.modelDayUsage).run();
  await database.delete(schema.insightDayUsage).run();
  await database.delete(schema.analyticsProjectionCheckpoints)
    .where(inArray(schema.analyticsProjectionCheckpoints.projectorKey, [USAGE_PROJECTOR_KEY, INSIGHT_PROJECTOR_KEY])).run();
  await database.delete(schema.settings).where(eq(schema.settings.key, 'insight_raw_retained_from')).run();
  await database.delete(schema.adminSnapshots).run();
}

export function startUsageAggregationProjectorScheduler() {
  if (projectionTimer) return;
  void runUsageAggregationProjectionPass();
  projectionTimer = setInterval(() => {
    void runUsageAggregationProjectionPass();
  }, PROJECTION_INTERVAL_MS);
}

export async function stopUsageAggregationProjectorScheduler() {
  if (projectionTimer) {
    clearInterval(projectionTimer);
    projectionTimer = null;
  }
  if (projectionInFlight) {
    await projectionInFlight;
  }
}

export async function __resetUsageAggregationProjectorForTests() {
  await stopUsageAggregationProjectorScheduler();
}
