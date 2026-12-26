import { and, eq, inArray, type Column } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { belongsToRetiredUpstream, type RetirementIds } from './retiredUpstreamOwnership.js';
import { INSIGHT_PROJECTOR_KEY, removeProjectedInsightLogs, type InsightLog } from './insightDayProjection.js';
import { toLocalDayKeyFromStoredUtc } from './localTimeService.js';
import {
  accumulateUsageRows, createUsageBuckets, fetchProjectionBatch, modelUsageMetrics,
  siteUsageMetrics, USAGE_PROJECTOR_KEY,
} from './usageAggregationService.js';

type UsageTable = typeof schema.siteDayUsage | typeof schema.siteHourUsage | typeof schema.modelDayUsage;
type UsageRow = Awaited<ReturnType<typeof fetchProjectionBatch>>[number];
type Totals = ReturnType<typeof createUsageBuckets>;
const BATCH = 500;
const EPSILON = 1e-9;

function discardLog(ids: RetirementIds, row: UsageRow) {
  return belongsToRetiredUpstream(ids, row.source ?? row.sourceSnapshot, row.accountId, row.channelId);
}

// 旧投影可能在重绑之前、之后或分批进行。先找出同时涉及保留站点的日期，避免缓存整个日志库的分桶。
async function affectedDays(tx: typeof db, ids: RetirementIds, through: number) {
  const affected = new Map<string, Set<number>>();
  let after = 0;
  while (after < through) {
    const rows = await fetchProjectionBatch(after, BATCH, tx, through);
    for (const row of rows) {
      const { siteId, currentSiteId } = row;
      if (!currentSiteId) continue;
      const crossing = discardLog(ids, row)
        ? !ids.sites.has(currentSiteId)
        : ids.sites.has(currentSiteId) && siteId && !ids.sites.has(siteId);
      if (!crossing) continue;
      const day = toLocalDayKeyFromStoredUtc(row.createdAt);
      if (!day) continue;
      const sites = affected.get(day) ?? new Set<number>();
      sites.add(currentSiteId);
      if (siteId) sites.add(siteId);
      affected.set(day, sites);
    }
    if (rows.length < BATCH) break;
    after = rows[rows.length - 1].id;
  }
  return affected;
}

type UsageValues<D extends string, M extends string> = { siteId: number } & Record<D, string> & Record<M, number>;

// 同一时间与模型下同时核对原站和现站。两侧合计与明细一致时，可按原始站点重新分配。
// 已过保留期的余量只留在其原有站点。若两种时序都无法证明归属，不用一个站点的总量猜测另一个。
async function reconcileBuckets<D extends string, M extends string>(
  tx: typeof db,
  table: UsageTable & Record<D, Column>,
  dimensions: D[],
  metrics: readonly M[],
  ids: RetirementIds,
  original: Map<string, UsageValues<D, M>>,
  current: Map<string, UsageValues<D, M>>,
  retained: Map<string, UsageValues<D, M>>,
) {
  type Row = UsageValues<D, M>;
  const groups = new Map<string, Map<number, string>>();
  for (const [key, row] of [...original, ...current]) {
    const name = JSON.stringify(dimensions.map((field) => row[field]));
    const group = groups.get(name) ?? new Map<number, string>();
    group.set(row.siteId, key);
    groups.set(name, group);
  }
  for (const group of groups.values()) {
    const keys = [...group.values()];
    const sample = original.get(keys[0]) ?? current.get(keys[0])!;
    const where = and(...dimensions.map((field) => eq(table[field], sample[field])));
    const rows: Array<Row & { id: number }> = await tx.select().from(table).where(where).all();
    const stored = new Map(rows.map((row) => [row.siteId, row]));
    const entries = [...group].map(([siteId, key]) => ({ siteId, key, row: stored.get(siteId) }));
    const complete = metrics.every((field) => Math.abs(entries.reduce((sum, { row, key }) =>
      sum + (row?.[field] ?? 0) - (original.get(key)?.[field] ?? 0), 0)) <= EPSILON);
    const covers = (values: typeof original) => entries.every(({ key, row }) =>
      metrics.every((field) => (row?.[field] ?? 0) + EPSILON >= (values.get(key)?.[field] ?? 0)));
    const baseline = complete || covers(original) ? original : covers(current) ? current : null;
    if (!baseline) continue;
    for (const { siteId, row, key } of entries) {
      if (ids.sites.has(siteId)) continue;
      const kept = retained.get(key);
      if (!row) {
        if (kept) await tx.insert(table).values(kept).run();
        continue;
      }
      const values = Object.fromEntries(metrics.map((field) => {
        const residual = complete ? 0 : Math.max(0, row[field] - (baseline.get(key)?.[field] ?? 0));
        return [field, residual + (kept?.[field] ?? 0)];
      }));
      if (metrics.every((field) => Math.abs(values[field] - row[field]) <= EPSILON)) continue;
      if (metrics.every((field) => values[field] <= EPSILON)) await tx.delete(table).where(eq(table.id, row.id)).run();
      else await tx.update(table).set({ ...values, updatedAt: new Date().toISOString() }).where(eq(table.id, row.id)).run();
    }
  }
}

/** 调用方持有维护租约。两个投影的游标可能不同，游标之后的保留记录由正常投影处理。 */
export async function purgeRetiredProxyLogs(tx: typeof db, ids: RetirementIds) {
  const checkpoint = schema.analyticsProjectionCheckpoints;
  const checkpoints = await tx.select({ key: checkpoint.projectorKey, id: checkpoint.lastProxyLogId })
    .from(checkpoint).where(inArray(checkpoint.projectorKey, [USAGE_PROJECTOR_KEY, INSIGHT_PROJECTOR_KEY])).all();
  const cursors = new Map<string, number>(checkpoints.map(({ key, id }: { key: string; id: number }) => [key, id]));
  const through = cursors.get(USAGE_PROJECTOR_KEY) ?? 0;
  const insightThrough = cursors.get(INSIGHT_PROJECTOR_KEY) ?? 0;
  const affected = await affectedDays(tx, ids, through);
  const original = createUsageBuckets();
  const current = createUsageBuckets();
  const retained = createUsageBuckets();
  let removed = 0;
  let after = 0;
  for (;;) {
    const rows = await fetchProjectionBatch(after, BATCH, tx);
    const deletes: number[] = [];
    const mixedInsights: InsightLog[] = [];
    for (const row of rows) {
      const discard = discardLog(ids, row);
      if (discard) {
        deletes.push(row.id);
        if (row.id <= insightThrough && (!row.source || !ids.sites.has(row.source.siteId))) mixedInsights.push(row);
      }
      if (!affected.size || row.id > through) continue;
      const affectedSites = affected.get(toLocalDayKeyFromStoredUtc(row.createdAt) ?? '');
      if (!affectedSites) continue;
      if (row.siteId && affectedSites.has(row.siteId)) {
        accumulateUsageRows(original, [row]);
        if (!discard) accumulateUsageRows(retained, [row]);
      }
      if (row.currentSiteId && affectedSites.has(row.currentSiteId)) {
        accumulateUsageRows(current, [{ ...row, siteId: row.currentSiteId }]);
      }
    }
    if (mixedInsights.length) await removeProjectedInsightLogs(tx, mixedInsights);
    if (deletes.length) await tx.delete(schema.proxyLogs).where(inArray(schema.proxyLogs.id, deletes)).run();
    removed += deletes.length;
    if (rows.length < BATCH) break;
    after = rows[rows.length - 1].id;
  }
  if (affected.size) {
    const reconcile = <D extends string, M extends string>(
      table: UsageTable & Record<D, Column>, dimensions: D[], metrics: readonly M[],
      pick: (buckets: Totals) => Map<string, UsageValues<D, M>>,
    ) => reconcileBuckets(tx, table, dimensions, metrics, ids, pick(original), pick(current), pick(retained));
    await reconcile(schema.siteDayUsage, ['localDay'], siteUsageMetrics, (b) => b.siteDayMap);
    await reconcile(schema.siteHourUsage, ['bucketStartUtc'], siteUsageMetrics, (b) => b.siteHourMap);
    await reconcile(schema.modelDayUsage, ['localDay', 'model'], modelUsageMetrics, (b) => b.modelDayMap);
  }
  return removed;
}
