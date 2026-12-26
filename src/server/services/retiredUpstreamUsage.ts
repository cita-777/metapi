import { and, eq, inArray, type Column } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { resolveHistoryOwner, type HistoryOwners, type RetirementIds } from './retiredUpstreamOwnership.js';
import { INSIGHT_PROJECTOR_KEY, createInsightRemoval, type InsightLog } from './insightDayProjection.js';
import { toLocalDayKeyFromStoredUtc } from './localTimeService.js';
import { serializeHistoricalSite } from './proxySourceSnapshot.js';
import {
  accumulateUsageRows, createUsageBuckets, fetchProjectionBatch, modelUsageMetrics,
  siteUsageMetrics, USAGE_PROJECTOR_KEY,
} from './usageAggregationService.js';

type UsageTable = typeof schema.siteDayUsage | typeof schema.siteHourUsage | typeof schema.modelDayUsage;
type UsageRow = Awaited<ReturnType<typeof fetchProjectionBatch>>[number];
type Totals = ReturnType<typeof createUsageBuckets>;
const BATCH = 500;
const EPSILON = 1e-9;

function historicalUsage(owners: HistoryOwners, row: UsageRow) {
  const owner = resolveHistoryOwner(owners, {
    snapshot: row.source ?? row.sourceSnapshot, createdAt: row.createdAt,
    accountId: row.accountId, channelId: row.channelId,
  });
  const siteId = row.source ? row.siteId : owner.siteId ?? (owner.detach ? null : row.siteId);
  return { ...owner, siteId: siteId && owners.sitePlatforms.has(siteId) ? siteId : null };
}

function hasOnlyAccountReference(snapshot: string | null) {
  if (!snapshot) return true;
  const identity = parseRecordOrEmpty(snapshot);
  return typeof identity.accountId === 'number' && Object.keys(identity).length === 1;
}

// 旧投影可能在重绑之前、之后或分批进行。先找出同时涉及保留站点的日期，避免缓存整个日志库的分桶。
async function affectedDays(tx: typeof db, owners: HistoryOwners, through: number) {
  const { ids } = owners;
  const affected = new Map<string, Set<number>>();
  let after = 0;
  while (after < through) {
    const rows = await fetchProjectionBatch(after, BATCH, tx, through);
    for (const row of rows) {
      const { currentSiteId } = row;
      if (!currentSiteId) continue;
      const { siteId, retired } = historicalUsage(owners, row);
      const crossing = retired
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

type CallCounts = Record<'successCalls' | 'failedCalls' | 'totalCalls', number>;
type UsageValues<D extends string, M extends string> = { siteId: number } & CallCounts & Record<D, string> & Record<M, number>;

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
    const remaining = entries.filter(({ siteId }) => !ids.sites.has(siteId));
    if (!remaining.length) continue;
    // 汇总减去两侧仍有明细的部分，才是整个分组最多可能保留的历史余量。
    const surplus = Object.fromEntries(metrics.map((field) => [field, entries.reduce((sum, { row, key }) =>
      sum + (row?.[field] ?? 0) - (original.get(key)?.[field] ?? 0), 0)])) as Record<M, number> & CallCounts;
    if (metrics.some((field) => surplus[field] < -EPSILON)) continue;
    if (surplus.totalCalls !== surplus.successCalls + surplus.failedCalls) continue;
    const complete = metrics.every((field) => surplus[field] <= EPSILON);
    const coversOriginal = entries.every(({ key, row }) =>
      metrics.every((field) => (row?.[field] ?? 0) + EPSILON >= (original.get(key)?.[field] ?? 0)));
    // 多个保留站点都可能承接过旧请求时，不能把无法定位的余量分摊或重复加到每个站点。
    if (!complete && !coversOriginal && remaining.length > 1) continue;
    for (const { row, key } of remaining) {
      const kept = retained.get(key);
      if (!row) {
        if (kept) await tx.insert(table).values(kept).run();
        continue;
      }
      const origin = original.get(key);
      const live = current.get(key);
      // 过期明细的费用、用量和延迟必须跟随整次请求，不能分别按各列裁剪。
      // 混合投影时，先核对成功和失败次数。无法把余量作为整体分配时保留原汇总。
      let includeSurplus = false;
      if (!complete && !coversOriginal) {
        const extra = (field: 'successCalls' | 'failedCalls') => Math.max(0,
          Math.min(surplus[field], row[field] - Math.min(origin?.[field] ?? 0, live?.[field] ?? 0)));
        const count = extra('successCalls') + extra('failedCalls');
        if (count !== 0 && count !== surplus.totalCalls) continue;
        includeSurplus = count > 0;
      }
      const values = Object.fromEntries(metrics.map((field) => {
        const local = coversOriginal ? row[field] - (origin?.[field] ?? 0) : 0;
        const residual = includeSurplus ? surplus[field] : local;
        return [field, Math.max(0, residual) + (kept?.[field] ?? 0)];
      }));
      if (values.totalCalls !== values.successCalls + values.failedCalls || values.latencyCount > values.totalCalls) continue;
      if (metrics.every((field) => Math.abs(values[field] - row[field]) <= EPSILON)) continue;
      if (metrics.every((field) => values[field] <= EPSILON)) await tx.delete(table).where(eq(table.id, row.id)).run();
      else await tx.update(table).set({ ...values, updatedAt: new Date().toISOString() }).where(eq(table.id, row.id)).run();
    }
  }
}

/** 调用方持有维护租约。两个投影的游标可能不同，游标之后的保留记录由正常投影处理。 */
export async function purgeRetiredProxyLogs(tx: typeof db, owners: HistoryOwners) {
  const checkpoint = schema.analyticsProjectionCheckpoints;
  const checkpoints = await tx.select({ key: checkpoint.projectorKey, id: checkpoint.lastProxyLogId })
    .from(checkpoint).where(inArray(checkpoint.projectorKey, [USAGE_PROJECTOR_KEY, INSIGHT_PROJECTOR_KEY])).all();
  const cursors = new Map<string, number>(checkpoints.map(({ key, id }: { key: string; id: number }) => [key, id]));
  const through = cursors.get(USAGE_PROJECTOR_KEY) ?? 0;
  const insightThrough = cursors.get(INSIGHT_PROJECTOR_KEY) ?? 0;
  const removeInsights = createInsightRemoval(tx);
  const affected = await affectedDays(tx, owners, through);
  const original = createUsageBuckets();
  const current = createUsageBuckets();
  const retained = createUsageBuckets();
  let removed = 0;
  let after = 0;
  for (;;) {
    const rows = await fetchProjectionBatch(after, BATCH, tx);
    const deletes: number[] = [];
    const detach = new Map<number | null, number[]>();
    const mixedInsights: InsightLog[] = [];
    for (const row of rows) {
      const { retired: discard, detach: unlink, siteId } = historicalUsage(owners, row);
      if (discard) {
        deletes.push(row.id);
        if (row.id <= insightThrough && (!row.source || !owners.ids.sites.has(row.source.siteId))) mixedInsights.push(row);
      } else if (unlink) {
        // 解除账号关联之前，把能证实的站点留给尚未执行的投影。完整快照保持原样。
        const preservedSite = hasOnlyAccountReference(row.sourceSnapshot) && siteId
          && !owners.ids.sites.has(siteId) ? siteId : null;
        const group = detach.get(preservedSite) ?? [];
        group.push(row.id);
        detach.set(preservedSite, group);
      }
      if (!affected.size || row.id > through) continue;
      const affectedSites = affected.get(toLocalDayKeyFromStoredUtc(row.createdAt) ?? '');
      if (!affectedSites) continue;
      if (siteId && affectedSites.has(siteId)) {
        const historical = { ...row, siteId };
        accumulateUsageRows(original, [historical]);
        if (!discard) accumulateUsageRows(retained, [historical]);
      }
      if (row.currentSiteId && affectedSites.has(row.currentSiteId)) {
        accumulateUsageRows(current, [{ ...row, siteId: row.currentSiteId }]);
      }
    }
    if (mixedInsights.length) await removeInsights(mixedInsights);
    if (deletes.length) await tx.delete(schema.proxyLogs).where(inArray(schema.proxyLogs.id, deletes)).run();
    for (const [siteId, logIds] of detach) {
      const sourceSnapshot = siteId ? serializeHistoricalSite(siteId, owners.sitePlatforms.get(siteId)!) : undefined;
      await tx.update(schema.proxyLogs).set({ accountId: null, channelId: null, sourceSnapshot })
        .where(inArray(schema.proxyLogs.id, logIds)).run();
    }
    removed += deletes.length;
    if (rows.length < BATCH) break;
    after = rows[rows.length - 1].id;
  }
  if (affected.size) {
    const reconcile = <D extends string, M extends string>(
      table: UsageTable & Record<D, Column>, dimensions: D[], metrics: readonly M[],
      pick: (buckets: Totals) => Map<string, UsageValues<D, M>>,
    ) => reconcileBuckets(tx, table, dimensions, metrics, owners.ids, pick(original), pick(current), pick(retained));
    await reconcile(schema.siteDayUsage, ['localDay'], siteUsageMetrics, (b) => b.siteDayMap);
    await reconcile(schema.siteHourUsage, ['bucketStartUtc'], siteUsageMetrics, (b) => b.siteHourMap);
    await reconcile(schema.modelDayUsage, ['localDay', 'model'], modelUsageMetrics, (b) => b.modelDayMap);
  }
  return removed;
}
