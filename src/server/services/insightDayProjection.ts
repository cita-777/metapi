import { and, asc, eq, gt, gte, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import {
  formatUtcSqlDateTime,
  getResolvedTimeZone,
  toLocalDayKeyFromStoredUtc,
} from './localTimeService.js';
import { parseProxySourceSnapshot } from './proxySourceSnapshot.js';

export const INSIGHT_PROJECTOR_KEY = 'routing-insights-v1';
type Log = typeof schema.proxyLogs.$inferSelect;
type Day = typeof schema.insightDayUsage.$inferSelect;
type Delta = Omit<Day, 'id' | 'updatedAt'>;
const measures = [
  'successCount',
  'failedCount',
  'retriedCount',
  'clientAbortCount',
  'promptTokens',
  'promptTokenSamples',
  'completionTokens',
  'completionTokenSamples',
  'totalTokens',
  'totalTokenSamples',
  'estimatedCost',
  'costSamples',
  'latencySum',
  'latencySamples',
] as const;

export function aggregateInsightDays(logs: Log[]): Delta[] {
  const groups = new Map<string, Delta>();
  for (const log of logs) {
    const localDay = toLocalDayKeyFromStoredUtc(log.createdAt);
    if (!localDay) continue;
    const source = parseProxySourceSnapshot(log.sourceSnapshot);
    const dimensions: Pick<
      Delta,
      'localDay' | 'siteIdSnapshot' | 'platformSnapshot' | 'accessType' | 'model'
    > = {
      localDay,
      siteIdSnapshot: source?.siteId ?? 0,
      platformSnapshot: source?.platform ?? 'unknown',
      accessType: log.accessTypeSnapshot ?? 'unknown',
      model: log.modelActual || log.modelRequested || 'unknown',
    };
    const key = JSON.stringify(dimensions);
    const row: Delta = groups.get(key) ?? {
      ...dimensions,
      successCount: 0,
      failedCount: 0,
      retriedCount: 0,
      clientAbortCount: 0,
      promptTokens: 0,
      promptTokenSamples: 0,
      completionTokens: 0,
      completionTokenSamples: 0,
      totalTokens: 0,
      totalTokenSamples: 0,
      estimatedCost: 0,
      costSamples: 0,
      latencySum: 0,
      latencySamples: 0,
    };
    row.successCount += log.status === 'success' ? 1 : 0;
    row.failedCount += log.status === 'failed' ? 1 : 0;
    row.retriedCount += log.status === 'retried' ? 1 : 0;
    row.clientAbortCount += log.terminationReason === 'client_abort' ? 1 : 0;
    if (log.promptTokens !== null) {
      row.promptTokens += log.promptTokens;
      row.promptTokenSamples += 1;
    }
    if (log.completionTokens !== null) {
      row.completionTokens += log.completionTokens;
      row.completionTokenSamples += 1;
    }
    if (log.totalTokens !== null) {
      row.totalTokens += log.totalTokens;
      row.totalTokenSamples += 1;
    }
    if (log.estimatedCost !== null) {
      row.estimatedCost += log.estimatedCost;
      row.costSamples += 1;
    }
    if (log.latencyMs !== null) {
      row.latencySum += log.latencyMs;
      row.latencySamples += 1;
    }
    groups.set(key, row);
  }
  return [...groups.values()];
}

/** Only usageAggregationService invokes this while holding its existing projector lease. */
export async function projectInsightDaysUnderUsageLease(maxBatches: number): Promise<number> {
  const now = new Date().toISOString();
  const checkpoint = await db
    .select()
    .from(schema.analyticsProjectionCheckpoints)
    .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, INSIGHT_PROJECTOR_KEY))
    .get();
  if (!checkpoint)
    await db
      .insert(schema.analyticsProjectionCheckpoints)
      .values({
        projectorKey: INSIGHT_PROJECTOR_KEY,
        lastProxyLogId: 0,
        timeZone: getResolvedTimeZone(),
        createdAt: now,
        updatedAt: now,
      })
      .run();
  const cursor = { id: checkpoint?.lastProxyLogId ?? 0 };
  for (let batch = 0; batch < maxBatches; batch += 1) {
    const logs: Log[] = await db
      .select()
      .from(schema.proxyLogs)
      .where(gt(schema.proxyLogs.id, cursor.id))
      .orderBy(asc(schema.proxyLogs.id))
      .limit(1000)
      .all();
    if (!logs.length) break;
    const last = logs.at(-1);
    if (!last) break;
    await db.transaction(async (tx) => {
      for (const row of aggregateInsightDays(logs)) {
        const where = and(
          eq(schema.insightDayUsage.localDay, row.localDay),
          eq(schema.insightDayUsage.siteIdSnapshot, row.siteIdSnapshot),
          eq(schema.insightDayUsage.platformSnapshot, row.platformSnapshot),
          eq(schema.insightDayUsage.accessType, row.accessType),
          eq(schema.insightDayUsage.model, row.model),
        );
        const existing: Day | undefined = await tx
          .select()
          .from(schema.insightDayUsage)
          .where(where)
          .get();
        if (!existing) {
          await tx
            .insert(schema.insightDayUsage)
            .values({ ...row, updatedAt: now })
            .run();
          continue;
        }
        const updates = Object.fromEntries(measures.map((key) => [key, existing[key] + row[key]]));
        await tx
          .update(schema.insightDayUsage)
          .set({ ...updates, updatedAt: now })
          .where(eq(schema.insightDayUsage.id, existing.id))
          .run();
      }
      await tx
        .update(schema.analyticsProjectionCheckpoints)
        .set({
          lastProxyLogId: last.id,
          watermarkCreatedAt: last.createdAt,
          lastProjectedAt: now,
          lastSuccessfulAt: now,
          lastError: null,
          updatedAt: now,
        })
        .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, INSIGHT_PROJECTOR_KEY))
        .run();
    });
    cursor.id = last.id;
    if (logs.length < 1000) break;
  }
  return cursor.id;
}

export async function resetInsightProjectionFromDay(
  database: typeof db,
  localDay: string,
  restartId: number,
) {
  await database
    .delete(schema.insightDayUsage)
    .where(gte(schema.insightDayUsage.localDay, localDay))
    .run();
  await database
    .update(schema.analyticsProjectionCheckpoints)
    .set({
      lastProxyLogId: restartId,
      watermarkCreatedAt: null,
      updatedAt: new Date().toISOString(),
    })
    .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, INSIGHT_PROJECTOR_KEY))
    .run();
}

export async function getInsightProjectionState() {
  const checkpoint = await db
    .select()
    .from(schema.analyticsProjectionCheckpoints)
    .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, INSIGHT_PROJECTOR_KEY))
    .get();
  const latest = await db
    .select({ id: sql<number>`max(${schema.proxyLogs.id})` })
    .from(schema.proxyLogs)
    .get();
  return {
    startedAt: checkpoint?.createdAt ?? null,
    projectedThrough: checkpoint?.watermarkCreatedAt ?? null,
    complete: !!checkpoint && (checkpoint.lastProxyLogId ?? 0) >= Number(latest?.id ?? 0),
    lastId: checkpoint?.lastProxyLogId ?? 0,
    generatedAt: formatUtcSqlDateTime(new Date()),
  };
}
