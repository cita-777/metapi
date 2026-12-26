import { and, asc, eq, gt, gte, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import {
  formatUtcSqlDateTime,
  getResolvedTimeZone,
  parseStoredUtcDateTime,
  toLocalDayKeyFromStoredUtc,
} from './localTimeService.js';
import { parseProxySourceSnapshot } from './proxySourceSnapshot.js';

export const INSIGHT_PROJECTOR_KEY = 'routing-insights-v1';
export type InsightLog = Pick<typeof schema.proxyLogs.$inferSelect,
  'id' | 'sourceSnapshot' | 'createdAt' | 'accessTypeSnapshot' | 'modelActual' | 'modelRequested'
  | 'status' | 'terminationReason' | 'promptTokens' | 'completionTokens' | 'totalTokens' | 'estimatedCost' | 'latencyMs'>;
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

export function aggregateInsightDays(logs: InsightLog[]): Delta[] {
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

function insightBucket(row: Delta, dates?: string[]) {
  const t = schema.insightDayUsage;
  return and(dates ? inArray(t.localDay, dates) : eq(t.localDay, row.localDay), eq(t.siteIdSnapshot, row.siteIdSnapshot),
    eq(t.platformSnapshot, row.platformSnapshot), eq(t.accessType, row.accessType), eq(t.model, row.model));
}

// 旧检查点只记录创建时区。一次启动可能跨过多次时区调整，按请求时间核对实际存在的分组。
function possibleProjectionDates(created: Date) {
  const hours = [-12, 0, 14];
  return [...new Set(hours.map((offset) => new Date(created.getTime() + offset * 3_600_000).toISOString().slice(0, 10)))];
}

function canSubtract(day: Day, row: Delta) {
  const rest = (key: typeof measures[number]) => day[key] - row[key];
  if (measures.some((key) => rest(key) < -1e-9)) return false;
  const calls = rest('successCount') + rest('failedCount') + rest('retriedCount');
  if (rest('clientAbortCount') > calls) return false;
  return ([
    ['totalTokenSamples', 'totalTokens'], ['promptTokenSamples', 'promptTokens'],
    ['completionTokenSamples', 'completionTokens'], ['costSamples', 'estimatedCost'], ['latencySamples', 'latencySum'],
  ] as const).every(([samples, sum]) => rest(samples) <= calls && (rest(samples) > 0 || Math.abs(rest(sum)) < 1e-9));
}

/**
 * 旧明细没有投影日。只扣能唯一定位的贡献，其他分组在候选日期的余额变化时再核对。
 * 范围限于一次清理事务。跨批次只保留仍有歧义的计量和候选分组，不保存原始请求。
 */
export function createInsightRemoval(tx: typeof db) {
  type Pending = { row: Delta; days: Day[] };
  const table = schema.insightDayUsage;
  const waiting = new Map<number, Set<Pending>>();

  return async (logs: InsightLog[]) => {
    const candidates = new Map<string, Day[]>();
    const changed = new Map<number, Day>();
    const queue = new Set<Pending>();
    for (const log of logs) {
      const created = parseStoredUtcDateTime(log.createdAt);
      if (!created) continue;
      const [row] = aggregateInsightDays([log]);
      if (!row) continue;
      const dates = possibleProjectionDates(created);
      const key = JSON.stringify([dates, row.siteIdSnapshot, row.platformSnapshot, row.accessType, row.model]);
      let days = candidates.get(key);
      if (!days) {
        const matches: Day[] = await tx.select().from(table).where(insightBucket(row, dates)).all();
        days = matches;
        candidates.set(key, days);
      }
      if (days.length) queue.add({ row, days });
    }

    // 同一轮内同一天可能扣回许多次。每轮结束只按最终余额唤醒一次对应的待定项。
    while (queue.size) {
      const changedDays = new Set<number>();
      for (const item of queue) {
        const { row, days } = item;
        const matches = days.map((day) => changed.get(day.id) ?? day).filter((day) => canSubtract(day, row));
        for (const old of days) {
          const group = waiting.get(old.id);
          if (group?.delete(item) && !group.size) waiting.delete(old.id);
        }
        if (matches.length > 1) {
          item.days = matches;
          for (const day of matches) {
            const group = waiting.get(day.id) ?? new Set<Pending>();
            group.add(item);
            waiting.set(day.id, group);
          }
          continue;
        }
        if (!matches.length) continue;
        const day = matches[0];
        for (const field of measures) day[field] = Math.max(0, day[field] - row[field]);
        changed.set(day.id, day);
        changedDays.add(day.id);
      }
      queue.clear();
      for (const id of changedDays) {
        for (const affected of waiting.get(id) ?? []) queue.add(affected);
      }
    }
    for (const day of changed.values()) {
      const id = eq(table.id, day.id);
      if (measures.every((key) => day[key] < 1e-9)) {
        await tx.delete(table).where(id).run();
      } else {
        const values = Object.fromEntries(measures.map((key) => [key, day[key]]));
        await tx.update(table).set({ ...values, updatedAt: new Date().toISOString() }).where(id).run();
      }
    }
  };
}

export type ProjectionWrite = (operation: (tx: typeof db) => Promise<void>) => Promise<void>;

export async function projectInsightDaysUnderUsageLease(maxBatches: number, write: ProjectionWrite): Promise<number> {
  const now = new Date().toISOString();
  const checkpoint = await db
    .select()
    .from(schema.analyticsProjectionCheckpoints)
    .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, INSIGHT_PROJECTOR_KEY))
    .get();
  if (!checkpoint) {
    await write(async (tx) => {
      await tx.insert(schema.analyticsProjectionCheckpoints).values({
        projectorKey: INSIGHT_PROJECTOR_KEY,
        lastProxyLogId: 0,
        timeZone: getResolvedTimeZone(),
        createdAt: now,
        updatedAt: now,
      }).run();
    });
  }
  const cursor = { id: checkpoint?.lastProxyLogId ?? 0 };
  for (let batch = 0; batch < maxBatches; batch += 1) {
    const logs: InsightLog[] = await db
      .select()
      .from(schema.proxyLogs)
      .where(gt(schema.proxyLogs.id, cursor.id))
      .orderBy(asc(schema.proxyLogs.id))
      .limit(1000)
      .all();
    if (!logs.length) break;
    const last = logs.at(-1);
    if (!last) break;
    await write(async (tx) => {
      for (const row of aggregateInsightDays(logs)) {
        const where = insightBucket(row);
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

export async function getInsightProjectionState(database = db) {
  const checkpoint = await database
    .select()
    .from(schema.analyticsProjectionCheckpoints)
    .where(eq(schema.analyticsProjectionCheckpoints.projectorKey, INSIGHT_PROJECTOR_KEY))
    .get();
  const latest = await database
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
