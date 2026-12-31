import { containsModelCredential, sanitizeDisplayText } from './adminDataSupport.js';
import { aggregateRoutingInsights } from '../../shared/routingInsightAggregation.js';
import { and, asc, eq, gte, lt, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import type { DashboardInsightResponse } from '../../shared/routingInsights.js';
import { getMatchingBrandNames } from '../../shared/modelBrand.js';
import { getInsightProjectionState } from './insightDayProjection.js';
import { projectInsightSource } from './proxyLogQueryService.js';
import {
  formatUtcSqlDateTime,
  getResolvedTimeZone,
  parseStoredUtcDateTime,
  toLocalDayKeyFromStoredUtc,
} from './localTimeService.js';

type DashboardRawLog = Pick<typeof schema.proxyLogs.$inferSelect,
  'id' | 'createdAt' | 'modelActual' | 'modelRequested' | 'status' | 'latencyMs' | 'promptTokens' | 'completionTokens' | 'totalTokens' | 'estimatedCost' | 'accessTypeSnapshot' | 'terminationReason' | 'sourceSnapshot' | 'accountId'>;

export const INSIGHT_RAW_ROW_BUDGET = 20_000;

export async function readRoutingInsightSamples(
  scope: 'all' | 'account' | 'oauth',
  nowMs = Date.now(),
): Promise<DashboardInsightResponse> {
  const to = new Date(nowMs).toISOString();
  const from = new Date(nowMs - 48 * 3600000).toISOString();
  const today = toLocalDayKeyFromStoredUtc(to) ?? to.slice(0, 10);
  const dates = Array.from({ length: 364 }, (_, index) =>
    new Date(Date.parse(`${today}T12:00:00Z`) - (363 - index) * 86400000)
      .toISOString()
      .slice(0, 10),
  );
  const [raw, projection, retained, daily, counts]: [
    DashboardRawLog[],
    Awaited<ReturnType<typeof getInsightProjectionState>>,
    { value: string | null } | undefined,
    Array<{
      date: string;
      calls: number;
      spend: number;
      tokens: number;
      tokenSamples: number;
      costSamples: number;
    }>,
    Array<{ access: string | null; count: number; firstAt: string | null }>,
  ] = await Promise.all([
    db
      .select({
        id: schema.proxyLogs.id,
        createdAt: schema.proxyLogs.createdAt,
        modelActual: schema.proxyLogs.modelActual,
        modelRequested: schema.proxyLogs.modelRequested,
        status: schema.proxyLogs.status,
        latencyMs: schema.proxyLogs.latencyMs,
        promptTokens: schema.proxyLogs.promptTokens,
        completionTokens: schema.proxyLogs.completionTokens,
        totalTokens: schema.proxyLogs.totalTokens,
        estimatedCost: schema.proxyLogs.estimatedCost,
        accessTypeSnapshot: schema.proxyLogs.accessTypeSnapshot,
        terminationReason: schema.proxyLogs.terminationReason,
        sourceSnapshot: schema.proxyLogs.sourceSnapshot,
        accountId: schema.proxyLogs.accountId,
      })
      .from(schema.proxyLogs)
      .where(
        and(
          gte(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(from))),
          lt(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(to))),
          scope === 'all' ? undefined : eq(schema.proxyLogs.accessTypeSnapshot, scope),
        ),
      )
      .orderBy(asc(schema.proxyLogs.createdAt), asc(schema.proxyLogs.id))
      .limit(INSIGHT_RAW_ROW_BUDGET + 1)
      .all(),
    getInsightProjectionState(),
    db
      .select()
      .from(schema.settings)
      .where(eq(schema.settings.key, 'insight_raw_retained_from'))
      .get(),
    db
      .select({
        date: schema.insightDayUsage.localDay,
        calls: sql<number>`sum(${schema.insightDayUsage.successCount} + ${schema.insightDayUsage.failedCount} + ${schema.insightDayUsage.retriedCount})`,
        spend: sql<number>`sum(${schema.insightDayUsage.estimatedCost})`,
        tokens: sql<number>`sum(${schema.insightDayUsage.totalTokens})`,
        tokenSamples: sql<number>`sum(${schema.insightDayUsage.totalTokenSamples})`,
        costSamples: sql<number>`sum(${schema.insightDayUsage.costSamples})`,
      })
      .from(schema.insightDayUsage)
      .where(
        and(
          gte(schema.insightDayUsage.localDay, dates[0]),
          scope === 'all' ? undefined : eq(schema.insightDayUsage.accessType, scope),
        ),
      )
      .groupBy(schema.insightDayUsage.localDay)
      .all(),
    db
      .select({
        access: schema.proxyLogs.accessTypeSnapshot,
        count: sql<number>`count(*)`,
        firstAt: sql<string | null>`min(${schema.proxyLogs.createdAt})`,
      })
      .from(schema.proxyLogs)
      .where(
        and(
          gte(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(from))),
          lt(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(to))),
        ),
      )
      .groupBy(schema.proxyLogs.accessTypeSnapshot)
      .all(),
  ]);
  const truncated = raw.length > INSIGHT_RAW_ROW_BUDGET;
  const vendors = new Map<string, string>();
  const samples = raw.slice(0, INSIGHT_RAW_ROW_BUDGET).map((log) => {
    const { accessTypeSnapshot, sourceSnapshot, accountId, ...metrics } = log;
    for (const key of ['modelActual', 'modelRequested'] as const) {
      if (metrics[key] && containsModelCredential(metrics[key])) metrics[key] = null;
    }
    metrics.status = sanitizeDisplayText(metrics.status);
    const model = metrics.modelActual || metrics.modelRequested || '';
    let vendor = vendors.get(model);
    if (vendor === undefined) {
      vendor = getMatchingBrandNames(model)[0] ?? 'unknown';
      vendors.set(model, vendor);
    }
    return {
      ...metrics,
      ...projectInsightSource({ sourceSnapshot, accountId }),
      accessType: accessTypeSnapshot ?? 'unknown' as const,
      terminationReason: log.terminationReason ?? 'unknown' as const,
      vendor,
    };
  });
  const reason: string[] = [];
  const retainedFrom = (() => {
    if (!retained?.value) return null;
    try {
      const value: unknown = JSON.parse(retained.value);
      return typeof value === 'string' ? (parseStoredUtcDateTime(value)?.getTime() ?? null) : null;
    } catch {
      return null;
    }
  })();
  // 启用采集之前没有调用就没有遗漏，新部署的实例头两天都是这种情况。
  const startedAt = projection.startedAt ? Date.parse(projection.startedAt) : Infinity;
  if (counts.some(({ firstAt }) => (parseStoredUtcDateTime(firstAt)?.getTime() ?? Infinity) < startedAt))
    reason.push('窗口起点早于统计采集启用时间');
  if (retainedFrom !== null && retainedFrom > Date.parse(from)) reason.push('原始日志留存不足');
  if (retained && retainedFrom === null) reason.push('日志留存边界未知');
  if (truncated) reason.push(`超过原始日志查询预算 ${INSIGHT_RAW_ROW_BUDGET} 行`);
  const coverageFrom = projection.startedAt
    ? new Date(
        Math.max(
          Date.parse(projection.startedAt),
          retainedFrom ?? Number.NEGATIVE_INFINITY,
          Date.parse(from),
        ),
      ).toISOString()
    : null;
  const dayMap = new Map(daily.map((day) => [day.date, day]));
  const startedDay = projection.startedAt ? toLocalDayKeyFromStoredUtc(projection.startedAt) : null;
  const scopeCounts = { all: 0, account: 0, oauth: 0, unknown: 0 };
  for (const count of counts) {
    const amount = Number(count.count);
    scopeCounts.all += amount;
    if (count.access === 'account') {
      scopeCounts.account += amount;
      continue;
    }
    if (count.access === 'oauth') {
      scopeCounts.oauth += amount;
      continue;
    }
    scopeCounts.unknown += amount;
  }
  return {
    generatedAt: to,
    timezone: getResolvedTimeZone(),
    scope,
    window: { from, to },
    samples,
    scopeCounts,
    coverage: {
      from: coverageFrom,
      to: truncated ? (samples.at(-1)?.createdAt ?? to) : to,
      complete: reason.length === 0,
      // 没有选中通道的失败调用本来就没有渠道，不算缺失。选中过通道的日志都有实际模型，导入备份后丢了账号的旧日志仍要计入。
      unknownAccessCount: samples.filter((row) => row.accessType === 'unknown'
        && !(row.status === 'failed' && row.accountId === null && row.modelActual === null)).length,
      missingUsageCount: samples.filter((row) => row.totalTokens === null).length,
      reason,
      rowBudget: INSIGHT_RAW_ROW_BUDGET,
    },
    calendar: {
      projectedThrough: projection.projectedThrough,
      complete: projection.complete,
      days: dates.map((date) => {
        const day = dayMap.get(date);
        const complete = projection.complete && startedDay !== null && date > startedDay;
        return {
          date,
          complete,
          calls: day ? Number(day.calls) : complete ? 0 : null,
          spend: day ? (Number(day.costSamples) ? Number(day.spend) : null) : complete ? 0 : null,
          tokens: day
            ? Number(day.tokenSamples)
              ? Number(day.tokens)
              : null
            : complete
              ? 0
              : null,
        };
      }),
    },
  };
}

/** HTTP 只发送聚合；原始样本仅供同一服务内计算，禁止在页面重复扫描。 */
export async function readRoutingInsights(scope: 'all' | 'account' | 'oauth', nowMs = Date.now()): Promise<DashboardInsightResponse> {
  const facts = await readRoutingInsightSamples(scope, nowMs);
  return { ...facts, samples: [], aggregates: aggregateRoutingInsights(facts) };
}
