import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { and, asc, desc, eq, gt, gte, isNull, like, lt, lte, or, sql, type SQL } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { proxyLogSearchText } from '../db/proxyLogSearch.js';
import type {
  InsightLog,
  InsightLogQuery,
  InsightLogSummary,
  InsightLogsResponse,
} from '../shared/routingInsights.js';
import { parseProxySourceSnapshot } from './proxySourceSnapshot.js';
import { parseProxyLogBillingDetails } from './proxyLogStore.js';
import { projectProxyLogMessage } from './proxyLogMessage.js';
import {
  formatUtcSqlDateTime,
  getResolvedTimeZone,
  parseStoredUtcDateTime,
} from './localTimeService.js';

export const INSIGHT_LOG_EXPORT_LIMIT = 10_000;
const EXPORT_MAX_WINDOW_MS = 31 * 24 * 60 * 60 * 1000;

export class InsightLogExportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InsightLogExportError';
  }
}

function snapshotSiteId() {
  if (runtimeDbDialect === 'postgres')
    return sql`(${schema.proxyLogs.sourceSnapshot}->>'siteId')::integer`;
  return sql`json_extract(${schema.proxyLogs.sourceSnapshot}, '$.siteId')`;
}
function snapshotIdentityRevision() {
  if (runtimeDbDialect === 'postgres')
    return sql`(${schema.proxyLogs.sourceSnapshot}->>'accountIdentityRevision')::integer`;
  return sql`json_extract(${schema.proxyLogs.sourceSnapshot}, '$.accountIdentityRevision')`;
}
function snapshotAccountId() {
  if (runtimeDbDialect === 'postgres')
    return sql`coalesce((${schema.proxyLogs.sourceSnapshot}->>'accountId')::integer, ${schema.proxyLogs.accountId})`;
  return sql`coalesce(json_extract(${schema.proxyLogs.sourceSnapshot}, '$.accountId'), ${schema.proxyLogs.accountId})`;
}
function historicalAccountJoin() {
  return and(
    eq(schema.accounts.id, schema.proxyLogs.accountId),
    sql`${schema.accounts.identityRevision} = ${snapshotIdentityRevision()}`,
  );
}

export function buildInsightLogFilter(query: InsightLogQuery): SQL | undefined {
  const filters: SQL[] = [];
  if (query.status && query.status !== 'all')
    filters.push(eq(schema.proxyLogs.status, query.status));
  if (query.accountId) filters.push(sql`${snapshotAccountId()} = ${query.accountId}`);
  if (query.siteId) filters.push(sql`${snapshotSiteId()} = ${query.siteId}`);
  if (query.downstreamApiKeyId)
    filters.push(eq(schema.proxyLogs.downstreamApiKeyId, query.downstreamApiKeyId));
  if (query.clientFamily)
    filters.push(eq(schema.proxyLogs.clientFamily, query.clientFamily));
  if (query.accessType)
    filters.push(
      query.accessType === 'unknown'
        ? isNull(schema.proxyLogs.accessTypeSnapshot)
        : eq(schema.proxyLogs.accessTypeSnapshot, query.accessType),
    );
  if (query.terminationReason)
    filters.push(
      query.terminationReason === 'unknown'
        ? isNull(schema.proxyLogs.terminationReason)
        : eq(schema.proxyLogs.terminationReason, query.terminationReason),
    );
  if (query.from)
    filters.push(gte(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(query.from))));
  if (query.to)
    filters.push(lt(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(query.to))));
  if (query.search?.trim()) {
    const pattern = `%${query.search.trim()}%`;
    const match = or(
      like(schema.proxyLogs.modelRequested, pattern),
      like(schema.proxyLogs.modelActual, pattern),
      // 去掉前缀只会缩小匹配范围。先用原列排除无关行，再校验用户能看到的内容。
      and(
        like(schema.proxyLogs.errorMessage, pattern),
        like(proxyLogSearchText(schema.proxyLogs.errorMessage, runtimeDbDialect), pattern),
      ),
      like(schema.accounts.username, pattern),
      like(schema.proxyLogs.clientFamily, pattern),
    );
    if (match) filters.push(match);
  }
  return and(...filters);
}

export function projectInsightSource(log: Pick<typeof schema.proxyLogs.$inferSelect, 'sourceSnapshot' | 'accountId'>) {
  const source = parseProxySourceSnapshot(log.sourceSnapshot);
  return {
    accountId: source?.accountId ?? log.accountId,
    siteId: source?.siteId ?? null,
    siteName: source?.siteName ?? null,
    platform: source ? normalizePlatformAlias(source.platform) : null,
  };
}

export function projectInsightLog(
  log: typeof schema.proxyLogs.$inferSelect,
  username: string | null,
  detail = false,
): InsightLog {
  const metadata = projectProxyLogMessage(log.errorMessage);
  return {
    id: log.id,
    createdAt: log.createdAt,
    routeId: log.routeId,
    channelId: log.channelId,
    ...projectInsightSource(log),
    downstreamApiKeyId: log.downstreamApiKeyId,
    modelRequested: log.modelRequested,
    modelActual: log.modelActual,
    status: log.status,
    httpStatus: log.httpStatus,
    latencyMs: log.latencyMs,
    firstByteLatencyMs: log.firstByteLatencyMs,
    isStream: log.isStream,
    promptTokens: log.promptTokens,
    completionTokens: log.completionTokens,
    totalTokens: log.totalTokens,
    estimatedCost: log.estimatedCost,
    retryCount: log.retryCount,
    accessType: log.accessTypeSnapshot ?? 'unknown',
    terminationReason: log.terminationReason ?? 'unknown',
    username,
    protocol: metadata.protocol,
    errorMessage: metadata.errorMessage,
    usageSource: metadata.usageSource ?? null,
    clientFamily: log.clientFamily,
    ...(detail ? { billingDetails: parseProxyLogBillingDetails(log.billingDetails) } : {}),
  };
}

export async function queryInsightLogs(query: InsightLogQuery): Promise<InsightLogsResponse> {
  const where = buildInsightLogFilter(query);
  const limit = query.export ? 10_000 : Math.min(100, Math.max(1, query.limit ?? 50));
  const [rows, aggregates]: [
    Array<{ log: typeof schema.proxyLogs.$inferSelect; username: string | null }>,
    Record<string, number | null> | undefined,
  ] = await Promise.all([
    db
      .select({ log: schema.proxyLogs, username: schema.accounts.username })
      .from(schema.proxyLogs)
      .leftJoin(schema.accounts, historicalAccountJoin())
      .where(where)
      .orderBy(desc(schema.proxyLogs.createdAt), desc(schema.proxyLogs.id))
      .limit(limit)
      .offset(query.export ? 0 : Math.max(0, query.offset ?? 0))
      .all(),
    db
      .select({
        totalCount: sql<number>`count(*)`,
        successCount: sql<number>`sum(case when ${schema.proxyLogs.status} = 'success' then 1 else 0 end)`,
        failedCount: sql<number>`sum(case when ${schema.proxyLogs.status} = 'failed' then 1 else 0 end)`,
        retriedCount: sql<number>`sum(case when ${schema.proxyLogs.status} = 'retried' then 1 else 0 end)`,
        clientAbortCount: sql<number>`sum(case when ${schema.proxyLogs.terminationReason} = 'client_abort' then 1 else 0 end)`,
        totalTokens: sql<number>`sum(${schema.proxyLogs.totalTokens})`,
        tokenSamples: sql<number>`count(${schema.proxyLogs.totalTokens})`,
        estimatedCost: sql<number>`sum(${schema.proxyLogs.estimatedCost})`,
        costSamples: sql<number>`count(${schema.proxyLogs.estimatedCost})`,
        averageLatencyMs: sql<number>`avg(${schema.proxyLogs.latencyMs})`,
        latencySamples: sql<number>`count(${schema.proxyLogs.latencyMs})`,
        unknownAccessCount: sql<number>`sum(case when ${schema.proxyLogs.accessTypeSnapshot} is null then 1 else 0 end)`,
      })
      .from(schema.proxyLogs)
      .leftJoin(schema.accounts, historicalAccountJoin())
      .where(where)
      .get(),
  ]);
  const value = (key: string) => Number(aggregates?.[key] ?? 0);
  const summary: InsightLogSummary = {
    totalCount: value('totalCount'),
    successCount: value('successCount'),
    failedCount: value('failedCount'),
    retriedCount: value('retriedCount'),
    clientAbortCount: value('clientAbortCount'),
    totalTokens: value('totalTokens'),
    tokenSamples: value('tokenSamples'),
    estimatedCost: value('estimatedCost'),
    costSamples: value('costSamples'),
    averageLatencyMs:
      aggregates?.averageLatencyMs == null ? null : Number(aggregates.averageLatencyMs),
    latencySamples: value('latencySamples'),
    unknownAccessCount: value('unknownAccessCount'),
  };
  return {
    items: rows.map((row) => projectInsightLog(row.log, row.username)),
    total: summary.totalCount,
    summary,
    export: { limit, returned: rows.length, complete: rows.length === summary.totalCount },
    generatedAt: new Date().toISOString(),
  };
}

export async function getInsightLogDetail(id: number): Promise<InsightLog | null> {
  const row: { log: typeof schema.proxyLogs.$inferSelect; username: string | null } | undefined =
    await db
      .select({ log: schema.proxyLogs, username: schema.accounts.username })
      .from(schema.proxyLogs)
      .leftJoin(schema.accounts, historicalAccountJoin())
      .where(eq(schema.proxyLogs.id, id))
      .get();
  return row ? projectInsightLog(row.log, row.username, true) : null;
}

const csvFields = [
  'id',
  'createdAt',
  'modelRequested',
  'modelActual',
  'status',
  'terminationReason',
  'accessType',
  'accountId',
  'siteId',
  'siteName',
  'latencyMs',
  'promptTokens',
  'completionTokens',
  'totalTokens',
  'estimatedCost',
  'usageSource',
] as const;
const protocolCsvFields = [
  'downstreamProtocol', 'upstreamProtocol', 'upstreamEndpoint', 'downstreamTransport',
  'upstreamTransport', 'converted', 'dispatchCount', 'retryReasons', 'streamEndReason',
] as const;
function csvCell(value: unknown): string {
  const text = String(value ?? '').replace(/^[\t\r\n ]*[=+@-]/, "'$&");
  return `"${text.replaceAll('"', '""')}"`;
}

/** Freeze both time and maximum ID before streaming; new/backdated arrivals cannot enter this export. */
export async function prepareInsightLogExport(query: InsightLogQuery, nowMs = Date.now()) {
  const to = new Date(Math.min(query.to ? Date.parse(query.to) : nowMs, nowMs)).toISOString();
  const upperId = await db
    .select({ id: sql<number>`max(${schema.proxyLogs.id})` })
    .from(schema.proxyLogs)
    .get();
  const maximumId = Number(upperId?.id ?? 0);
  const where = and(buildInsightLogFilter({ ...query, to }), lte(schema.proxyLogs.id, maximumId));
  const aggregate = await db
    .select({
      count: sql<number>`count(*)`,
      first: sql<string>`min(${schema.proxyLogs.createdAt})`,
    })
    .from(schema.proxyLogs)
    .leftJoin(schema.accounts, historicalAccountJoin())
    .where(where)
    .get();
  const count = Number(aggregate?.count ?? 0);
  const from =
    query.from ??
    parseStoredUtcDateTime(aggregate?.first)?.toISOString() ??
    new Date(Date.parse(to) - EXPORT_MAX_WINDOW_MS).toISOString();
  if (
    Date.parse(from) >= Date.parse(to) ||
    Date.parse(to) - Date.parse(from) > EXPORT_MAX_WINDOW_MS
  )
    throw new InsightLogExportError('导出时间范围最多为 31 天，请缩小日期范围');
  if (count > INSIGHT_LOG_EXPORT_LIMIT)
    throw new InsightLogExportError(
      `筛选结果超过 ${INSIGHT_LOG_EXPORT_LIMIT} 条，请缩小日期范围后导出`,
    );
  async function* csv() {
    yield `\ufeff${[...csvFields, ...protocolCsvFields].join(',')}\r\n`;
    const cursor = { createdAt: from, id: 0 };
    for (;;) {
      const rows: Array<{ log: typeof schema.proxyLogs.$inferSelect; username: string | null }> =
        await db
          .select({ log: schema.proxyLogs, username: schema.accounts.username })
          .from(schema.proxyLogs)
          .leftJoin(schema.accounts, historicalAccountJoin())
          .where(
            and(
              where,
              gte(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(from))),
              or(
                gt(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(cursor.createdAt))),
                and(
                  eq(schema.proxyLogs.createdAt, formatUtcSqlDateTime(new Date(cursor.createdAt))),
                  gt(schema.proxyLogs.id, cursor.id),
                ),
              ),
            ),
          )
          .orderBy(asc(schema.proxyLogs.createdAt), asc(schema.proxyLogs.id))
          .limit(1000)
          .all();
      if (!rows.length) return;
      for (const row of rows) {
        const projected = projectInsightLog(row.log, row.username);
        const values = [
          ...csvFields.map((field) => projected[field]),
          ...protocolCsvFields.map((field) => projected.protocol?.[field]),
        ];
        yield `${values.map(csvCell).join(',')}\r\n`;
      }
      const last = rows.at(-1);
      if (!last?.log.createdAt || rows.length < 1000) return;
      cursor.createdAt = parseStoredUtcDateTime(last.log.createdAt)?.toISOString() ?? from;
      cursor.id = last.log.id;
    }
  }
  return {
    csv: csv(),
    count,
    maximumId,
    from,
    to,
    timezone: getResolvedTimeZone(),
    limit: INSIGHT_LOG_EXPORT_LIMIT,
  };
}
