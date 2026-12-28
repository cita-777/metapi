import { createHmac, randomBytes } from 'node:crypto';
import {
  USAGE_LOG_EXPORT_LIMIT, USAGE_LOG_EXPORT_WINDOW_MS, billingDetailsSchema, recordIdSchema, usageLogDetailSchema,
  usageLogExportMetadataSchema, usageLogExportSchema, usageLogFilterSchema, usageLogPageSchema,
  usageLogQuerySchema, usageLogSnapshotSchema, usageLogSummaryResultSchema,
  type UsageLog, type UsageLogExport, type UsageLogFilter, type UsageLogPage, type UsageLogQuery,
  type UsageLogSummary, type UsageLogSummaryResult,
} from '../../shared/adminDataContract.js';
import { usageInteger } from '../db/usageInteger.js';
import { AdminDataError, sanitizeDisplayText, utcSecondBoundary, wallClockFormatter, withAdminDataErrors } from './adminDataSupport.js';
import { toRoundedMicroNumber } from './statsShared.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { and, asc, desc, eq, getTableColumns, gt, gte, isNull, like, lt, lte, or, sql, type SQL } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { proxyLogSearchText } from '../db/proxyLogSearch.js';
import type {
  InsightLogQuery,
  InsightLogsResponse,
} from '../shared/routingInsights.js';
import { parseProxySourceSnapshot } from './proxySourceSnapshot.js';
import { parseProxyLogBillingDetails } from './proxyLogStore.js';
import { projectProxyLogMessage } from './proxyLogMessage.js';
import {
  getResolvedTimeZone,
  parseStoredUtcDateTime,
} from './localTimeService.js';

export const INSIGHT_LOG_EXPORT_LIMIT = USAGE_LOG_EXPORT_LIMIT;

export class InsightLogExportError extends AdminDataError {
  constructor(message: string) {
    super('EXPORT_REJECTED', message);
    this.name = 'InsightLogExportError';
  }
}

function snapshotNumber(key: 'siteId' | 'accountId' | 'accountIdentityRevision') {
  const snapshot = schema.proxyLogs.sourceSnapshot;
  if (runtimeDbDialect === 'postgres') return sql`(${snapshot}->>${key})::integer`;
  const path = `$.${key}`;
  if (runtimeDbDialect === 'mysql') return sql`json_extract(${snapshot}, ${path})`;
  return sql`case when json_valid(${snapshot}) then json_extract(${snapshot}, ${path}) end`;
}

function historicalAccountJoin() {
  return and(
    eq(schema.accounts.id, schema.proxyLogs.accountId),
    sql`${schema.accounts.identityRevision} = ${snapshotNumber('accountIdentityRevision')}`,
  );
}

export function buildInsightLogFilter(query: UsageLogFilter): SQL | undefined {
  const filters: SQL[] = [];
  if (query.maxId !== undefined) filters.push(lte(schema.proxyLogs.id, query.maxId));
  if (query.status && query.status !== 'all')
    filters.push(eq(schema.proxyLogs.status, query.status));
  if (query.accountId) filters.push(sql`coalesce(${snapshotNumber('accountId')}, ${schema.proxyLogs.accountId}) = ${query.accountId}`);
  if (query.siteId) filters.push(sql`${snapshotNumber('siteId')} = ${query.siteId}`);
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
    filters.push(gte(schema.proxyLogs.createdAt, utcSecondBoundary(query.from)));
  if (query.to)
    filters.push(lt(schema.proxyLogs.createdAt, utcSecondBoundary(query.to)));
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
    siteName: sanitizeDisplayText(source?.siteName ?? null),
    platform: source ? sanitizeDisplayText(normalizePlatformAlias(source.platform)) : null,
  };
}

// 保留同一进程内的重试关联，不把客户端会话标识交给浏览器。
const correlationKey = randomBytes(32);
function displayMessage(message: string | null) {
  if (!message) return message;
  return message.split(/(\[session:[^\]]+\])/gi).map(part => {
    if (!/^\[session:/i.test(part)) return sanitizeDisplayText(part);
    const session = part.slice(9, -1);
    const alias = createHmac('sha256', correlationKey).update(session).digest('hex').slice(0, 24);
    return `[session:${alias}]`;
  }).join('');
}

const { billingDetails, ...listFields } = getTableColumns(schema.proxyLogs);
type StoredLog = typeof schema.proxyLogs.$inferSelect;
type LogRow = Omit<StoredLog, 'billingDetails'> & { billingDetails?: string | null };

export function projectInsightLog(
  log: LogRow,
  username: string | null,
  detail = false,
) {
  const metadata = projectProxyLogMessage(log.errorMessage);
  return {
    id: log.id,
    createdAt: log.createdAt,
    routeId: log.routeId,
    channelId: log.channelId,
    ...projectInsightSource(log),
    downstreamApiKeyId: log.downstreamApiKeyId,
    modelRequested: sanitizeDisplayText(log.modelRequested),
    modelActual: sanitizeDisplayText(log.modelActual),
    status: sanitizeDisplayText(log.status),
    httpStatus: log.httpStatus,
    latencyMs: log.latencyMs,
    firstByteLatencyMs: log.firstByteLatencyMs,
    isStream: log.isStream,
    promptTokens: log.promptTokens,
    completionTokens: log.completionTokens,
    totalTokens: log.totalTokens,
    estimatedCost: log.estimatedCost,
    retryCount: log.retryCount,
    accessType: log.accessTypeSnapshot ?? 'unknown' as const,
    terminationReason: log.terminationReason ?? 'unknown' as const,
    username: sanitizeDisplayText(username),
    protocol: metadata.protocol,
    errorMessage: displayMessage(metadata.errorMessage),
    usageSource: metadata.usageSource === 'upstream' || metadata.usageSource === 'self-log'
      || metadata.usageSource === 'unknown' ? metadata.usageSource : null,
    clientFamily: sanitizeDisplayText(log.clientFamily),
    ...(detail ? { billingDetails: billingDetailsSchema.safeParse(parseProxyLogBillingDetails(log.billingDetails)).data ?? null } : {}),
  };
}

type Row = { log: LogRow; username: string | null };

async function freezeScope(client: typeof db, filter: UsageLogFilter, nowMs: number, signal?: AbortSignal) {
  signal?.throwIfAborted();
  if (filter.from && Date.parse(filter.from) >= nowMs) {
    throw new AdminDataError('INVALID_RANGE', '开始时间必须早于结束时间');
  }
  const upper = await client.select({ id: sql`max(${schema.proxyLogs.id})` }).from(schema.proxyLogs).get();
  signal?.throwIfAborted();
  const maxId = Math.min(filter.maxId ?? Infinity, usageInteger(upper?.id ?? 0));
  const to = new Date(Math.min(filter.to ? Date.parse(filter.to) : nowMs, nowMs)).toISOString();
  const snapshot = usageLogSnapshotSchema.parse({ ...filter, maxId, to, timezone: filter.timezone ?? 'UTC' });
  return { snapshot, where: buildInsightLogFilter(snapshot) };
}

async function aggregateLogs(client: typeof db, where: SQL | undefined): Promise<UsageLogSummary> {
  const row = await client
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
    .get();
  const totalCount = usageInteger(row.totalCount);
  const tokenSamples = usageInteger(row.tokenSamples);
  const costSamples = usageInteger(row.costSamples);
  const knownTokens = row.totalTokens == null ? null : usageInteger(row.totalTokens);
  const cost = row.estimatedCost == null ? null : Number(row.estimatedCost);
  if (cost !== null && !Number.isFinite(cost)) throw new RangeError();
  const knownCostUsd = cost === null ? null : toRoundedMicroNumber(cost);
  return {
    totalCount,
    successCount: usageInteger(row.successCount ?? 0),
    failedCount: usageInteger(row.failedCount ?? 0),
    retriedCount: usageInteger(row.retriedCount ?? 0),
    clientAbortCount: usageInteger(row.clientAbortCount ?? 0),
    unknownAccessCount: usageInteger(row.unknownAccessCount ?? 0),
    averageLatencyMs: row.averageLatencyMs == null ? null : Number(row.averageLatencyMs),
    latencySamples: usageInteger(row.latencySamples),
    tokenSamples, knownTokens, unknownTokenCount: totalCount - tokenSamples,
    totalTokens: totalCount === tokenSamples ? knownTokens : null,
    currency: 'USD', costSamples, knownCostUsd, unknownCostCount: totalCount - costSamples,
    estimatedCost: totalCount === costSamples ? knownCostUsd : null,
  };
}

function selectLogs(client: typeof db, where: SQL | undefined, detail = false) {
  const log = detail ? { ...listFields, billingDetails } : listFields;
  return client.select({ log, username: schema.accounts.username })
    .from(schema.proxyLogs)
    .leftJoin(schema.accounts, historicalAccountJoin())
    .where(where);
}

export async function summarizeUsageLogs(input: UsageLogFilter): Promise<UsageLogSummaryResult> {
  const filter = usageLogFilterSchema.parse(input);
  return withAdminDataErrors(async () => {
    const { snapshot, where } = await freezeScope(db, filter, Date.now());
    return usageLogSummaryResultSchema.parse({ snapshot, summary: await aggregateLogs(db, where) });
  });
}

async function readPage(filter: UsageLogFilter, limit: number, offset: number) {
  // 同一次响应中的行和总计也要抵御保留期清理或账号改名。事务在投影和序列化前结束。
  const { snapshot, rows, summary } = await db.transaction(async (tx: typeof db) => {
    const scope = await freezeScope(tx, filter, Date.now());
    const rows: Row[] = await selectLogs(tx, scope.where).orderBy(desc(schema.proxyLogs.createdAt), desc(schema.proxyLogs.id))
      .limit(limit).offset(offset).all();
    return { snapshot: scope.snapshot, rows, summary: await aggregateLogs(tx, scope.where) };
  }, { isolationLevel: 'repeatable read' });
  return {
    snapshot, summary, total: summary.totalCount, limit, offset,
    items: rows.map((row: Row) => projectInsightLog(row.log, row.username)),
  };
}

export async function queryUsageLogs(input: UsageLogQuery): Promise<UsageLogPage> {
  const { limit = 50, offset = 0, ...filter } = usageLogQuerySchema.parse(input);
  return withAdminDataErrors(async () => usageLogPageSchema.parse(await readPage(filter, limit, offset)));
}

// 现有 HTTP 客户端以样本数区分已知小计与未知值。迁移时只需删除这层旧格式转换。
export async function queryInsightLogs(query: InsightLogQuery): Promise<InsightLogsResponse> {
  const { export: exporting, limit = 50, offset = 0, ...filter } = query;
  // 旧列表允许未来起点。复用空快照，确保空页和汇总仍采用相同的口径。
  const scope = filter.from && Date.parse(filter.from) >= Date.now() ? { maxId: 0 } : filter;
  const page = await withAdminDataErrors(() =>
    readPage(scope, exporting ? USAGE_LOG_EXPORT_LIMIT : limit, exporting ? 0 : offset));
  const { summary, items, total } = page;
  return {
    items, total,
    summary: { ...summary, totalTokens: summary.knownTokens ?? 0, estimatedCost: summary.knownCostUsd ?? 0 },
    export: { limit: page.limit, returned: items.length, complete: items.length === total },
    generatedAt: new Date().toISOString(),
  };
}

export async function getInsightLogDetail(id: number) {
  if (!recordIdSchema.safeParse(id).success) return null;
  return withAdminDataErrors(async () => {
    const row: Row | undefined = await selectLogs(db, eq(schema.proxyLogs.id, id), true).get();
    return row ? usageLogDetailSchema.parse(projectInsightLog(row.log, row.username, true)) : null;
  });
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

function csvRow(log: UsageLog, format: (date: Date) => string) {
  const time = parseStoredUtcDateTime(log.createdAt);
  if (!time) throw new InsightLogExportError('日志时间无效，无法完成导出');
  const formatted = log.estimatedCost?.toFixed(6);
  const fields = {
    ...log, createdAt: format(time),
    // 旧记录可能比当前的六位美元精度更细，不能逐行舍入后丢掉可累计的小额费用。
    estimatedCost: Number(formatted) === log.estimatedCost ? formatted : log.estimatedCost,
  };
  const values = [
    ...csvFields.map(field => fields[field]),
    ...protocolCsvFields.map(field => log.protocol?.[field]),
  ];
  return `${values.map(csvCell).join(',')}\r\n`;
}

async function* streamCsv(
  where: SQL | undefined, count: number, timezone: string, signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  const format = wallClockFormatter(timezone, { includeOffset: true });
  yield `\ufeff${[...csvFields, ...protocolCsvFields].join(',')}\r\n`;
  const { createdAt, id } = schema.proxyLogs;
  let cursor: SQL | undefined;
  let remaining = count;
  // 不预取，也不在等待下载端时持有事务或游标。每块使用最后一条记录的原始时间和 ID 继续。
  do {
    signal?.throwIfAborted();
    const size = Math.min(remaining, 1000);
    // 低 ID 事务可能在计数后才提交。尾批多读一行，连原本为空的结果也检查。
    const limit = size === remaining ? size + 1 : size;
    const rows: Row[] = await withAdminDataErrors(() =>
      selectLogs(db, and(where, cursor)).orderBy(asc(createdAt), asc(id)).limit(limit).all());
    signal?.throwIfAborted();
    if (rows.length !== size) throw new InsightLogExportError('日志已变动，请重新查询后导出');
    if (size === 0) return;
    const last = rows[size - 1].log;
    if (!last.createdAt) throw new InsightLogExportError('日志时间无效，无法完成导出');
    cursor = or(gt(createdAt, last.createdAt), and(eq(createdAt, last.createdAt), gt(id, last.id)));
    const release = () => { rows.length = 0; };
    signal?.addEventListener('abort', release, { once: true });
    try {
      for (const row of rows) {
        yield csvRow(projectInsightLog(row.log, row.username), format);
        signal?.throwIfAborted();
      }
    } finally {
      signal?.removeEventListener('abort', release);
    }
    remaining -= size;
  } while (remaining > 0);
  signal?.throwIfAborted();
}

async function openExport(filter: UsageLogFilter, limit: number, nowMs: number, signal?: AbortSignal) {
  if (filter.from && Date.parse(filter.from) >= nowMs) {
    throw new InsightLogExportError('导出时间范围最多为 31 天，请缩小日期范围');
  }
  const { snapshot, where } = await freezeScope(db, filter, nowMs, signal);
  signal?.throwIfAborted();
  const aggregate = await db.select({
    count: sql`count(*)`, first: sql`min(${schema.proxyLogs.createdAt})`,
  }).from(schema.proxyLogs).leftJoin(schema.accounts, historicalAccountJoin()).where(where).get();
  signal?.throwIfAborted();
  const count = usageInteger(aggregate.count);
  const { maxId, to, timezone } = snapshot;
  const from = snapshot.from ?? parseStoredUtcDateTime(aggregate.first)?.toISOString()
    ?? new Date(Date.parse(to) - USAGE_LOG_EXPORT_WINDOW_MS).toISOString();
  if (Date.parse(from) >= Date.parse(to) || Date.parse(to) - Date.parse(from) > USAGE_LOG_EXPORT_WINDOW_MS) {
    throw new InsightLogExportError('导出时间范围最多为 31 天，请缩小日期范围');
  }
  if (count > limit) throw new InsightLogExportError(`筛选结果超过 ${limit} 条，请缩小日期范围后导出`);
  const metadata = usageLogExportMetadataSchema.parse({ maxId, from, to, timezone, count, limit, currency: 'USD' });
  return { ...metadata, csv: streamCsv(where, count, timezone, signal) };
}

export async function prepareUsageLogExport(input: UsageLogExport, signal?: AbortSignal) {
  const { limit = USAGE_LOG_EXPORT_LIMIT, ...filter } = usageLogExportSchema.parse(input);
  return withAdminDataErrors(() => openExport(filter, limit, Date.now(), signal));
}

export async function prepareInsightLogExport(query: InsightLogQuery, nowMs = Date.now()) {
  const { limit: _limit, offset: _offset, export: _export, ...filter } = query;
  const result = await withAdminDataErrors(() =>
    openExport({ ...filter, timezone: getResolvedTimeZone() }, USAGE_LOG_EXPORT_LIMIT, nowMs));
  return { ...result, maximumId: result.maxId };
}
