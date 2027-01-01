import { usageCsvRow, usageCsvHeader, wallClockFormatter } from '../../shared/usageCsv.js';
import { createHmac, randomBytes } from 'node:crypto';
import {
  USAGE_LOG_EXPORT_LIMIT, USAGE_LOG_EXPORT_WINDOW_MS, billingDetailsSchema, recordIdSchema, usageLogDetailSchema,
  usageLogExportMetadataSchema, usageLogExportSchema, usageLogFilterSchema, usageLogPageSchema,
  usageLogQuerySchema, usageLogSnapshotSchema, usageLogSummaryResultSchema,
  type UsageLogExport, type UsageLogFilter, type UsageLogPage, type UsageLogQuery,
  type UsageLogStatusCounts, type UsageLogSummary, type UsageLogSummaryResult,
} from '../../shared/adminDataContract.js';
import { usageInteger } from '../db/usageInteger.js';
import { AdminDataError, sanitizeDisplayText, utcMillisecondBoundary, utcSecondBoundary, withAdminDataErrors } from './adminDataSupport.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { and, asc, desc, eq, getTableColumns, gt, gte, isNull, like, lt, lte, or, sql, type SQL } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { proxyLogSearchText } from '../db/proxyLogSearch.js';
import { parseProxySourceSnapshot } from './proxySourceSnapshot.js';
import { parseProxyLogBillingDetails } from './proxyLogStore.js';
import { projectProxyLogMessage } from './proxyLogMessage.js';
import {
  parseStoredUtcDateTime,
} from './localTimeService.js';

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
  if (query.clientAppId) filters.push(eq(schema.proxyLogs.clientAppId, query.clientAppId));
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
  // 快照也要向上取整，否则只有一条边界记录时，导出的起止时间会变成同一毫秒。
  const end = filter.to ? utcMillisecondBoundary(filter.to).getTime() : nowMs;
  const to = new Date(Math.min(end, nowMs)).toISOString();
  const snapshot = usageLogSnapshotSchema.parse({ ...filter, maxId, to, timezone: filter.timezone ?? 'UTC' });
  const { status, terminationReason, ...scope } = snapshot;
  const base = buildInsightLogFilter(scope);
  const selected = buildInsightLogFilter({ status, terminationReason });
  // 状态栏复用选中行的计数，只补算其余行。IS NOT TRUE 也包括历史记录中状态或终止原因缺失的行。
  const remaining = selected && and(sql`(${selected}) is not true`, base);
  return { snapshot, where: and(selected, base), remaining };
}

type LogScope = Awaited<ReturnType<typeof freezeScope>>;

const statusFields = {
  successCount: sql`count(case when ${schema.proxyLogs.status} = 'success' then 1 end)`,
  failedCount: sql`count(case when ${schema.proxyLogs.status} = 'failed' then 1 end)`,
  retriedCount: sql`count(case when ${schema.proxyLogs.status} = 'retried' then 1 end)`,
  clientAbortCount: sql`count(case when ${schema.proxyLogs.terminationReason} = 'client_abort' then 1 end)`,
};

function readStatusCounts(row: Record<keyof UsageLogStatusCounts, unknown>, included?: UsageLogStatusCounts): UsageLogStatusCounts {
  const count = (key: keyof UsageLogStatusCounts) => usageInteger(row[key]) + (included?.[key] ?? 0);
  return {
    successCount: count('successCount'),
    failedCount: count('failedCount'),
    retriedCount: count('retriedCount'),
    clientAbortCount: count('clientAbortCount'),
  };
}

function selectAggregate<F extends Record<string, SQL>>(client: typeof db, scope: LogScope, fields: F) {
  // 只有搜索用户名才需要按日志里的身份代次关联历史账号。
  const logs = client.select(fields).from(schema.proxyLogs);
  return scope.snapshot.search ? logs.leftJoin(schema.accounts, historicalAccountJoin()) : logs;
}

async function aggregateLogs(client: typeof db, scope: LogScope): Promise<UsageLogSummary> {
  const [row] = await selectAggregate(client, scope, {
    ...statusFields,
    totalCount: sql`count(*)`,
    totalTokens: sql`sum(${schema.proxyLogs.totalTokens})`,
    tokenSamples: sql`count(${schema.proxyLogs.totalTokens})`,
    estimatedCost: sql`sum(${schema.proxyLogs.estimatedCost})`,
    costSamples: sql`count(${schema.proxyLogs.estimatedCost})`,
    averageLatencyMs: sql`avg(${schema.proxyLogs.latencyMs})`,
    latencySamples: sql`count(${schema.proxyLogs.latencyMs})`,
    unknownAccessCount: sql`count(case when ${schema.proxyLogs.accessTypeSnapshot} is null then 1 end)`,
  }).where(scope.where).all();
  const totalCount = usageInteger(row.totalCount);
  const tokenSamples = usageInteger(row.tokenSamples);
  const costSamples = usageInteger(row.costSamples);
  const knownTokens = row.totalTokens == null ? null : usageInteger(row.totalTokens);
  const knownCostUsd = row.estimatedCost == null ? null : Number(row.estimatedCost);
  if (knownCostUsd !== null && !Number.isFinite(knownCostUsd)) throw new RangeError();
  return {
    totalCount,
    ...readStatusCounts(row),
    unknownAccessCount: usageInteger(row.unknownAccessCount),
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
    const scope = await freezeScope(db, filter, Date.now());
    return usageLogSummaryResultSchema.parse({ snapshot: scope.snapshot, summary: await aggregateLogs(db, scope) });
  });
}

async function readPage(filter: UsageLogFilter, limit: number, offset: number) {
  // 同一次响应中的行和总计也要抵御保留期清理或账号改名。事务在投影和序列化前结束。
  const { snapshot, rows, summary, statusCounts } = await db.transaction(async (tx: typeof db) => {
    const scope = await freezeScope(tx, filter, Date.now());
    const rows: Row[] = await selectLogs(tx, scope.where)
      .orderBy(desc(schema.proxyLogs.createdAt), desc(schema.proxyLogs.id)).limit(limit).offset(offset).all();
    const summary = await aggregateLogs(tx, scope);
    const statusCounts = scope.remaining
      ? readStatusCounts((await selectAggregate(tx, scope, statusFields).where(scope.remaining).all())[0], summary)
      : readStatusCounts(summary);
    return { snapshot: scope.snapshot, rows, summary, statusCounts };
  }, { isolationLevel: 'repeatable read' });
  return {
    snapshot, summary, statusCounts, total: summary.totalCount, limit, offset,
    items: rows.map((row: Row) => ({
      ...projectInsightLog(row.log, row.username),
      // 账单核对脚本按已知标识精确查询，普通列表不公开客户端标识。
      ...(filter.clientAppId && row.log.clientAppId === filter.clientAppId
        ? { clientAppId: sanitizeDisplayText(row.log.clientAppId) } : {}),
    })),
  };
}

export async function queryUsageLogs(input: UsageLogQuery): Promise<UsageLogPage> {
  const { limit = 50, offset = 0, ...filter } = usageLogQuerySchema.parse(input);
  return withAdminDataErrors(async () => usageLogPageSchema.parse(await readPage(filter, limit, offset)));
}

const familyLabels = new Map([
  ['codex', 'Codex'], ['claude_code', 'Claude Code'], ['gemini_cli', 'Gemini CLI'],
]);

export async function listLogClients() {
  const { clientFamily } = schema.proxyLogs;
  const rows: Array<{ key: string | null }> = await db.selectDistinct({ key: clientFamily }).from(schema.proxyLogs).all();
  return rows.flatMap(({ key }) => {
    if (!key?.trim() || key.trim().toLowerCase() === 'generic' || key.length > 64 || sanitizeDisplayText(key) !== key) return [];
    return [{ key, label: familyLabels.get(key.toLowerCase()) ?? key }];
  }).sort((a, b) => a.label.localeCompare(b.label, 'zh-CN'));
}

export async function getInsightLogDetail(id: number) {
  if (!recordIdSchema.safeParse(id).success) return null;
  return withAdminDataErrors(async () => {
    const row: Row | undefined = await selectLogs(db, eq(schema.proxyLogs.id, id), true).get();
    return row ? usageLogDetailSchema.parse(projectInsightLog(row.log, row.username, true)) : null;
  });
}

async function* streamCsv(
  where: SQL | undefined, count: number, timezone: string, signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  const format = wallClockFormatter(timezone, { includeOffset: true });
  yield usageCsvHeader;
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
        const time = parseStoredUtcDateTime(row.log.createdAt);
        if (!time) throw new InsightLogExportError('日志时间无效，无法完成导出');
        yield usageCsvRow(projectInsightLog(row.log, row.username), format(time));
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
  const scope = await freezeScope(db, filter, nowMs, signal);
  const { snapshot } = scope;
  signal?.throwIfAborted();
  const [totals] = await selectAggregate(db, scope, {
    count: sql`count(*)`, first: sql<string | null>`min(${schema.proxyLogs.createdAt})`,
  }).where(scope.where).all();
  signal?.throwIfAborted();
  const count = usageInteger(totals.count);
  const { maxId, to, timezone } = snapshot;
  const from = snapshot.from ?? parseStoredUtcDateTime(totals.first)?.toISOString()
    ?? new Date(Date.parse(to) - USAGE_LOG_EXPORT_WINDOW_MS).toISOString();
  if (Date.parse(from) >= Date.parse(to) || Date.parse(to) - Date.parse(from) > USAGE_LOG_EXPORT_WINDOW_MS) {
    throw new InsightLogExportError('导出时间范围最多为 31 天，请缩小日期范围');
  }
  if (count > limit) throw new InsightLogExportError(`筛选结果超过 ${limit} 条，请缩小日期范围后导出`);
  const metadata = usageLogExportMetadataSchema.parse({ maxId, from, to, timezone, count, limit, currency: 'USD' });
  return { ...metadata, csv: streamCsv(scope.where, count, timezone, signal) };
}

export async function prepareUsageLogExport(input: UsageLogExport, signal?: AbortSignal) {
  const { limit = USAGE_LOG_EXPORT_LIMIT, ...filter } = usageLogExportSchema.parse(input);
  return withAdminDataErrors(() => openExport(filter, limit, Date.now(), signal));
}
