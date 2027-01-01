import { z } from 'zod';
import { BATCH_ID_LIMIT, batchIdsSchema } from './batchWrite.js';

export const USAGE_LOG_EXPORT_LIMIT = 10_000;
export const USAGE_LOG_EXPORT_WINDOW_MS = 31 * 24 * 60 * 60 * 1000;
const count = z.int().nonnegative();
// PostgreSQL 的记录主键为 INTEGER。0 仅在空快照中有效。
const maxId = count.max(2_147_483_647);
export const recordIdSchema = maxId.positive();
const offsetPattern = /^[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00)$/;
export const timezoneSchema = z.string().min(1).max(100).refine(value => {
  if (/^[+-]/.test(value)) return offsetPattern.test(value);
  try {
    new Intl.DateTimeFormat('en', { timeZone: value });
    return true;
  } catch {
    return false;
  }
});

// 时间范围使用绝对时刻。夏令时回拨时，相同的本地时分可能对应两个不同的瞬间。
const instant = z.iso.datetime({ offset: true }).refine(value =>
  (value.endsWith('Z') || offsetPattern.test(value.slice(-6))) && Number.isFinite(Date.parse(value)));
const timeRange = { from: instant.optional(), to: instant.optional(), timezone: timezoneSchema.optional() };
const pagination = { limit: z.int().min(1).max(100).optional(), offset: count.optional() };
// 区间校验使用输入的精度。只有比较数据库记录时才按列的精度向上取整。
function endsAfter(from, to, durationMs) {
  const boundary = Date.parse(from) + durationMs;
  const end = Date.parse(to);
  if (end !== boundary) return end > boundary;
  // Date.parse 只保留毫秒。同一毫秒内按相同位数比较小数，避免浮点舍入。
  const startDigits = /\.\d{3}(\d+)/.exec(from)?.[1] ?? '';
  const endDigits = /\.\d{3}(\d+)/.exec(to)?.[1] ?? '';
  const width = Math.max(startDigits.length, endDigits.length);
  return endDigits.padEnd(width, '0') > startDigits.padEnd(width, '0');
}
const ordered = ({ from, to }) => !from || !to || endsAfter(from, to, 0);
const orderError = { message: '开始时间必须早于结束时间', path: ['from'] };

const accessType = z.enum(['account', 'oauth', 'unknown']);
const terminationReason = z.enum(['completed', 'upstream_error', 'client_abort', 'timeout', 'unknown']);
const logFilters = {
  ...timeRange,
  maxId: maxId.optional(),
  status: z.enum(['all', 'success', 'failed', 'retried']).optional(),
  search: z.string().trim().max(500).optional(),
  accountId: recordIdSchema.optional(),
  siteId: recordIdSchema.optional(),
  downstreamApiKeyId: recordIdSchema.optional(),
  clientFamily: z.string().trim().min(1).max(64).optional(),
  clientAppId: z.string().max(128).regex(/^[a-zA-Z0-9._-]+$/).optional(),
  accessType: accessType.optional(),
  terminationReason: terminationReason.optional(),
};
const exportLimit = z.int().min(1).max(USAGE_LOG_EXPORT_LIMIT);
export const usageLogFilterSchema = z.strictObject(logFilters).refine(ordered, orderError);
export const usageLogQuerySchema = z.strictObject({ ...logFilters, ...pagination }).refine(ordered, orderError);
export const usageLogSnapshotSchema = z.strictObject({
  ...logFilters, maxId, timezone: timezoneSchema, to: instant,
}).refine(ordered, orderError);
const withinExportWindow = ({ from, to }) => !from || !to || !endsAfter(from, to, USAGE_LOG_EXPORT_WINDOW_MS);
export const usageLogExportSchema = z.strictObject({
  ...logFilters, limit: exportLimit.optional(),
}).refine(ordered, orderError).refine(withinExportWindow, { message: '导出时间范围最多为 31 天，请缩小日期范围' });
export const usageLogExportMetadataSchema = z.strictObject({
  maxId, timezone: timezoneSchema, from: instant, to: instant, currency: z.literal('USD'), limit: exportLimit, count,
}).refine(ordered, orderError).refine(withinExportWindow).refine(value => value.count <= value.limit);

const text = z.string().nullable();
const integer = z.int().nullable();
const amount = z.number().nullable();
const id = recordIdSchema.nullable();
const statusCounts = z.strictObject({
  successCount: count, failedCount: count, retriedCount: count, clientAbortCount: count,
});
export const usageLogSummarySchema = statusCounts.extend({
  totalCount: count, unknownAccessCount: count, latencySamples: count, averageLatencyMs: amount,
  totalTokens: integer, knownTokens: integer, tokenSamples: count, unknownTokenCount: count,
  currency: z.literal('USD'), estimatedCost: amount, knownCostUsd: amount, costSamples: count, unknownCostCount: count,
}).refine(s =>
  s.tokenSamples + s.unknownTokenCount === s.totalCount && s.costSamples + s.unknownCostCount === s.totalCount &&
  (s.tokenSamples === 0) === (s.knownTokens === null) && (s.costSamples === 0) === (s.knownCostUsd === null) &&
  s.totalTokens === (s.unknownTokenCount ? null : s.knownTokens) &&
  s.estimatedCost === (s.unknownCostCount ? null : s.knownCostUsd));

const protocol = z.enum(['chat', 'messages', 'responses', 'gemini', 'completions', 'embeddings', 'images', 'search', 'rerank', 'videos']);
const transport = z.enum(['http', 'sse', 'websocket']);
const retry = z.enum(['body', 'headers', 'media_type', 'oauth_refresh', 'previous_response', 'compact', 'transport', 'endpoint', 'address', 'capacity']);
const protocolLog = z.strictObject({
  downstreamProtocol: protocol, downstreamTransport: transport,
  upstreamProtocol: protocol.nullable(), upstreamEndpoint: text, upstreamTransport: transport.nullable(),
  dispatchCount: count, converted: z.boolean().nullable(), retryReasons: z.array(retry),
  streamEndReason: terminationReason.exclude(['unknown']).nullable(),
  dispatches: z.array(z.strictObject({
    endpoint: z.string(), transport, retryReason: retry.optional(),
    requestBody: z.enum(['original', 'model', 'credentials', 'protocol', 'stream', 'session', 'policy', 'files', 'source', 'modified', 'retry']).optional(),
  })),
});
const logRow = {
  id: recordIdSchema, createdAt: text, routeId: id, channelId: id, accountId: id, downstreamApiKeyId: id,
  modelRequested: text, modelActual: text, status: text, httpStatus: integer, latencyMs: integer, firstByteLatencyMs: integer,
  isStream: z.boolean().nullable(), promptTokens: integer, completionTokens: integer, totalTokens: integer,
  estimatedCost: amount, retryCount: integer, accessType, terminationReason, siteId: id, siteName: text, platform: text,
  username: text, errorMessage: text, usageSource: z.enum(['upstream', 'self-log', 'unknown']).nullable(),
  clientFamily: text, clientAppId: z.string().optional(), protocol: protocolLog.optional(),
};
// 历史计费 JSON 只取展示所需的数值，任何额外字段都不能穿透到明细。
const numericFields = keys => z.object(Object.fromEntries(keys.map(key => [key, z.number().optional()])));
const directPrices = numericFields(['outputPerMillion', 'cacheReadPerMillion', 'cacheCreationPerMillion']);
export const billingDetailsSchema = z.object({
  quotaType: z.number().optional(),
  usage: numericFields(['promptTokens', 'completionTokens', 'totalTokens', 'cacheReadTokens', 'cacheCreationTokens', 'billablePromptTokens'])
    .extend({ promptTokensIncludeCache: z.boolean().nullable().optional() }).optional(),
  pricing: numericFields(['modelRatio', 'completionRatio', 'cacheRatio', 'cacheCreationRatio', 'groupRatio', 'minPromptTokens'])
    .extend({ directPrices: directPrices.optional() }).optional(),
  breakdown: numericFields(['inputPerMillion', 'outputPerMillion', 'cacheReadPerMillion', 'cacheCreationPerMillion',
    'inputCost', 'outputCost', 'cacheReadCost', 'cacheCreationCost', 'totalCost']).optional(),
});
export const usageLogDetailSchema = z.strictObject({ ...logRow, billingDetails: billingDetailsSchema.nullable() });
export const usageLogSummaryResultSchema = z.strictObject({ snapshot: usageLogSnapshotSchema, summary: usageLogSummarySchema });
export const usageLogPageSchema = usageLogSummaryResultSchema.extend({
  statusCounts, items: z.array(z.strictObject(logRow)), total: count, limit: pagination.limit.unwrap(), offset: count,
}).refine(page => page.total === page.summary.totalCount && page.items.length <= page.limit);

const messageFilters = {
  ...timeRange, ...pagination, q: z.string().max(200).optional(), read: z.boolean().optional(),
};
export const eventQuerySchema = z.strictObject({
  ...messageFilters, level: z.enum(['all', 'info', 'warning', 'error']).optional(), type: z.string().optional(),
}).refine(ordered, orderError);
export const announcementQuerySchema = z.strictObject({
  ...messageFilters, siteId: recordIdSchema.optional(), platform: z.string().trim().min(1).optional(),
  status: z.enum(['all', 'active', 'expired', 'dismissed']).optional(),
}).refine(ordered, orderError);
export const recordKindSchema = z.enum(['events', 'announcements']);
export const recordIdsSchema = z.strictObject({
  ids: z.array(recordIdSchema).max(BATCH_ID_LIMIT).pipe(batchIdsSchema),
});
export const recordReadInputSchema = recordIdsSchema.extend({ kind: recordKindSchema });
export const unreadCountsSchema = z.strictObject({ events: count, announcements: count });
export const recordMutationResultSchema = z.strictObject({ affected: count, globalUnread: count });
export const recordReadResultSchema = recordMutationResultSchema.extend({
  items: z.array(z.strictObject({ id: recordIdSchema, status: z.enum(['marked', 'alreadyRead', 'missing']) })).min(1).max(BATCH_ID_LIMIT),
}).refine(result => new Set(result.items.map(item => item.id)).size === result.items.length &&
  result.items.filter(item => item.status === 'marked').length === result.affected);
const event = z.strictObject({
  id: recordIdSchema, type: z.string(), title: z.string(), message: text, level: z.string(), read: z.boolean().nullable(),
  relatedId: integer, relatedType: text, createdAt: text,
});
export const announcementSchema = z.strictObject({
  id: recordIdSchema, siteId: recordIdSchema, platform: z.string(), sourceKey: z.string(), title: z.string(),
  content: z.string(), level: z.string(), sourceUrl: text, startsAt: text, endsAt: text, upstreamCreatedAt: text,
  upstreamUpdatedAt: text, firstSeenAt: text, lastSeenAt: text, readAt: text, dismissedAt: text,
});
const messagePage = { globalUnread: count, total: count, limit: pagination.limit.unwrap(), offset: count };
export const eventPageSchema = z.strictObject({ ...messagePage, items: z.array(event) });
export const announcementPageSchema = z.strictObject({ ...messagePage, items: z.array(announcementSchema) });
export const announcementSyncInputSchema = z.strictObject({ siteId: recordIdSchema.optional() });
export const announcementSyncResultSchema = z.strictObject({
  scannedSites: count, inserted: count, updated: count, unsupported: count, notifications: count, notificationFailures: count, events: count,
  failed: count, failedSites: z.array(z.strictObject({ siteId: recordIdSchema, siteName: z.string(), message: z.string() })),
  warning: z.string().min(1).optional(), unread: unreadCountsSchema,
});

export const globalSearchQuerySchema = z.strictObject({
  query: z.string().trim().max(500), limit: z.int().min(1).max(60).optional(),
});
const site = z.strictObject({ name: z.string() });
const segment = z.enum(['apikey', 'session']);
export const globalSearchResultSchema = z.strictObject({
  sites: z.array(site.extend({ id: recordIdSchema, url: z.string() })),
  accounts: z.array(z.strictObject({
    id: recordIdSchema, username: text, displayName: text, status: text, balance: amount, isOauth: z.boolean(), segment, site,
  })),
  accountTokens: z.array(z.strictObject({
    id: recordIdSchema, accountId: recordIdSchema, name: z.string(), tokenGroup: text,
    account: z.strictObject({ username: text, segment }), site,
  })),
  checkinLogs: z.array(z.strictObject({
    id: recordIdSchema, accountId: recordIdSchema, status: z.string(), message: text, createdAt: text,
    account: z.strictObject({ username: text }),
  })),
  proxyLogs: z.array(z.strictObject({
    id: recordIdSchema, modelRequested: text, status: text, latencyMs: integer, createdAt: text,
  })),
  models: z.array(z.strictObject({ name: z.string(), accountCount: count, tokenCount: count, siteCount: count })),
});
