import type { z } from 'zod';
import type { ProxyProtocolLog, ProxyLogUsageSource } from './proxyLogMeta.js';

type Contract<T> = z.ZodType<T, T>;
type Text = string | null;
type Numeric = number | null;
type TimeRange = { from?: string; to?: string; timezone?: string };
type Pagination = { limit?: number; offset?: number };
type Page<T> = { items: T[]; total: number; limit: number; offset: number };

export const USAGE_LOG_EXPORT_LIMIT: 10000;
export const USAGE_LOG_EXPORT_WINDOW_MS: number;
export const recordIdSchema: Contract<number>;
export const timezoneSchema: Contract<string>;
export const timeRangeSchema: Contract<TimeRange>;

type AccessType = 'account' | 'oauth' | 'unknown';
type Termination = 'completed' | 'upstream_error' | 'client_abort' | 'timeout' | 'unknown';
export type UsageLogFilter = TimeRange & {
  maxId?: number; status?: 'all' | 'success' | 'failed' | 'retried'; search?: string;
  accountId?: number; siteId?: number; downstreamApiKeyId?: number; clientFamily?: string; clientAppId?: string;
  accessType?: AccessType; terminationReason?: Termination;
};
export type UsageLogQuery = UsageLogFilter & Pagination;
export type UsageLogSnapshot = UsageLogFilter & { maxId: number; to: string; timezone: string };
export type UsageLogExport = UsageLogFilter & { limit?: number };
export type UsageLogExportMetadata = {
  maxId: number; from: string; to: string; timezone: string; count: number; limit: number; currency: 'USD';
};
export type UsageLogStatusCounts = {
  successCount: number; failedCount: number; retriedCount: number; clientAbortCount: number;
};
export type UsageLogSummary = UsageLogStatusCounts & {
  totalCount: number; unknownAccessCount: number; latencySamples: number; averageLatencyMs: Numeric;
  totalTokens: Numeric; knownTokens: Numeric; tokenSamples: number; unknownTokenCount: number;
  currency: 'USD'; estimatedCost: Numeric; knownCostUsd: Numeric; costSamples: number; unknownCostCount: number;
};
export type UsageLog = {
  id: number; createdAt: Text; routeId: Numeric; channelId: Numeric; accountId: Numeric; downstreamApiKeyId: Numeric;
  modelRequested: Text; modelActual: Text; status: Text; httpStatus: Numeric; latencyMs: Numeric; firstByteLatencyMs: Numeric;
  isStream: boolean | null; promptTokens: Numeric; completionTokens: Numeric; totalTokens: Numeric;
  estimatedCost: Numeric; retryCount: Numeric; accessType: AccessType; terminationReason: Termination;
  siteId: Numeric; siteName: Text; platform: Text; username: Text; errorMessage: Text; usageSource: ProxyLogUsageSource;
  clientFamily: Text; clientAppId?: string; protocol?: ProxyProtocolLog;
};
export type BillingDetails = {
  quotaType?: number;
  usage?: Partial<Record<'promptTokens' | 'completionTokens' | 'totalTokens' | 'cacheReadTokens' | 'cacheCreationTokens'
    | 'billablePromptTokens', number>> & { promptTokensIncludeCache?: boolean | null };
  pricing?: Partial<Record<'modelRatio' | 'completionRatio' | 'cacheRatio' | 'cacheCreationRatio' | 'groupRatio' | 'minPromptTokens', number>>
    & { directPrices?: Partial<Record<'outputPerMillion' | 'cacheReadPerMillion' | 'cacheCreationPerMillion', number>> };
  breakdown?: Partial<Record<'inputPerMillion' | 'outputPerMillion' | 'cacheReadPerMillion' | 'cacheCreationPerMillion'
    | 'inputCost' | 'outputCost' | 'cacheReadCost' | 'cacheCreationCost' | 'totalCost', number>>;
};
export type UsageLogDetail = UsageLog & { billingDetails: BillingDetails | null };
export type UsageLogSummaryResult = { snapshot: UsageLogSnapshot; summary: UsageLogSummary };
export type UsageLogPage = UsageLogSummaryResult & Page<UsageLog> & {
  /** 同一快照去掉状态与终止原因筛选。客户端断开可与任一状态重叠。 */
  statusCounts: UsageLogStatusCounts;
};
export const usageLogFilterSchema: Contract<UsageLogFilter>;
export const usageLogQuerySchema: Contract<UsageLogQuery>;
export const usageLogSnapshotSchema: Contract<UsageLogSnapshot>;
export const usageLogExportSchema: Contract<UsageLogExport>;
export const usageLogExportMetadataSchema: Contract<UsageLogExportMetadata>;
export const usageLogSummarySchema: Contract<UsageLogSummary>;
export const billingDetailsSchema: Contract<BillingDetails>;
export const usageLogDetailSchema: Contract<UsageLogDetail>;
export const usageLogSummaryResultSchema: Contract<UsageLogSummaryResult>;
export const usageLogPageSchema: Contract<UsageLogPage>;

type MessageQuery = Pagination & TimeRange & { q?: string; read?: boolean };
export type EventQuery = MessageQuery & { type?: string; level?: 'all' | 'info' | 'warning' | 'error' };
export type AnnouncementQuery = MessageQuery & { siteId?: number; platform?: string; status?: 'all' | 'active' | 'expired' | 'dismissed' };
export type RecordKind = 'events' | 'announcements';
export type RecordIds = { ids: number[] };
export type UnreadCounts = Record<RecordKind, number>;
export type RecordMutationResult = { affected: number; globalUnread: number };
export type RecordReadResult = RecordMutationResult & { items: Array<{ id: number; status: 'marked' | 'alreadyRead' | 'missing' }> };
export type EventRecord = {
  id: number; type: string; title: string; message: Text; level: string; read: boolean | null;
  relatedId: Numeric; relatedType: Text; createdAt: Text;
};
export type Announcement = {
  id: number; siteId: number; platform: string; sourceKey: string; title: string; content: string; level: string;
  sourceUrl: Text; startsAt: Text; endsAt: Text; upstreamCreatedAt: Text; upstreamUpdatedAt: Text;
  firstSeenAt: Text; lastSeenAt: Text; readAt: Text; dismissedAt: Text;
};
export type MessagePage<T> = Page<T> & { globalUnread: number };
export type AnnouncementSyncInput = { siteId?: number };
export type AnnouncementSyncResult = {
  scannedSites: number; inserted: number; updated: number; unsupported: number; notifications: number; notificationFailures: number; events: number;
  failed: number; failedSites: Array<{ siteId: number; siteName: string; message: string }>; warning?: string; unread: UnreadCounts;
};
export const eventQuerySchema: Contract<EventQuery>;
export const announcementQuerySchema: Contract<AnnouncementQuery>;
export const recordKindSchema: Contract<RecordKind>;
export const recordIdsSchema: Contract<RecordIds>;
export const recordReadInputSchema: Contract<RecordIds & { kind: RecordKind }>;
export const unreadCountsSchema: Contract<UnreadCounts>;
export const recordMutationResultSchema: Contract<RecordMutationResult>;
export const recordReadResultSchema: Contract<RecordReadResult>;
export const eventPageSchema: Contract<MessagePage<EventRecord>>;
export const announcementSchema: Contract<Announcement>;
export const announcementPageSchema: Contract<MessagePage<Announcement>>;
export const announcementSyncInputSchema: Contract<AnnouncementSyncInput>;
export const announcementSyncResultSchema: Contract<AnnouncementSyncResult>;

type Segment = 'apikey' | 'session';
type Site = { name: string };
export type GlobalSearchQuery = { query: string; limit?: number };
export type GlobalSearchResult = {
  sites: Array<Site & { id: number; url: string }>;
  accounts: Array<{ id: number; username: Text; displayName: Text; status: Text; balance: Numeric; isOauth: boolean; segment: Segment; site: Site }>;
  accountTokens: Array<{ id: number; accountId: number; name: string; tokenGroup: Text; account: { username: Text; segment: Segment }; site: Site }>;
  checkinLogs: Array<{ id: number; accountId: number; status: string; message: Text; createdAt: Text; account: { username: Text } }>;
  proxyLogs: Array<{ id: number; modelRequested: Text; status: Text; latencyMs: Numeric; createdAt: Text }>;
  models: Array<{ name: string; accountCount: number; tokenCount: number; siteCount: number }>;
};
export const globalSearchQuerySchema: Contract<GlobalSearchQuery>;
export const globalSearchResultSchema: Contract<GlobalSearchResult>;
