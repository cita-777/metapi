import type { ProxyProtocolLog } from '../../shared/proxyLogMeta.js';
import type { RoutingInsightAggregates } from '../../shared/routingInsightAggregation.js';

export type InsightAccessType = 'account' | 'oauth' | 'unknown';
export type InsightTermination =
  'completed' | 'upstream_error' | 'client_abort' | 'timeout' | 'unknown';
export type InsightLog = {
  protocol?: ProxyProtocolLog;
  id: number;
  createdAt: string | null;
  routeId: number | null;
  channelId: number | null;
  accountId: number | null;
  downstreamApiKeyId: number | null;
  modelRequested: string | null;
  modelActual: string | null;
  status: string | null;
  httpStatus: number | null;
  latencyMs: number | null;
  firstByteLatencyMs: number | null;
  isStream: boolean | null;
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
  estimatedCost: number | null;
  retryCount: number | null;
  accessType: InsightAccessType;
  terminationReason: InsightTermination;
  siteId: number | null;
  siteName: string | null;
  platform: string | null;
  username: string | null;
  errorMessage: string | null;
  usageSource: string | null;
  clientFamily: string | null;
  billingDetails?: unknown;
};
export type InsightLogQuery = {
  limit?: number;
  offset?: number;
  status?: 'all' | 'success' | 'failed' | 'retried';
  search?: string;
  accountId?: number;
  siteId?: number;
  downstreamApiKeyId?: number;
  clientFamily?: string;
  accessType?: InsightAccessType;
  terminationReason?: InsightTermination;
  from?: string;
  to?: string;
  export?: boolean;
};
export type InsightLogSummary = {
  totalCount: number;
  successCount: number;
  failedCount: number;
  retriedCount: number;
  clientAbortCount: number;
  totalTokens: number;
  tokenSamples: number;
  estimatedCost: number;
  costSamples: number;
  averageLatencyMs: number | null;
  latencySamples: number;
  unknownAccessCount: number;
};
export type InsightLogsResponse = {
  items: InsightLog[];
  total: number;
  summary: InsightLogSummary;
  export: { limit: number; returned: number; complete: boolean };
  generatedAt: string;
};
export type DashboardInsightSample = Pick<
  InsightLog,
  | 'id'
  | 'createdAt'
  | 'modelActual'
  | 'modelRequested'
  | 'status'
  | 'latencyMs'
  | 'promptTokens'
  | 'completionTokens'
  | 'totalTokens'
  | 'estimatedCost'
  | 'accessType'
  | 'terminationReason'
  | 'siteId'
  | 'siteName'
  | 'platform'
  | 'accountId'
> & { vendor: string };
export type DashboardInsightResponse = {
  generatedAt: string;
  timezone: string;
  scope: 'all' | 'account' | 'oauth';
  window: { from: string; to: string };
  coverage: {
    from: string | null;
    to: string;
    complete: boolean;
    unknownAccessCount: number;
    missingUsageCount: number;
    reason: string[];
    rowBudget: number;
  };
  /** 空数组表示已由 aggregates 提供图表所需事实；保留兼容离线样本。 */
  samples: DashboardInsightSample[];
  aggregates?: RoutingInsightAggregates;
  calendar: {
    projectedThrough: string | null;
    complete: boolean;
    days: Array<{
      date: string;
      calls: number | null;
      spend: number | null;
      tokens: number | null;
      complete: boolean;
    }>;
  };
  scopeCounts: { all: number; account: number; oauth: number; unknown: number };
};

export type DashboardResourceSummary = {
  totalModels: number;
  siteModelCounts: Record<string, number>;
  totalRoutes: number;
  readyRoutes: number;
  /** 这个实例是否有过调用，不限时间和渠道。 */
  hasCalls: boolean;
};
export type ResourceCounts = { sites: number; models: number; routes: number };
