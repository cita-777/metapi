import type { UsageLog, UsageLogDetail, UsageLogQuery, UsageLogPage, UsageLogSummary } from '../../shared/adminDataContract.js';
import type { RoutingInsightAggregates } from '../../shared/routingInsightAggregation.js';

export type InsightAccessType = UsageLog['accessType'];
export type InsightTermination = UsageLog['terminationReason'];
export type InsightLog = UsageLog & Partial<Pick<UsageLogDetail, 'billingDetails'>>;
export type InsightLogQuery = UsageLogQuery;
export type InsightLogSummary = UsageLogSummary;
export type InsightLogsResponse = UsageLogPage;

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
