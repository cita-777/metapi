import type {
  DashboardInsightResponse,
  DashboardResourceSummary,
} from '../../../../../shared/routingInsights';
import type { ManagementAccount, ManagementSite } from '../../../../../shared/managementResources';
import type { MarketplaceModel } from '../../../../../shared/modelsMarketplace';
import type { ManagedRoute } from '../../../../../shared/routingManagement';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';

import { formatDateTimeMinuteLocal, parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { isUsable } from '../management/connectionState';
export { formatCompactNumber, formatCompactUsd } from '../../../../domain/displayFormat';

export type DashboardChannelScope = 'all' | 'account' | 'oauth';
export type DashboardResources = {
  insights: DashboardInsightResponse;
  accounts: ManagementAccount[];
  sites: ManagementSite[];
  summary?: DashboardResourceSummary;
  models?: MarketplaceModel[];
  routes?: ManagedRoute[];
  decisions?: Record<string, RouteDecision>;
};
import { aggregateRoutingInsights, topInsightParts as topParts } from '../../../../../shared/routingInsights';
export const DASHBOARD_HEALTH_FORMULA_VERSION = 1;
export function calculateDashboardHealthScore(
  successRate: number,
  latencyMs: number,
  enabledConnections: number,
  totalConnections: number,
): number {
  if (!Number.isFinite(successRate) || !Number.isFinite(latencyMs) || totalConnections === 0)
    return Number.NaN;
  return Math.round(
    successRate * 0.6 +
      Math.max(0, 100 - latencyMs / 100) * 0.2 +
      (enabledConnections / totalConnections) * 20,
  );
}

/** 健康评分的一句结论。低于 80 分时指出扣分最多的一项。 */
export function dashboardHealthHeadline(
  score: number,
  successRate: number,
  latencyMs: number,
  enabledConnections: number,
  totalConnections: number,
): string {
  if (!Number.isFinite(score)) return '近 24 小时没有足够的调用';
  if (score >= 80) return '运行平稳';
  const losses: [number, string][] = [
    [(100 - successRate) * 0.6, '成功率偏低'],
    [Math.min(100, latencyMs / 100) * 0.2, '响应偏慢'],
    [(1 - enabledConnections / totalConnections) * 20, '有连接不可用'],
  ];
  return losses.reduce((worst, item) => (item[0] > worst[0] ? item : worst))[1];
}

/** 金额都很小时按两位小数会全部显示成 $0.00，按其中最大的一笔补足小数位。 */
export function spendDecimals(values: Iterable<number>): number {
  let peak = 0;
  for (const value of values) if (Number.isFinite(value) && value > peak) peak = value;
  return peak === 0 || peak >= 0.1 ? 2 : Math.min(6, 1 + Math.ceil(-Math.log10(peak)));
}

export function parseInsightTime(value: string | null): number {
  return parseServerUtcDateTime(value)?.getTime() ?? Number.NaN;
}
function knownSum(values: Array<number | null>): number {
  const known = values.filter((value): value is number => value !== null && Number.isFinite(value));
  return known.length ? known.reduce((sum, value) => sum + value, 0) : Number.NaN;
}

function numeric<T extends Record<string, number | null>>(values: T): { [K in keyof T]: number } {
  return Object.fromEntries(Object.entries(values).map(([key, value]) => [key, value ?? Number.NaN])) as { [K in keyof T]: number };
}

export function projectDashboard(data: DashboardResources) {
  const { insights } = data;
  const aggregate = insights.aggregates ?? aggregateRoutingInsights(insights);
  const totals = numeric(aggregate.totals);
  const accounts = data.accounts.filter(
    (account) =>
      insights.scope === 'all' || (insights.scope === 'oauth') === !!account.oauthProvider,
  );
  const accountIds = new Set(accounts.map((account) => account.id));
  const sites = data.sites.filter((site) => accounts.some((account) => account.siteId === site.id));
  const models = (data.models ?? []).filter((model) =>
    model.accounts.some((account) => accountIds.has(account.id)),
  );
  const routes = (data.routes ?? []).filter(
    (route) =>
      insights.scope === 'all' ||
      route.channels.some((channel) => accountIds.has(channel.accountId)),
  );
  const readyRoutes = data.summary?.readyRoutes ?? routes.filter(
    (route) =>
      route.enabled &&
      data.decisions?.[String(route.id)]?.candidates.some(
        (candidate) =>
          candidate.eligible &&
          candidate.probability > 0 &&
          route.channels.some(
            (channel) => channel.id === candidate.channelId && accountIds.has(channel.accountId),
          ),
      ),
  ).length;
  const connections = accounts.map((account) => ({
    id: String(account.id),
    accountId: account.id,
    name: account.displayName,
    site: account.site.name,
    siteId: account.siteId,
    status: account.status === 'active' ? 'ok' : 'off',
    expired: account.status === 'expired',
    balance: account.balance ?? Number.NaN,
    checkin: account.checkinEnabled && account.capabilities.canCheckin,
    latency: aggregate.accounts[String(account.id)] ?? Number.NaN,
  }));
  const allSiteRows = sites
    .map((site) => {
      const siteAccounts = accounts.filter((account) => account.siteId === site.id);
      const usage = aggregate.sites[String(site.id)];
      return {
        site,
        stats: {
          calls: usage?.calls ?? 0,
          totalBalance: knownSum(siteAccounts.map((account) => account.balance)),
          avgLatencyMs: usage?.latency ?? Number.NaN,
        },
      };
    })
    .sort((a, b) => b.stats.calls - a.stats.calls || a.site.id - b.site.id);
  const siteInfoRows = allSiteRows.slice(0, 6);
  const anchorDay = aggregate.anchorDay;
  const { spend24h, tokens24h, successRate24h: rate, latency } = totals;
  const activeConnections = accounts.filter(isUsable).length;
  const healthScore = calculateDashboardHealthScore(rate, latency, activeConnections, accounts.length);
  const hourlyBuckets = aggregate.hourlyBuckets.map(({ spend, calls, tokens, ...row }) => ({ ...row, ...numeric({ spend, calls, tokens }) }));
  const totalBalance = accounts.length ? knownSum(accounts.map((account) => account.balance)) : 0;
  return {
    scopedConnections: connections,
    siteInfoRows,
    corbel: {
      anchorDay,
      totalBalance,
      activeConnections,
      totalConnections: accounts.length,
      readyRoutes,
      totalRoutes: data.summary?.totalRoutes ?? routes.length,
      totalModels: data.summary?.totalModels ?? models.length,
      spend24h,
      spendDelta: aggregate.deltas.spend,
      calls24h: totals.calls24h,
      failed24h: totals.failed24h,
      recentFailures: aggregate.recentFailures,
      successRate24h: rate,
      successRateDelta: aggregate.deltas.successRate,
      tokens24h,
      tokensDelta: aggregate.deltas.tokens,
      rpm: totals.rpm,
      tpm: totals.tpm,
      balanceBars: siteInfoRows.map((row) => row.stats.totalBalance).filter(Number.isFinite),
      spendSpark: hourlyBuckets.map((row) => row.spend).filter(Number.isFinite),
      callBars: hourlyBuckets.map((row) => row.calls).filter(Number.isFinite),
      tokenEqualiser: hourlyBuckets.map((row) => row.tokens).filter(Number.isFinite),
      hourlyBuckets,
      healthScore,
      healthHeadline: dashboardHealthHeadline(healthScore, rate, latency, activeConnections, accounts.length),
      healthFormulaVersion: DASHBOARD_HEALTH_FORMULA_VERSION,
      modelShareParts: aggregate.modelShareParts,
      topModelParts: aggregate.topModelParts,
      siteBalanceParts: topParts(
        allSiteRows.map(({ site, stats }) => ({
          id: String(site.id),
          label: site.name,
          value: stats.totalBalance,
        })),
      ),
    },
    liquid: {
      providerTrend: {
        series: aggregate.providerSeries,
        spendRows: aggregate.spendRows,
        callRows: aggregate.callRows,
      },
      latencyAnalytics: {
        spectrum: aggregate.latency.spectrum,
        okLatenciesRecent: aggregate.latency.okLatenciesRecent,
        okLatenciesPrev: aggregate.latency.okLatenciesPrev,
        timeoutCount: aggregate.latency.timeoutCount,
        p50Ms: aggregate.latency.p50Ms ?? Number.NaN,
        p95Ms: aggregate.latency.p95Ms ?? Number.NaN,
        sloMs: 3000,
        histLimitMs: 4500,
      },
      modelRankRows: aggregate.modelRankRows.map(({ id, model, fullModel, ...values }) => ({ id, model, fullModel, ...numeric(values) })),
      platformTokenRows: aggregate.platformTokenRows.map(({ platform, ...values }) => ({ platform, ...numeric(values) })),
      providerRadar: { series: aggregate.providerSeries, rows: aggregate.radarRows },
      alluvialFlows: aggregate.alluvialFlows,
      dailyModelHierarchy: {
        spendTree: aggregate.spendTree,
        callsTree: aggregate.callsTree,
        totalSpend: totals.daySpend,
        totalCalls: totals.dayCalls,
      },
      usageCalendar: { days: insights.calendar.days, anchorDay },
    },
  };
}

export type DashboardProjection = ReturnType<typeof projectDashboard>;

/** 服务端给的是两个 ISO 时间，换成本地的“月/日 时:分”；不是这种格式时原样返回。 */
export function formatTimeSpan(span: string): string {
  const ends = span.split(' – ');
  if (ends.length !== 2 || ends.some((end) => Number.isNaN(Date.parse(end)))) return span;
  const [from, to] = ends.map((end) => formatDateTimeMinuteLocal(end).slice(5));
  return from.slice(0, 5) === to.slice(0, 5) ? `${from}–${to.slice(6)}` : `${from} – ${to}`;
}
