import type {
  DashboardInsightResponse,
  DashboardResourceSummary,
} from '../../../../../shared/routingInsights';
import type { ManagementAccount, ManagementSite } from '../../../../../shared/managementResources';
import type { MarketplaceModel } from '../../../../../shared/modelsMarketplace';
import type { ManagedRoute } from '../../../../../shared/routingManagement';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';

import { formatCompactUsd, parseServerUtcDateTime, formatDateTimeLocal } from '../../../../domain/displayFormat';
import { formatMessage, translateText } from '../../i18n';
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

export function projectDashboard(data: DashboardResources, translate: (text: string) => string = translateText) {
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
    type: account.oauthProvider ? 'OAuth' : '账号',
    status: account.status === 'active' ? 'ok' : 'off',
    balance: account.balance ?? Number.NaN,
    modelCount: account.modelCount,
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
          accountCount: siteAccounts.length,
          modelCount: data.summary?.siteModelCounts[String(site.id)] ?? models.filter((model) =>
            model.accounts.some((account) => account.siteId === site.id),
          ).length,
          avgLatencyMs: usage?.latency ?? Number.NaN,
        },
      };
    })
    .sort((a, b) => b.stats.calls - a.stats.calls || a.site.id - b.site.id);
  const siteInfoRows = allSiteRows.slice(0, 6);
  const anchorDay = aggregate.anchorDay;
  const { spend24h, tokens24h, successRate24h: rate, latency } = totals;
  const activeConnections = accounts.filter((account) => account.status === 'active' && account.site.status === 'active').length;
  const healthScore = calculateDashboardHealthScore(rate, latency, activeConnections, accounts.length);
  const hourlyBuckets = aggregate.hourlyBuckets.map(({ spend, calls, tokens, ...row }) => ({ ...row, ...numeric({ spend, calls, tokens }) }));
  const totalBalance = accounts.length ? knownSum(accounts.map((account) => account.balance)) : 0;
  return {
    scopedConnections: connections,
    siteInfoRows,
    overview: {
      totalSites: sites.length,
      totalModels: data.summary?.totalModels ?? models.length,
      proxy24hFailed: totals.failed24h,
      recentFailures: aggregate.recentFailures,
    },
    corbel: {
      anchorDay,
      anchorWindowLabel: `${formatDateTimeLocal(insights.generatedAt)} · ${translate('更新')}`,
      totalBalance,
      siteCount: sites.length,
      activeConnections,
      totalConnections: accounts.length,
      readyRoutes,
      totalRoutes: data.summary?.totalRoutes ?? routes.length,
      totalModels: data.summary?.totalModels ?? models.length,
      spend24h,
      spendDelta: aggregate.deltas.spend,
      calls24h: totals.calls24h,
      failed24h: totals.failed24h,
      successRate24h: rate,
      successRateDeltaPt: aggregate.deltas.successRate,
      tokens24h,
      tokensDelta: aggregate.deltas.tokens,
      rpm: totals.rpm,
      tpm: totals.tpm,
      balanceBars: siteInfoRows.map((row) => row.stats.totalBalance).filter(Number.isFinite),
      spendSpark: hourlyBuckets.map((row) => row.spend).filter(Number.isFinite),
      tokenEqualiser: hourlyBuckets.map((row) => row.tokens).filter(Number.isFinite),
      hourlyBuckets,
      healthScore,
      healthHeadline: Number.isFinite(healthScore)
        ? healthScore >= 80
          ? '网关运行平稳'
          : '部分指标需要关注'
        : '暂无可评分的调用记录',
      healthFormulaVersion: DASHBOARD_HEALTH_FORMULA_VERSION,
      healthNote: formatMessage('成功率权重 60%，响应速度 20%，连接启用率 20%。当前 {count} 条尝试；{coverage}。', { count: totals.recentCount.toLocaleString('en-US'), coverage: translate(insights.coverage.complete ? '窗口完整' : '窗口覆盖不完整') }, translate),
      scopeCounts: insights.scopeCounts,
      modelShareTotal: totals.recentCount,
      modelShareParts: aggregate.modelShareParts,
      topModelParts: aggregate.topModelParts,
      siteBalanceParts: topParts(
        allSiteRows.map(({ site, stats }) => ({
          id: String(site.id),
          label: `${site.name} #${site.id}`,
          value: stats.totalBalance,
        })),
      ),
    },
    liquid: {
      providerTrend: {
        series: aggregate.providerSeries,
        spendRows: aggregate.spendRows,
        callRows: aggregate.callRows,
        totalSpend: totals.allSpend,
        totalCalls: totals.allCalls,
        windowLabel: '滚动 48 小时 · 已知样本',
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
      alluvialFlows: {
        outcome: { ...aggregate.alluvialFlows.outcome, summaryLabel: `${totals.recentCount} 条真实尝试` },
        spend: { ...aggregate.alluvialFlows.spend, summaryLabel: `${formatCompactUsd(totals.recentKnownSpend)} 已知费用` },
      },
      dailyModelHierarchy: {
        spendTree: aggregate.spendTree,
        callsTree: aggregate.callsTree,
        totalSpend: totals.daySpend,
        totalCalls: totals.dayCalls,
        windowLabel: `${anchorDay} · ${insights.timezone} 自然日`,
      },
      usageCalendar: {
        days: insights.calendar.days,
        anchorDay,
        sampledDays: insights.calendar.days.filter((day) => day.calls !== null).length,
        calendarSpend: knownSum(insights.calendar.days.map((day) => day.spend)),
        calendarTokens: knownSum(insights.calendar.days.map((day) => day.tokens)),
        complete: insights.calendar.complete,
      },
    },
  };
}

export type LiquidDashboardData = ReturnType<typeof projectDashboard>['liquid'];
