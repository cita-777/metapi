import type {
  DashboardInsightResponse,
  DashboardResourceSummary,
} from '../../../../../shared/routingInsights';
import type { ManagementAccount, ManagementSite } from '../../../../../shared/managementResources';
import type { MarketplaceModel } from '../../../../../shared/modelsMarketplace';
import type { ManagedRoute } from '../../../../../shared/routingManagement';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';

import { formatDateTimeMinuteLocal, parseServerUtcDateTime } from '../../../../domain/displayFormat';
import type { LampState } from '@/components/shared/Lamps';
import { connectionLamp, connectionProblem, isUsable } from '../management/connectionState';
export { formatCompactNumber, formatCompactUsd } from '../../../../domain/displayFormat';

export type DashboardChannelScope = 'all' | 'account' | 'oauth';
export type DashboardResources = {
  insights: DashboardInsightResponse;
  accounts: readonly ManagementAccount[];
  sites: readonly ManagementSite[];
  summary?: DashboardResourceSummary;
  models?: MarketplaceModel[];
  routes?: ManagedRoute[];
  decisions?: Record<string, RouteDecision>;
};
import { aggregateRoutingInsights, topInsightParts as topParts } from '../../../../../shared/routingInsights';
export const DASHBOARD_HEALTH_FORMULA_VERSION = 1;
/** 超过这么久算响应慢。 */
export const SLOW_LATENCY_MS = 3000;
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

/** 站点有一个连接可用就是亮的。都不可用时按问题最轻的那个显示，并写明原因。 */
export function siteHealth(
  site: Pick<ManagementSite, 'status'>,
  accounts: readonly ManagementAccount[],
): { lamp: LampState; problem: string } {
  if (site.status === 'disabled') return { lamp: 'off', problem: '站点已停用' };
  for (const lamp of ['on', 'warn', 'error'] as const) {
    const account = accounts.find((item) => connectionLamp(item) === lamp);
    if (account) return { lamp, problem: connectionProblem(account) };
  }
  return { lamp: 'off', problem: '没有可用的连接' };
}

/** 测速用站点的哪个连接：先用正常的，没有就用出了问题的，看它恢复没有。没有读到模型的测不了。 */
export function probeTarget(accounts: readonly ManagementAccount[]): ManagementAccount | undefined {
  const able = accounts.filter(({ status, site, modelCount }) => status === 'active' && site.status !== 'disabled' && modelCount > 0);
  return able.find(isUsable) ?? able[0];
}

/** 出了问题的排在前面，停用的排在最后，其余保持原来的顺序。 */
export function troubleFirst<T>(items: readonly T[], lampOf: (item: T) => LampState): T[] {
  const order: Record<LampState, number> = { error: 0, warn: 1, on: 2, off: 3 };
  return [...items].sort((a, b) => order[lampOf(a)] - order[lampOf(b)]);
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
    account,
    latency: aggregate.accounts[String(account.id)] ?? Number.NaN,
  }));
  const siteRows = sites
    .map((site) => {
      const siteAccounts = accounts.filter((account) => account.siteId === site.id);
      const usage = aggregate.sites[String(site.id)];
      return {
        site,
        accounts: siteAccounts,
        stats: {
          calls: usage?.calls ?? 0,
          totalBalance: knownSum(siteAccounts.map((account) => account.balance)),
          avgLatencyMs: usage?.latency ?? Number.NaN,
        },
      };
    })
    .sort((a, b) => b.stats.calls - a.stats.calls || a.site.id - b.site.id);
  const anchorDay = aggregate.anchorDay;
  const { spend24h, tokens24h, successRate24h: rate, latency } = totals;
  const activeConnections = accounts.filter(isUsable).length;
  const healthScore = calculateDashboardHealthScore(rate, latency, activeConnections, accounts.length);
  const hourlyBuckets = aggregate.hourlyBuckets.map(({ spend, calls, tokens, ...row }) => ({ ...row, ...numeric({ spend, calls, tokens }) }));
  const totalBalance = accounts.length ? knownSum(accounts.map((account) => account.balance)) : 0;
  return {
    connections,
    siteRows,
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
      successRate24h: rate,
      successRateDelta: aggregate.deltas.successRate,
      tokens24h,
      tokensDelta: aggregate.deltas.tokens,
      rpm: totals.rpm,
      tpm: totals.tpm,
      hourlyBuckets,
      healthScore,
      healthHeadline: dashboardHealthHeadline(healthScore, rate, latency, activeConnections, accounts.length),
      healthFormulaVersion: DASHBOARD_HEALTH_FORMULA_VERSION,
      modelShareParts: aggregate.modelShareParts,
      topModelParts: aggregate.topModelParts,
      siteBalanceParts: topParts(
        siteRows.map(({ site, stats }) => ({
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
        sloMs: SLOW_LATENCY_MS,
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
