import {
  aggregateRoutingInsights,
  type DashboardInsightResponse,
  type DashboardInsightSample,
  type DashboardResourceSummary,
  type ResourceCounts,
} from '../../../../shared/routingInsights';
import type { ManagementAccount, ManagementSite } from '../../../../shared/managementResources';
import type { InsightLog, ManagedRoute, MarketplaceModel, RouteSummary } from '../../../api';
import { getBrand } from '../../../components/brandRegistry';
import { demoAnnouncements, demoCheckins, demoEvents } from './activity';
import { createDemoClock, DAY, lazy } from './clock';
import {
  demoAccount, demoChannel, demoModel, demoSite, demoTokens, oauthConnections, tokenCandidates,
} from './credentials';
import { managementAccount, managementSite } from './fixtures/resources';
import { routeFixture } from './fixtures/routes';
import { routeDecision } from './fixtures/routeDecisions';
import { demoTraces } from './system';
import { ageSeconds, arrivals, DEMO_LOG_COUNT, demoLog, ENTITY_COUNT, probeLatency, scenarioOf } from './traffic';
import { dashboardHistory, demoKeys } from './usageStats';

export type DemoScope = 'all' | 'account' | 'oauth';

const HOUR = 3_600_000;
const INSIGHT_WINDOW_MS = 48 * HOUR;
const CALENDAR_DAYS = 364;
const INSIGHT_ROW_BUDGET = 20_000;

// 每个样本的模型各有一条路由，渠道取同组 3 个连接，渠道 id 全局唯一。
function buildRoutes() {
  return Array.from({ length: ENTITY_COUNT }, (_, index) => {
    const group = Math.floor(index / 3);
    const members = [0, 1, 2].map(offset => group * 3 + ((index % 3) + offset) % 3);
    return routeFixture(scenarioOf(index), {
      id: index + 1,
      first: index,
      members,
      channelIds: members.map((_, position) => index * 3 + position + 1),
    });
  });
}

export type DemoDataset = ReturnType<typeof createDemoDataset>;

// 所有数据都由 Storybook 共用的 fixture 派生，按需在浏览器内生成，不写入仓库。
export function createDemoDataset(now = Date.now(), timezone = Intl.DateTimeFormat().resolvedOptions().timeZone) {
  const clock = createDemoClock(now, timezone);
  const routeFixtures = buildRoutes();
  const timeOf = (index: number) => now - ageSeconds(index) * 1000;
  const logAt = (index: number) => demoLog(index, timeOf, routeFixtures);
  // 每条通道最近一次是什么时候用的，和使用日志一致。
  const lastUsed = new Map<number | null, string | null>();
  for (let index = 0; index < DEMO_LOG_COUNT && lastUsed.size < ENTITY_COUNT * 3; index += 1) {
    const { channelId, createdAt } = logAt(index);
    if (channelId !== null && !lastUsed.has(channelId)) lastUsed.set(channelId, createdAt);
  }
  const catalog = routeFixtures.map(fixture => fixture.catalogModel);
  const modelsOf = (accountId: number) => catalog.filter(model => model.accounts.some(account => account.id === accountId));
  const sites: ManagementSite[] = Array.from({ length: ENTITY_COUNT }, (_, index) =>
    demoSite(managementSite(scenarioOf(index), index)));
  const accounts: ManagementAccount[] = sites.map((_, index) =>
    demoAccount(managementAccount(scenarioOf(index), index, modelsOf(index + 1).length), clock));
  const tokens = demoTokens(accounts, catalog);
  const models: MarketplaceModel[] = catalog.map(model => demoModel(model, tokens));
  const routes: ManagedRoute[] = routeFixtures.map(({ record }) => ({
    ...record,
    channels: record.channels.map(channel => demoChannel(channel, tokens, lastUsed.get(channel.id) ?? null)),
  }));
  const decisions = Object.fromEntries(routes.map(route => [String(route.id), routeDecision(route)]));
  const logs = lazy(() => Array.from({ length: DEMO_LOG_COUNT }, (_, index) => logAt(index)));
  const { dayOf } = clock;
  const checkins = lazy(() => demoCheckins(accounts, clock));
  const announcements = lazy(() => demoAnnouncements(accounts, clock));
  const inScope = (scope: DemoScope) => (row: InsightLog) => scope === 'all' || row.accessType === scope;
  const scopedAccounts = (scope: DemoScope) =>
    accounts.filter(account => scope === 'all' || (scope === 'oauth') === !!account.oauthProvider);

  const insightCache = new Map<DemoScope, DashboardInsightResponse>();
  function insights(scope: DemoScope): DashboardInsightResponse {
    const cached = insightCache.get(scope);
    if (cached) return cached;
    const to = new Date(now).toISOString();
    const from = new Date(now - INSIGHT_WINDOW_MS).toISOString();
    const inWindow = logs().filter(row => {
      const time = Date.parse(row.createdAt ?? '');
      return time >= now - INSIGHT_WINDOW_MS && time < now;
    });
    const samples: DashboardInsightSample[] = inWindow.filter(inScope(scope)).reverse().map(row => ({
      id: row.id, createdAt: row.createdAt, modelActual: row.modelActual, modelRequested: row.modelRequested,
      status: row.status, latencyMs: row.latencyMs, promptTokens: row.promptTokens,
      completionTokens: row.completionTokens, totalTokens: row.totalTokens, estimatedCost: row.estimatedCost,
      accessType: row.accessType, terminationReason: row.terminationReason, siteId: row.siteId,
      siteName: row.siteName, platform: row.platform, accountId: row.accountId,
      vendor: getBrand(row.modelActual || row.modelRequested || '')?.name ?? 'unknown',
    }));
    const today = dayOf(now);
    const dates = Array.from({ length: CALENDAR_DAYS }, (_, index) =>
      new Date(Date.parse(`${today}T12:00:00Z`) - (CALENDAR_DAYS - 1 - index) * DAY).toISOString().slice(0, 10));
    const daily = new Map<string, { calls: number; spend: number; tokens: number }>();
    for (const row of logs().filter(inScope(scope))) {
      const day = dayOf(Date.parse(row.createdAt ?? ''));
      const total = daily.get(day) ?? { calls: 0, spend: 0, tokens: 0 };
      total.calls += 1;
      total.spend += row.estimatedCost ?? 0;
      total.tokens += row.totalTokens ?? 0;
      daily.set(day, total);
    }
    // 统计采集从最早一条日志所在日开始，此前的日期按服务端口径视为未覆盖。
    const startedDay = dayOf(now - ageSeconds(DEMO_LOG_COUNT - 1) * 1000);
    const count = (access: InsightLog['accessType']) => inWindow.filter(row => row.accessType === access).length;
    const facts: DashboardInsightResponse = {
      generatedAt: to,
      timezone,
      scope,
      window: { from, to },
      samples,
      scopeCounts: { all: inWindow.length, account: count('account'), oauth: count('oauth'), unknown: count('unknown') },
      coverage: {
        from, to, complete: true, unknownAccessCount: samples.filter(row => row.accessType === 'unknown').length,
        missingUsageCount: samples.filter(row => row.totalTokens === null).length, reason: [], rowBudget: INSIGHT_ROW_BUDGET,
      },
      calendar: {
        projectedThrough: to,
        complete: true,
        days: dates.map(date => {
          const day = daily.get(date);
          const complete = date > startedDay;
          return {
            date, complete,
            calls: day ? day.calls : complete ? 0 : null,
            spend: day ? day.spend : complete ? 0 : null,
            tokens: day ? day.tokens : complete ? 0 : null,
          };
        }),
      },
    };
    const response = { ...facts, samples: [], aggregates: aggregateRoutingInsights(facts) };
    insightCache.set(scope, response);
    return response;
  }

  function resourceSummary(scope: DemoScope): DashboardResourceSummary {
    const accountIds = new Set(scopedAccounts(scope).map(account => account.id));
    const scopedModels = models.filter(model => model.accounts.some(account => accountIds.has(account.id)));
    const siteModelCounts: Record<string, number> = {};
    for (const model of scopedModels) {
      const siteIds = new Set(model.accounts.map(account => accounts.find(item => item.id === account.id)?.siteId));
      for (const id of siteIds) if (id !== undefined) siteModelCounts[String(id)] = (siteModelCounts[String(id)] ?? 0) + 1;
    }
    const scopedRoutes = routes.filter(route => scope === 'all' || route.channels.some(channel => accountIds.has(channel.accountId)));
    const readyRoutes = scopedRoutes.filter(route => route.enabled && decisions[String(route.id)].candidates.some(candidate =>
      candidate.eligible && candidate.probability > 0 && accountIds.has(candidate.accountId))).length;
    return { totalModels: scopedModels.length, siteModelCounts, totalRoutes: scopedRoutes.length, readyRoutes, hasCalls: true };
  }

  const routeSummaries: RouteSummary[] = routes.map(route => ({
    id: route.id, modelPattern: route.modelPattern, displayName: route.displayName, displayIcon: route.displayIcon,
    routeMode: route.routeMode, sourceRouteIds: route.sourceRouteIds, modelMapping: route.modelMapping,
    routingStrategy: route.routingStrategy, enabled: route.enabled, channelCount: route.channels.length,
    requestCount: route.channels.reduce((sum, channel) => sum + (channel.successCount ?? 0) + (channel.failCount ?? 0), 0),
    enabledChannelCount: route.channels.filter(channel => channel.enabled).length,
    siteNames: [...new Set(route.channels.map(channel => channel.site.name))],
    decisionSnapshot: route.decisionSnapshot, decisionRefreshedAt: route.decisionRefreshedAt,
  }));

  return {
    now,
    clock,
    sites,
    accounts,
    tokens,
    tokenCandidates: tokenCandidates(models, tokens),
    oauthConnections: oauthConnections(accounts, models, clock),
    keys: lazy(() => demoKeys(logs(), clock)),
    history: lazy(() => dashboardHistory(sites, logs(), clock)),
    checkins,
    announcements,
    events: lazy(() => demoEvents({ checkins: checkins(), announcements: announcements(), logs: logs(), accounts, tokens }, clock)),
    traces: lazy(() => demoTraces(logs(), sites)),
    routes,
    routeSummaries,
    decisions,
    models,
    logs,
    /** 打开页面以后陆续到来的调用。 */
    arrivals: (at: number) => arrivals(now, at, routeFixtures),
    insights,
    resourceSummary,
    resourceCounts: { sites: sites.length, models: models.length, routes: routes.length } satisfies ResourceCounts,
    accountModels(id: number) {
      const account = accounts.find(item => item.id === id);
      if (!account) return undefined;
      const names = modelsOf(id).map((model, index) => ({ name: model.name, latencyMs: probeLatency(id, index), disabled: false, isManual: false }));
      return { siteId: account.siteId, siteName: account.site.name, models: names, totalCount: names.length, disabledCount: 0 };
    },
  };
}
