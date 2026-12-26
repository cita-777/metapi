import {
  aggregateRoutingInsights,
  type DashboardInsightResponse,
  type DashboardInsightSample,
  type DashboardResourceSummary,
  type ResourceCounts,
} from '../../../../shared/routingInsights';
import type { ManagementAccount, ManagementSite } from '../../../../shared/managementResources';
import type { RouteDecision } from '../../../../shared/tokenRouteContract';
import type { InsightLog, ManagedRoute, MarketplaceModel, RouteSummary } from '../../../api';
import { getBrand } from '../../../components/brandRegistry';
import { demoAnnouncements, demoCheckins, demoEvents } from './activity';
import { createDemoClock, DAY, lazy } from './clock';
import {
  demoAccessType, demoAccount, demoChannel, demoModel, demoPlatform, demoSite, demoTokens, oauthConnections, tokenCandidates,
} from './credentials';
import { managementAccount, managementSite } from './fixtures/resources';
import { connectionName, routeFixture } from './fixtures/routes';
import type { Scenario } from './fixtures/scenarios';
import { usageLog } from './fixtures/usage';
import { clientFamilyOf, demoTraces } from './system';
import { dashboardHistory, demoKeys, logKeyId } from './usageStats';

export type DemoScope = 'all' | 'account' | 'oauth';

export const DEMO_LOG_COUNT = 10_000;
const HOUR = 3_600_000;
const INSIGHT_WINDOW_MS = 48 * HOUR;
const CALENDAR_DAYS = 364;
const INSIGHT_ROW_BUDGET = 20_000;

// 9 个站点各带 1 个连接，按 3 个一组依次取正常、极端数值和超长文本样本。
const groups: Scenario[] = ['Normal', 'ExtremeNumbers', 'LongText'];
const ENTITY_COUNT = groups.length * 3;
const scenarioOf = (index: number) => groups[Math.floor(index / 3)];

// 第 i 条日志距生成时刻的秒数：近期密集、远期稀疏，1 万条约覆盖 354 天。
const ageSeconds = (index: number) => 45 + 60 * index + 0.3 * index * index;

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

// 同一优先级内按权重分配概率，较低优先级作为备用，与服务端加权路由的展示口径一致。
function routeDecision(route: ManagedRoute): RouteDecision {
  const top = Math.min(...route.channels.map(channel => channel.priority ?? 0));
  const pool = route.channels.filter(channel => (channel.priority ?? 0) === top);
  const totalWeight = pool.reduce((sum, channel) => sum + (channel.weight ?? 10), 0);
  const candidates = route.channels.map(channel => ({
    channelId: channel.id,
    accountId: channel.accountId,
    username: channel.account.username ?? `account-${channel.accountId}`,
    siteName: channel.site.name,
    tokenName: channel.token?.name ?? 'default',
    sourceModel: channel.sourceModel ?? route.modelPattern,
    priority: channel.priority ?? 0,
    weight: channel.weight ?? 10,
    eligible: true,
    recentlyFailed: false,
    avoidedByRecentFailure: false,
    probability: (channel.priority ?? 0) === top
      ? Math.round(((channel.weight ?? 10) / totalWeight) * 10_000) / 100
      : 0,
    reason: '可用',
  }));
  const selected = candidates[0];
  const selectedLabel = `${selected.username} @ ${selected.siteName} / ${selected.tokenName}`;
  return {
    requestedModel: route.modelPattern,
    actualModel: route.modelPattern,
    matched: true,
    selectedChannelId: selected.channelId,
    selectedLabel,
    summary: [`可用 ${candidates.length}，优先级 P${top} 共 ${pool.length} 个渠道`, `最终选择：${selectedLabel}（P${top}）`],
    candidates,
  };
}

function demoLog(index: number, now: number, routes: ReturnType<typeof buildRoutes>): InsightLog {
  const entity = index % ENTITY_COUNT;
  const base = usageLog(scenarioOf(entity), index, entity);
  const { record } = routes[entity];
  const round = Math.floor(index / ENTITY_COUNT);
  const retried = base.status === 'success' && index % 7 === 3;
  return {
    ...base,
    id: DEMO_LOG_COUNT - index,
    createdAt: new Date(now - ageSeconds(index) * 1000).toISOString(),
    routeId: record.id,
    channelId: record.channels[0].id,
    accountId: entity + 1,
    downstreamApiKeyId: logKeyId(entity, round),
    clientFamily: clientFamilyOf(round),
    accessType: demoAccessType(entity + 1),
    platform: demoPlatform(entity + 1),
    username: connectionName(entity + 1),
    status: retried ? 'retried' : base.status,
    retryCount: retried ? 1 + (index % 2) : 0,
    ...(() => {
      const latencyMs = 400 + ((index * 7_919) % 2_600);
      return {
        latencyMs,
        firstByteLatencyMs: Math.min(latencyMs, 80 + ((index * 104_729) % Math.max(1, Math.min(900, latencyMs - 80)))),
      };
    })(),
  };
}

export type DemoDataset = ReturnType<typeof createDemoDataset>;

// 所有数据都由 Storybook 共用的 fixture 派生，按需在浏览器内生成，不写入仓库。
export function createDemoDataset(now = Date.now(), timezone = Intl.DateTimeFormat().resolvedOptions().timeZone) {
  const clock = createDemoClock(now, timezone);
  const routeFixtures = buildRoutes();
  const catalog = routeFixtures.map(fixture => fixture.catalogModel);
  const modelsOf = (accountId: number) => catalog.filter(model => model.accounts.some(account => account.id === accountId));
  const sites: ManagementSite[] = Array.from({ length: ENTITY_COUNT }, (_, index) =>
    demoSite(managementSite(scenarioOf(index), index)));
  const accounts: ManagementAccount[] = sites.map((_, index) =>
    demoAccount(managementAccount(scenarioOf(index), index, modelsOf(index + 1).length), clock));
  const tokens = demoTokens(accounts, catalog);
  const models: MarketplaceModel[] = catalog.map(model => demoModel(model, tokens));
  const routes: ManagedRoute[] = routeFixtures.map(({ record }, index) => ({
    ...record,
    // 日志都走第一条通道，其余通道依次更早用过。
    channels: record.channels.map((channel, position) =>
      demoChannel(channel, tokens, clock.iso(now - ageSeconds(index + position * ENTITY_COUNT) * 1000))),
  }));
  const decisions = Object.fromEntries(routes.map(route => [String(route.id), routeDecision(route)]));
  const logs = lazy(() => Array.from({ length: DEMO_LOG_COUNT }, (_, index) => demoLog(index, now, routeFixtures)));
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
    insights,
    resourceSummary,
    resourceCounts: { sites: sites.length, models: models.length, routes: routes.length } satisfies ResourceCounts,
    accountModels(id: number) {
      const account = accounts.find(item => item.id === id);
      if (!account) return undefined;
      const names = modelsOf(id).map(model => ({ name: model.name, latencyMs: model.avgLatency, disabled: false, isManual: false }));
      return { siteId: account.siteId, siteName: account.site.name, models: names, totalCount: names.length, disabledCount: 0 };
    },
  };
}
