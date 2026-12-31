import { and, eq, gt, or, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import type { DashboardResourceSummary, ResourceCounts } from '../../shared/routingInsights.js';
import { normalizeTokenRouteMode } from '../../shared/tokenRouteContract.js';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { getKnownModelsMarketplace } from './knownModelsMarketplaceService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { tokenRouter } from './tokenRouter.js';
import { ACCOUNT_TOKEN_VALUE_STATUS_READY } from './accountTokenService.js';

// 与 connected marketplace 共用过滤条件，计数不扫描使用日志或加载定价详情。
export function connectedMarketplaceTokenFilter() {
  return and(
    eq(schema.tokenModelAvailability.available, true),
    eq(schema.accountTokens.enabled, true),
    eq(schema.accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
    eq(schema.accounts.status, 'active'),
    eq(schema.sites.status, 'active'),
  );
}
export function connectedMarketplaceAccountFilter() {
  return and(
    eq(schema.modelAvailability.available, true),
    eq(schema.accounts.status, 'active'),
    eq(schema.sites.status, 'active'),
  );
}

export async function readResourceCounts(): Promise<ResourceCounts> {
  const [sites, routes, tokenModels, accountModels] = await Promise.all([
    db.select({ count: sql<number>`count(*)` }).from(schema.sites).get(),
    db.select({ count: sql<number>`count(*)` }).from(schema.tokenRoutes).get(),
    db.select({ name: schema.tokenModelAvailability.modelName }).from(schema.tokenModelAvailability)
      .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(connectedMarketplaceTokenFilter()).groupBy(schema.tokenModelAvailability.modelName).all(),
    db.select({ name: schema.modelAvailability.modelName }).from(schema.modelAvailability)
      .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(connectedMarketplaceAccountFilter()).groupBy(schema.modelAvailability.modelName).all(),
  ]);
  return {
    sites: Number(sites?.count ?? 0),
    routes: Number(routes?.count ?? 0),
    models: new Set([...tokenModels, ...accountModels].map((row) => row.name)).size,
  };
}

/** 日志会被清理，站点历史统计随站点删除，所以每日用量和密钥用量有记录也算调用过。 */
async function hasRecordedCalls(): Promise<boolean> {
  const found = await Promise.all([
    db.select({ id: schema.proxyLogs.id }).from(schema.proxyLogs).limit(1).all(),
    db.select({ id: schema.siteDayUsage.id }).from(schema.siteDayUsage)
      .where(gt(schema.siteDayUsage.totalCalls, 0)).limit(1).all(),
    // 与日历的调用次数口径一致。
    db.select({ id: schema.insightDayUsage.id }).from(schema.insightDayUsage)
      .where(or(
        gt(schema.insightDayUsage.successCount, 0),
        gt(schema.insightDayUsage.failedCount, 0),
        gt(schema.insightDayUsage.retriedCount, 0),
      )).limit(1).all(),
    db.select({ id: schema.downstreamApiKeys.id }).from(schema.downstreamApiKeys)
      .where(gt(schema.downstreamApiKeys.usedRequests, 0)).limit(1).all(),
  ]);
  return found.some((rows) => rows.length > 0);
}

export async function readDashboardResourceSummary(
  scope: 'all' | 'account' | 'oauth',
): Promise<DashboardResourceSummary> {
  const [accounts, models, routes, sources, channels, hasCalls] = await Promise.all([
    db.select().from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).all(),
    getKnownModelsMarketplace(false),
    db.select({
      id: schema.tokenRoutes.id,
      enabled: schema.tokenRoutes.enabled,
      routeMode: schema.tokenRoutes.routeMode,
      modelPattern: schema.tokenRoutes.modelPattern,
    }).from(schema.tokenRoutes).all(),
    db.select().from(schema.routeGroupSources).all(),
    db.select({
      id: schema.routeChannels.id,
      routeId: schema.routeChannels.routeId,
      accountId: schema.routeChannels.accountId,
    }).from(schema.routeChannels)
      .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).all(),
    hasRecordedCalls(),
  ]);
  const accountIds = new Set(
    accounts.filter(({ accounts: account }) =>
      scope === 'all' || (scope === 'oauth') === !!getOauthInfoFromAccount(account),
    ).map(({ accounts: account }) => account.id),
  );
  const scopedModels = models.filter((model) =>
    model.accounts.some((account) => accountIds.has(account.id)),
  );
  const siteModelCounts: Record<string, number> = {};
  // 与原 Dashboard 保持一致：先按连接范围筛模型，再对模型的站点集合计数。
  for (const model of scopedModels) {
    const siteIds = new Set(model.accounts.flatMap((account) =>
      account.siteId === undefined ? [] : [account.siteId],
    ));
    for (const id of siteIds) siteModelCounts[String(id)] = (siteModelCounts[String(id)] ?? 0) + 1;
  }
  const channelsByRoute = new Map<number, typeof channels>();
  for (const channel of channels) {
    const list = channelsByRoute.get(channel.routeId) ?? [];
    list.push(channel);
    channelsByRoute.set(channel.routeId, list);
  }
  const validSources = new Set(routes.filter((route) =>
    route.enabled && normalizeTokenRouteMode(route.routeMode) !== 'explicit_group'
      && isExactTokenRouteModelPattern(route.modelPattern),
  ).map((route) => route.id));
  const scopedRoutes = routes.map((route) => ({
    ...route,
    channels: normalizeTokenRouteMode(route.routeMode) === 'explicit_group'
      ? sources.filter((source) => source.groupRouteId === route.id && validSources.has(source.sourceRouteId))
        .flatMap((source) => channelsByRoute.get(source.sourceRouteId) ?? [])
      : channelsByRoute.get(route.id) ?? [],
  })).filter((route) =>
    scope === 'all' || route.channels.some((channel) => accountIds.has(channel.accountId)),
  );
  const decisions = await tokenRouter.explainSelectionRouteWideBatch(
    scopedRoutes.filter((route) => route.enabled).map((route) => route.id),
  );
  const readyRoutes = scopedRoutes.filter((route) => {
    if (!route.enabled) return false;
    const scopedChannels = new Set(route.channels.filter((channel) =>
      accountIds.has(channel.accountId),
    ).map((channel) => channel.id));
    return decisions[String(route.id)]?.candidates.some((candidate) =>
      candidate.eligible && candidate.probability > 0 && scopedChannels.has(candidate.channelId),
    );
  }).length;
  return { totalModels: scopedModels.length, siteModelCounts, totalRoutes: scopedRoutes.length, readyRoutes, hasCalls };
}
