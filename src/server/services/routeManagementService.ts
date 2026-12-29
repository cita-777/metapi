import { eq, inArray } from 'drizzle-orm';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { decisionSchema, type ManagedRouteChannel } from '../../shared/routingManagement.js';
import { isExactTokenRouteModelPattern, isTokenRouteRegexPattern, parseTokenRouteRegexPattern } from '../../shared/tokenRoutePatterns.js';
import { db, schema } from '../db/index.js';
import { getKnownModelsMarketplace } from './knownModelsMarketplaceService.js';
import {
  listOauthRouteUnitMembersByUnitIds, loadOauthRouteUnitSummariesByIds,
  type OAuthRouteUnitMemberDetail, type OAuthRouteUnitSummary,
} from './oauth/routeUnitService.js';
import { parseRouteDecisionSnapshot } from './routeDecisionSnapshotStore.js';
import { getRouteWithSources, isExplicitGroupRoute, listRoutesWithSources, type RouteWithSources } from './routeGroupSources.js';
import { normalizeRouteRoutingStrategy } from './routeRoutingStrategy.js';
import { matchesModelPattern } from './tokenRouter.js';

async function fetchChannelsForRouteRows(
  routes: RouteWithSources[],
  options: {
    includeRouteUnitDetails?: boolean;
  } = {},
): Promise<Map<number, ManagedRouteChannel[]>> {
  if (routes.length === 0) return new Map();
  const includeRouteUnitDetails = options.includeRouteUnitDetails !== false;

  const explicitSourceRouteIds = Array.from(new Set(routes
    .filter((route) => isExplicitGroupRoute(route))
    .flatMap((route) => route.sourceRouteIds)));
  const explicitSourceRoutes: Pick<RouteWithSources, 'id' | 'modelPattern' | 'routeMode' | 'enabled'>[] = explicitSourceRouteIds.length > 0
    ? (await db.select({
      id: schema.tokenRoutes.id,
      modelPattern: schema.tokenRoutes.modelPattern,
      routeMode: schema.tokenRoutes.routeMode,
      enabled: schema.tokenRoutes.enabled,
    }).from(schema.tokenRoutes)
      .where(inArray(schema.tokenRoutes.id, explicitSourceRouteIds))
      .all())
    : [];
  const enabledExplicitSourceRouteIds = new Set(explicitSourceRoutes
    .filter((route) => route.enabled && !isExplicitGroupRoute(route) && isExactTokenRouteModelPattern(route.modelPattern))
    .map((route) => route.id));
  const actualRouteIds = Array.from(new Set([
    ...routes.filter((route) => !isExplicitGroupRoute(route)).map((route) => route.id),
    ...enabledExplicitSourceRouteIds,
  ]));
  if (actualRouteIds.length === 0) {
    return new Map(routes.map((route) => [route.id, []]));
  }

  const actualRouteById = new Map<number, { modelPattern: string; routeMode: string | null }>();
  for (const route of routes.filter((item) => !isExplicitGroupRoute(item))) {
    actualRouteById.set(route.id, { modelPattern: route.modelPattern, routeMode: route.routeMode ?? null });
  }
  for (const route of explicitSourceRoutes) {
    actualRouteById.set(route.id, { modelPattern: route.modelPattern, routeMode: route.routeMode ?? null });
  }

  const { accounts, sites, accountTokens } = schema;
  const channelRows: Array<{
    route_channels: typeof schema.routeChannels.$inferSelect;
    accounts: ManagedRouteChannel['account'];
    sites: ManagedRouteChannel['site'];
    account_tokens: ManagedRouteChannel['token'];
  }> = await db.select({
    route_channels: schema.routeChannels,
    accounts: {
      id: accounts.id, siteId: accounts.siteId, username: accounts.username, status: accounts.status,
      balance: accounts.balance, oauthProvider: accounts.oauthProvider, identityRevision: accounts.identityRevision,
    },
    sites: { id: sites.id, name: sites.name, url: sites.url, platform: sites.platform, status: sites.status },
    account_tokens: {
      id: accountTokens.id, name: accountTokens.name, accountId: accountTokens.accountId,
      enabled: accountTokens.enabled, isDefault: accountTokens.isDefault,
    },
  }).from(schema.routeChannels)
    .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .leftJoin(schema.accountTokens, eq(schema.routeChannels.tokenId, schema.accountTokens.id))
    .where(inArray(schema.routeChannels.routeId, actualRouteIds))
    .all();

  const oauthRouteUnitIds: number[] = Array.from(new Set<number>(
    channelRows
      .map((row) => Number(row.route_channels.oauthRouteUnitId))
      .filter((id): id is number => Number.isFinite(id) && id > 0),
  ));
  const routeUnitSummaries = includeRouteUnitDetails
    ? await loadOauthRouteUnitSummariesByIds(oauthRouteUnitIds)
    : new Map<number, OAuthRouteUnitSummary>();
  const routeUnitMembersByUnitId = includeRouteUnitDetails
    ? await listOauthRouteUnitMembersByUnitIds(oauthRouteUnitIds)
    : new Map<number, OAuthRouteUnitMemberDetail[]>();

  const channelsByActualRouteId = new Map<number, ManagedRouteChannel[]>();

  for (const row of channelRows) {
    const routeId = row.route_channels.routeId;
    const actualRoute = actualRouteById.get(routeId);
    const fallbackSourceModel = actualRoute && !isExplicitGroupRoute(actualRoute) && isExactTokenRouteModelPattern(actualRoute.modelPattern)
      ? actualRoute.modelPattern
      : null;
    const resolvedSourceModel = (row.route_channels.sourceModel || fallbackSourceModel || '').trim();
    if (!channelsByActualRouteId.has(routeId)) channelsByActualRouteId.set(routeId, []);
    const routeUnit = row.route_channels.oauthRouteUnitId
      ? routeUnitSummaries.get(row.route_channels.oauthRouteUnitId) || null
      : null;
    channelsByActualRouteId.get(routeId)!.push({
      ...row.route_channels,
      sourceModel: resolvedSourceModel || null,
      account: row.accounts,
      site: { ...row.sites, platform: normalizePlatformAlias(row.sites.platform) },
      token: row.account_tokens,
      routeUnit: includeRouteUnitDetails && routeUnit
        ? {
          id: routeUnit.id,
          name: routeUnit.name,
          strategy: routeUnit.strategy,
          memberCount: routeUnit.memberCount,
          members: (routeUnitMembersByUnitId.get(routeUnit.id) || []).map((member) => ({
            accountId: member.account.id,
            username: member.account.username,
            siteName: member.site.name,
          })),
        }
        : null,
    });
  }

  const channelsByRoute = new Map<number, ManagedRouteChannel[]>();
  for (const route of routes) {
    // 全量列表也会加载停用路由自己的通道，只有仍可用的精确来源才能参与合并。
    const ids = isExplicitGroupRoute(route) ? route.sourceRouteIds.filter(id => enabledExplicitSourceRouteIds.has(id)) : [route.id];
    const channels = ids.flatMap(id => channelsByActualRouteId.get(id) ?? []);
    channels.sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0) || a.sortOrder - b.sortOrder || a.id - b.id);
    channelsByRoute.set(route.id, channels);
  }
  return channelsByRoute;
}

function choice(route: RouteWithSources) {
  const { id, modelPattern, displayName, displayIcon, routeMode, sourceRouteIds, enabled } = route;
  return { id, modelPattern, displayName, displayIcon, routeMode, sourceRouteIds, enabled,
    routingStrategy: normalizeRouteRoutingStrategy(route.routingStrategy) };
}

function details(route: RouteWithSources) {
  // 历史快照可能来自更早版本。失效快照不应阻止管理员打开路由。
  const snapshot = decisionSchema.safeParse(parseRouteDecisionSnapshot(route.decisionSnapshot));
  return {
    ...choice(route), modelMapping: route.modelMapping, routingConfig: route.routingConfig,
    decisionSnapshot: snapshot.success ? snapshot.data : null,
    decisionRefreshedAt: snapshot.success ? route.decisionRefreshedAt : null,
  };
}

export async function routeChoices() {
  const { id, modelPattern, displayName } = schema.tokenRoutes;
  return db.select({ id, modelPattern, displayName }).from(schema.tokenRoutes).all();
}

export async function routeSummaries() {
  const routes = await listRoutesWithSources();
  const byRoute = await fetchChannelsForRouteRows(routes, { includeRouteUnitDetails: false });
  return routes.map(route => {
    const channels = byRoute.get(route.id) ?? [];
    return {
      ...details(route),
      channelCount: channels.length,
      enabledChannelCount: channels.filter(channel => channel.enabled).length,
      requestCount: channels.reduce((total, item) => total + (item.successCount ?? 0) + (item.failCount ?? 0), 0),
      siteNames: [...new Set(channels.map(item => item.site.name).filter(Boolean))],
    };
  });
}

export async function managedRoutes() {
  const routes = await listRoutesWithSources();
  const byRoute = await fetchChannelsForRouteRows(routes);
  return routes.map(route => ({
    ...details(route), updatedAt: route.updatedAt, channels: byRoute.get(route.id) ?? [],
  }));
}

export async function routeChannels(routeId: number) {
  const route = await getRouteWithSources(routeId);
  if (!route) return null;
  return (await fetchChannelsForRouteRows([route])).get(routeId) ?? [];
}

export async function matchRouteModels(pattern: string) {
  if (isTokenRouteRegexPattern(pattern) && !parseTokenRouteRegexPattern(pattern).regex) {
    return { matches: [], error: '无效或不支持的正则表达式' };
  }
  const models = await getKnownModelsMarketplace(false);
  return { matches: models.filter(model => matchesModelPattern(model.name, pattern)).map(model => model.name) };
}
