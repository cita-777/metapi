import { eq, exists, inArray } from 'drizzle-orm';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { normalizeTokenRouteMode, type RouteMode } from '../../shared/tokenRouteContract.js';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { getCurrentRequestLifecycle } from '../proxy-core/logicalRequestLifecycle.js';
import { asTrimmedString } from '../shared/values.js';
import { getAccountFallbackToken } from './accountTokenService.js';
import type { OAuthRouteUnitSummary } from './oauth/routeUnitService.js';
import { loadRouteCredentials, type RouteUnitMember } from './routeChannelCredentials.js';
import { isExplicitGroupRoute } from './routeGroupSources.js';
import { resolveMappedModel } from './routeModelMatching.js';

export interface RouteMatch {
  route: RouteRow;
  configuredSourceModels?: string[];
  channels: Array<{
    channel: typeof schema.routeChannels.$inferSelect;
    account: typeof schema.accounts.$inferSelect;
    site: typeof schema.sites.$inferSelect;
    token: typeof schema.accountTokens.$inferSelect | null;
    routeUnit: OAuthRouteUnitSummary | null;
    routeUnitMembers: RouteUnitMember[];
  }>;
}

export type RouteRow = typeof schema.tokenRoutes.$inferSelect & {
  routeMode: RouteMode;
  sourceRouteIds: number[];
};
export type EnabledRoute = RouteRow & { emptyExact: boolean };
export type ChannelRow = typeof schema.routeChannels.$inferSelect;

type RouteCacheSnapshot = {
  loadedAt: number;
  routes: EnabledRoute[];
  pending?: Promise<EnabledRoute[]>;
};

type RouteMatchCacheSnapshot = {
  loadedAt: number;
  match: RouteMatch;
};

let routeCacheSnapshot: RouteCacheSnapshot = {
  loadedAt: 0,
  routes: [],
};

const routeMatchCache = new Map<number, RouteMatchCacheSnapshot>();

// 同一批先查通道再查凭据。只在查询期间合并已提交的变化，同一行多次更新只保留最新字段。
function pendingChanges() {
  return {
    channels: new Map<number, Partial<ChannelRow>>(),
    members: new Map<string, Partial<RouteUnitMember['member']>>(),
  };
}
const loadingMatches = new Set<ReturnType<typeof pendingChanges>>();

function isCacheFresh(loadedAt: number, nowMs: number): boolean {
  return nowMs - loadedAt < Math.max(100, Math.trunc(config.tokenRouterCacheTtlMs));
}

// 仅包裹本地只读查询。配置在读取期间被显式刷新时，按新的来源和权限重新匹配。
// 派发、轮询计数和上游请求都在读取返回后执行，不能在这里重放。
export async function readCurrentRoutes<T>(read: (routes: EnabledRoute[]) => Promise<T>): Promise<T> {
  for (;;) {
    const snapshot = routeCacheSnapshot;
    const routes = await loadEnabledRoutes(snapshot);
    if (snapshot === routeCacheSnapshot) {
      const result = await read(routes);
      if (snapshot === routeCacheSnapshot) return result;
    }
    getCurrentRequestLifecycle()?.signal.throwIfAborted();
  }
}

async function loadEnabledRoutes(snapshot: RouteCacheSnapshot): Promise<EnabledRoute[]> {
  const nowMs = Date.now();
  if (isCacheFresh(snapshot.loadedAt, nowMs)) return snapshot.routes;
  if (snapshot.pending) return snapshot.pending;
  snapshot.pending = readEnabledRoutes();
  try {
    snapshot.routes = await snapshot.pending;
    snapshot.loadedAt = nowMs;
    return snapshot.routes;
  } finally {
    snapshot.pending = undefined;
  }
}

async function readEnabledRoutes(): Promise<EnabledRoute[]> {
  // 随路由缓存通道是否存在。停用、冷却等只影响通道资格，不能改变路由优先级。
  const rawRoutes: Array<{ route: typeof schema.tokenRoutes.$inferSelect; hasChannels: boolean }> = await db.select({
    route: schema.tokenRoutes,
    hasChannels: exists(db.select({ id: schema.routeChannels.id }).from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, schema.tokenRoutes.id))).mapWith(Boolean),
  }).from(schema.tokenRoutes).where(eq(schema.tokenRoutes.enabled, true)).all();
  const explicitGroupRouteIds = rawRoutes
    .filter(({ route }) => isExplicitGroupRoute(route))
    .map(({ route }) => route.id);
  const sourceRows = explicitGroupRouteIds.length > 0
    ? await db.select().from(schema.routeGroupSources)
      .where(inArray(schema.routeGroupSources.groupRouteId, explicitGroupRouteIds))
      .all()
    : [];
  const sourceIdsByRouteId = new Map<number, number[]>();
  for (const row of sourceRows) {
    const sourceIds = sourceIdsByRouteId.get(row.groupRouteId);
    if (sourceIds) sourceIds.push(row.sourceRouteId);
    else sourceIdsByRouteId.set(row.groupRouteId, [row.sourceRouteId]);
  }
  return rawRoutes.map(({ route, hasChannels }) => ({
    ...route,
    emptyExact: !hasChannels && !isExplicitGroupRoute(route) && isExactTokenRouteModelPattern(route.modelPattern),
    routeMode: normalizeTokenRouteMode(route.routeMode),
    sourceRouteIds: Array.from(new Set(sourceIdsByRouteId.get(route.id) ?? [])),
  }));
}

/** 只为选路副本补齐来源模型，模型列表仍读取通道的显式配置。 */
export function createRoutingChannelResolver(sources: Iterable<Pick<RouteRow, 'id' | 'modelPattern' | 'modelMapping'>>) {
  const fallbackByRoute = new Map<number, string>();
  for (const source of sources) {
    if (isExactTokenRouteModelPattern(source.modelPattern)) {
      fallbackByRoute.set(source.id, resolveMappedModel(source.modelPattern.trim(), source.modelMapping));
    }
  }
  return (channel: ChannelRow): ChannelRow => ({
    ...channel,
    sourceModel: asTrimmedString(channel.sourceModel) || fallbackByRoute.get(channel.routeId) || null,
  });
}

async function loadChannelRows(sourceIds: number[]) {
  const channels: Array<{
    route_channels: typeof schema.routeChannels.$inferSelect;
    accounts: typeof schema.accounts.$inferSelect;
    sites: typeof schema.sites.$inferSelect;
    account_tokens: typeof schema.accountTokens.$inferSelect | null;
  }> = sourceIds.length ? await db.select().from(schema.routeChannels)
    .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .leftJoin(schema.accountTokens, eq(schema.routeChannels.tokenId, schema.accountTokens.id))
    .where(inArray(schema.routeChannels.routeId, sourceIds)).all() : [];
  const credentials = await loadRouteCredentials(
    channels.flatMap(({ route_channels }) => route_channels.oauthRouteUnitId ? [route_channels.oauthRouteUnitId] : []),
    channels.flatMap(({ route_channels, accounts }) => route_channels.tokenId === null && accounts.apiToken ? [accounts] : []),
  );
  return { channels, ...credentials };
}

/** 一次读取整个批次的通道、令牌与 OAuth 成员，避免每条路由往返数据库。 */
export async function loadRouteMatches(
  routes: RouteRow[], enabledRoutes: RouteRow[], reloadChannels = false,
): Promise<Map<number, RouteMatch>> {
  const nowMs = Date.now();
  const matches = new Map<number, RouteMatch>();
  const pending = routes.filter((route) => {
    const cached = routeMatchCache.get(route.id);
    if (!reloadChannels && cached && isCacheFresh(cached.loadedAt, nowMs)) {
      matches.set(route.id, cached.match);
      return false;
    }
    return true;
  });
  if (!pending.length) return matches;
  const enabledById = new Map(enabledRoutes.map((source) => [source.id, source]));
  const sourcesByRoute = new Map<number, RouteRow[]>();
  const sourceRoutes = new Map<number, RouteRow>();
  for (const route of pending) {
    let sources: RouteRow[];
    if (isExplicitGroupRoute(route)) {
      const ids = new Set(route.sourceRouteIds);
      sources = enabledRoutes.filter((source) => ids.has(source.id)
        && !isExplicitGroupRoute(source) && isExactTokenRouteModelPattern(source.modelPattern));
    } else {
      const source = enabledById.get(route.id);
      sources = source ? [source] : [];
    }
    sourcesByRoute.set(route.id, sources);
    for (const source of sources) sourceRoutes.set(source.id, source);
  }

  const resolveChannel = createRoutingChannelResolver(sourceRoutes.values());
  const updates = pendingChanges();
  loadingMatches.add(updates);
  let rows;
  try {
    rows = await loadChannelRows([...sourceRoutes.keys()]);
  } finally {
    loadingMatches.delete(updates);
  }
  const { channels, units, members, fallbackByAccountId } = rows;
  if (updates.members.size) {
    for (const entries of members.values()) {
      for (const { member } of entries) {
        Object.assign(member, updates.members.get(`${member.unitId}:${member.accountId}`));
      }
    }
  }
  const channelsByRoute = new Map<number, typeof channels>();
  for (const row of channels) {
    Object.assign(row.route_channels, updates.channels.get(row.route_channels.id));
    const list = channelsByRoute.get(row.route_channels.routeId) ?? [];
    list.push(row);
    channelsByRoute.set(row.route_channels.routeId, list);
  }
  for (const route of pending) {
    const channelRows = (sourcesByRoute.get(route.id) ?? []).flatMap((source) => channelsByRoute.get(source.id) ?? []);
    const mapped = channelRows.map((row) => ({
      channel: resolveChannel(row.route_channels),
      account: row.accounts,
      site: { ...row.sites, platform: normalizePlatformAlias(row.sites.platform) },
      token: row.route_channels.tokenId === null ? getAccountFallbackToken(row.accounts, fallbackByAccountId) : row.account_tokens,
      routeUnit: units.get(row.route_channels.oauthRouteUnitId ?? 0) ?? null,
      routeUnitMembers: members.get(row.route_channels.oauthRouteUnitId ?? 0) ?? [],
    }));

    // 保留显式配置，避免把精确路由给派发回填的模型名额外公开给列表。
    const configuredSourceModels = channelRows.flatMap(({ route_channels: channel }) =>
      channel.enabled && channel.sourceModel ? [asTrimmedString(channel.sourceModel)] : []);
    const match = { route, channels: mapped, configuredSourceModels };
    // 旧的来源列表也可能在失效后才进入本次查询，尤其是引用精确路由的群组。
    if (enabledRoutes === routeCacheSnapshot.routes) {
      routeMatchCache.set(route.id, { loadedAt: nowMs, match });
    }
    matches.set(route.id, match);
  }
  return matches;
}

export function patchCachedChannel(channelId: number, changes: Partial<ChannelRow>): void {
  for (const { channels } of loadingMatches) {
    channels.set(channelId, { ...channels.get(channelId), ...changes });
  }
  for (const entry of routeMatchCache.values()) {
    const target = entry.match.channels.find((item) => item.channel.id === channelId);
    if (target) Object.assign(target.channel, changes);
  }
}

export function patchCachedPoolMember(
  unitId: number,
  accountId: number,
  changes: Partial<RouteUnitMember['member']>,
): void {
  const key = `${unitId}:${accountId}`;
  for (const { members } of loadingMatches) {
    members.set(key, { ...members.get(key), ...changes });
  }
  for (const { match } of routeMatchCache.values()) {
    for (const { channel, routeUnitMembers } of match.channels) {
      if (channel.oauthRouteUnitId !== unitId) continue;
      const row = routeUnitMembers.find(({ member }) => member.accountId === accountId);
      if (row) Object.assign(row.member, changes);
    }
  }
}

export function invalidateRouteMatches() {
  routeCacheSnapshot = {
    loadedAt: 0,
    routes: [],
  };
  routeMatchCache.clear();
  loadingMatches.clear();
}
