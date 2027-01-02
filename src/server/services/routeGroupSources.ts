import { eq, inArray } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { normalizeTokenRouteMode, type RouteMode } from '../../shared/tokenRouteContract.js';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';

export type RouteWithSources = typeof schema.tokenRoutes.$inferSelect & {
  routeMode: RouteMode;
  sourceRouteIds: number[];
};

export function isExplicitGroupRoute(route: Pick<typeof schema.tokenRoutes.$inferSelect, 'routeMode'>): boolean {
  return normalizeTokenRouteMode(route.routeMode) === 'explicit_group';
}

// 合并路由的管理视图和清除冷却操作必须使用同一批可见来源。
export async function loadEnabledGroupSources(sourceIds: number[], database = db) {
  if (!sourceIds.length) return [];
  const { id, modelPattern, routeMode, enabled } = schema.tokenRoutes;
  const routes = await database.select({ id, modelPattern, routeMode, enabled })
    .from(schema.tokenRoutes).where(inArray(id, sourceIds)).all();
  return routes.filter(route => route.enabled && !isExplicitGroupRoute(route) && isExactTokenRouteModelPattern(route.modelPattern));
}

function decorateRoutesWithSources(
  routes: Array<typeof schema.tokenRoutes.$inferSelect>,
  sourceRouteIdsByRouteId: Map<number, number[]>,
): RouteWithSources[] {
  return routes.map((route) => ({
    ...route,
    routeMode: normalizeTokenRouteMode(route.routeMode),
    sourceRouteIds: sourceRouteIdsByRouteId.get(route.id) ?? [],
  }));
}

async function loadRouteSourceIdsMap(routeIds: number[], database = db): Promise<Map<number, number[]>> {
  if (routeIds.length === 0) return new Map();

  const rows = await database.select().from(schema.routeGroupSources)
    .where(inArray(schema.routeGroupSources.groupRouteId, routeIds))
    .all();
  const sourceRouteIdsByRouteId = new Map<number, number[]>();
  for (const row of rows) {
    const sourceIds = sourceRouteIdsByRouteId.get(row.groupRouteId);
    if (sourceIds) sourceIds.push(row.sourceRouteId);
    else sourceRouteIdsByRouteId.set(row.groupRouteId, [row.sourceRouteId]);
  }
  for (const [routeId, sourceRouteIds] of sourceRouteIdsByRouteId.entries()) {
    sourceRouteIdsByRouteId.set(routeId, [...new Set(sourceRouteIds)]);
  }
  return sourceRouteIdsByRouteId;
}

export async function listRoutesWithSources(): Promise<RouteWithSources[]> {
  const routes = await db.select().from(schema.tokenRoutes).all();
  const sourceRouteIdsByRouteId = await loadRouteSourceIdsMap(routes.map((route) => route.id));
  return decorateRoutesWithSources(routes, sourceRouteIdsByRouteId);
}

export async function getRouteWithSources(routeId: number, database = db): Promise<RouteWithSources | null> {
  const route = await database.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, routeId)).get();
  if (!route) return null;
  const sourceRouteIdsByRouteId = await loadRouteSourceIdsMap([routeId], database);
  return decorateRoutesWithSources([route], sourceRouteIdsByRouteId)[0];
}
