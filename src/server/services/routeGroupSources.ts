import { eq, inArray } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { normalizeTokenRouteMode, type RouteMode } from '../../shared/tokenRouteContract.js';
import { clearRouteDecisionSnapshots } from './routeDecisionSnapshotStore.js';

export type RouteWithSources = typeof schema.tokenRoutes.$inferSelect & {
  routeMode: RouteMode;
  sourceRouteIds: number[];
};

export function isExplicitGroupRoute(route: Pick<typeof schema.tokenRoutes.$inferSelect, 'routeMode'>): boolean {
  return normalizeTokenRouteMode(route.routeMode) === 'explicit_group';
}

type SourceIdMode = 'stored' | 'cooldown';

export function normalizeSourceRouteIds(routeIds: number[], mode: SourceIdMode): number[] {
  const positiveIds = routeIds.filter((id) => Number.isFinite(id) && id > 0);
  return [...new Set(mode === 'cooldown' ? positiveIds.map(Math.trunc) : positiveIds)];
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

async function loadRouteSourceIdsMap(routeIds: number[], mode: SourceIdMode = 'stored'): Promise<Map<number, number[]>> {
  const normalizedRouteIds = normalizeSourceRouteIds(routeIds, mode);
  if (normalizedRouteIds.length === 0) return new Map();

  const rows = await db.select().from(schema.routeGroupSources)
    .where(inArray(schema.routeGroupSources.groupRouteId, normalizedRouteIds))
    .all();
  const sourceRouteIdsByRouteId = new Map<number, number[]>();
  for (const row of rows) {
    const sourceIds = sourceRouteIdsByRouteId.get(row.groupRouteId);
    if (sourceIds) sourceIds.push(row.sourceRouteId);
    else sourceRouteIdsByRouteId.set(row.groupRouteId, [row.sourceRouteId]);
  }
  for (const [routeId, sourceRouteIds] of sourceRouteIdsByRouteId.entries()) {
    const ids = mode === 'cooldown' ? normalizeSourceRouteIds(sourceRouteIds, mode) : [...new Set(sourceRouteIds)];
    sourceRouteIdsByRouteId.set(routeId, ids);
  }
  return sourceRouteIdsByRouteId;
}

export async function listRoutesWithSources(): Promise<RouteWithSources[]> {
  const routes = await db.select().from(schema.tokenRoutes).all();
  const sourceRouteIdsByRouteId = await loadRouteSourceIdsMap(routes.map((route) => route.id));
  return decorateRoutesWithSources(routes, sourceRouteIdsByRouteId);
}

export async function getRouteWithSources(routeId: number, mode: SourceIdMode = 'stored'): Promise<RouteWithSources | null> {
  const route = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, routeId)).get();
  if (!route) return null;
  const sourceRouteIdsByRouteId = await loadRouteSourceIdsMap([routeId], mode);
  return decorateRoutesWithSources([route], sourceRouteIdsByRouteId)[0];
}

export async function clearDependentExplicitGroupSnapshotsBySourceRouteIds(sourceRouteIds: number[], mode: SourceIdMode = 'stored'): Promise<void> {
  const normalizedSourceRouteIds = normalizeSourceRouteIds(sourceRouteIds, mode);
  if (normalizedSourceRouteIds.length === 0) return;

  const rows = await db.select({ groupRouteId: schema.routeGroupSources.groupRouteId })
    .from(schema.routeGroupSources)
    .where(inArray(schema.routeGroupSources.sourceRouteId, normalizedSourceRouteIds))
    .all();
  const dependentRouteIds: number[] = Array.from(new Set(
    rows
      .map((row) => mode === 'cooldown' ? row.groupRouteId : Number(row.groupRouteId))
      .filter((routeId): routeId is number => Number.isFinite(routeId) && routeId > 0),
  ));
  if (dependentRouteIds.length === 0) return;
  await clearRouteDecisionSnapshots(dependentRouteIds);
}
