import {
  clearDependentExplicitGroupSnapshotsBySourceRouteIds,
  getRouteWithSources,
  isExplicitGroupRoute,
  normalizeSourceRouteIds,
  type RouteWithSources,
} from './routeGroupSources.js';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { inArray } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import {
  clearRouteDecisionSnapshot,
  clearRouteDecisionSnapshots,
} from './routeDecisionSnapshotStore.js';
import { tokenRouter } from './tokenRouter.js';
import { normalizeTokenRouteMode } from '../../shared/tokenRouteContract.js';

async function resolveCooldownClearRouteIds(route: RouteWithSources): Promise<number[]> {
  if (!isExplicitGroupRoute(route)) {
    return [route.id];
  }

  const sourceRouteIds = normalizeSourceRouteIds(route.sourceRouteIds, 'cooldown');
  if (sourceRouteIds.length === 0) return [];

  const sourceRoutes = await db.select({
    id: schema.tokenRoutes.id,
    modelPattern: schema.tokenRoutes.modelPattern,
    routeMode: schema.tokenRoutes.routeMode,
    enabled: schema.tokenRoutes.enabled,
  }).from(schema.tokenRoutes)
    .where(inArray(schema.tokenRoutes.id, sourceRouteIds))
    .all();

  return sourceRoutes
    .filter((sourceRoute) => (
      sourceRoute.enabled
      && normalizeTokenRouteMode(sourceRoute.routeMode) !== 'explicit_group'
      && isExactTokenRouteModelPattern(sourceRoute.modelPattern)
    ))
    .map((sourceRoute) => sourceRoute.id);
}

export async function clearRouteCooldown(routeId: number): Promise<{ success: true; clearedChannels: number } | null> {
  const route = await getRouteWithSources(routeId, 'cooldown');
  if (!route) return null;

  const actualRouteIds = await resolveCooldownClearRouteIds(route);
  const channelRows: Array<{ id: number; routeId: number }> = actualRouteIds.length > 0
    ? await db.select({
      id: schema.routeChannels.id,
      routeId: schema.routeChannels.routeId,
    }).from(schema.routeChannels)
      .where(inArray(schema.routeChannels.routeId, actualRouteIds))
      .all()
    : [];

  const affectedRouteIds = Array.from(new Set(channelRows.map((row) => row.routeId)));
  const clearedChannels = await tokenRouter.clearChannelFailureState(channelRows.map((row) => row.id));

  await clearRouteDecisionSnapshot(route.id);
  if (affectedRouteIds.length > 0) {
    await clearRouteDecisionSnapshots(affectedRouteIds);
    await clearDependentExplicitGroupSnapshotsBySourceRouteIds(affectedRouteIds, 'cooldown');
  }

  return {
    success: true,
    clearedChannels,
  };
}
