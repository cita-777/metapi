import { eq, inArray } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { forUpdate } from '../db/dialectQueries.js';
import { invalidateRouteSnapshotsInTransaction, withPatternRouteMutation } from './patternRouteChannelSyncService.js';
import { routeChannelOwnerIds } from './routeCandidateEligibility.js';
import { getRouteWithSources, isExplicitGroupRoute, loadEnabledGroupSources } from './routeGroupSources.js';
import { dependentGroupIds, fitsRouteLookup, type RouteTx } from './routeWriteTransaction.js';
import { clearRuntimeHealthStatesForChannels, ensureSiteRuntimeHealthStateLoaded } from './siteRuntimeHealth.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';

const reset = { failCount: 0, lastFailAt: null, consecutiveFailCount: 0, cooldownLevel: 0, cooldownUntil: null };

async function clearCooldown(tx: RouteTx, routeId: number) {
  const route = await getRouteWithSources(routeId, tx);
  if (!route) return null;
  const sourceIds = isExplicitGroupRoute(route)
    ? (await loadEnabledGroupSources(route.sourceRouteIds, tx)).map(source => source.id)
    : [route.id];

  const { routeChannels, accounts, tokenRoutes, oauthRouteUnitMembers } = schema;
  // 请求结算先锁一条通道，再锁账号。批量清除若联表锁住账号，就可能与尚未锁定的下一条通道互相等待。
  const channels = await forUpdate(tx.select({
    id: routeChannels.id, routeId: routeChannels.routeId, accountId: routeChannels.accountId,
    oauthRouteUnitId: routeChannels.oauthRouteUnitId,
  }).from(routeChannels)
    .where(inArray(routeChannels.routeId, sourceIds))
    .orderBy(routeChannels.id)).all();
  const selected = inArray(routeChannels.id, channels.map(row => row.id));
  if (channels.length) await tx.update(routeChannels).set(reset).where(selected).run();

  // 同一池的成员冷却在所有引用路由间共享。只让这些路由的快照失效，保留其他通道的失败记录。
  const affected = new Set(channels.map(row => row.routeId));
  const { unitIds } = routeChannelOwnerIds(channels);
  if (unitIds.length) {
    await tx.update(oauthRouteUnitMembers).set({ ...reset, updatedAt: new Date().toISOString() })
      .where(inArray(oauthRouteUnitMembers.unitId, unitIds)).run();
    const references = await tx.select({ routeId: routeChannels.routeId }).from(routeChannels)
      .where(inArray(routeChannels.oauthRouteUnitId, unitIds)).all();
    for (const { routeId: id } of references) affected.add(id);
  }
  for (const id of await dependentGroupIds(tx, [...affected])) affected.add(id);
  affected.add(routeId);
  await invalidateRouteSnapshotsInTransaction(tx, [...affected]);
  const healthRows = channels.length ? await tx.select({
    siteId: accounts.siteId, sourceModel: routeChannels.sourceModel, routeModelPattern: tokenRoutes.modelPattern,
  }).from(routeChannels)
    .innerJoin(accounts, eq(routeChannels.accountId, accounts.id))
    .innerJoin(tokenRoutes, eq(routeChannels.routeId, tokenRoutes.id))
    .where(selected).all() : [];
  return { clearedChannels: channels.length, healthRows };
}

export async function clearRouteCooldown(routeId: number) {
  if (!fitsRouteLookup(routeId)) return null;
  await ensureSiteRuntimeHealthStateLoaded();
  const result = await withPatternRouteMutation(() => db.transaction((tx: RouteTx) => clearCooldown(tx, routeId)));
  if (!result) return null;
  invalidateTokenRouterCache();
  await clearRuntimeHealthStatesForChannels(result.healthRows);
  return { clearedChannels: result.clearedChannels };
}
