import { and, eq, inArray, or } from 'drizzle-orm';
import { batchIdsSchema, makeBatchResult, type BatchOutcome, type BatchResult } from '../../shared/batchWrite.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { forUpdate } from '../db/dialectQueries.js';
import {
  automaticChannelCondition, buildChannelPairKey, invalidateRouteSnapshotsInTransaction, isExactSourceRoute, isPatternGroupRoute,
  rebuildAutomaticRouteChannelsByModelPattern, updatePatternModelExclusions, withPatternRouteMutation,
} from './patternRouteChannelSyncService.js';
import { routeChannelOwnerIds } from './routeCandidateEligibility.js';
import { matchesTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';

export type RouteRow = typeof schema.tokenRoutes.$inferSelect;
export type ChannelRow = typeof schema.routeChannels.$inferSelect;
export type RouteTx = typeof db;
export type RouteWriteResult = {
  result: BatchResult;
  /** 即使原路由或通道已删除，仍能按失败的派生路由 ID 恢复。 */
  retryRouteIds: number[];
};

type Source = Pick<RouteRow, 'modelPattern' | 'routeMode' | 'enabled'>;
export type PrimaryWrite =
  | { id: number; write: 'failed'; reason: string }
  | { id: number; write: 'unchanged' }
  | {
    id: number;
    write: 'updated';
    routeId: number;
    invalidateAlso?: number[];
    source?: Source;
    removed?: Source;
    retiredChannels?: ChannelRow[];
    rematch?: boolean;
  };

// PostgreSQL 把比较参数按主键 INTEGER 解析。超出范围的合法请求 ID 只可能缺失，
// 保留在回执中，避免绑定参数溢出中断同批其他项。
export function fitsRouteLookup(id: number): boolean {
  return runtimeDbDialect !== 'postgres' || id <= 2_147_483_647;
}

export async function lockRoutes(tx: RouteTx, ids: number[]): Promise<Map<number, RouteRow>> {
  const { tokenRoutes } = schema;
  const query = tx.select().from(tokenRoutes).where(inArray(tokenRoutes.id, ids.filter(fitsRouteLookup))).orderBy(tokenRoutes.id);
  const rows: RouteRow[] = await forUpdate(query).all();
  return new Map(rows.map((row) => [row.id, row]));
}

export async function dependentGroupIds(tx: RouteTx, ids: number[]): Promise<number[]> {
  const { routeGroupSources } = schema;
  const refs: { id: number }[] = await tx.select({ id: routeGroupSources.groupRouteId }).from(routeGroupSources)
    .where(inArray(routeGroupSources.sourceRouteId, ids)).all();
  return refs.map((ref) => ref.id);
}

// 一个通配路由可能覆盖同一批的多个来源。只重建一次，按实际依赖关系分摊同步回执。
type SyncTargets = Map<number, Set<number>>;
type RevokedSources = { pairs: Set<string>; disabledModels: Set<string> };

async function removeRevokedCopies(tx: RouteTx, byRoute: Map<number, RevokedSources>, routes: (Source & { id: number })[]) {
  if (!byRoute.size) return;
  const { routeChannels } = schema;
  const automatic = automaticChannelCondition();
  const copies: ChannelRow[] = await tx.select().from(routeChannels)
    .where(and(inArray(routeChannels.routeId, [...byRoute.keys()]), automatic)).all();
  // 新建的停用精确路由没有旧通道可供比对，但会接管同名模型。只匹配完整来源名，保留供应商前缀。
  for (const copy of copies) {
    const { pairs, disabledModels } = byRoute.get(copy.routeId)!;
    if (disabledModels.has(copy.sourceModel?.trim().toLowerCase() ?? '')) pairs.add(buildChannelPairKey(copy));
  }
  const revoked = (channel: ChannelRow) => byRoute.get(channel.routeId)?.pairs.has(buildChannelPairKey(channel));
  const affected = copies.filter(revoked);
  if (!affected.length) return;

  // 多个精确来源可共享副本。池的代表账号可以不同，查找范围要和 buildChannelPairKey 的身份一致。
  const routesById = new Map(routes.map((route) => [route.id, route]));
  const { accountIds, unitIds } = routeChannelOwnerIds(affected);
  const remaining: ChannelRow[] = await tx.select().from(routeChannels)
    .where(and(eq(routeChannels.enabled, true), or(
      inArray(routeChannels.accountId, accountIds),
      inArray(routeChannels.oauthRouteUnitId, unitIds),
    ))).all();
  for (const channel of remaining) {
    const source = routesById.get(channel.routeId);
    if (!source?.enabled || !isExactSourceRoute(source)) continue;
    const pair = buildChannelPairKey(channel, source.modelPattern);
    for (const [target, { pairs }] of byRoute) {
      if (pairs.has(pair) && matchesTokenRouteModelPattern(source.modelPattern, routesById.get(target)!.modelPattern)) pairs.delete(pair);
    }
  }
  const stale = affected.filter(revoked);
  if (stale.length) {
    await tx.delete(routeChannels).where(and(inArray(routeChannels.id, stale.map((row) => row.id)), automatic)).run();
  }
}

async function prepareSync(tx: RouteTx, writes: PrimaryWrite[]): Promise<SyncTargets> {
  const targets: SyncTargets = new Map();
  const snapshots = new Set<number>();
  const sources = new Map<string, { ids: Set<number>; pairs: Set<string> }>();
  const current = new Set<string>();
  const disabled = new Set<string>();
  const removed: Source[] = [];

  for (const change of writes) {
    if (change.write !== 'updated') continue;
    snapshots.add(change.routeId);
    for (const id of change.invalidateAlso ?? []) snapshots.add(id);
    if (change.rematch) targets.set(change.routeId, new Set([change.id]));
    for (const route of [change.source, change.removed]) {
      if (!route || !isExactSourceRoute(route)) continue;
      const source = sources.get(route.modelPattern) ?? { ids: new Set<number>(), pairs: new Set<string>() };
      source.ids.add(change.id);
      sources.set(route.modelPattern, source);
      if (route === change.removed) removed.push(route);
      else current.add(route.modelPattern);
      if (route === change.source && !route.enabled) disabled.add(route.modelPattern);
      if (route === (change.removed ?? change.source)) {
        for (const channel of change.retiredChannels ?? []) {
          source.pairs.add(buildChannelPairKey(channel, route.modelPattern));
        }
      }
    }
  }
  if (!snapshots.size) return targets;
  for (const id of await dependentGroupIds(tx, [...snapshots])) snapshots.add(id);
  if (sources.size) {
    await updatePatternModelExclusions(tx, [...current], removed);
    const { tokenRoutes } = schema;
    const routes: (Source & { id: number })[] = await tx.select({
      id: tokenRoutes.id, modelPattern: tokenRoutes.modelPattern, routeMode: tokenRoutes.routeMode, enabled: tokenRoutes.enabled,
    }).from(tokenRoutes).all();
    const revoked = new Map<number, RevokedSources>();
    for (const route of routes) {
      if (!isPatternGroupRoute(route)) continue;
      const requestIds = targets.get(route.id) ?? new Set<number>();
      const pairs = new Set<string>();
      const disabledModels = new Set<string>();
      for (const [model, source] of sources) {
        if (!matchesTokenRouteModelPattern(model, route.modelPattern)) continue;
        if (disabled.has(model)) disabledModels.add(model.trim().toLowerCase());
        for (const id of source.ids) requestIds.add(id);
        for (const pair of source.pairs) pairs.add(pair);
      }
      if (!requestIds.size) continue;
      snapshots.add(route.id);
      if (pairs.size || disabledModels.size) revoked.set(route.id, { pairs, disabledModels });
      if (route.enabled) targets.set(route.id, requestIds);
    }

    // 精确来源的副本没有外键。禁用、换令牌、删除或改名时必须同时撤下旧副本，
    // 不能等提交后的重建。显式维护的通道和其他模型的通道不受影响。
    await removeRevokedCopies(tx, revoked, routes);
  }
  await invalidateRouteSnapshotsInTransaction(tx, [...snapshots]);
  return targets;
}

async function syncTarget(id: number): Promise<BatchOutcome> {
  try {
    const result = fitsRouteLookup(id) ? await rebuildAutomaticRouteChannelsByModelPattern(id) : null;
    if (!result?.rebuiltRoutes) return { id, write: 'failed', reason: 'patternRouteNotFound', sync: 'notRequired' };
    return { id, write: 'unchanged', sync: 'succeeded' };
  } catch {
    // 数据库错误可能包含 SQL 与凭据。此时主写已提交，只能报告派生同步失败。
    return { id, write: 'unchanged', sync: 'failed', syncReason: 'channelSyncFailed' };
  }
}

export async function retryRouteChannelSync(routeIds: readonly number[]): Promise<BatchResult> {
  const ids = batchIdsSchema.parse(routeIds);
  const items: BatchOutcome[] = [];
  for (const id of ids) items.push(await syncTarget(id));
  return makeBatchResult(ids, items);
}

export async function commitRouteWrites(
  requestIds: number[] | undefined,
  write: (tx: RouteTx) => Promise<PrimaryWrite[]>,
): Promise<RouteWriteResult> {
  const { result, targets } = await withPatternRouteMutation(async () => {
    const committed: { result: BatchResult; targets: SyncTargets } = await db.transaction(async (tx: RouteTx) => {
      const writes = await write(tx);
      const items: BatchOutcome[] = writes.map((item) => item.write === 'failed'
        ? { ...item, sync: 'notRequired' }
        : { id: item.id, write: item.write, sync: 'notRequired' });
      // 创建操作的 ID 由数据库分配。其余命令在提交前核对原始请求，漏项也必须回滚。
      const result = makeBatchResult(requestIds ?? items.map((item) => item.id), items);
      return { result, targets: await prepareSync(tx, writes) };
    });
    if (committed.result.summary.updated) invalidateTokenRouterCache();
    return committed;
  });

  const retryRouteIds: number[] = [];
  const synced = new Map<number, boolean>();
  for (const [routeId, ids] of targets) {
    const { sync } = await syncTarget(routeId);
    // 主写提交后目标可能已经删除或转换为精确路由，此时来源无需再同步。
    if (sync === 'notRequired') continue;
    const ok = sync === 'succeeded';
    if (!ok) retryRouteIds.push(routeId);
    for (const id of ids) synced.set(id, ok && synced.get(id) !== false);
  }
  if (!synced.size) return { result, retryRouteIds };
  const items = result.items.map((item): BatchOutcome => {
    if (item.write !== 'updated' || !synced.has(item.id)) return item;
    return synced.get(item.id)
      ? { id: item.id, write: item.write, sync: 'succeeded' }
      : { id: item.id, write: item.write, sync: 'failed', syncReason: 'channelSyncFailed' };
  });
  return { result: makeBatchResult(items.map((item) => item.id), items), retryRouteIds };
}
