import { and, eq, inArray, ne } from 'drizzle-orm';
import { batchIdSchema, batchIdsSchema } from '../../shared/batchWrite.js';
import { normalizeTokenRouteMode } from '../../shared/tokenRouteContract.js';
import { schema } from '../db/index.js';
import { requireInsertedRowId } from '../db/insertHelpers.js';
import type { RouteWritePayload, RoutingStrategy } from '../../shared/routingManagement.js';
import {
  isExactSourceRoute, isPatternGroupRoute, populateRouteChannelsInTransaction, pruneIneligiblePatternChannelsInTransaction,
  removeAutomaticChannelsInTransaction,
} from './patternRouteChannelSyncService.js';
import { parseStoredUtcDateTime } from './localTimeService.js';
import { resolveNewRouteRouting, resolveUpdatedRouteRouting } from './routeRoutingPreset.js';
import { DEFAULT_ROUTE_ROUTING_STRATEGY, normalizeRouteRoutingStrategy } from './routeRoutingStrategy.js';
import {
  commitRouteWrites, dependentGroupIds, lockRoutes, type ChannelRow, type PrimaryWrite,
  type RouteRow, type RouteTx, type RouteWriteResult,
} from './routeWriteTransaction.js';

export { retryRouteChannelSync, type RouteWriteResult } from './routeWriteTransaction.js';

// 保证同一毫秒内写入两次时，前一版的并发条件也能失效。
function nextRouteTimestamp(rows: RouteRow[]) {
  let time = Date.now();
  for (const row of rows) {
    const previous = parseStoredUtcDateTime(row.updatedAt);
    if (previous) time = Math.max(time, previous.getTime() + 1);
  }
  return new Date(time).toISOString();
}

async function sourceChannels(tx: RouteTx, routes: RouteRow[]) {
  const ids = routes.filter(isExactSourceRoute).map((row) => row.id);
  const result = new Map<number, ChannelRow[]>();
  if (!ids.length) return result;
  const rows: ChannelRow[] = await tx.select().from(schema.routeChannels).where(inArray(schema.routeChannels.routeId, ids)).all();
  for (const row of rows) {
    const group = result.get(row.routeId) ?? [];
    group.push(row);
    result.set(row.routeId, group);
  }
  return result;
}

export async function setRoutesEnabled(routeIds: readonly number[], enabled: boolean): Promise<RouteWriteResult> {
  const ids = batchIdsSchema.parse(routeIds);
  return commitRouteWrites(ids, async (tx) => {
    const rows = await lockRoutes(tx, ids);
    const changed = [...rows.values()].filter((route) => route.enabled !== enabled);
    const retired = await sourceChannels(tx, enabled ? [] : changed);
    if (changed.length) {
      await tx.update(schema.tokenRoutes).set({ enabled, updatedAt: nextRouteTimestamp(changed) })
        .where(inArray(schema.tokenRoutes.id, changed.map((route) => route.id))).run();
      // 同批启用的精确来源也能支持旧副本，先写完再按事务内的最终状态裁剪。
      if (enabled) await pruneIneligiblePatternChannelsInTransaction(tx, changed.filter(isPatternGroupRoute));
    }
    return ids.map((id): PrimaryWrite => {
      const route = rows.get(id);
      if (!route) return { id, write: 'failed', reason: 'routeNotFound' };
      if (route.enabled === enabled) return { id, write: 'unchanged' };
      return {
        id, write: 'updated', routeId: id, source: { ...route, enabled },
        retiredChannels: retired.get(id), rematch: enabled && isPatternGroupRoute(route),
      };
    });
  });
}

function validSources(ids: number[], rows: Map<number, RouteRow>, groupId?: number) {
  return ids.every((id) => {
    const source = rows.get(id);
    return source && id !== groupId && isExactSourceRoute(source);
  });
}

async function setGroupSources(
  tx: RouteTx, groupId: number, ids: number[], rows: Map<number, RouteRow>,
  replace: boolean, strategy: RoutingStrategy, previous?: RoutingStrategy,
): Promise<number[]> {
  const { routeGroupSources, tokenRoutes } = schema;
  if (replace) {
    await tx.delete(routeGroupSources).where(eq(routeGroupSources.groupRouteId, groupId)).run();
    await tx.insert(routeGroupSources).values(ids.map((sourceRouteId) => ({ groupRouteId: groupId, sourceRouteId }))).run();
  }
  const shared: { id: number }[] = await tx.select({ id: routeGroupSources.sourceRouteId }).from(routeGroupSources)
    .where(and(inArray(routeGroupSources.sourceRouteId, ids), ne(routeGroupSources.groupRouteId, groupId))).all();
  const excluded = new Set(shared.map((row) => row.id));
  const changed = ids.filter((id) => {
    const stored = normalizeRouteRoutingStrategy(rows.get(id)?.routingStrategy);
    return !excluded.has(id) && stored !== strategy && (stored === DEFAULT_ROUTE_ROUTING_STRATEGY || stored === previous);
  });
  if (changed.length) {
    const updatedAt = nextRouteTimestamp(changed.map((id) => rows.get(id)!));
    await tx.update(tokenRoutes).set({ routingStrategy: strategy, routingConfig: null, updatedAt })
      .where(inArray(tokenRoutes.id, changed)).run();
  }
  return changed;
}

export class RouteCreationError extends Error {}

export async function createRoute(input: RouteWritePayload): Promise<RouteWriteResult> {
  const routeMode = normalizeTokenRouteMode(input.routeMode);
  const group = routeMode === 'explicit_group';
  const displayName = input.displayName?.trim() || null;
  const modelPattern = group ? displayName : input.modelPattern?.trim();
  if (!modelPattern) throw new RouteCreationError('missingModelPattern');
  const ids = group ? batchIdsSchema.parse(input.sourceRouteIds) : [];
  const routing = await resolveNewRouteRouting(input);
  return commitRouteWrites(undefined, async (tx) => {
    const sources = ids.length ? await lockRoutes(tx, ids) : new Map<number, RouteRow>();
    if (!validSources(ids, sources)) throw new RouteCreationError('invalidSourceRoutes');
    const source = { modelPattern, routeMode, enabled: input.enabled ?? true };
    const inserted = await tx.insert(schema.tokenRoutes).values({
      ...source, displayName, displayIcon: input.displayIcon, modelMapping: input.modelMapping, ...routing,
    }).run();
    const id = requireInsertedRowId(inserted, '创建路由失败');
    const invalidateAlso = group ? await setGroupSources(tx, id, ids, sources, true, routing.routingStrategy) : [];
    // 空精确路由会让选路退回通配规则，精确来源的初始候选必须和创建一起生效。
    if (isExactSourceRoute(source)) await populateRouteChannelsInTransaction(tx, id, modelPattern);
    return [{ id, write: 'updated', routeId: id, source, rematch: isPatternGroupRoute(source), invalidateAlso }];
  });
}

export async function updateRoute(
  id: number, input: RouteWritePayload, expectedUpdatedAt?: string | null,
): Promise<RouteWriteResult & { updatedAt: string | null }> {
  batchIdSchema.parse(id);
  const sourceIds = input.sourceRouteIds?.length ? batchIdsSchema.parse(input.sourceRouteIds) : input.sourceRouteIds;
  // 提交后同步通道期间可能已有其他编辑生效，只返回这次事务确认的版本。
  let updatedAt: string | null = null;
  const saved = await commitRouteWrites([id], async (tx) => {
    const rows = await lockRoutes(tx, [id, ...(sourceIds ?? [])]);
    const stored = rows.get(id);
    if (!stored) return [{ id, write: 'failed', reason: 'routeNotFound' }];
    if (expectedUpdatedAt !== undefined && expectedUpdatedAt !== stored.updatedAt) {
      return [{ id, write: 'failed', reason: 'routeChanged' }];
    }
    const routeMode = normalizeTokenRouteMode(stored.routeMode);
    if (input.routeMode !== undefined && routeMode !== input.routeMode) {
      return [{ id, write: 'failed', reason: 'routeModeConflict' }];
    }
    const group = routeMode === 'explicit_group';
    const displayName = input.displayName === undefined ? stored.displayName : input.displayName?.trim() || null;
    const modelPattern = group ? displayName : input.modelPattern?.trim() ?? stored.modelPattern;
    if (!modelPattern) return [{ id, write: 'failed', reason: 'missingModelPattern' }];
    let routing: ReturnType<typeof resolveUpdatedRouteRouting>;
    try {
      routing = resolveUpdatedRouteRouting(input, stored);
    } catch {
      return [{ id, write: 'failed', reason: 'routingStrategyConflict' }];
    }
    const next = {
      displayName, modelPattern,
      displayIcon: input.displayIcon === undefined ? stored.displayIcon : input.displayIcon,
      modelMapping: input.modelMapping === undefined ? stored.modelMapping : input.modelMapping,
      enabled: input.enabled ?? stored.enabled,
      ...routing,
    };
    const { routeGroupSources, tokenRoutes } = schema;
    let sourcesChanged = false;
    let invalidateAlso: number[] = [];
    if (group && (sourceIds || input.routingPreset || input.routingStrategy)) {
      const refs: { id: number }[] = await tx.select({ id: routeGroupSources.sourceRouteId }).from(routeGroupSources)
        .where(eq(routeGroupSources.groupRouteId, id)).all();
      const ids = sourceIds ?? refs.map((ref) => ref.id);
      const sources = sourceIds ? rows : ids.length ? await lockRoutes(tx, ids) : rows;
      if (!ids.length || !validSources(ids, sources, id)) return [{ id, write: 'failed', reason: 'invalidSourceRoutes' }];
      sourcesChanged = ids.length !== refs.length || refs.some((ref) => !ids.includes(ref.id));
      invalidateAlso = await setGroupSources(tx, id, ids, sources, sourcesChanged,
        routing.routingStrategy, normalizeRouteRoutingStrategy(stored.routingStrategy));
    }
    const keys = Object.keys(next) as (keyof typeof next)[];
    if (!sourcesChanged && !invalidateAlso.length && keys.every((key) => next[key] === stored[key])) {
      updatedAt = stored.updatedAt;
      return [{ id, write: 'unchanged' }];
    }
    const renamed = modelPattern !== stored.modelPattern;
    const toggled = next.enabled !== stored.enabled;
    const retired = await sourceChannels(tx, renamed || (toggled && !next.enabled) ? [stored] : []);
    updatedAt = nextRouteTimestamp([stored]);
    await tx.update(tokenRoutes).set({ ...next, updatedAt }).where(eq(tokenRoutes.id, id)).run();
    const source = { modelPattern, routeMode, enabled: next.enabled };
    const rematch = isPatternGroupRoute(source) && (renamed || toggled && !!next.enabled);
    if (rematch && isPatternGroupRoute(stored)) {
      await pruneIneligiblePatternChannelsInTransaction(tx, [{ id, modelPattern }]);
    } else if (renamed && !group) {
      await removeAutomaticChannelsInTransaction(tx, id);
      if (isExactSourceRoute(source)) await populateRouteChannelsInTransaction(tx, id, modelPattern);
    }
    return [{
      id, write: 'updated', routeId: id, invalidateAlso,
      source: renamed || toggled ? source : undefined, removed: renamed ? stored : undefined,
      retiredChannels: retired.get(id), rematch,
    }];
  });
  return { ...saved, updatedAt };
}

export async function deleteRoute(id: number, expectedUpdatedAt?: string | null): Promise<RouteWriteResult> {
  batchIdSchema.parse(id);
  return commitRouteWrites([id], async (tx) => {
    const stored = (await lockRoutes(tx, [id])).get(id);
    if (!stored) return [{ id, write: 'failed', reason: 'routeNotFound' }];
    if (expectedUpdatedAt !== undefined && expectedUpdatedAt !== stored.updatedAt) {
      return [{ id, write: 'failed', reason: 'routeChanged' }];
    }
    const invalidateAlso = await dependentGroupIds(tx, [id]);
    const retired = await sourceChannels(tx, [stored]);
    await tx.delete(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, id)).run();
    return [{ id, write: 'updated', routeId: id, removed: stored, retiredChannels: retired.get(id), invalidateAlso }];
  });
}
