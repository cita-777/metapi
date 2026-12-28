import { and, eq, inArray, or } from 'drizzle-orm';
import { batchIdSchema, distinctBatchItems } from '../../shared/batchWrite.js';
import { runtimeDbDialect, schema } from '../db/index.js';
import { requireInsertedRowId } from '../db/insertHelpers.js';
import { isAccountTokenCurrentIdentity } from './accountTokenModelPolicy.js';
import { isUsableAccountToken } from './accountTokenService.js';
import { buildChannelPairKey, isExactSourceRoute, isPatternGroupRoute } from './patternRouteChannelSyncService.js';
import {
  commitRouteWrites, fitsRouteLookup, lockRoutes, type ChannelRow, type PrimaryWrite, type RouteRow, type RouteTx, type RouteWriteResult,
} from './routeWriteTransaction.js';
import { matchesModelPattern, normalizeModelAlias, resolveMappedModel } from './tokenRouter.js';

export type ChannelPatch = {
  tokenId?: number | null;
  sourceModel?: string | null;
  priority?: number;
  sortOrder?: number;
  weight?: number;
  enabled?: boolean;
  expectedIdentityRevision?: number;
};
export type ChannelUpdate = ChannelPatch & { id: number; expectedRouteId?: number };
/** 新通道没有数据库 ID，请求中用正整数标识草稿行。同一账号可以添加多个来源模型。 */
export type ChannelCreate = ChannelPatch & { id: number; accountId: number };

async function lockChannels(tx: RouteTx, ids: number[], byRoute = false) {
  const { routeChannels } = schema;
  const query = tx.select().from(routeChannels)
    .where(inArray(byRoute ? routeChannels.routeId : routeChannels.id, ids.filter(fitsRouteLookup))).orderBy(routeChannels.id);
  const channels: ChannelRow[] = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).all();
  return new Map(channels.map((row) => [row.id, row]));
}

async function lockChannelOwners(tx: RouteTx, accountIds: number[], requestedTokenIds: (number | null | undefined)[]) {
  const { accounts, accountTokens, tokenModelAvailability } = schema;
  const ids = [...new Set(accountIds.filter(fitsRouteLookup))];
  const query = tx.select({ id: accounts.id, identityRevision: accounts.identityRevision })
    .from(accounts).where(inArray(accounts.id, ids)).orderBy(accounts.id);
  const rows: { id: number; identityRevision: number }[] = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).all();
  const owners = new Map(rows.map((row) => [row.id, row]));
  const tokenIds = requestedTokenIds.filter((id): id is number => id != null && fitsRouteLookup(id));
  const tokenQuery = tx.select().from(accountTokens).where(and(
    inArray(accountTokens.accountId, ids),
    or(eq(accountTokens.isDefault, true), inArray(accountTokens.id, tokenIds)),
  )).orderBy(accountTokens.id);
  const tokens: (typeof accountTokens.$inferSelect)[] = await (runtimeDbDialect === 'sqlite' ? tokenQuery : tokenQuery.for('update')).all();
  const usable = new Map<number, number>();
  const defaults = new Map<number, number>();
  for (const token of tokens) {
    const owner = owners.get(token.accountId);
    if (!owner || !isAccountTokenCurrentIdentity(token, owner) || !isUsableAccountToken(token)) continue;
    usable.set(token.id, owner.id);
    if (token.isDefault) defaults.set(owner.id, token.id);
  }

  const models = new Map<number, Set<string>>();
  if (usable.size) {
    const available: { tokenId: number; modelName: string }[] = await tx.select({
      tokenId: tokenModelAvailability.tokenId, modelName: tokenModelAvailability.modelName,
    }).from(tokenModelAvailability).where(and(inArray(tokenModelAvailability.tokenId, [...usable.keys()]),
      eq(tokenModelAvailability.available, true))).all();
    for (const row of available) {
      const names = models.get(row.tokenId) ?? new Set<string>();
      names.add(normalizeModelAlias(row.modelName));
      models.set(row.tokenId, names);
    }
  }

  return (route: RouteRow, accountId: number, patch: ChannelPatch, existing?: ChannelRow) => {
    const owner = owners.get(accountId);
    if (!owner) return { reason: 'accountNotFound' } as const;
    if (patch.expectedIdentityRevision !== undefined && patch.expectedIdentityRevision !== owner.identityRevision) {
      return { reason: 'accountChanged' } as const;
    }
    const tokenId = existing && patch.tokenId === undefined ? existing.tokenId : patch.tokenId ?? defaults.get(accountId) ?? null;
    const enabled = patch.enabled ?? existing?.enabled ?? true;
    if (tokenId !== null && (enabled || patch.tokenId != null) && usable.get(tokenId) !== accountId) {
      return { reason: 'invalidChannelToken' } as const;
    }
    const effective = tokenId ?? defaults.get(accountId);
    if (enabled && effective && isExactSourceRoute(route)) {
      const model = normalizeModelAlias(resolveMappedModel(route.modelPattern, route.modelMapping));
      if (!models.get(effective)?.has(model)) return { reason: 'unsupportedModel' } as const;
    }
    return { tokenId } as const;
  };
}

export async function createRouteChannels(routeId: number, candidates: readonly ChannelCreate[]) {
  batchIdSchema.parse(routeId);
  const { ids, requests } = distinctBatchItems(candidates);
  const channels: Partial<Record<number, Pick<ChannelRow, 'id' | 'tokenId'>>> = {};
  const saved = await commitRouteWrites(ids, async (tx) => {
    const route = (await lockRoutes(tx, [routeId])).get(routeId);
    if (!route || route.routeMode === 'explicit_group') {
      return ids.map((id) => ({ id, write: 'failed', reason: route ? 'groupChannelsReadOnly' : 'routeNotFound' }));
    }
    const resolveToken = await lockChannelOwners(tx, requests.map((item) => item.accountId), requests.map((item) => item.tokenId));
    const existing = await lockChannels(tx, [routeId], true);
    const pairs = new Map<string, Pick<ChannelRow, 'id' | 'sourceModel' | 'enabled' | 'weight' | 'priority' | 'sortOrder'>>();
    let nextPriority = 0;
    for (const row of existing.values()) {
      pairs.set(buildChannelPairKey(row, route.modelPattern), row);
      nextPriority = Math.max(nextPriority, (row.priority ?? 0) + 1);
    }
    const writes: PrimaryWrite[] = [];
    for (const item of requests) {
      const { id, accountId } = item;
      const token = resolveToken(route, accountId, item);
      if (token.reason) {
        writes.push({ id, write: 'failed', reason: token.reason });
        continue;
      }
      const sourceModel = item.sourceModel === undefined && isExactSourceRoute(route)
        ? route.modelPattern : item.sourceModel?.trim() || null;
      const pair = { accountId, tokenId: token.tokenId, sourceModel };
      const key = buildChannelPairKey(pair, route.modelPattern);
      const duplicate = pairs.get(key);
      if (duplicate) {
        // 同一个精确路由的逻辑键可能相同，但按显示名请求时显式来源会覆盖模型映射。
        if ((duplicate.sourceModel ?? null) !== (pair.sourceModel ?? null)
          || (item.priority !== undefined && item.priority !== duplicate.priority)
          || (item.sortOrder !== undefined && item.sortOrder !== duplicate.sortOrder)
          || (item.weight !== undefined && item.weight !== duplicate.weight)
          || (item.enabled ?? true) !== duplicate.enabled) {
          writes.push({ id, write: 'failed', reason: 'channelConflict' });
          continue;
        }
        channels[id] = { id: duplicate.id, tokenId: token.tokenId };
        writes.push({ id, write: 'unchanged' });
        continue;
      }
      const priority = item.priority ?? nextPriority;
      const config = { priority, sortOrder: item.sortOrder ?? 0, weight: item.weight ?? 10, enabled: item.enabled ?? true };
      const inserted = await tx.insert(schema.routeChannels).values({
        ...pair, routeId, ...config, manualOverride: true,
      }).run();
      const channelId = batchIdSchema.parse(requireInsertedRowId(inserted, '创建通道失败'));
      channels[id] = { id: channelId, tokenId: token.tokenId };
      nextPriority = Math.max(nextPriority, priority + 1);
      pairs.set(key, { ...config, id: channelId, sourceModel });
      writes.push({ id, write: 'updated', routeId, source: route });
    }
    return writes;
  });
  return { ...saved, channels };
}

export async function createRouteChannel(routeId: number, input: Omit<ChannelCreate, 'id'>) {
  // 单项新增以目标路由作为请求 ID，另回传实际通道和最终采用的令牌。
  const { channels, ...saved } = await createRouteChannels(routeId, [{ ...input, id: routeId }]);
  return { ...saved, channel: channels[routeId] ?? null };
}

// 按锁定后的同路由通道建立索引。每次成功换令牌或来源模型后立即释放旧身份并保留新身份。
function trackChannelIdentities(channels: Iterable<ChannelRow>, routes: Map<number, RouteRow>) {
  const keyOf = (row: ChannelRow) => row.routeId + '/' + buildChannelPairKey(row, routes.get(row.routeId)?.modelPattern);
  const occupied = new Map<string, Set<number>>();
  for (const row of channels) {
    const key = keyOf(row);
    const owners = occupied.get(key) ?? new Set<number>();
    owners.add(row.id);
    occupied.set(key, owners);
  }
  return (row: ChannelRow, updated: ChannelRow) => {
    const previous = keyOf(row);
    const key = keyOf(updated);
    if (previous === key) return true;
    if (occupied.get(key)?.size) return false;
    occupied.get(previous)?.delete(row.id);
    occupied.set(key, new Set([row.id]));
    return true;
  };
}

export async function updateRouteChannels(updates: readonly ChannelUpdate[]): Promise<RouteWriteResult> {
  const { ids, requests } = distinctBatchItems(updates);
  return commitRouteWrites(ids, async (tx) => {
    const { routeChannels } = schema;
    const refs: Pick<ChannelRow, 'routeId' | 'accountId' | 'tokenId'>[] = await tx.select({
      routeId: routeChannels.routeId, accountId: routeChannels.accountId, tokenId: routeChannels.tokenId,
    }).from(routeChannels).where(inArray(routeChannels.id, ids.filter(fitsRouteLookup))).all();
    if (!refs.length) return ids.map((id) => ({ id, write: 'failed', reason: 'channelNotFound' }));
    const routes = await lockRoutes(tx, [...new Set(refs.map((ref) => ref.routeId))]);
    const resolveToken = await lockChannelOwners(tx, refs.map((ref) => ref.accountId), [
      ...refs.map((ref) => ref.tokenId), ...requests.map((item) => item.tokenId),
    ]);
    const changesIdentity = requests.some((item) => item.tokenId !== undefined || item.sourceModel !== undefined);
    const channels = changesIdentity ? await lockChannels(tx, [...routes.keys()], true) : await lockChannels(tx, ids);
    const claimIdentity = changesIdentity ? trackChannelIdentities(channels.values(), routes) : undefined;

    // 先确定哪些来源实际发生变化，再判断同批的自动副本是否会被回收或覆盖。回执仍按请求顺序。
    const ordered = requests.map((patch, index) => {
      const row = channels.get(patch.id);
      const route = row && routes.get(row.routeId);
      return { patch, index, row, route, source: !!route && isExactSourceRoute(route) };
    }).sort((a, b) => Number(b.source) - Number(a.source));
    const changedSources: { model: string; retiredPair?: string; disabledModel?: string }[] = [];
    const writes: PrimaryWrite[] = [];
    for (const { patch, index, row, route, source } of ordered) {
      const { id } = patch;
      if (!row) {
        writes[index] = { id, write: 'failed', reason: 'channelNotFound' };
        continue;
      }
      if (!route || (patch.expectedRouteId !== undefined && patch.expectedRouteId !== row.routeId)) {
        writes[index] = { id, write: 'failed', reason: 'routeChanged' };
        continue;
      }
      if (route.routeMode === 'explicit_group') {
        writes[index] = { id, write: 'failed', reason: 'groupChannelsReadOnly' };
        continue;
      }
      // 启用的目标会整条同步，包括上次失败遗留的副本。停用的目标仅会撤下已失效的副本。
      if (!row.manualOverride && isPatternGroupRoute(route) && changedSources.some((change) => (
        matchesModelPattern(change.model, route.modelPattern)
        && (route.enabled || change.retiredPair === buildChannelPairKey(row)
          || (change.disabledModel && change.disabledModel === row.sourceModel?.trim().toLowerCase()))
      ))) {
        writes[index] = { id, write: 'failed', reason: 'channelConflict' };
        continue;
      }
      const token = resolveToken(route, row.accountId, patch, row);
      if (token.reason) {
        writes[index] = { id, write: 'failed', reason: token.reason };
        continue;
      }
      const next = {
        tokenId: token.tokenId,
        sourceModel: patch.sourceModel === undefined ? row.sourceModel : patch.sourceModel?.trim() || null,
        priority: patch.priority ?? row.priority, sortOrder: patch.sortOrder ?? row.sortOrder,
        weight: patch.weight ?? row.weight, enabled: patch.enabled ?? row.enabled,
      };
      const keys = Object.keys(next) as (keyof typeof next)[];
      const takeOwnership = !row.manualOverride && keys.some((key) => patch[key] !== undefined);
      if (!takeOwnership && keys.every((key) => next[key] === row[key])) {
        writes[index] = { id, write: 'unchanged' };
        continue;
      }
      const updated = { ...row, ...next };
      if (claimIdentity && !claimIdentity(row, updated)) {
        writes[index] = { id, write: 'failed', reason: 'channelConflict' };
        continue;
      }
      await tx.update(routeChannels).set({ ...next, manualOverride: true }).where(eq(routeChannels.id, id)).run();
      const pair = buildChannelPairKey(row, route.modelPattern);
      const retire = (row.enabled && !next.enabled) || pair !== buildChannelPairKey(updated, route.modelPattern);
      if (source) {
        changedSources.push({
          model: route.modelPattern, retiredPair: retire ? pair : undefined,
          disabledModel: route.enabled ? undefined : route.modelPattern.trim().toLowerCase(),
        });
      }
      writes[index] = { id, write: 'updated', routeId: route.id, source: route, retiredChannels: retire ? [row] : [] };
    }
    return writes;
  });
}

export function updateRouteChannel(id: number, patch: Omit<ChannelUpdate, 'id'>): Promise<RouteWriteResult> {
  return updateRouteChannels([{ ...patch, id }]);
}

export async function deleteRouteChannel(id: number, expectedRouteId?: number): Promise<RouteWriteResult> {
  batchIdSchema.parse(id);
  return commitRouteWrites([id], async (tx) => {
    const row = (await lockChannels(tx, [id])).get(id);
    if (!row) return [{ id, write: 'failed', reason: 'channelNotFound' }];
    const route = (await lockRoutes(tx, [row.routeId])).get(row.routeId);
    if (!route || (expectedRouteId !== undefined && route.id !== expectedRouteId)) {
      return [{ id, write: 'failed', reason: 'routeChanged' }];
    }
    if (route.routeMode === 'explicit_group') return [{ id, write: 'failed', reason: 'groupChannelsReadOnly' }];
    await tx.delete(schema.routeChannels).where(eq(schema.routeChannels.id, id)).run();
    return [{ id, write: 'updated', routeId: route.id, source: route, retiredChannels: [row] }];
  });
}
