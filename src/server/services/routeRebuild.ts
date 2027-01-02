import { and, eq, inArray, notExists, sql } from 'drizzle-orm';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { forUpdate } from '../db/dialectQueries.js';
import { createSerialQueue } from '../shared/async.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import { supportsDirectAccountRoutingConnection } from './accountExtraConfig.js';
import { exactChannelKey, planExactChannels, reconcileExactChannels, type ExactChannelCandidate } from './exactRouteChannels.js';
import {
  commitRouteRebuild, groupChannelsByRoute, selectPatternRoutes, syncPatternRoutesInTransaction,
} from './patternRouteChannelSyncService.js';
import {
  activeRouteOwner, isEligibleRouteToken, loadRouteModelFilter, loadRouteTokenAvailability,
} from './routeCandidateEligibility.js';
import { clearAllRouteDecisionSnapshots } from './routeDecisionSnapshotStore.js';
import { normalizeModelAlias } from './routeModelMatching.js';
import { resolveNewRouteRouting } from './routeRoutingPreset.js';

export type RebuildTokenRoutesOptions = {
  /** 精确路由未变时也重建所有启用的通配组。 */
  rebuildPatternRoutes?: boolean;
  /** 主动删除账号或站点时，仅对失去该来源的路由沿用删除清理。 */
  deletedOwnerSourceIds?: ReadonlySet<number>;
};

/** 清理旧通道后复核路由仍为空，避免级联删除另一轮重建刚补回的通道。 */
async function deleteUnusedExactRoute(tx: typeof db, routeId: number, modelName: string, ownerDeleted = false): Promise<number> {
  const { tokenRoutes, routeChannels, routeGroupSources, modelAvailability, tokenModelAvailability } = schema;
  // 主动删除账号或站点后，其他暂时不可用的账号仍可能提供同一模型。
  const unused = ownerDeleted
    ? and(
      notExists(tx.select({ id: modelAvailability.id }).from(modelAvailability).where(eq(modelAvailability.modelName, modelName))),
      notExists(tx.select({ id: tokenModelAvailability.id }).from(tokenModelAvailability).where(eq(tokenModelAvailability.modelName, modelName))),
    )
    : and(
      notExists(tx.select({ id: routeGroupSources.id }).from(routeGroupSources).where(eq(routeGroupSources.sourceRouteId, routeId))),
      notExists(tx.select({ id: modelAvailability.id }).from(modelAvailability).where(and(
        eq(modelAvailability.modelName, modelName), eq(modelAvailability.isManual, true),
      ))),
    );
  const result = await tx.delete(tokenRoutes).where(and(
    eq(tokenRoutes.id, routeId),
    unused,
    notExists(tx.select({ id: routeChannels.id }).from(routeChannels).where(eq(routeChannels.routeId, routeId))),
  )).run();
  return result.changes;
}

// 重建从读取候选开始串行。普通刷新在事务外读快照，保留用户在此期间提交的手工通道修改。
const enqueueRebuild = createSerialQueue();

export function rebuildTokenRoutesFromAvailability(options: RebuildTokenRoutesOptions = {}) {
  return enqueueRebuild(async () => {
    const plan = await loadRebuildPlan(db);
    return commitRouteRebuild(tx => applyRebuild(tx, plan, options));
  });
}

// 调整池成员会改变候选。必须从同一事务读回新成员，不能先提交再尝试补偿。
export function mutateRoutePool<T>(change: (tx: typeof db) => Promise<T>) {
  return enqueueRebuild(() => commitRouteRebuild(async tx => {
    const result = await change(tx);
    await applyRebuild(tx, await loadRebuildPlan(tx), { poolChanged: true });
    return result;
  }));
}

async function loadPoolByAccount(tx: typeof db) {
  // 与选路一致，按成员顺序、再按 ID 选代表账号。这里只需要编号，无需加载凭据。
  const { oauthRouteUnits: units, oauthRouteUnitMembers: members } = schema;
  const rows = await tx.select({ routeUnitId: members.unitId, accountId: members.accountId })
    .from(members).innerJoin(units, eq(members.unitId, units.id)).where(eq(units.enabled, true))
    .orderBy(members.unitId, sql`coalesce(${members.sortOrder}, 0)`, members.id).all();
  type Pool = { routeUnitId: number; representativeAccountId: number };
  const pools = new Map<number, Pool>();
  let pool: Pool | undefined;
  for (const { routeUnitId, accountId } of rows) {
    if (pool?.routeUnitId !== routeUnitId) pool = { routeUnitId, representativeAccountId: accountId };
    pools.set(accountId, pool);
  }
  return pools;
}

async function loadRebuildPlan(database: typeof db) {
  const tokenRows = await loadRouteTokenAvailability(database);
  const accountRows = await database.select().from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(eq(schema.modelAvailability.available, true), activeRouteOwner()))
    .all();

  const isModelAllowed = await loadRouteModelFilter(database);
  const routeUnitByAccountId = await loadPoolByAccount(database);

  const modelCandidates = new Map<string, Map<string, ExactChannelCandidate>>();
  const addModelCandidate = (
    modelNameRaw: string | null | undefined,
    accountId: number,
    tokenId: number | null,
    siteId: number,
    oauthRouteUnitId: number | null = null,
  ) => {
    const modelName = (modelNameRaw || '').trim();
    if (!isModelAllowed(siteId, modelName)) return;
    const candidate = { accountId, tokenId, oauthRouteUnitId };
    const key = exactChannelKey(candidate);
    const candidates = modelCandidates.get(modelName);
    if (candidates) candidates.set(key, candidate);
    else modelCandidates.set(modelName, new Map([[key, candidate]]));
  };

  for (const row of tokenRows) {
    if (!isEligibleRouteToken(row)) continue;
    addModelCandidate(row.token_model_availability.modelName, row.accounts.id, row.account_tokens.id, row.accounts.siteId);
  }

  for (const row of accountRows) {
    if (!supportsDirectAccountRoutingConnection(row.accounts)) continue;
    const routeUnit = routeUnitByAccountId.get(row.accounts.id);
    addModelCandidate(row.model_availability.modelName, routeUnit?.representativeAccountId ?? row.accounts.id,
      null, row.accounts.siteId, routeUnit?.routeUnitId);
  }

  const routes = await database.select().from(schema.tokenRoutes).all();
  const channels = await database.select().from(schema.routeChannels).all();
  return { modelCandidates, routes, channels };
}

async function applyRebuild(
  tx: typeof db,
  { modelCandidates, routes, channels }: Awaited<ReturnType<typeof loadRebuildPlan>>,
  options: RebuildTokenRoutesOptions & { poolChanged?: boolean },
) {
  const channelsByRoute = groupChannelsByRoute(channels);
  const routesByModel = new Map<string, typeof schema.tokenRoutes.$inferSelect>();
  for (const route of routes) {
    if (route.routeMode !== 'explicit_group' && !routesByModel.has(route.modelPattern)) {
      routesByModel.set(route.modelPattern, route);
    }
  }
  // 需要新建路由时，先校验本轮共用的预设，避免中途失败只写入一部分通道。
  const modelNames = [...modelCandidates.keys()];
  const newRouteRouting = modelNames.some((name) => !routesByModel.has(name))
    ? await resolveNewRouteRouting({}, tx)
    : undefined;

  let createdRoutes = 0;
  let createdChannels = 0;
  let removedChannels = 0;
  let removedRoutes = 0;
  const affectedExactRouteIds = new Set<number>();
  const removedExactRouteSnapshots: Array<{
    modelPattern: string;
    routeMode: string | null;
    enabled: boolean;
  }> = [];

  async function syncChannels(routeId: number, plan: ReturnType<typeof planExactChannels>) {
    const diff = await reconcileExactChannels(tx, routeId, plan);
    createdChannels += diff.created;
    removedChannels += diff.removed;
    if (diff.created || diff.removed || diff.rebound) affectedExactRouteIds.add(routeId);
  }

  const plans = Array.from(modelCandidates, ([modelName, candidates]) => {
    const route = routesByModel.get(modelName);
    const existing = route ? channelsByRoute.get(route.id) : undefined;
    return { modelName, route, plan: planExactChannels(existing ?? [], candidates) };
  });
  // 映射别名本来就可能没有同名上游模型。
  const obsolete = routes.filter(route => {
    const name = route.modelPattern.trim();
    return name && !route.modelMapping && route.routeMode !== 'explicit_group'
      && isExactTokenRouteModelPattern(name) && !modelCandidates.has(name);
  });

  // 插入新通道会锁住账号与令牌。按结算的顺序，先锁定本轮会清理、改绑或同步的旧通道。
  if (runtimeDbDialect !== 'sqlite' && plans.some(({ plan }) => plan.pending.size)) {
    const models = obsolete.map(route => route.modelPattern);
    const ids = obsolete.map(route => route.id);
    for (const { modelName, route, plan } of plans) {
      if (plan.stale.length || plan.unbound.length || plan.pending.size) models.push(modelName);
      if (route && (plan.stale.length || plan.unbound.length)) ids.push(route.id);
    }
    for (const route of selectPatternRoutes(routes, options.rebuildPatternRoutes ? [] : models)) ids.push(route.id);
    if (ids.length) {
      const { routeChannels } = schema;
      await forUpdate(tx.select({ id: routeChannels.id }).from(routeChannels)
        .where(inArray(routeChannels.routeId, ids)).orderBy(routeChannels.id)).all();
    }
  }

  for (const { modelName, route: existing, plan } of plans) {
    let route = existing;
    if (!route) {
      route = await insertAndGetById({
        txDb: tx,
        table: schema.tokenRoutes,
        values: { modelPattern: modelName, ...newRouteRouting, enabled: true },
        insertErrorMessage: '创建路由失败',
      });
      createdRoutes++;
      affectedExactRouteIds.add(route.id);
    }

    await syncChannels(route.id, plan);
  }

  for (const route of obsolete) {
    const modelPattern = route.modelPattern.trim();
    await syncChannels(route.id, planExactChannels(channelsByRoute.get(route.id) ?? [], new Map()));
    const deleted = await deleteUnusedExactRoute(tx, route.id, modelPattern, options.deletedOwnerSourceIds?.has(route.id));
    if (deleted > 0) {
      removedRoutes += deleted;
      affectedExactRouteIds.delete(route.id);
      removedExactRouteSnapshots.push({ modelPattern, routeMode: route.routeMode, enabled: !!route.enabled });
    }
  }

  const exactRouteTopologyChanged = affectedExactRouteIds.size > 0 || removedRoutes > 0;
  const patternRouteSync = exactRouteTopologyChanged || options.rebuildPatternRoutes
    ? await syncPatternRoutesInTransaction(tx, {
      affectedRouteIds: [...affectedExactRouteIds],
      removedRoutes: removedExactRouteSnapshots,
      allowedModelNames: modelNames,
      allowedAvailabilityCandidateKeys: Array.from(modelCandidates.entries()).flatMap(([modelName, candidates]) => (
        Array.from(candidates.values())
          .filter((candidate) => candidate.tokenId != null)
          .map((candidate) => `${candidate.accountId}:${candidate.tokenId}:${normalizeModelAlias(modelName)}`)
      )),
      rebuildAllPatternRoutes: options.rebuildPatternRoutes === true,
    })
    : {
      rebuiltRoutes: 0,
      routeIds: [],
      removedChannels: 0,
      createdChannels: 0,
    };
  createdChannels += patternRouteSync.createdChannels;
  removedChannels += patternRouteSync.removedChannels;

  // 主动删除时通道已被级联清理，即使没有群组来源，重建计数也可能看不到这次变更。
  if (options.poolChanged || options.deletedOwnerSourceIds !== undefined || exactRouteTopologyChanged
    || patternRouteSync.createdChannels > 0 || patternRouteSync.removedChannels > 0) {
    await clearAllRouteDecisionSnapshots(tx);
  }

  return {
    models: modelCandidates.size,
    createdRoutes,
    createdChannels,
    removedChannels,
    removedRoutes,
    rebuiltPatternRoutes: patternRouteSync.rebuiltRoutes,
    patternRouteCreatedChannels: patternRouteSync.createdChannels,
    patternRouteRemovedChannels: patternRouteSync.removedChannels,
  };
}
