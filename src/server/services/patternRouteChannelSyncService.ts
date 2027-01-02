import { and, eq, inArray, isNotNull, isNull, or } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { createSerialQueue } from '../shared/async.js';
import { forUpdate } from '../db/dialectQueries.js';
import {
  isEligibleRouteToken, loadRouteChannelFilter, loadRouteModelFilter, loadRouteTokenAvailability,
} from './routeCandidateEligibility.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';
import { normalizeModelAlias } from './routeModelMatching.js';
import { normalizeTokenRouteMode } from '../../shared/tokenRouteContract.js';
import { isExactTokenRouteModelPattern, matchesTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { upsertSetting } from '../db/upsertSetting.js';

type DbExecutor = Pick<typeof db, 'select' | 'insert' | 'delete'>;
type ModelFilter = Awaited<ReturnType<typeof loadRouteModelFilter>>;

const MODEL_EXCLUSIONS_SETTING_KEY = 'token_route_deleted_model_exclusions_v1';

type PatternRouteChannelCandidate = {
  tokenId: number | null;
  accountId: number;
  oauthRouteUnitId: number | null;
  sourceModel: string;
  priority: number;
  weight: number;
  enabled: boolean;
};

export type PatternRouteChannelSyncResult = {
  rebuiltRoutes: number;
  routeIds: number[];
  removedChannels: number;
  createdChannels: number;
};

export type RebuildPatternRouteOptions = {
  excludeExactModelPatterns?: string[];
  includeModelPatterns?: string[];
  /**
   * Restrict availability-backed candidates to the models that survived the
   * normal model rebuild filters (whitelist, site disables, and brand rules).
   * `undefined` means no restriction; an empty array intentionally allows no
   * availability-backed candidates.
  */
  allowedModelNames?: string[];
  /**
   * Restrict token-availability candidates to the exact account/token/model
   * tuples that survived the model rebuild filters. This preserves
   * per-site filtering when another site still exposes the same model.
   */
  allowedAvailabilityCandidateKeys?: string[];
};

type PatternRouteChannelAffectedRouteSnapshot = {
  modelPattern: string;
  routeMode?: string | null;
  enabled?: boolean | null;
};

type SyncPatternRouteChannelsAfterAffectedRouteChangesInput = {
  affectedRouteIds?: number[];
  removedRoutes?: PatternRouteChannelAffectedRouteSnapshot[];
  allowedModelNames?: string[];
  allowedAvailabilityCandidateKeys?: string[];
  rebuildAllPatternRoutes?: boolean;
};

// 通配组的排除项和通道一起更新，避免并发删除互相覆盖。
export const withPatternRouteMutation = createSerialQueue();

type RouteModeModelPattern = {
  modelPattern: string;
  routeMode?: string | null;
};

export function isPatternGroupRoute(route: RouteModeModelPattern): boolean {
  return normalizeTokenRouteMode(route.routeMode) !== 'explicit_group'
    && !isExactTokenRouteModelPattern(route.modelPattern);
}

export function isExactSourceRoute(route: RouteModeModelPattern): boolean {
  return normalizeTokenRouteMode(route.routeMode) !== 'explicit_group'
    && isExactTokenRouteModelPattern(route.modelPattern);
}

function normalizeAffectedRouteIds(routeIds: number[] | undefined): number[] {
  const normalized: number[] = [];
  for (const rawRouteId of routeIds || []) {
    const routeId = Math.trunc(rawRouteId);
    if (!Number.isFinite(routeId) || routeId <= 0 || normalized.includes(routeId)) continue;
    normalized.push(routeId);
  }
  return normalized;
}

function createEmptyPatternRouteChannelSyncResult(): PatternRouteChannelSyncResult {
  return {
    rebuiltRoutes: 0,
    routeIds: [],
    removedChannels: 0,
    createdChannels: 0,
  };
}

function collectRemovedExactModelPatterns(routes: PatternRouteChannelAffectedRouteSnapshot[] | undefined): string[] {
  const normalized: string[] = [];
  for (const route of routes || []) {
    if (!isExactSourceRoute(route) || route.enabled !== true) continue;
    const modelPattern = route.modelPattern.trim();
    const modelKey = normalizeModelAlias(modelPattern);
    if (!modelKey || normalized.some((item) => normalizeModelAlias(item) === modelKey)) continue;
    normalized.push(modelPattern);
  }
  return normalized;
}

function normalizeAllowedModelKeys(modelNames: string[] | undefined): Set<string> | undefined {
  if (modelNames === undefined) return undefined;
  return new Set(modelNames.map(normalizeModelAlias).filter(Boolean));
}

function normalizeAllowedAvailabilityCandidateKeys(keys: string[] | undefined): Set<string> | undefined {
  if (keys === undefined) return undefined;
  return new Set(keys.map((key) => key.trim().toLowerCase()).filter(Boolean));
}

function buildAvailabilityCandidateKey(input: {
  accountId: number;
  tokenId: number;
  modelName: string;
}): string {
  return `${input.accountId}:${input.tokenId}:${normalizeModelAlias(input.modelName)}`;
}

async function getPersistedModelExclusions(database: DbExecutor = db): Promise<Set<string>> {
  const row = await database.select({ value: schema.settings.value })
    .from(schema.settings)
    .where(eq(schema.settings.key, MODEL_EXCLUSIONS_SETTING_KEY))
    .get();
  if (!row?.value) return new Set();
  try {
    const parsed = JSON.parse(row.value);
    if (!Array.isArray(parsed)) return new Set();
    return new Set(parsed
      .filter((modelName): modelName is string => typeof modelName === 'string')
      .map(normalizeModelAlias)
      .filter(Boolean));
  } catch {
    return new Set();
  }
}

async function savePersistedModelExclusions(
  exclusions: Set<string>,
  database: DbExecutor = db,
): Promise<void> {
  await upsertSetting(
    MODEL_EXCLUSIONS_SETTING_KEY,
    [...exclusions].sort(),
    database,
  );
}

async function persistModelExclusions(
  modelPatterns: string[],
  database: DbExecutor = db,
): Promise<void> {
  const exclusions = new Set(modelPatterns.map(normalizeModelAlias).filter(Boolean));
  if (exclusions.size === 0) return;
  const existing = await getPersistedModelExclusions(database);
  let changed = false;
  for (const modelName of exclusions) {
    if (existing.has(modelName)) continue;
    existing.add(modelName);
    changed = true;
  }
  if (changed) await savePersistedModelExclusions(existing, database);
}

async function clearModelExclusions(
  modelPatterns: string[],
  database: DbExecutor = db,
): Promise<void> {
  const exclusions = new Set(modelPatterns.map(normalizeModelAlias).filter(Boolean));
  if (exclusions.size === 0) return;
  const existing = await getPersistedModelExclusions(database);
  let changed = false;
  for (const modelName of exclusions) {
    if (!existing.delete(modelName)) continue;
    changed = true;
  }
  if (changed) await savePersistedModelExclusions(existing, database);
}

export async function updatePatternModelExclusions(
  tx: typeof db,
  current: string[],
  removed: PatternRouteChannelAffectedRouteSnapshot[],
): Promise<void> {
  await clearModelExclusions(current, tx);
  await persistModelExclusions(collectRemovedExactModelPatterns(removed), tx);
}

export function buildChannelPairKey(input: {
  accountId: number;
  tokenId: number | null;
  oauthRouteUnitId?: number | null;
  sourceModel: string | null;
}, modelPattern = ''): string {
  // 管理端回读时，空来源仅在精确路由上代表路由自身的模型名。
  const effectiveModel = input.sourceModel || (isExactTokenRouteModelPattern(modelPattern) ? modelPattern : '');
  const sourceModel = effectiveModel.trim().toLowerCase();
  if (typeof input.oauthRouteUnitId === 'number' && Number.isFinite(input.oauthRouteUnitId) && input.oauthRouteUnitId > 0) {
    return `route-unit:${input.oauthRouteUnitId}::${sourceModel}`;
  }
  const tokenId = typeof input.tokenId === 'number' && Number.isFinite(input.tokenId) ? input.tokenId : 0;
  return `account:${input.accountId}::${tokenId}::${sourceModel}`;
}

async function getPatternTokenCandidates(
  allowedModelKeys: Set<string> | undefined,
  allowedAvailabilityCandidateKeys: Set<string> | undefined,
  isModelAllowed: ModelFilter,
  database: DbExecutor,
): Promise<PatternRouteChannelCandidate[]> {
  const rows = await loadRouteTokenAvailability(database);
  const candidates: PatternRouteChannelCandidate[] = [];
  for (const row of rows) {
    if (!isEligibleRouteToken(row)) continue;
    const modelName = row.token_model_availability.modelName?.trim();
    if (!modelName || !isModelAllowed(row.accounts.siteId, modelName)) continue;
    if (allowedModelKeys && !allowedModelKeys.has(normalizeModelAlias(modelName))) continue;
    if (allowedAvailabilityCandidateKeys && !allowedAvailabilityCandidateKeys.has(buildAvailabilityCandidateKey({
      accountId: row.accounts.id,
      tokenId: row.account_tokens.id,
      modelName,
    }))) continue;
    candidates.push({
      tokenId: row.account_tokens.id,
      accountId: row.accounts.id,
      oauthRouteUnitId: null,
      sourceModel: modelName,
      priority: 0,
      weight: 10,
      enabled: true,
    });
  }

  return candidates;
}

type RoutePattern = { id: number; modelPattern: string };

function matchesSource(source: RoutePattern, target: RoutePattern) {
  // 原有接口会先改名再重建，此时目标上仍有只支持旧模型的自动通道。
  return source.id !== target.id && matchesTokenRouteModelPattern(source.modelPattern, target.modelPattern);
}

async function getMatchedExactRouteChannelCandidates(
  targets: RoutePattern[],
  isModelAllowed: ModelFilter,
  database: DbExecutor,
): Promise<{
  routes: RoutePattern[];
  candidates: { routeId: number; candidate: PatternRouteChannelCandidate }[];
}> {
  const { id, modelPattern, routeMode, enabled } = schema.tokenRoutes;
  const matchedExactRoutes = (await database.select({ id, modelPattern, routeMode, enabled }).from(schema.tokenRoutes).all())
    .filter((route) => isExactSourceRoute(route) && targets.some((target) => matchesSource(route, target)));
  const enabledRoutes = matchedExactRoutes.filter((route) => route.enabled);
  if (enabledRoutes.length === 0) {
    return { routes: matchedExactRoutes, candidates: [] };
  }

  const routeMap = new Map<number, typeof enabledRoutes[number]>();
  for (const route of enabledRoutes) routeMap.set(route.id, route);

  const channels = await database.select().from(schema.routeChannels)
    .where(inArray(schema.routeChannels.routeId, enabledRoutes.map((route) => route.id)))
    .all();
  const isEligible = await loadRouteChannelFilter(database, channels, isModelAllowed);

  return {
    routes: matchedExactRoutes,
    candidates: channels.map((channel) => {
      const sourceModel = (channel.sourceModel || routeMap.get(channel.routeId)?.modelPattern || '').trim();
      if (!isEligible(channel, sourceModel)) return null;
      return {
        routeId: channel.routeId,
        candidate: {
          tokenId: channel.tokenId ?? null,
          accountId: channel.accountId,
          oauthRouteUnitId: channel.oauthRouteUnitId ?? null,
          sourceModel,
          priority: channel.priority ?? 0,
          weight: channel.weight ?? 10,
          enabled: !!channel.enabled,
        },
      };
    }).filter((candidate) => candidate !== null),
  };
}

// 同批的通配路由共用一次来源和策略查询。按目标分别匹配，避免一个模式的精确来源遮住另一模式的可用模型。
async function loadPatternCandidates(
  targets: RoutePattern[],
  options: RebuildPatternRouteOptions,
  database: DbExecutor,
) {
  const isModelAllowed = await loadRouteModelFilter(database);
  const excluded = new Set((options.excludeExactModelPatterns || []).map(normalizeModelAlias).filter(Boolean));
  const deleted = targets.some((target) => !isExactTokenRouteModelPattern(target.modelPattern))
    ? await getPersistedModelExclusions(database) : [];
  const exact = await getMatchedExactRouteChannelCandidates(targets, isModelAllowed, database);
  const availability = await getPatternTokenCandidates(
    normalizeAllowedModelKeys(options.allowedModelNames),
    normalizeAllowedAvailabilityCandidateKeys(options.allowedAvailabilityCandidateKeys),
    isModelAllowed,
    database,
  );
  return (target: RoutePattern) => {
    const pending = new Map<string, PatternRouteChannelCandidate>();
    const matchedSourceIds = new Set<number>();
    const wildcard = !isExactTokenRouteModelPattern(target.modelPattern);
    const availabilityExclusions = new Set(excluded);
    if (wildcard) {
      for (const name of deleted) availabilityExclusions.add(name);
    }
    for (const route of exact.routes) {
      if (!matchesSource(route, target)) continue;
      matchedSourceIds.add(route.id);
      // 停用的精确来源也占用模型名，不能通过令牌可用性绕过停用。
      if (wildcard) availabilityExclusions.add(normalizeModelAlias(route.modelPattern));
    }
    for (const { routeId, candidate } of exact.candidates) {
      if (!matchedSourceIds.has(routeId)) continue;
      const key = buildChannelPairKey(candidate);
      // 多个精确路由共享副本时，只要仍有启用的来源，副本就应保留。
      const current = pending.get(key);
      if (!current || (!current.enabled && candidate.enabled)) pending.set(key, candidate);
    }
    for (const candidate of availability) {
      if (availabilityExclusions.has(normalizeModelAlias(candidate.sourceModel))) continue;
      if (!matchesTokenRouteModelPattern(candidate.sourceModel, target.modelPattern)) continue;
      const key = buildChannelPairKey(candidate);
      if (!pending.has(key)) pending.set(key, candidate);
    }
    return pending;
  };
}

async function collectPatternCandidates(
  routeId: number, modelPattern: string, options: RebuildPatternRouteOptions, database: DbExecutor,
) {
  const target = { id: routeId, modelPattern };
  const candidatesFor = await loadPatternCandidates([target], options, database);
  return candidatesFor(target);
}

async function insertMissingChannels(
  database: DbExecutor, routeId: number, pending: Map<string, PatternRouteChannelCandidate>,
) {
  for (const candidate of pending.values()) {
    await database.insert(schema.routeChannels).values({ routeId, ...candidate, manualOverride: false }).run();
  }
  return pending.size;
}

async function populateRouteChannelsByModelPatternInternal(
  routeId: number, modelPattern: string, options: RebuildPatternRouteOptions, database: DbExecutor,
): Promise<number> {
  const pending = await collectPatternCandidates(routeId, modelPattern, options, database);
  if (!pending.size) return 0;
  const existing = await database.select().from(schema.routeChannels).where(eq(schema.routeChannels.routeId, routeId)).all();
  for (const channel of existing) pending.delete(buildChannelPairKey(channel, modelPattern));
  return insertMissingChannels(database, routeId, pending);
}

async function reconcileAutomaticChannels(
  tx: typeof db, { id: routeId, modelPattern }: RoutePattern,
  rows: (typeof schema.routeChannels.$inferSelect)[],
  pending: Map<string, PatternRouteChannelCandidate>,
) {
  const { routeChannels } = schema;
  const existing: { key: string; channel: typeof routeChannels.$inferSelect }[] =
    rows.map((channel) => ({ key: buildChannelPairKey(channel, modelPattern), channel }));

  // 手工通道优先。同一来源只保留一份自动通道，就地更新配置以保留选路统计和冷却。
  for (const { key, channel } of existing) {
    if (channel.manualOverride) pending.delete(key);
  }
  const obsolete: number[] = [];
  let updated = false;
  for (const { key, channel } of existing) {
    if (channel.manualOverride) continue;
    const candidate = pending.get(key);
    if (!candidate) {
      obsolete.push(channel.id);
      continue;
    }
    pending.delete(key);
    const fields = Object.keys(candidate) as (keyof PatternRouteChannelCandidate)[];
    if (fields.every((field) => candidate[field] === channel[field])) continue;
    await tx.update(routeChannels).set(candidate)
      .where(and(eq(routeChannels.id, channel.id), automaticChannelCondition())).run();
    updated = true;
  }

  const removedChannels: number = obsolete.length
    ? (await tx.delete(routeChannels).where(and(inArray(routeChannels.id, obsolete), automaticChannelCondition())).run()).changes
    : 0;
  const createdChannels = await insertMissingChannels(tx, routeId, pending);
  return { removedChannels, createdChannels, updated };
}

export async function populateRouteChannelsByModelPattern(
  routeId: number,
  modelPattern: string,
  options: RebuildPatternRouteOptions = {},
  database: DbExecutor = db,
): Promise<number> {
  return withPatternRouteMutation(() => populateRouteChannelsByModelPatternInternal(
    routeId,
    modelPattern,
    options,
    database,
  ));
}

// 已持有变更队列的主写只能使用传入的事务连接，不能再次排队。
export function populateRouteChannelsInTransaction(tx: typeof db, routeId: number, modelPattern: string) {
  return populateRouteChannelsByModelPatternInternal(routeId, modelPattern, {}, tx);
}

export async function invalidateRouteSnapshotsInTransaction(tx: typeof db, ids: number[]) {
  if (!ids.length) return;
  const { tokenRoutes } = schema;
  await tx.update(tokenRoutes).set({ decisionSnapshot: null, decisionRefreshedAt: null })
    .where(and(
      inArray(tokenRoutes.id, ids),
      or(isNotNull(tokenRoutes.decisionSnapshot), isNotNull(tokenRoutes.decisionRefreshedAt)),
    )).run();
}

export function automaticChannelCondition() {
  const { manualOverride } = schema.routeChannels;
  return or(eq(manualOverride, false), isNull(manualOverride));
}

export function groupChannelsByRoute<T extends { routeId: number }>(channels: readonly T[]) {
  const byRoute = new Map<number, T[]>();
  for (const channel of channels) {
    const rows = byRoute.get(channel.routeId);
    if (rows) rows.push(channel);
    else byRoute.set(channel.routeId, [channel]);
  }
  return byRoute;
}

// 改名、重新启用时只撤下失去来源授权的自动副本。其余副本保留统计和冷却，补齐和配置更新交给提交后的同步。
export async function pruneIneligiblePatternChannelsInTransaction(tx: DbExecutor, targets: RoutePattern[]) {
  if (!targets.length) return;
  const { routeChannels } = schema;
  const { id, routeId, accountId, tokenId, oauthRouteUnitId, sourceModel } = routeChannels;
  const fields = { id, routeId, accountId, tokenId, oauthRouteUnitId, sourceModel };
  const query = tx.select(fields).from(routeChannels)
    .where(and(inArray(routeId, targets.map((target) => target.id)), automaticChannelCondition())).orderBy(id);
  type Copy = Pick<typeof routeChannels.$inferSelect, keyof typeof fields>;
  const channels: Copy[] = await forUpdate(query).all();
  if (!channels.length) return;
  const byRoute = groupChannelsByRoute(channels);
  const candidatesFor = await loadPatternCandidates(targets.filter((target) => byRoute.has(target.id)), {}, tx);
  const stale: number[] = [];
  for (const target of targets) {
    const copies = byRoute.get(target.id);
    if (!copies) continue;
    const candidates = candidatesFor(target);
    for (const copy of copies) {
      if (!candidates.get(buildChannelPairKey(copy))?.enabled) stale.push(copy.id);
    }
  }
  if (stale.length) {
    await tx.delete(routeChannels).where(and(inArray(routeChannels.id, stale), automaticChannelCondition())).run();
  }
}

export async function removeAutomaticChannelsInTransaction(tx: typeof db, routeId: number): Promise<number> {
  const deleted = await tx.delete(schema.routeChannels)
    .where(and(eq(schema.routeChannels.routeId, routeId), automaticChannelCondition())).run();
  return deleted.changes;
}

// 精确通道、通配副本和来源排除项必须一起提交。只在最外层排队，提交后再淘汰旧的选路缓存。
export function commitRouteRebuild<T>(write: (tx: typeof db) => Promise<T>): Promise<T> {
  return withPatternRouteMutation(async () => {
    const result = await db.transaction(write);
    invalidateTokenRouterCache();
    return result;
  });
}

async function rebuildPatternRoutes(tx: typeof db, targets: RoutePattern[], options: RebuildPatternRouteOptions) {
  const result = createEmptyPatternRouteChannelSyncResult();
  if (!targets.length) return { result, changed: false };
  // 同一批先拿齐已有通道的锁，再添加任一副本。不能持有前一组插入时的外键锁去等下一组的结算。
  const { routeChannels } = schema;
  const rows = await forUpdate(tx.select().from(routeChannels)
    .where(inArray(routeChannels.routeId, targets.map(target => target.id))).orderBy(routeChannels.id)).all();
  const byRoute = groupChannelsByRoute(rows);
  const candidatesFor = await loadPatternCandidates(targets, options, tx);
  const changed: number[] = [];
  for (const target of targets) {
    const diff = await reconcileAutomaticChannels(tx, target, byRoute.get(target.id) ?? [], candidatesFor(target));
    result.rebuiltRoutes++;
    result.routeIds.push(target.id);
    result.removedChannels += diff.removedChannels;
    result.createdChannels += diff.createdChannels;
    if (diff.removedChannels || diff.createdChannels || diff.updated) changed.push(target.id);
  }
  if (changed.length) await invalidateRouteSnapshotsInTransaction(tx, changed);
  return { result, changed: changed.length > 0 };
}

export function rebuildAutomaticRouteChannelsByModelPattern(
  routeId: number,
  modelPattern?: string,
  options: RebuildPatternRouteOptions = {},
): Promise<PatternRouteChannelSyncResult> {
  return withPatternRouteMutation(async () => {
    const rebuilt = await db.transaction(async (tx) => {
      if (modelPattern !== undefined) return rebuildPatternRoutes(tx, [{ id: routeId, modelPattern }], options);
      // 恢复时核对当前模式，不能按旧规则重建已改名或已转为精确模型的路由。
      const query = tx.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, routeId));
      const current = await forUpdate(query).get();
      if (!current || !isPatternGroupRoute(current)) return null;
      return rebuildPatternRoutes(tx, [current], options);
    });
    if (!rebuilt) return createEmptyPatternRouteChannelSyncResult();
    if (rebuilt.changed) invalidateTokenRouterCache();
    return rebuilt.result;
  });
}

export function selectPatternRoutes(routes: (typeof schema.tokenRoutes.$inferSelect)[], models: string[] = []) {
  const included = models.map(name => name.trim()).filter(Boolean);
  return routes.filter(route => route.enabled && isPatternGroupRoute(route)
    && (!included.length || included.some(model => matchesTokenRouteModelPattern(model, route.modelPattern))));
}

export async function syncPatternRoutesInTransaction(
  tx: typeof db,
  input: SyncPatternRouteChannelsAfterAffectedRouteChangesInput = {},
): Promise<PatternRouteChannelSyncResult> {
  const affectedRouteIds = normalizeAffectedRouteIds(input.affectedRouteIds);
  const removedRoutes = input.removedRoutes || [];
  const removedExactModelPatterns = collectRemovedExactModelPatterns(removedRoutes);
  const hasRemovedExactSourceRoute = removedRoutes.some(isExactSourceRoute);
  const rebuildAllPatternRoutes = input.rebuildAllPatternRoutes === true;
  if (affectedRouteIds.length === 0 && !hasRemovedExactSourceRoute && !rebuildAllPatternRoutes) {
    return createEmptyPatternRouteChannelSyncResult();
  }

  let hasAffectedExactSourceRoute = false;
  const affectedExactModelPatterns: string[] = [];
  if (affectedRouteIds.length > 0) {
    const routes = await tx.select({
      id: schema.tokenRoutes.id,
      modelPattern: schema.tokenRoutes.modelPattern,
      routeMode: schema.tokenRoutes.routeMode,
    }).from(schema.tokenRoutes)
      .where(inArray(schema.tokenRoutes.id, affectedRouteIds))
      .all();

    hasAffectedExactSourceRoute = routes.some(isExactSourceRoute);
    for (const route of routes) {
      if (isExactSourceRoute(route)) affectedExactModelPatterns.push(route.modelPattern);
    }
  }

  if (!hasAffectedExactSourceRoute && !hasRemovedExactSourceRoute && !rebuildAllPatternRoutes) {
    return createEmptyPatternRouteChannelSyncResult();
  }

  await clearModelExclusions(affectedExactModelPatterns, tx);
  await persistModelExclusions(removedExactModelPatterns, tx);

  const rebuildOptions: RebuildPatternRouteOptions = {
    excludeExactModelPatterns: removedExactModelPatterns,
    includeModelPatterns: [...affectedExactModelPatterns, ...removedRoutes
      .filter(isExactSourceRoute)
      .map((route) => route.modelPattern)],
    allowedModelNames: input.allowedModelNames,
    allowedAvailabilityCandidateKeys: input.allowedAvailabilityCandidateKeys,
  };
  if (rebuildAllPatternRoutes) {
    delete rebuildOptions.includeModelPatterns;
  }
  const targets = selectPatternRoutes(await tx.select().from(schema.tokenRoutes).all(), rebuildOptions.includeModelPatterns);
  return (await rebuildPatternRoutes(tx, targets, rebuildOptions)).result;
}

export async function syncPatternRouteChannelsAfterAffectedRouteChanges(
  input: SyncPatternRouteChannelsAfterAffectedRouteChangesInput = {},
): Promise<PatternRouteChannelSyncResult> {
  return commitRouteRebuild(tx => syncPatternRoutesInTransaction(tx, input));
}
