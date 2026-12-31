import { asc, eq } from 'drizzle-orm';
import { isRetiredPlatform } from '../../shared/platformIdentity.js';
import { db, schema } from '../db/index.js';
import { forUpdate } from '../db/dialectQueries.js';
import { parseSettingValue, upsertSetting } from '../db/upsertSetting.js';
import { isRecord, parseRecordOrEmpty } from '../shared/values.js';
import { normalizeSupportedModelsInput, normalizeAllowedRouteIdsInput } from './downstreamApiKeyService.js';
import { deleteRetiredRows, purgeRetiredHistory, purgeRetiredIdentityOperations } from './retiredUpstreamHistory.js';
import {
  isRetiredOAuthProvider, RETIRED_UPSTREAM_CLEANUP_KEY, retiredCredential, type HistoryOwners, type RetirementIds,
} from './retiredUpstreamOwnership.js';
import { runWithUsageAggregationMaintenance } from './usageAggregationService.js';

type Tx = typeof db;

async function collectOwners(tx: Tx) {
  const ids: RetirementIds = {
    sites: new Set(), accounts: new Set(), tokens: new Set(), units: new Set(),
    channels: new Set(), routes: new Set(), affectedRoutes: new Set(), announcements: new Set(),
  };
  const { sites, accounts, accountTokens, oauthRouteUnits, siteAnnouncements } = schema;
  const accountIndex: HistoryOwners['accounts'] = new Map();
  const sitePlatforms = new Map<number, string>();
  for (const row of await tx.select({ id: sites.id, platform: sites.platform }).from(sites).all()) {
    sitePlatforms.set(row.id, row.platform);
    if (isRetiredPlatform(row.platform)) ids.sites.add(row.id);
  }
  for (const row of await tx.select({
    id: accounts.id, siteId: accounts.siteId, extraConfig: accounts.extraConfig, oauthProvider: accounts.oauthProvider,
    revision: accounts.identityRevision, createdAt: accounts.createdAt,
  }).from(accounts).all()) {
    accountIndex.set(row.id, { siteId: row.siteId, revision: row.revision, createdAt: row.createdAt });
    if (ids.sites.has(row.siteId) || retiredCredential(row)) ids.accounts.add(row.id);
  }
  for (const row of await tx.select({ id: accountTokens.id, accountId: accountTokens.accountId }).from(accountTokens).all()) {
    if (ids.accounts.has(row.accountId)) ids.tokens.add(row.id);
  }
  for (const row of await tx.select().from(oauthRouteUnits).all()) {
    if (ids.sites.has(row.siteId) || isRetiredOAuthProvider(row.provider)) ids.units.add(row.id);
  }
  for (const row of await tx.select({
    id: siteAnnouncements.id, siteId: siteAnnouncements.siteId, platform: siteAnnouncements.platform,
  }).from(siteAnnouncements).all()) {
    if (ids.sites.has(row.siteId) || isRetiredPlatform(row.platform)) ids.announcements.add(row.id);
  }
  return { ids, accountIndex, sitePlatforms };
}

async function collectRoutes(tx: Tx, ids: RetirementIds) {
  const channels = schema.routeChannels;
  const channelAccounts = new Map<number, number>();
  const keptChannels = new Set<number>();
  for (const row of await tx.select({
    id: channels.id, accountId: channels.accountId, tokenId: channels.tokenId,
    routeId: channels.routeId, unitId: channels.oauthRouteUnitId,
  }).from(channels).all()) {
    channelAccounts.set(row.id, row.accountId);
    if (ids.accounts.has(row.accountId) || (row.tokenId !== null && ids.tokens.has(row.tokenId)) || (row.unitId !== null && ids.units.has(row.unitId))) {
      ids.channels.add(row.id);
      ids.affectedRoutes.add(row.routeId);
    } else {
      keptChannels.add(row.routeId);
    }
  }

  // 组内有保留来源时只删相关通道，不能把组和其他来源一起删掉。
  const sources: Array<typeof schema.routeGroupSources.$inferSelect> = await tx.select().from(schema.routeGroupSources).all();
  const byGroup = new Map<number, number[]>();
  for (const source of sources) {
    const group = byGroup.get(source.groupRouteId) ?? [];
    group.push(source.sourceRouteId);
    byGroup.set(source.groupRouteId, group);
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const id of ids.affectedRoutes) {
      if (ids.routes.has(id) || keptChannels.has(id)) continue;
      if (byGroup.get(id)?.some((source) => !ids.routes.has(source))) continue;
      ids.routes.add(id);
      changed = true;
    }
    for (const { groupRouteId, sourceRouteId } of sources) {
      if (!ids.affectedRoutes.has(sourceRouteId) || ids.affectedRoutes.has(groupRouteId)) continue;
      ids.affectedRoutes.add(groupRouteId);
      changed = true;
    }
  }
  return channelAccounts;
}

function trimSiteMap(value: unknown, ids: Set<number>): boolean {
  if (!isRecord(value)) return false;
  let changed = false;
  for (const key of Object.keys(value)) {
    if (!ids.has(Number(key))) continue;
    delete value[key];
    changed = true;
  }
  return changed;
}

async function pruneDownstreamPolicies(tx: Tx, ids: RetirementIds) {
  const keys = schema.downstreamApiKeys;
  // 移除最后一条授权与决定是否停用必须基于同一版策略。按主键顺序锁定，且不读取密钥值。
  const query = tx.select({
    id: keys.id, supportedModels: keys.supportedModels, allowedRouteIds: keys.allowedRouteIds,
    siteWeightMultipliers: keys.siteWeightMultipliers, excludedSiteIds: keys.excludedSiteIds,
    excludedCredentialRefs: keys.excludedCredentialRefs,
  }).from(keys).orderBy(asc(keys.id));
  const rows = await forUpdate(query).all();
  for (const row of rows) {
    const patch: Partial<typeof keys.$inferInsert> = {};
    const allowed = normalizeAllowedRouteIdsInput(parseSettingValue(row.allowedRouteIds));
    const remaining = allowed.filter((id) => !ids.routes.has(id));
    if (remaining.length !== allowed.length) {
      patch.allowedRouteIds = JSON.stringify(remaining);
      // 空的模型与路由白名单原本表示不限模型，不能因最后一个目标退出而扩大授权。
      if (!remaining.length && !normalizeSupportedModelsInput(parseSettingValue(row.supportedModels)).length) {
        patch.enabled = false;
      }
    }
    const weights = parseRecordOrEmpty(row.siteWeightMultipliers);
    if (trimSiteMap(weights, ids.sites)) patch.siteWeightMultipliers = JSON.stringify(weights);
    const excluded = parseSettingValue(row.excludedSiteIds);
    if (Array.isArray(excluded)) {
      const kept = excluded.filter((id) => !ids.sites.has(Number(id)));
      if (kept.length !== excluded.length) patch.excludedSiteIds = JSON.stringify(kept);
    }
    const refs = parseSettingValue(row.excludedCredentialRefs);
    if (Array.isArray(refs)) {
      const kept = refs.filter((item) => !isRecord(item) || !(
        ids.sites.has(Number(item.siteId)) || ids.accounts.has(Number(item.accountId)) || ids.tokens.has(Number(item.tokenId))
      ));
      if (kept.length !== refs.length) patch.excludedCredentialRefs = JSON.stringify(kept);
    }
    if (Object.keys(patch).length) await tx.update(keys).set(patch).where(eq(keys.id, row.id)).run();
  }
}

async function pruneSettings(tx: Tx, ids: RetirementIds) {
  const rows: Array<typeof schema.settings.$inferSelect> = await tx.select().from(schema.settings).all();
  for (const { key, value } of rows) {
    if (key === 'token_router_site_runtime_health_v1') {
      const health = parseRecordOrEmpty(value);
      const globalChanged = trimSiteMap(health.globalBySiteId, ids.sites);
      const modelsChanged = trimSiteMap(health.modelBySiteId, ids.sites);
      if (globalChanged || modelsChanged) await upsertSetting(key, health, tx);
    }
    if (key !== 'payload_rules') continue;
    const sections = parseRecordOrEmpty(value);
    let changed = false;
    for (const [section, rules] of Object.entries(sections)) {
      if (!Array.isArray(rules)) continue;
      sections[section] = rules.filter((rule) => {
        if (!isRecord(rule) || !Array.isArray(rule.models)) return true;
        const kept = rule.models.filter((model) => !isRecord(model) || !isRetiredPlatform(model.protocol));
        if (kept.length === rule.models.length) return true;
        changed = true;
        rule.models = kept;
        return kept.length > 0;
      });
    }
    if (changed) await upsertSetting(key, sections, tx);
  }
}

async function completed(database: Tx) {
  const row = await database.select({ value: schema.settings.value }).from(schema.settings)
    .where(eq(schema.settings.key, RETIRED_UPSTREAM_CLEANUP_KEY)).get();
  if (row?.value !== 'true') return false;
  // 旧版曾重新启动或从库级快照还原时，自动创建的宿主可能与完成标记并存。
  const platforms: Array<{ platform: string }> = await database.selectDistinct({ platform: schema.sites.platform })
    .from(schema.sites).all();
  return !platforms.some(({ platform }) => isRetiredPlatform(platform));
}

/** 仅在活动库完成引导后运行。先清松散关联和快照，再由外键清理账号子表。 */
export async function removeRetiredUpstreams(): Promise<void> {
  if (await completed(db)) return;
  await runWithUsageAggregationMaintenance(async (tx: Tx) => {
    if (await completed(tx)) return;
    const { ids, accountIndex, sitePlatforms } = await collectOwners(tx);
    const changes = await purgeRetiredIdentityOperations(tx, ids);
    const channelAccounts = await collectRoutes(tx, ids);
    const removedHistory = await purgeRetiredHistory(tx, { ids, changes, sitePlatforms, accounts: accountIndex, channelAccounts });
    await pruneSettings(tx, ids);
    if (removedHistory || Object.values(ids).some((group) => group.size)) {
      await pruneDownstreamPolicies(tx, ids);
      for (const id of ids.affectedRoutes) {
        if (!ids.routes.has(id)) {
          await tx.update(schema.tokenRoutes).set({ decisionSnapshot: null, decisionRefreshedAt: null })
            .where(eq(schema.tokenRoutes.id, id)).run();
        }
      }
      await deleteRetiredRows(tx, schema.routeChannels, ids.channels);
      await deleteRetiredRows(tx, schema.tokenRoutes, ids.routes);
      await deleteRetiredRows(tx, schema.oauthRouteUnits, ids.units);
      await deleteRetiredRows(tx, schema.accountTokens, ids.tokens);
      await deleteRetiredRows(tx, schema.accounts, ids.accounts);
      await deleteRetiredRows(tx, schema.siteAnnouncements, ids.announcements);
      await deleteRetiredRows(tx, schema.sites, ids.sites);
      await tx.delete(schema.adminSnapshots).run();
    }
    await upsertSetting(RETIRED_UPSTREAM_CLEANUP_KEY, true, tx);
  });
}
