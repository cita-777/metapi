import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { isRetiredPlatform, normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { findCanonicalSite, removeLegacyPayloadRegistration } from './sitePlatformAliases.js';
import { forgetLegacyPayloadSite } from './payloadRules.js';
import { lockSiteForWrite, sharedOAuthSiteMessage, siteHasOAuthAccounts } from './siteWriteScope.js';
import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { exactTextMatch } from '../db/textComparison.js';
import { and, asc, eq, exists, inArray, isNull, max, sql } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { getInsertedRowId } from '../db/insertHelpers.js';
import { configUrlText } from '../contracts/sharedPayloadSchemas.js';
import type { SiteCreatePayload, SiteUpdatePayload } from '../contracts/siteRoutePayloads.js';
import { getSiteInitializationPreset } from '../../shared/siteInitializationPresets.js';
import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';
import type { CheckinDetection } from '../../shared/checkinDetection.js';
import { isCheckinPresetSetting, parseCheckinDetection, validateCheckinPresetEdit } from './checkinPresets/index.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { normalizeSiteApiEndpointBaseUrl } from './siteApiEndpointService.js';
import { parseSiteCustomHeadersInput } from './siteCustomHeaders.js';
import { getAdapter } from './platforms/index.js';
import { isOpenRouterPlatform, OpenRouterUrlError, resolveOpenRouterApiUrl } from './platforms/openrouterUrl.js';
import { detectSite } from './siteDetector.js';
import { findOauthProviderForSite } from './oauth/oauthSiteRegistry.js';
import { invalidateOriginalContentSites } from './originalContentSites.js';
import { invalidateSiteProxyCache, parseSiteProxyUrlInput } from './siteProxy.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';
import { listOwnerSourceRouteIds, rebuildRoutesBestEffort } from './routeRefreshWorkflow.js';

const retiredPlatformMessage = '该上游平台已停止支持';

const invalidCheckinPreset = '签到方式无效，仅支持 auto、none 或已知预设';
const incompatibleCheckinPreset = '所选签到方式与平台类型不匹配';

type SiteRow = typeof schema.sites.$inferSelect;
type SiteInsert = typeof schema.sites.$inferInsert;
type SiteStatus = 'active' | 'disabled';
type ApiEndpointInput = { url: string; enabled: boolean; sortOrder: number };
type SiteErrorReason = 'invalid' | 'not-found' | 'conflict' | 'duplicate' | 'undetected' | 'create-failed';

type SiteError = { success: false; reason: SiteErrorReason; error: string; existingSiteId?: number };
type SiteResult<T> = { success: true; data: T } | SiteError;

function siteError(reason: SiteErrorReason, error: string, existingSiteId?: number): SiteError {
  return existingSiteId ? { success: false, reason, error, existingSiteId } : { success: false, reason, error };
}

function normalizePlatform(value: string | undefined): string | undefined {
  return normalizePlatformAlias(value) || undefined;
}

function normalizeBoolean(input: unknown): boolean | null {
  if (typeof input === 'boolean') return input;
  if (typeof input === 'number') return input !== 0;
  if (typeof input === 'string') {
    const normalized = input.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1') return true;
    if (normalized === 'false' || normalized === '0') return false;
  }
  return null;
}

function normalizeSortOrder(input: unknown): number | null {
  const parsed = Number.parseInt(String(input), 10);
  return Number.isFinite(parsed) ? Math.max(0, parsed) : null;
}

function normalizeApiEndpoints(input: unknown): SiteResult<ApiEndpointInput[] | undefined> {
  if (input === undefined) return { success: true, data: undefined };
  if (input === null) return { success: true, data: [] };
  if (!Array.isArray(input)) return siteError('invalid', '备用地址格式无效，应为数组');

  const seenUrls = new Set<string>();
  const data: ApiEndpointInput[] = [];
  for (const row of input) {
    if (!row || typeof row !== 'object') {
      return siteError('invalid', '备用地址条目格式无效，应为对象');
    }
    const rawUrl = typeof row.url === 'string' ? row.url : '';
    const parsedUrl = configUrlText.safeParse(rawUrl);
    if (!parsedUrl.success) {
      return siteError('invalid', '备用地址无效，请填写长度合规的 http(s) 地址');
    }
    const url = normalizeSiteApiEndpointBaseUrl(parsedUrl.data);
    let valid = false;
    try {
      const { protocol } = new URL(url);
      valid = protocol === 'http:' || protocol === 'https:';
    } catch { /* invalid URL */ }
    if (!valid) return siteError('invalid', '备用地址无效，请填写合法的 http(s) 地址');
    if (seenUrls.has(url)) return siteError('invalid', `备用地址重复：${url}`);
    seenUrls.add(url);

    const enabled = normalizeBoolean(row.enabled);
    if (row.enabled !== undefined && enabled === null) {
      return siteError('invalid', '备用地址启用状态无效，应为布尔值');
    }
    const sortOrder = normalizeSortOrder(row.sortOrder);
    if (row.sortOrder !== undefined && sortOrder === null) {
      return siteError('invalid', '备用地址显示顺序无效，应为非负整数');
    }
    data.push({ url, enabled: enabled ?? true, sortOrder: sortOrder ?? data.length });
  }
  return { success: true, data };
}

function normalizeSiteFields(body: SiteCreatePayload | SiteUpdatePayload): SiteResult<{
  fields: Partial<SiteInsert>;
  status: SiteStatus | undefined;
  apiEndpoints: ApiEndpointInput[] | undefined;
}> {
  const fields: Partial<SiteInsert> = {};
  const status = typeof body.status === 'string' ? body.status.trim().toLowerCase() : undefined;
  if (status === 'active' || status === 'disabled') {
    fields.status = status;
  } else if (body.status !== undefined) {
    return siteError('invalid', '站点状态无效，仅支持 active 或 disabled');
  }

  const useSystemProxy = normalizeBoolean(body.useSystemProxy);
  if (useSystemProxy !== null) {
    fields.useSystemProxy = useSystemProxy;
  } else if (body.useSystemProxy !== undefined) {
    return siteError('invalid', '使用系统代理开关无效，应为布尔值');
  }
  const proxy = parseSiteProxyUrlInput(body.proxyUrl);
  if (!proxy.valid) return siteError('invalid', '代理地址无效，请填写合法的 http(s) 或 socks 代理地址');
  if (proxy.present) fields.proxyUrl = proxy.proxyUrl;

  if (body.externalCheckinUrl !== undefined) {
    const error = '手动签到地址无效，请填写合法的 http(s) 地址';
    if (body.externalCheckinUrl !== null && typeof body.externalCheckinUrl !== 'string') {
      return siteError('invalid', error);
    }
    const trimmed = body.externalCheckinUrl?.trim();
    fields.externalCheckinUrl = null;
    if (trimmed) {
      const parsed = URL.canParse(trimmed) ? new URL(trimmed) : null;
      if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) return siteError('invalid', error);
      fields.externalCheckinUrl = stripTrailingSlashes(parsed.toString());
    }
  }

  const isPinned = normalizeBoolean(body.isPinned);
  if (isPinned !== null) {
    fields.isPinned = isPinned;
  } else if (body.isPinned !== undefined) {
    return siteError('invalid', '置顶设置无效，应为布尔值');
  }
  const sortOrder = normalizeSortOrder(body.sortOrder);
  if (sortOrder !== null) {
    fields.sortOrder = sortOrder;
  } else if (body.sortOrder !== undefined) {
    return siteError('invalid', '显示顺序无效，应为非负整数');
  }
  if (body.globalWeight !== undefined) {
    const globalWeight = Number(body.globalWeight);
    if (!Number.isFinite(globalWeight) || globalWeight <= 0) {
      return siteError('invalid', '站点权重无效，应为正数');
    }
    fields.globalWeight = Math.max(0.01, Math.min(100, Number(globalWeight.toFixed(3))));
  }
  if (body.maxConcurrency !== undefined) {
    const input = body.maxConcurrency;
    const maxConcurrency = Number(input);
    if (input === null || input === '' || !Number.isSafeInteger(maxConcurrency) || maxConcurrency < 0 || maxConcurrency > 100_000) {
      return siteError('invalid', '最大并发无效，应为 0 到 100000 之间的整数');
    }
    fields.maxConcurrency = maxConcurrency;
  }
  const headers = parseSiteCustomHeadersInput(body.customHeaders);
  if (!headers.valid) return siteError('invalid', headers.error || '自定义请求头格式无效');
  if (headers.present) fields.customHeaders = headers.customHeaders;
  const override = normalizeBoolean(body.customHeadersOverrideRequestHeaders);
  if (override !== null) {
    fields.customHeadersOverrideRequestHeaders = override;
  } else if (body.customHeadersOverrideRequestHeaders !== undefined) {
    return siteError('invalid', '覆盖同名请求头开关无效，应为布尔值');
  }

  if (body.preserveOriginalContent !== undefined) fields.preserveOriginalContent = body.preserveOriginalContent === true;
  if (body.postRefreshProbeEnabled !== undefined) fields.postRefreshProbeEnabled = body.postRefreshProbeEnabled === true || body.postRefreshProbeEnabled === 1;
  if (body.postRefreshProbeModel !== undefined) fields.postRefreshProbeModel = String(body.postRefreshProbeModel || '').trim();
  if (body.postRefreshProbeScope !== undefined) fields.postRefreshProbeScope = body.postRefreshProbeScope === 'all' ? 'all' : 'single';
  if (body.postRefreshProbeLatencyThresholdMs !== undefined) {
    const ms = Number(body.postRefreshProbeLatencyThresholdMs);
    fields.postRefreshProbeLatencyThresholdMs = Number.isFinite(ms) && ms >= 0 ? Math.trunc(ms) : 0;
  }

  const apiEndpoints = normalizeApiEndpoints(body.apiEndpoints);
  if (!apiEndpoints.success) return apiEndpoints;
  return {
    success: true,
    data: { fields, status: status === 'active' || status === 'disabled' ? status : undefined, apiEndpoints: apiEndpoints.data },
  };
}

function siteBindingConflict(platform: string, url: string, existingSiteId?: number) {
  return siteError('duplicate', `平台 ${platform} 的站点地址 ${url} 已存在`, existingSiteId);
}

function isSiteBindingConflict(error: unknown): boolean {
  const seen = new Set<unknown>();
  while (error && typeof error === 'object' && !seen.has(error)) {
    seen.add(error);
    const { code, message, cause } = error as { code?: string; message?: string; cause?: unknown };
    const text = String(message || '').toLowerCase();
    if ((code === 'SQLITE_CONSTRAINT' || code === 'SQLITE_CONSTRAINT_UNIQUE')
        && text.includes('unique constraint failed: sites.platform, sites.url')) return true;
    if (text.includes('sites_platform_url_unique') && (
      code === '23505' || code === 'ER_DUP_ENTRY'
      || text.includes('duplicate key value violates unique constraint') || text.includes('duplicate entry')
    )) return true;
    error = cause;
  }
  return false;
}

function validateSiteUrls(platform: string, primary: string, endpoints: ReadonlyArray<{ url: string }> = []) {
  // 必须校验原始主地址，避免官方域名归一化时把明文协议替换为 HTTPS。
  resolveOpenRouterApiUrl(platform, primary);
  for (const endpoint of endpoints) resolveOpenRouterApiUrl(platform, endpoint.url);
}

async function resolvePrimaryUrl(url: string, platform: string, preset: string): Promise<string> {
  const named = preset !== 'auto' && preset !== 'none';
  const adapter = getAdapter(platform);
  return await adapter?.resolvePrimaryUrl?.(url, { preserveVersionPrefix: named })
    ?? analyzePrimarySiteUrl(url, { preservePath: named }).persistedUrl;
}

function writeSite<T>(operation: (tx: typeof db) => Promise<T>): Promise<T> {
  return db.transaction(operation);
}

async function insertApiEndpoints(tx: typeof db, siteId: number, rows: ApiEndpointInput[]) {
  if (rows.length === 0) return;
  await tx.insert(schema.siteApiEndpoints).values(rows.map((row) => ({ siteId, ...row }))).run();
}

export async function attachSiteApiEndpoints<T extends { id: number; platform: string; checkinDetection?: string | null }>(siteRows: T[]) {
  const bySiteId = new Map<number, Array<typeof schema.siteApiEndpoints.$inferSelect>>();
  if (siteRows.length > 0) {
    const rows = await db.select().from(schema.siteApiEndpoints)
      .where(inArray(schema.siteApiEndpoints.siteId, siteRows.map((site) => site.id)))
      .orderBy(asc(schema.siteApiEndpoints.siteId), asc(schema.siteApiEndpoints.sortOrder), asc(schema.siteApiEndpoints.id))
      .all() as Array<typeof schema.siteApiEndpoints.$inferSelect>;
    for (const row of rows) {
      const endpoints = bySiteId.get(row.siteId) ?? [];
      endpoints.push({ ...row, url: normalizeSiteApiEndpointBaseUrl(row.url) });
      bySiteId.set(row.siteId, endpoints);
    }
  }
  return siteRows.map((row) => ({
    ...row,
    platform: normalizePlatformAlias(row.platform),
    apiEndpoints: bySiteId.get(row.id) ?? [],
    checkinDetection: parseCheckinDetection(row.checkinDetection, row.platform),
  }));
}

export async function loadSiteWithApiEndpoints(siteId: number) {
  const site: SiteRow | undefined = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
  if (!site) return null;
  const [hydrated] = await attachSiteApiEndpoints([site]);
  return hydrated;
}

type ConfiguredSite = NonNullable<Awaited<ReturnType<typeof loadSiteWithApiEndpoints>>>;

export function invalidateSiteCaches() {
  invalidateOriginalContentSites();
  invalidateSiteProxyCache();
  invalidateTokenRouterCache();
}

/** 名单与模型可用状态属于同一变更，插入失败时必须同步回滚。 */
export async function replaceSiteDisabledModels(id: number, models: string[], ordinaryOnly: boolean) {
  const kept = new Set(models.map((name) => name.toLowerCase()));
  const result = await writeSite(async (tx) => {
    if (ordinaryOnly && await siteHasOAuthAccounts(id, tx)) return false;
    const previous: Array<{ modelName: string }> = await tx.select({ modelName: schema.siteDisabledModels.modelName })
      .from(schema.siteDisabledModels).where(eq(schema.siteDisabledModels.siteId, id)).all();
    const removed = previous.map((row) => row.modelName.toLowerCase()).filter((name) => !kept.has(name));
    if (removed.length > 0) {
      const active = tx.select({ id: schema.accounts.id }).from(schema.accounts)
        .where(and(eq(schema.accounts.siteId, id), eq(schema.accounts.status, 'active')));
      await tx.update(schema.modelAvailability).set({ available: true }).where(and(
        inArray(schema.modelAvailability.accountId, active),
        inArray(sql`lower(${schema.modelAvailability.modelName})`, removed),
        eq(schema.modelAvailability.available, false),
      )).run();
    }
    await tx.delete(schema.siteDisabledModels).where(eq(schema.siteDisabledModels.siteId, id)).run();
    if (models.length > 0) {
      await tx.insert(schema.siteDisabledModels).values(models.map((modelName) => ({ siteId: id, modelName }))).run();
    }
    return true;
  });
  if (result) invalidateSiteCaches();
  return result;
}

async function propagateSiteStatus(tx: typeof db, siteId: number, status: SiteStatus) {
  // 整站开关已持有站点锁。授权宿主及带旧授权记录的共享站点不级联账号开关。
  const site = await lockSiteForWrite(tx, siteId);
  if (!site || findOauthProviderForSite(site) || await siteHasOAuthAccounts(siteId, tx)) return false;
  await tx.update(schema.accounts)
    .set({ status, updatedAt: new Date().toISOString() })
    .where(and(eq(schema.accounts.siteId, siteId), status === 'disabled' ? undefined : eq(schema.accounts.status, 'disabled')))
    .run();
  return true;
}

async function logSiteStatusChange(siteId: number, siteName: string, status: SiteStatus, { accountsUnchanged = false } = {}) {
  const disabled = status === 'disabled';
  const message = accountsUnchanged
    ? disabled ? `${siteName} 已禁用，关联账号状态不变` : `${siteName} 已启用，关联账号状态不变`
    : disabled ? `${siteName} 已禁用，关联账号已全部置为禁用` : `${siteName} 已启用，关联禁用账号已恢复为活跃`;
  try {
    await writeSite((tx) => tx.insert(schema.events).values({
      type: 'status',
      title: disabled ? '站点已禁用' : '站点已启用',
      message,
      level: disabled ? 'warning' : 'info',
      relatedId: siteId,
      relatedType: 'site',
      createdAt: formatUtcSqlDateTime(new Date()),
    }).run());
  } catch (error) {
    console.warn(`[SiteConfig] 站点 #${siteId} 的状态事件写入失败`, error instanceof Error ? error.name : typeof error);
  }
}

/** 恢复授权宿主只修改站点开关。账号可能在站点停用前就已单独停用。 */
export function restoreOauthProviderSite(id: number) {
  return setOauthProviderSiteStatus(id, 'active');
}

export async function setOauthProviderSiteStatus(id: number, status: SiteStatus): Promise<SiteResult<{ id: number; status: SiteStatus }>> {
  const result = await writeSite(async (tx) => {
    const sites = schema.sites;
    const query = tx.select({ name: sites.name, platform: sites.platform, url: sites.url, status: sites.status })
      .from(sites).where(eq(sites.id, id));
    const site = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).get();
    if (!site) return siteError('not-found', '没有找到这个站点，请刷新页面');
    if (!findOauthProviderForSite(site)) return siteError('conflict', '该站点与 OAuth 提供方登记的地址或平台不匹配');
    if (site.status === status) return { success: true as const, changed: false, name: site.name };
    const updated = await tx.update(sites).set({ status, updatedAt: new Date().toISOString() })
      .where(and(eq(sites.id, id), eq(sites.status, site.status))).run();
    if (updated.changes !== 1) return siteError('conflict', '站点配置已被修改，请刷新页面后重试');
    return { success: true as const, changed: true, name: site.name };
  });
  if (!result.success) return result;
  if (result.changed) {
    invalidateSiteCaches();
    await logSiteStatusChange(id, result.name, status, { accountsUnchanged: true });
  }
  return { success: true, data: { id, status } };
}

async function deleteSiteRow(tx: typeof db, id: number) {
  const sourceIds = await listOwnerSourceRouteIds({ siteId: id }, tx);
  await tx.delete(schema.sites).where(eq(schema.sites.id, id)).run();
  await removeLegacyPayloadRegistration(tx, id);
  return sourceIds;
}

export async function deleteSiteConfiguration(id: number, ordinaryOnly = false) {
  const sourceIds = await writeSite(async (tx) => {
    if (ordinaryOnly && await siteHasOAuthAccounts(id, tx)) return false;
    return deleteSiteRow(tx, id);
  });
  if (!sourceIds) return false;
  forgetLegacyPayloadSite(id);
  invalidateSiteCaches();
  await rebuildRoutesBestEffort({ deletedOwnerSourceIds: new Set(sourceIds) });
  return true;
}

const batchActions = ['enable', 'disable', 'delete', 'enableSystemProxy', 'disableSystemProxy'] as const;
type SiteBatchAction = (typeof batchActions)[number];

export function isSiteBatchAction(action: string): action is SiteBatchAction {
  return batchActions.some((item) => item === action);
}

export async function batchUpdateSiteConfigurations(ids: number[], action: SiteBatchAction, ordinaryOnly = false) {
  const successIds: number[] = [];
  const failedItems: Array<{ id: number; message: string }> = [];
  const deletedOwnerSourceIds = new Set<number>();
  const status: SiteStatus | undefined = action === 'enable' ? 'active' : action === 'disable' ? 'disabled' : undefined;
  for (const id of ids) {
    try {
      let sourceIds: number[] = [];
      let accountsUnchanged = false;
      const name = await writeSite(async (tx) => {
        const site = await tx.select({ name: schema.sites.name }).from(schema.sites).where(eq(schema.sites.id, id)).get();
        if (!site) return undefined;
        if (ordinaryOnly && await siteHasOAuthAccounts(id, tx)) throw new Error(sharedOAuthSiteMessage);
        if (action === 'delete') {
          sourceIds = await deleteSiteRow(tx, id);
        } else {
          const result = await tx.update(schema.sites)
            .set({ ...(status ? { status } : { useSystemProxy: action === 'enableSystemProxy' }), updatedAt: new Date().toISOString() })
            .where(eq(schema.sites.id, id)).run();
          if (!result.changes) return undefined;
          if (status) accountsUnchanged = !await propagateSiteStatus(tx, id, status);
        }
        return site.name as string;
      });
      if (name === undefined) {
        failedItems.push({ id, message: '站点不存在' });
        continue;
      }
      if (action === 'delete') {
        forgetLegacyPayloadSite(id);
        for (const sourceId of sourceIds) deletedOwnerSourceIds.add(sourceId);
      }
      if (status) await logSiteStatusChange(id, name, status, { accountsUnchanged });
      successIds.push(id);
    } catch (error) {
      failedItems.push({ id, message: error instanceof Error ? error.message : '批量操作失败' });
    }
  }
  invalidateSiteCaches();
  if (action === 'delete' && successIds.length > 0) await rebuildRoutesBestEffort({ deletedOwnerSourceIds });
  return { success: true, successIds, failedItems };
}

export async function createSiteConfiguration(body: SiteCreatePayload): Promise<SiteResult<ConfiguredSite & { initializationPresetId?: string }>> {
  const normalized = normalizeSiteFields(body);
  if (!normalized.success) return normalized;
  const { fields, apiEndpoints } = normalized.data;
  const initializationPreset = body.initializationPresetId
    ? getSiteInitializationPreset(body.initializationPresetId)
    : null;
  if (body.initializationPresetId && !initializationPreset) {
    return siteError('invalid', '常用服务预设无效');
  }
  const preset = body.checkinPreset === undefined ? 'auto' : body.checkinPreset;
  if (!isCheckinPresetSetting(preset)) return siteError('invalid', invalidCheckinPreset);

  let platform = normalizePlatform(body.platform) ?? initializationPreset?.platform;
  let initializationPresetId = initializationPreset?.id;
  let detectedUrl: string | undefined;
  if (!platform) {
    const detected = await detectSite(body.url);
    platform = detected?.platform;
    if (preset === 'auto') detectedUrl = detected?.url;
    initializationPresetId = detected?.initializationPresetId;
  }
  if (isRetiredPlatform(platform)) return siteError('invalid', retiredPlatformMessage);
  if (initializationPreset && initializationPreset.platform !== platform) {
    return siteError('invalid', '常用服务预设与所选平台类型不匹配');
  }
  if (!platform) return siteError('undetected', '无法自动识别平台类型，请手动选择');
  if (!isCheckinPresetSetting(preset, platform)) return siteError('invalid', incompatibleCheckinPreset);

  const url = detectedUrl ?? await resolvePrimaryUrl(body.url, platform, preset);
  let sortOrder = fields.sortOrder;
  if (sortOrder == null) {
    const highest = await db.select({ sortOrder: max(schema.sites.sortOrder) }).from(schema.sites).get();
    sortOrder = Number(highest?.sortOrder ?? -1) + 1;
  }
  let siteId: number | null;
  try {
    validateSiteUrls(platform, body.url, apiEndpoints);
    siteId = await writeSite(async (tx) => {
      const inserted = await tx.insert(schema.sites).values({
        ...fields, name: body.name, platform, url, sortOrder, checkinPreset: preset,
      }).run();
      const id = getInsertedRowId(inserted);
      if (id && apiEndpoints) await insertApiEndpoints(tx, id, apiEndpoints);
      return id;
    });
  } catch (error) {
    if (error instanceof OpenRouterUrlError) return siteError('invalid', error.message);
    if (isSiteBindingConflict(error)) {
      const duplicate = await db.select({ id: schema.sites.id }).from(schema.sites)
        .where(and(eq(schema.sites.platform, platform), eq(schema.sites.url, url)))
        .get();
      return siteBindingConflict(platform, url, duplicate?.id);
    }
    throw error;
  }
  invalidateSiteCaches();
  if (!siteId) return siteError('create-failed', '创建站点失败');
  const site = await loadSiteWithApiEndpoints(siteId);
  if (!site) return siteError('create-failed', '创建站点失败');
  return { success: true, data: { ...site, ...(initializationPresetId ? { initializationPresetId } : {}) } };
}

export async function saveSiteCheckinDetection(site: Pick<SiteRow, 'id' | 'url' | 'platform' | 'status' | 'checkinDetection'>, detection: CheckinDetection, account?: typeof schema.accounts.$inferSelect) {
  // Do not publish an obsolete decision, or accidentally join another SQLite write.
  return writeSite(async (tx) => {
    const result = await tx.update(schema.sites).set({ checkinDetection: JSON.stringify(detection) })
      .where(and(eq(schema.sites.id, site.id), exactTextMatch(schema.sites.url, site.url, runtimeDbDialect),
        eq(schema.sites.platform, site.platform), eq(schema.sites.status, site.status),
        exactTextMatch(schema.sites.checkinDetection, site.checkinDetection, runtimeDbDialect),
        account ? exists(tx.select({ id: schema.accounts.id }).from(schema.accounts).where(and(eq(schema.accounts.id, account.id), eq(schema.accounts.siteId, account.siteId),
          eq(schema.accounts.identityRevision, account.identityRevision), exactTextMatch(schema.accounts.accessToken, account.accessToken, runtimeDbDialect),
          account.status == null ? isNull(schema.accounts.status) : eq(schema.accounts.status, account.status), exactTextMatch(schema.accounts.extraConfig, account.extraConfig, runtimeDbDialect)))) : undefined))
      .run();
    return result.changes > 0;
  });
}

export async function updateSiteConfiguration(id: number, body: SiteUpdatePayload, ordinaryOnly = false): Promise<SiteResult<ConfiguredSite>> {
  const existing: SiteRow | undefined = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
  if (!existing) return siteError('not-found', '没有找到这个站点，请刷新页面');
  const normalized = normalizeSiteFields(body);
  if (!normalized.success) return normalized;
  const { fields, status, apiEndpoints } = normalized.data;

  const currentPlatform = normalizePlatformAlias(existing.platform);
  const platform = body.platform === undefined ? currentPlatform : normalizePlatform(body.platform);
  if (platform === undefined) return siteError('invalid', '平台类型无效，应为非空字符串');
  if (isRetiredPlatform(platform)) return siteError('invalid', retiredPlatformMessage);
  const presetError = validateCheckinPresetEdit(body.checkinPreset, platform, existing);
  if (presetError) return siteError('invalid', presetError === 'invalid' ? invalidCheckinPreset : incompatibleCheckinPreset);
  const preset = typeof body.checkinPreset === 'string' ? body.checkinPreset : existing.checkinPreset;
  const changesKeyRole = usesManagementKey(currentPlatform) !== usesManagementKey(platform);
  const url = changesKeyRole || (body.url !== undefined && (body.url !== existing.url || platform !== currentPlatform))
    ? await resolvePrimaryUrl(body.url ?? existing.url, platform, preset) : existing.url;
  const updates: Partial<SiteInsert> = {
    ...fields,
    name: body.name,
    url: body.url === undefined && !changesKeyRole ? undefined : url,
    platform: body.platform === undefined && url === existing.url ? undefined : platform,
    checkinPreset: body.checkinPreset === undefined ? undefined : preset,
    checkinDetection: url !== existing.url || platform !== currentPlatform ? null : undefined,
    updatedAt: new Date().toISOString(),
  };

  let accountsUnchanged = false;
  try {
    const saved = await writeSite(async (tx) => {
      if (ordinaryOnly && await siteHasOAuthAccounts(id, tx)) return 'shared';
      // 未提交备用地址时保留原列表。锁住站点再读取，避免换平台时并发写入漏检。
      const checkStored = apiEndpoints === undefined && isOpenRouterPlatform(platform);
      if (!ordinaryOnly && (changesKeyRole || checkStored)) await lockSiteForWrite(tx, id);
      const endpoints = checkStored
        ? await tx.select({ url: schema.siteApiEndpoints.url }).from(schema.siteApiEndpoints)
          .where(eq(schema.siteApiEndpoints.siteId, id)).all()
        : apiEndpoints;
      validateSiteUrls(platform, body.url ?? existing.url, endpoints);
      if (changesKeyRole) {
        const accounts = tx.select({ id: schema.accounts.id }).from(schema.accounts).where(eq(schema.accounts.siteId, id));
        if (await (runtimeDbDialect === 'sqlite' ? accounts : accounts.for('update')).get()) return 'key-role';
      }
      // 表单回传规范平台时，仅在同址冲突仍然存在的情况下保留旧标识。
      if (updates.platform && existing.platform !== platform && currentPlatform === platform && url === existing.url
        && await findCanonicalSite(tx, id, url, platform)) updates.platform = undefined;
      // Atomically match every persisted value used to validate or normalize the edit.
      const result = await tx.update(schema.sites).set(updates).where(and(
        eq(schema.sites.id, id),
        exactTextMatch(schema.sites.platform, existing.platform, runtimeDbDialect),
        exactTextMatch(schema.sites.checkinPreset, existing.checkinPreset, runtimeDbDialect),
        exactTextMatch(schema.sites.url, existing.url, runtimeDbDialect),
      )).run();
      if (result.changes !== 1) return false;
      if (apiEndpoints !== undefined) {
        await tx.delete(schema.siteApiEndpoints).where(eq(schema.siteApiEndpoints.siteId, id)).run();
        await insertApiEndpoints(tx, id, apiEndpoints);
      }
      if (status) accountsUnchanged = !await propagateSiteStatus(tx, id, status);
      return true;
    });
    if (saved === 'key-role') return siteError('conflict', '已有连接的站点不能直接切换管理 Key 类型，请新建站点');
    if (saved === 'shared') return siteError('conflict', sharedOAuthSiteMessage);
    if (!saved) return siteError('conflict', '站点配置已被修改，请刷新页面后重试');
  } catch (error) {
    if (error instanceof OpenRouterUrlError) return siteError('invalid', error.message);
    if (isSiteBindingConflict(error)) {
      const duplicate = await db.select({ id: schema.sites.id }).from(schema.sites)
        .where(and(eq(schema.sites.platform, platform), eq(schema.sites.url, url)))
        .get();
      return siteBindingConflict(platform, url, duplicate?.id);
    }
    throw error;
  }

  invalidateSiteCaches();
  if (status) await logSiteStatusChange(id, existing.name, status, { accountsUnchanged });
  const site = await loadSiteWithApiEndpoints(id);
  return site ? { success: true, data: site } : siteError('not-found', '没有找到这个站点，请刷新页面');
}
