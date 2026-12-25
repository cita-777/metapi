import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { exactTextMatch } from '../db/textComparison.js';
import { and, asc, eq, exists, inArray, isNull, max } from 'drizzle-orm';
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
import { detectSite } from './siteDetector.js';
import { invalidateSiteProxyCache, parseSiteProxyUrlInput } from './siteProxy.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';
import { rebuildRoutesBestEffort } from './routeRefreshWorkflow.js';

const invalidCheckinPreset = 'Invalid checkinPreset. Expected auto, none, or a known preset id.';
const incompatibleCheckinPreset = 'checkinPreset does not match the selected platform.';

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
  return value?.trim().toLowerCase() || undefined;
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
  if (!Array.isArray(input)) return siteError('invalid', 'Invalid apiEndpoints. Expected an array.');

  const seenUrls = new Set<string>();
  const data: ApiEndpointInput[] = [];
  for (const row of input) {
    if (!row || typeof row !== 'object') {
      return siteError('invalid', 'Invalid apiEndpoints item. Expected an object.');
    }
    const rawUrl = typeof row.url === 'string' ? row.url : '';
    const parsedUrl = configUrlText.safeParse(rawUrl);
    if (!parsedUrl.success) {
      return siteError('invalid', 'Invalid apiEndpoints url. Expected a valid http(s) URL within length limits.');
    }
    const url = normalizeSiteApiEndpointBaseUrl(parsedUrl.data);
    let valid = false;
    try {
      const { protocol } = new URL(url);
      valid = protocol === 'http:' || protocol === 'https:';
    } catch { /* invalid URL */ }
    if (!valid) return siteError('invalid', 'Invalid apiEndpoints url. Expected a valid http(s) URL.');
    if (seenUrls.has(url)) return siteError('invalid', `Duplicate apiEndpoints url: ${url}`);
    seenUrls.add(url);

    const enabled = normalizeBoolean(row.enabled);
    if (row.enabled !== undefined && enabled === null) {
      return siteError('invalid', 'Invalid apiEndpoints enabled value. Expected boolean.');
    }
    const sortOrder = normalizeSortOrder(row.sortOrder);
    if (row.sortOrder !== undefined && sortOrder === null) {
      return siteError('invalid', 'Invalid apiEndpoints sortOrder value. Expected non-negative integer.');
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
    return siteError('invalid', 'Invalid site status. Expected active or disabled.');
  }

  const useSystemProxy = normalizeBoolean(body.useSystemProxy);
  if (useSystemProxy !== null) {
    fields.useSystemProxy = useSystemProxy;
  } else if (body.useSystemProxy !== undefined) {
    return siteError('invalid', 'Invalid useSystemProxy value. Expected boolean.');
  }
  const proxy = parseSiteProxyUrlInput(body.proxyUrl);
  if (!proxy.valid) return siteError('invalid', 'Invalid proxyUrl. Expected a valid http(s)/socks proxy URL.');
  if (proxy.present) fields.proxyUrl = proxy.proxyUrl;

  if (body.externalCheckinUrl !== undefined) {
    const error = 'Invalid externalCheckinUrl. Expected a valid http(s) URL.';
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
    return siteError('invalid', 'Invalid isPinned value. Expected boolean.');
  }
  const sortOrder = normalizeSortOrder(body.sortOrder);
  if (sortOrder !== null) {
    fields.sortOrder = sortOrder;
  } else if (body.sortOrder !== undefined) {
    return siteError('invalid', 'Invalid sortOrder value. Expected non-negative integer.');
  }
  if (body.globalWeight !== undefined) {
    const globalWeight = Number(body.globalWeight);
    if (!Number.isFinite(globalWeight) || globalWeight <= 0) {
      return siteError('invalid', 'Invalid globalWeight value. Expected a positive number.');
    }
    fields.globalWeight = Math.max(0.01, Math.min(100, Number(globalWeight.toFixed(3))));
  }
  if (body.maxConcurrency !== undefined) {
    const input = body.maxConcurrency;
    const maxConcurrency = Number(input);
    if (input === null || input === '' || !Number.isSafeInteger(maxConcurrency) || maxConcurrency < 0 || maxConcurrency > 100_000) {
      return siteError('invalid', 'Invalid maxConcurrency value. Expected an integer from 0 to 100000.');
    }
    fields.maxConcurrency = maxConcurrency;
  }
  const headers = parseSiteCustomHeadersInput(body.customHeaders);
  if (!headers.valid) return siteError('invalid', headers.error || 'Invalid customHeaders.');
  if (headers.present) fields.customHeaders = headers.customHeaders;
  const override = normalizeBoolean(body.customHeadersOverrideRequestHeaders);
  if (override !== null) {
    fields.customHeadersOverrideRequestHeaders = override;
  } else if (body.customHeadersOverrideRequestHeaders !== undefined) {
    return siteError('invalid', 'Invalid customHeadersOverrideRequestHeaders value. Expected boolean.');
  }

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
  return siteError('duplicate', `A ${platform} site with URL ${url} already exists.`, existingSiteId);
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
  invalidateSiteProxyCache();
  invalidateTokenRouterCache();
}

async function propagateSiteStatus(tx: typeof db, siteId: number, status: SiteStatus) {
  await tx.update(schema.accounts)
    .set({ status, updatedAt: new Date().toISOString() })
    .where(and(eq(schema.accounts.siteId, siteId), status === 'disabled' ? undefined : eq(schema.accounts.status, 'disabled')))
    .run();
}

async function logSiteStatusChange(siteId: number, siteName: string, status: SiteStatus) {
  const disabled = status === 'disabled';
  try {
    await writeSite((tx) => tx.insert(schema.events).values({
      type: 'status',
      title: disabled ? '站点已禁用' : '站点已启用',
      message: disabled ? `${siteName} 已禁用，关联账号已全部置为禁用` : `${siteName} 已启用，关联禁用账号已恢复为活跃`,
      level: disabled ? 'warning' : 'info',
      relatedId: siteId,
      relatedType: 'site',
      createdAt: formatUtcSqlDateTime(new Date()),
    }).run());
  } catch (error) {
    console.warn(`[SiteConfig] 站点 #${siteId} 的状态事件写入失败`, error instanceof Error ? error.name : typeof error);
  }
}

export async function deleteSiteConfiguration(id: number) {
  await writeSite((tx) => tx.delete(schema.sites).where(eq(schema.sites.id, id)).run());
  invalidateSiteCaches();
  // 通道随连接一起删除，重建后不会留下没有通道的路由。
  await rebuildRoutesBestEffort();
}

const batchActions = ['enable', 'disable', 'delete', 'enableSystemProxy', 'disableSystemProxy'] as const;
type SiteBatchAction = (typeof batchActions)[number];

export function isSiteBatchAction(action: string): action is SiteBatchAction {
  return batchActions.some((item) => item === action);
}

export async function batchUpdateSiteConfigurations(ids: number[], action: SiteBatchAction) {
  const successIds: number[] = [];
  const failedItems: Array<{ id: number; message: string }> = [];
  const status: SiteStatus | undefined = action === 'enable' ? 'active' : action === 'disable' ? 'disabled' : undefined;
  for (const id of ids) {
    try {
      const name = await writeSite(async (tx) => {
        const site = await tx.select({ name: schema.sites.name }).from(schema.sites).where(eq(schema.sites.id, id)).get();
        if (!site) return undefined;
        if (action === 'delete') {
          await tx.delete(schema.sites).where(eq(schema.sites.id, id)).run();
        } else {
          const result = await tx.update(schema.sites)
            .set({ ...(status ? { status } : { useSystemProxy: action === 'enableSystemProxy' }), updatedAt: new Date().toISOString() })
            .where(eq(schema.sites.id, id)).run();
          if (!result.changes) return undefined;
          if (status) await propagateSiteStatus(tx, id, status);
        }
        return site.name as string;
      });
      if (name === undefined) {
        failedItems.push({ id, message: 'Site not found' });
        continue;
      }
      if (status) await logSiteStatusChange(id, name, status);
      successIds.push(id);
    } catch (error) {
      failedItems.push({ id, message: error instanceof Error ? error.message : 'Batch operation failed' });
    }
  }
  invalidateSiteCaches();
  if (action === 'delete' && successIds.length > 0) await rebuildRoutesBestEffort();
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
    return siteError('invalid', 'Invalid initializationPresetId.');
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
  if (initializationPreset && initializationPreset.platform !== platform) {
    return siteError('invalid', 'initializationPresetId does not match the selected platform.');
  }
  if (!platform) return siteError('undetected', 'Could not detect platform. Please specify manually.');
  if (!isCheckinPresetSetting(preset, platform)) return siteError('invalid', incompatibleCheckinPreset);

  const url = detectedUrl ?? await resolvePrimaryUrl(body.url, platform, preset);
  let sortOrder = fields.sortOrder;
  if (sortOrder == null) {
    const highest = await db.select({ sortOrder: max(schema.sites.sortOrder) }).from(schema.sites).get();
    sortOrder = Number(highest?.sortOrder ?? -1) + 1;
  }
  let siteId: number | null;
  try {
    siteId = await writeSite(async (tx) => {
      const inserted = await tx.insert(schema.sites).values({
        ...fields, name: body.name, platform, url, sortOrder, checkinPreset: preset,
      }).run();
      const id = getInsertedRowId(inserted);
      if (id && apiEndpoints) await insertApiEndpoints(tx, id, apiEndpoints);
      return id;
    });
  } catch (error) {
    if (isSiteBindingConflict(error)) {
      const duplicate = await db.select({ id: schema.sites.id }).from(schema.sites)
        .where(and(eq(schema.sites.platform, platform), eq(schema.sites.url, url)))
        .get();
      return siteBindingConflict(platform, url, duplicate?.id);
    }
    throw error;
  }
  if (!siteId) return siteError('create-failed', 'Create site failed');
  const site = await loadSiteWithApiEndpoints(siteId);
  if (!site) return siteError('create-failed', 'Create site failed');
  invalidateSiteCaches();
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

export async function updateSiteConfiguration(id: number, body: SiteUpdatePayload): Promise<SiteResult<ConfiguredSite>> {
  const existing: SiteRow | undefined = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
  if (!existing) return siteError('not-found', 'Site not found');
  const normalized = normalizeSiteFields(body);
  if (!normalized.success) return normalized;
  const { fields, status, apiEndpoints } = normalized.data;

  const platform = body.platform === undefined ? existing.platform : normalizePlatform(body.platform);
  if (platform === undefined) return siteError('invalid', 'Invalid platform. Expected non-empty string.');
  const presetError = validateCheckinPresetEdit(body.checkinPreset, platform, existing);
  if (presetError) return siteError('invalid', presetError === 'invalid' ? invalidCheckinPreset : incompatibleCheckinPreset);
  const preset = typeof body.checkinPreset === 'string' ? body.checkinPreset : existing.checkinPreset;
  const url = body.url === undefined || (body.url === existing.url && platform === existing.platform)
    ? existing.url : await resolvePrimaryUrl(body.url, platform, preset);
  const updates: Partial<SiteInsert> = {
    ...fields,
    name: body.name,
    url: body.url === undefined ? undefined : url,
    platform: body.platform === undefined ? undefined : platform,
    checkinPreset: body.checkinPreset === undefined ? undefined : preset,
    checkinDetection: url !== existing.url || platform !== existing.platform ? null : undefined,
    updatedAt: new Date().toISOString(),
  };

  try {
    const saved = await writeSite(async (tx) => {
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
      if (status) await propagateSiteStatus(tx, id, status);
      return true;
    });
    if (!saved) return siteError('conflict', 'Site configuration changed. Reload and retry.');
  } catch (error) {
    if (isSiteBindingConflict(error)) {
      const duplicate = await db.select({ id: schema.sites.id }).from(schema.sites)
        .where(and(eq(schema.sites.platform, platform), eq(schema.sites.url, url)))
        .get();
      return siteBindingConflict(platform, url, duplicate?.id);
    }
    throw error;
  }

  if (status) await logSiteStatusChange(id, existing.name, status);
  invalidateSiteCaches();
  const site = await loadSiteWithApiEndpoints(id);
  return site ? { success: true, data: site } : siteError('not-found', 'Site not found');
}
