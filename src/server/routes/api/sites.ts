import { FastifyInstance, FastifyReply } from 'fastify';
import { db, schema } from '../../db/index.js';
import { getInsertedRowId } from '../../db/insertHelpers.js';
import { and, asc, eq, inArray, gte, lt, sql } from 'drizzle-orm';
import { detectSite } from '../../services/siteDetector.js';
import { invalidateSiteProxyCache, parseSiteProxyUrlInput } from '../../services/siteProxy.js';
import { formatUtcSqlDateTime, getLocalDayRangeUtc } from '../../services/localTimeService.js';
import { getBalanceDeltaIncomeValue, getTodayIncomeValue } from '../../services/todayIncomeRewardService.js';
import { resolveCheckinRewardAmount } from '../../services/checkinRewardParser.js';
import { invalidateTokenRouterCache } from '../../services/tokenRouter.js';
import { invalidateModelPricingCache } from '../../services/modelPricingService.js';
import { scheduleRouteDecisionRefresh } from '../../services/routeDecisionRefreshScheduler.js';
import { parseSiteParamOverrideInput } from '../../services/siteParamOverride.js';
import { parseSiteCustomHeadersInput } from '../../services/siteCustomHeaders.js';
import { getCredentialModeFromExtraConfig, getSub2ApiSubscriptionFromExtraConfig } from '../../services/accountExtraConfig.js';
import { normalizeSiteCheckinConfig, presentSiteCheckinConfig } from '../../services/siteCheckinConfigService.js';
import {
  aggregateSiteRuntimeHealth,
  extractRuntimeHealth,
  type RuntimeHealthInfo,
  type SiteAccountHealthInput,
} from '../../services/accountHealthService.js';
import {
  parseSiteBatchPayload,
  parseSiteCreatePayload,
  parseSiteDetectPayload,
  parseSiteUpdatePayload,
} from '../../contracts/siteRoutePayloads.js';
import { normalizeSiteApiEndpointBaseUrl } from '../../services/siteApiEndpointService.js';
import { analyzePrimarySiteUrl } from '../../../shared/sitePrimaryUrl.js';
import {
  isModelDisabledForSite,
  loadSiteDisabledModelsIndex,
} from '../../services/siteDisabledModels.js';
import { rebuildRoutesBestEffort } from '../../services/routeRefreshWorkflow.js';
import { invalidateAccountsSnapshot } from '../../services/accountsOverviewService.js';

/**
 * 纯 OAuth 平台：站点仅由 OAuth 授权流程自动创建（9router 同款），
 * 站点管理列表隐藏，由 OAuth 管理页管理。
 * claude 不在其中——claude 支持手动添加（Anthropic 直连），
 * 其 OAuth 自动站点靠 protocolProfile.isOauthManaged 标记识别。
 */
const OAUTH_ONLY_PLATFORMS = new Set([
  'codex', 'gemini-cli', 'antigravity', 'grok', 'github', 'kimi',
  'kilocode', 'qoder', 'cursor', 'gitlab', 'cline', 'clinepass',
  'xai', 'iflow', 'trae', 'windsurf', 'zed',
]);

function isOauthManagedSiteRow(platform: string, protocolProfile: string | null): boolean {
  if (OAUTH_ONLY_PLATFORMS.has(platform)) return true;
  if (!protocolProfile) return false;
  try {
    const parsed = JSON.parse(protocolProfile) as { isOauthManaged?: boolean };
    return parsed.isOauthManaged === true;
  } catch {
    return false;
  }
}
import {
  ICON_HTTP_MAX_AGE_SECONDS,
  lookupBrandIcon,
  lookupSiteFavicon,
  normalizeBrandIconRequest,
  resolveFaviconSite,
} from '../../services/iconProxyService.js';

function normalizeSiteStatus(input: unknown): 'active' | 'disabled' | null {
  if (input === undefined || input === null) return null;
  if (typeof input !== 'string') return null;
  const status = input.trim().toLowerCase();
  if (status === 'active' || status === 'disabled') return status;
  return null;
}

function normalizePinnedFlag(input: unknown): boolean | null {
  if (input === undefined || input === null) return null;
  if (typeof input === 'boolean') return input;
  if (typeof input === 'number') return input !== 0;
  if (typeof input === 'string') {
    const normalized = input.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1') return true;
    if (normalized === 'false' || normalized === '0') return false;
  }
  return null;
}


function normalizeCustomHeadersOverrideRequestHeadersFlag(input: unknown): boolean | null {
  return normalizePinnedFlag(input);
}

function normalizeSortOrder(input: unknown): number | null {
  if (input === undefined || input === null || input === '') return null;
  const parsed = Number.parseInt(String(input), 10);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(0, parsed);
}

function normalizeGlobalWeight(input: unknown): number | null {
  if (input === undefined || input === null || input === '') return null;
  const parsed = Number(input);
  if (!Number.isFinite(parsed) || parsed <= 0) return null;
  return Math.max(0.01, Math.min(100, Number(parsed.toFixed(3))));
}

function normalizeOptionalExternalCheckinUrl(input: unknown): {
  valid: boolean;
  present: boolean;
  url: string | null;
} {
  if (input === undefined) {
    return { valid: true, present: false, url: null };
  }
  if (input === null) {
    return { valid: true, present: true, url: null };
  }
  if (typeof input !== 'string') {
    return { valid: false, present: true, url: null };
  }
  const trimmed = input.trim();
  if (!trimmed) {
    return { valid: true, present: true, url: null };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, present: true, url: null };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, present: true, url: null };
  }
  return { valid: true, present: true, url: parsed.toString().replace(/\/+$/, '') };
}

type ErrorLike = {
  message?: string;
  code?: string | number;
  cause?: unknown;
};

function normalizeCanonicalSiteUrl(value: string): string {
  return analyzePrimarySiteUrl(value).persistedUrl;
}

function normalizeSitePlatform(value: string | undefined): string | null {
  if (value === undefined) return null;
  const normalized = value.trim().toLowerCase();
  return normalized || null;
}

type SiteApiEndpointInputRow = {
  url: string;
  enabled: boolean;
  sortOrder: number;
};
type SiteSelectRow = typeof schema.sites.$inferSelect;
type SiteIdentityRow = Pick<SiteSelectRow, 'id' | 'url' | 'platform'>;

function normalizeSiteApiEndpointBoolean(input: unknown): boolean | null {
  return normalizePinnedFlag(input);
}

function normalizeSiteApiEndpointsInput(input: unknown): {
  valid: boolean;
  present: boolean;
  apiEndpoints: SiteApiEndpointInputRow[];
  error?: string;
} {
  if (input === undefined) {
    return { valid: true, present: false, apiEndpoints: [] };
  }
  if (input === null) {
    return { valid: true, present: true, apiEndpoints: [] };
  }
  if (!Array.isArray(input)) {
    return {
      valid: false,
      present: true,
      apiEndpoints: [],
      error: 'Invalid apiEndpoints. Expected an array.',
    };
  }

  const seenUrls = new Set<string>();
  const apiEndpoints: SiteApiEndpointInputRow[] = [];

  for (let index = 0; index < input.length; index += 1) {
    const row = input[index];
    if (!row || typeof row !== 'object') {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: 'Invalid apiEndpoints item. Expected an object.',
      };
    }

    const rawUrl = typeof (row as { url?: unknown }).url === 'string'
      ? (row as { url: string }).url
      : '';
    const normalizedUrl = normalizeSiteApiEndpointBaseUrl(rawUrl);
    if (!normalizedUrl) {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: 'Invalid apiEndpoints url. Expected a valid http(s) URL.',
      };
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(normalizedUrl);
    } catch {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: 'Invalid apiEndpoints url. Expected a valid http(s) URL.',
      };
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: 'Invalid apiEndpoints url. Expected a valid http(s) URL.',
      };
    }

    if (seenUrls.has(normalizedUrl)) {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: `Duplicate apiEndpoints url: ${normalizedUrl}`,
      };
    }
    seenUrls.add(normalizedUrl);

    const normalizedEnabled = normalizeSiteApiEndpointBoolean((row as { enabled?: unknown }).enabled);
    if ((row as { enabled?: unknown }).enabled !== undefined && normalizedEnabled === null) {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: 'Invalid apiEndpoints enabled value. Expected boolean.',
      };
    }

    const normalizedSortOrder = normalizeSortOrder((row as { sortOrder?: unknown }).sortOrder);
    if ((row as { sortOrder?: unknown }).sortOrder !== undefined && normalizedSortOrder === null) {
      return {
        valid: false,
        present: true,
        apiEndpoints: [],
        error: 'Invalid apiEndpoints sortOrder value. Expected non-negative integer.',
      };
    }

    apiEndpoints.push({
      url: normalizedUrl,
      enabled: normalizedEnabled ?? true,
      sortOrder: normalizedSortOrder ?? index,
    });
  }

  return { valid: true, present: true, apiEndpoints };
}

async function loadSiteApiEndpointsBySiteIds(siteIds: number[]) {
  if (siteIds.length === 0) {
    return new Map<number, Array<typeof schema.siteApiEndpoints.$inferSelect>>();
  }

  const rows = await db.select().from(schema.siteApiEndpoints)
    .where(inArray(schema.siteApiEndpoints.siteId, siteIds))
    .orderBy(
      asc(schema.siteApiEndpoints.siteId),
      asc(schema.siteApiEndpoints.sortOrder),
      asc(schema.siteApiEndpoints.id),
    )
    .all();

  const bySiteId = new Map<number, Array<typeof schema.siteApiEndpoints.$inferSelect>>();
  for (const row of rows) {
    const current = bySiteId.get(row.siteId) || [];
    current.push({
      ...row,
      url: normalizeSiteApiEndpointBaseUrl(row.url),
    });
    bySiteId.set(row.siteId, current);
  }
  return bySiteId;
}

async function attachSiteApiEndpoints<T extends { id: number }>(siteRows: T[]) {
  const bySiteId = await loadSiteApiEndpointsBySiteIds(siteRows.map((row) => row.id));
  return siteRows.map((row) => ({
    ...row,
    ...presentSiteCheckinConfig((row as T & { checkinConfig?: unknown }).checkinConfig),
    apiEndpoints: bySiteId.get(row.id) || [],
  }));
}

async function loadSiteWithApiEndpoints(siteId: number) {
  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
  if (!site) return null;
  const [hydrated] = await attachSiteApiEndpoints([site]);
  return hydrated || null;
}

function getErrorChain(error: unknown): ErrorLike[] {
  const chain: ErrorLike[] = [];
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (current && typeof current === 'object' && !seen.has(current)) {
    seen.add(current);
    chain.push(current as ErrorLike);
    current = (current as ErrorLike).cause;
  }
  return chain;
}

function isSitesPlatformUrlConflict(error: unknown): boolean {
  return getErrorChain(error).some((entry) => {
    const message = String(entry.message || '');
    const lowered = message.toLowerCase();
    const code = String(entry.code || '');
    const isSqliteSitesUnique = (
      (code === 'SQLITE_CONSTRAINT' || code === 'SQLITE_CONSTRAINT_UNIQUE')
      && lowered.includes('unique constraint failed: sites.platform, sites.url')
    );
    return (code === '23505' && lowered.includes('sites_platform_url_unique'))
      || (code === 'ER_DUP_ENTRY' && lowered.includes('sites_platform_url_unique'))
      || isSqliteSitesUnique
      || (lowered.includes('duplicate key value violates unique constraint') && lowered.includes('sites_platform_url_unique'))
      || (lowered.includes('duplicate entry') && lowered.includes('sites_platform_url_unique'));
  });
}

function findExistingSiteBinding(
  siteRows: Array<{ id: number; url: string; platform: string }>,
  platform: string,
  normalizedUrl: string,
  excludedSiteId?: number,
) {
  return siteRows.find((site) => (
    site.platform === platform
    && site.url === normalizedUrl
    && site.id !== excludedSiteId
  ));
}

function sendSiteBindingConflict(reply: FastifyReply, platform: string, normalizedUrl: string) {
  return reply.code(409).send({
    error: `A ${platform} site with URL ${normalizedUrl} already exists.`,
  });
}

type SiteSubscriptionAggregate = {
  activeCount: number;
  totalUsedUsd: number;
  totalMonthlyLimitUsd: number | null;
  totalRemainingUsd: number | null;
  nextExpiresAt: string | null;
  planNames: string[];
  updatedAt: number | null;
};

function roundMetric(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

function pickEarlierIsoDate(current?: string | null, next?: string | null): string | null {
  if (!current) return next || null;
  if (!next) return current;
  const currentMs = Date.parse(current);
  const nextMs = Date.parse(next);
  if (!Number.isFinite(currentMs)) return next;
  if (!Number.isFinite(nextMs)) return current;
  return nextMs < currentMs ? next : current;
}

function aggregateSiteSubscription(
  current: SiteSubscriptionAggregate | undefined,
  extraConfig?: string | null,
): SiteSubscriptionAggregate | undefined {
  const stored = getSub2ApiSubscriptionFromExtraConfig(extraConfig);
  if (!stored) return current;

  const planNames = new Set(current?.planNames || []);
  let totalMonthlyLimitUsd = current?.totalMonthlyLimitUsd ?? null;
  let nextExpiresAt = current?.nextExpiresAt ?? null;

  for (const item of stored.subscriptions) {
    if (item.groupName) planNames.add(item.groupName);
    if (typeof item.monthlyLimitUsd === 'number' && Number.isFinite(item.monthlyLimitUsd)) {
      totalMonthlyLimitUsd = roundMetric((totalMonthlyLimitUsd ?? 0) + item.monthlyLimitUsd);
    }
    nextExpiresAt = pickEarlierIsoDate(nextExpiresAt, item.expiresAt);
  }

  const totalUsedUsd = roundMetric((current?.totalUsedUsd || 0) + stored.totalUsedUsd);
  const totalRemainingUsd = totalMonthlyLimitUsd == null
    ? null
    : roundMetric(Math.max(0, totalMonthlyLimitUsd - totalUsedUsd));

  return {
    activeCount: (current?.activeCount || 0) + stored.activeCount,
    totalUsedUsd,
    totalMonthlyLimitUsd,
    totalRemainingUsd,
    nextExpiresAt,
    planNames: Array.from(planNames),
    updatedAt: Math.max(current?.updatedAt || 0, stored.updatedAt || 0) || null,
  };
}

export async function sitesRoutes(app: FastifyInstance) {
  function invalidateSiteCaches(siteId?: number) {
    invalidateSiteProxyCache();
    invalidateTokenRouterCache();
    // Site URL/platform edits change the pricing source; without this the old
    // catalog keeps pricing requests for up to the cache TTL.
    if (siteId != null) invalidateModelPricingCache({ siteId });
  }

  async function applySiteStatusSideEffects(
    siteId: number,
    existingSiteName: string,
    normalizedStatus: 'active' | 'disabled',
  ) {
    const now = new Date().toISOString();
    if (normalizedStatus === 'disabled') {
      const siteAccounts = await db.select().from(schema.accounts)
        .where(and(eq(schema.accounts.siteId, siteId), eq(schema.accounts.status, 'active')))
        .all();
      for (const account of siteAccounts) {
        let extraConfig: Record<string, unknown> = {};
        if (typeof account.extraConfig === 'string' && account.extraConfig.trim()) {
          try { extraConfig = JSON.parse(account.extraConfig) as Record<string, unknown>; } catch { /* keep empty */ }
        }
        if (typeof account.extraConfig === 'object' && account.extraConfig !== null) {
          extraConfig = { ...(account.extraConfig as Record<string, unknown>) };
        }
        extraConfig.siteCascadeDisabled = true;
        await db.update(schema.accounts)
          .set({ status: 'disabled', extraConfig: JSON.stringify(extraConfig), updatedAt: now })
          .where(eq(schema.accounts.id, account.id))
          .run();
      }

      // Also disable all route channels belonging to this site's accounts.
      const siteAccountIds = siteAccounts.map((row: any) => row.id);
      if (siteAccountIds.length > 0) {
        await db.update(schema.routeChannels)
          .set({ enabled: false, updatedAt: now })
          .where(inArray(schema.routeChannels.accountId, siteAccountIds))
          .run();
        invalidateTokenRouterCache();
      }

      try {
        const createdAt = formatUtcSqlDateTime(new Date());
        await db.insert(schema.events).values({
          type: 'status',
          title: '站点已禁用',
          message: `${existingSiteName} 已禁用，关联账号及路由通道已全部置为禁用`,
          level: 'warning',
          relatedId: siteId,
          relatedType: 'site',
          createdAt,
        }).run();
      } catch { }
      return;
    }

    // Re-enable only accounts that were cascade-disabled by this site toggle
    // (extraConfig.siteCascadeDisabled). Accounts the admin disabled manually
    // must NOT be silently resurrected.
    const disabledAccounts = await db.select().from(schema.accounts)
      .where(and(eq(schema.accounts.siteId, siteId), eq(schema.accounts.status, 'disabled')))
      .all();
    const cascadeDisabledIds: number[] = [];
    for (const account of disabledAccounts) {
      let extraConfig: Record<string, unknown> = {};
      if (typeof account.extraConfig === 'string' && account.extraConfig.trim()) {
        try { extraConfig = JSON.parse(account.extraConfig) as Record<string, unknown>; } catch { /* keep empty */ }
      } else if (typeof account.extraConfig === 'object' && account.extraConfig !== null) {
        extraConfig = { ...(account.extraConfig as Record<string, unknown>) };
      }
      if (extraConfig.siteCascadeDisabled === true) {
        cascadeDisabledIds.push(account.id);
        delete extraConfig.siteCascadeDisabled;
        await db.update(schema.accounts)
          .set({ status: 'active', extraConfig: JSON.stringify(extraConfig), updatedAt: now })
          .where(eq(schema.accounts.id, account.id))
          .run();
      }
    }

    // Re-enable route channels for this site's accounts that are now active,
    // but only channels the admin has NOT manually overridden.
    const activeAccountIds = cascadeDisabledIds.length > 0
      ? await db.select({ id: schema.accounts.id })
        .from(schema.accounts)
        .where(and(eq(schema.accounts.siteId, siteId), eq(schema.accounts.status, 'active')))
        .all()
      : [];
    if (activeAccountIds.length > 0) {
      await db.update(schema.routeChannels)
        .set({ enabled: true, updatedAt: now })
        .where(and(
          inArray(schema.routeChannels.accountId, activeAccountIds.map((row: any) => row.id)),
          eq(schema.routeChannels.enabled, false),
          eq(schema.routeChannels.manualOverride, false),
        ))
        .run();
      invalidateTokenRouterCache();
    }

    try {
      const createdAt = formatUtcSqlDateTime(new Date());
      await db.insert(schema.events).values({
        type: 'status',
        title: '站点已启用',
        message: `${existingSiteName} 已启用，级联禁用的账号与路由通道已恢复（手动禁用的保持禁用）`,
        level: 'info',
        relatedId: siteId,
        relatedType: 'site',
        createdAt,
      }).run();
    } catch { }
  }

  function normalizeBatchIds(input: unknown): number[] {
    if (!Array.isArray(input)) return [];
    return input
      .map((item) => Number.parseInt(String(item), 10))
      .filter((id) => Number.isFinite(id) && id > 0);
  }

  // List all sites
  app.get('/api/sites', async () => {
    const siteRows = (await db.select().from(schema.sites).all())
      .filter((row) => !isOauthManagedSiteRow(row.platform, row.protocolProfile));
    const siteRowsWithApiEndpoints = await attachSiteApiEndpoints(siteRows);
    const accountRows = await db.select({
      id: schema.accounts.id,
      siteId: schema.accounts.siteId,
      status: schema.accounts.status,
      balance: schema.accounts.balance,
      balanceUsed: schema.accounts.balanceUsed,
      extraConfig: schema.accounts.extraConfig,
    }).from(schema.accounts).all();

    // 获取所有 token 统计
    const tokenRows = await db.select({
      accountId: schema.accountTokens.accountId,
    }).from(schema.accountTokens).all();

    // 获取今日消费和签到奖励（按账号聚合，后面再按站点汇总）
    const { localDay, startUtc, endUtc } = getLocalDayRangeUtc();
    const [todaySpendRows, todayCheckinRows] = await Promise.all([
      db.select({
        accountId: schema.proxyLogs.accountId,
        totalSpend: sql<number>`coalesce(sum(${schema.proxyLogs.estimatedCost}), 0)`,
      }).from(schema.proxyLogs)
        .where(and(gte(schema.proxyLogs.createdAt, startUtc), lt(schema.proxyLogs.createdAt, endUtc)))
        .groupBy(schema.proxyLogs.accountId)
        .all(),
      db.select({
        accountId: schema.checkinLogs.accountId,
        reward: schema.checkinLogs.reward,
        rewardDetails: schema.checkinLogs.rewardDetails,
        message: schema.checkinLogs.message,
      }).from(schema.checkinLogs)
        .where(and(gte(schema.checkinLogs.createdAt, startUtc), lt(schema.checkinLogs.createdAt, endUtc), eq(schema.checkinLogs.status, 'success')))
        .all(),
    ]);

    const spendByAccount: Record<number, number> = {};
    for (const row of todaySpendRows) {
      if (row.accountId == null) continue;
      spendByAccount[row.accountId] = Number(row.totalSpend || 0);
    }

    const rewardByAccount: Record<number, number> = {};
    for (const log of todayCheckinRows) {
      if (log.accountId == null) continue;
      const reward = resolveCheckinRewardAmount({ reward: log.reward, message: log.message, rewardDetails: log.rewardDetails });
      if (reward.amount > 0) {
        rewardByAccount[log.accountId] = (rewardByAccount[log.accountId] || 0) + reward.amount;
      }
    }

    // 按站点统计连接信息
    const totalBalanceBySiteId: Record<number, number> = {};
    const totalBalanceUsedBySiteId: Record<number, number> = {};
    const totalTodayRewardBySiteId: Record<number, number> = {};
    const totalTodaySpendBySiteId: Record<number, number> = {};
    const subscriptionBySiteId: Record<number, SiteSubscriptionAggregate | undefined> = {};
    const accountCountBySiteId: Record<number, number> = {};
    const sessionCountBySiteId: Record<number, number> = {};
    const apiKeyCountBySiteId: Record<number, number> = {};
    const accountIdToSiteId: Record<number, number> = {};

    for (const row of accountRows) {
      totalBalanceBySiteId[row.siteId] = roundMetric((totalBalanceBySiteId[row.siteId] || 0) + Number(row.balance || 0));
      totalBalanceUsedBySiteId[row.siteId] = roundMetric((totalBalanceUsedBySiteId[row.siteId] || 0) + Number(row.balanceUsed || 0));
      // A MetAPI peer reports today's income via its admin-only overview,
      // not a local check-in. The balance refresh stores that value in the
      // account snapshot; use the greater of it and parsed local reward so
      // the same credited income is never counted twice.
      const todayIncome = getTodayIncomeValue(row.extraConfig, localDay);
      // Sub2API sites credit balance via redemption codes; the balance refresh
      // keeps a display-only positive delta so the balance column shows it.
      const balanceDeltaIncome = getBalanceDeltaIncomeValue(row.extraConfig, localDay);
      const accountReward = Math.max(rewardByAccount[row.id] || 0, todayIncome, balanceDeltaIncome);
      totalTodayRewardBySiteId[row.siteId] = roundMetric((totalTodayRewardBySiteId[row.siteId] || 0) + accountReward);
      totalTodaySpendBySiteId[row.siteId] = roundMetric((totalTodaySpendBySiteId[row.siteId] || 0) + (spendByAccount[row.id] || 0));
      subscriptionBySiteId[row.siteId] = aggregateSiteSubscription(subscriptionBySiteId[row.siteId], row.extraConfig);
      accountCountBySiteId[row.siteId] = (accountCountBySiteId[row.siteId] || 0) + 1;
      {
        const mode = getCredentialModeFromExtraConfig(row.extraConfig);
        if (mode === 'apikey') {
          apiKeyCountBySiteId[row.siteId] = (apiKeyCountBySiteId[row.siteId] || 0) + 1;
        } else {
          sessionCountBySiteId[row.siteId] = (sessionCountBySiteId[row.siteId] || 0) + 1;
        }
      }
      accountIdToSiteId[row.id] = row.siteId;
    }

    // 按站点统计 token 数量
    const tokenCountBySiteId: Record<number, number> = {};
    for (const row of tokenRows) {
      const siteId = accountIdToSiteId[row.accountId];
      if (siteId) {
        tokenCountBySiteId[siteId] = (tokenCountBySiteId[siteId] || 0) + 1;
      }
    }

    // 按站点汇总健康状态：只统计 active 账号、顺序无关、按严重度取最优。
    // （禁用账号不参与判定；全禁用才显示禁用；无快照显示未检测。）
    const accountsBySiteId: Record<number, SiteAccountHealthInput[]> = {};
    for (const row of accountRows) {
      (accountsBySiteId[row.siteId] ??= []).push({
        status: row.status,
        health: extractRuntimeHealth(row.extraConfig),
      });
    }
    const siteHealthState: Record<number, RuntimeHealthInfo> = {};
    for (const [siteIdKey, accounts] of Object.entries(accountsBySiteId)) {
      siteHealthState[Number(siteIdKey)] = aggregateSiteRuntimeHealth(accounts);
    }

    // Per-key disabled models: shown in the site list so a customized list is
    // visible without opening each key. Disabled models belong to keys only.
    const disabledModelRows = await db.select({
      siteId: schema.siteDisabledModels.siteId,
      accountId: schema.siteDisabledModels.accountId,
      modelName: schema.siteDisabledModels.modelName,
    }).from(schema.siteDisabledModels).all();
    const usernameById: Record<number, string | null> = {};
    for (const row of accountRows) {
      usernameById[row.id] = null;
    }
    const usernameRows = await db.select({
      id: schema.accounts.id,
      username: schema.accounts.username,
    }).from(schema.accounts).all();
    for (const row of usernameRows) {
      usernameById[row.id] = row.username ?? null;
    }
    const disabledModelsBySiteId: Record<number, {
      total: number;
      keys: Array<{ accountId: number; username: string | null; count: number }>;
    }> = {};
    for (const row of disabledModelRows) {
      const siteId = Number(row.siteId);
      if (!Number.isFinite(siteId) || siteId <= 0) continue;
      const bucket = disabledModelsBySiteId[siteId] ?? (disabledModelsBySiteId[siteId] = { total: 0, keys: [] });
      bucket.total += 1;
      if (row.accountId == null) continue;
      const accountId = Number(row.accountId);
      const existing = bucket.keys.find((item) => item.accountId === accountId);
      if (existing) {
        existing.count += 1;
      } else {
        bucket.keys.push({ accountId, username: usernameById[accountId] ?? null, count: 1 });
      }
    }
    for (const bucket of Object.values(disabledModelsBySiteId)) {
      bucket.keys.sort((a, b) => (a.username || '').localeCompare(b.username || '') || a.accountId - b.accountId);
    }

    return siteRowsWithApiEndpoints.map((site) => ({
      ...site,
      totalBalance: Math.round((totalBalanceBySiteId[site.id] || 0) * 1_000_000) / 1_000_000,
      totalBalanceUsed: Math.round((totalBalanceUsedBySiteId[site.id] || 0) * 1_000_000) / 1_000_000,
      todayReward: Math.round((totalTodayRewardBySiteId[site.id] || 0) * 1_000_000) / 1_000_000,
      todaySpend: Math.round((totalTodaySpendBySiteId[site.id] || 0) * 1_000_000) / 1_000_000,
      subscriptionSummary: subscriptionBySiteId[site.id] || null,
      healthState: siteHealthState[site.id] ?? {
        state: 'unknown', reason: '尚未检测', source: 'none', checkedAt: null,
      },
      connectionStats: {
        accounts: accountCountBySiteId[site.id] || 0,
        sessions: sessionCountBySiteId[site.id] || 0,
        apiKeys: apiKeyCountBySiteId[site.id] || 0,
        tokens: tokenCountBySiteId[site.id] || 0,
      },
      disabledModels: disabledModelsBySiteId[site.id] || null,
    }));
  });

  // Get a single site
  app.get<{ Params: { id: string } }>('/api/sites/:id', async (request, reply) => {
    const siteId = Number.parseInt(request.params.id, 10);
    if (!Number.isFinite(siteId) || siteId <= 0) {
      return reply.code(400).send({ error: 'Invalid site ID' });
    }

    const siteRow = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
    if (!siteRow) {
      return reply.code(404).send({ error: 'Site not found' });
    }

    const [siteWithApiEndpoints] = await attachSiteApiEndpoints([siteRow]);
    const accountRows = await db.select({
      id: schema.accounts.id,
      siteId: schema.accounts.siteId,
      balance: schema.accounts.balance,
      extraConfig: schema.accounts.extraConfig,
    }).from(schema.accounts).where(eq(schema.accounts.siteId, siteId)).all();

    const tokenRows = await db.select({
      accountId: schema.accountTokens.accountId,
    }).from(schema.accountTokens)
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .where(eq(schema.accounts.siteId, siteId)).all();

    let totalBalance = 0;
    let subscriptionSummary: SiteSubscriptionAggregate | undefined;
    let accountCount = 0;
    let sessionCount = 0;
    let apiKeyCount = 0;
    const accountIdToSiteId: Record<number, number> = {};

    for (const row of accountRows) {
      totalBalance += Number(row.balance || 0);
      subscriptionSummary = aggregateSiteSubscription(subscriptionSummary, row.extraConfig);
      accountCount += 1;
      {
        const mode = getCredentialModeFromExtraConfig(row.extraConfig);
        if (mode === 'apikey') {
          apiKeyCount += 1;
        } else {
          sessionCount += 1;
        }
      }
      accountIdToSiteId[row.id] = row.siteId;
    }

    let tokenCount = 0;
    for (const row of tokenRows) {
      if (accountIdToSiteId[row.accountId]) {
        tokenCount += 1;
      }
    }

    return {
      ...siteWithApiEndpoints,
      totalBalance: Math.round(totalBalance * 1_000_000) / 1_000_000,
      subscriptionSummary: subscriptionSummary || null,
      connectionStats: {
        accounts: accountCount,
        sessions: sessionCount,
        apiKeys: apiKeyCount,
        tokens: tokenCount,
      },
    };
  });

  // Add a site
  app.post<{ Body: unknown }>('/api/sites', async (request, reply) => {
    const parsedBody = parseSiteCreatePayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ error: parsedBody.error });
    }
    const createBody = parsedBody.data as typeof parsedBody.data & { apiEndpoints?: unknown };
    const {
      name,
      url,
      platform,
      proxyUrl,
      customHeaders,
      customHeadersOverrideRequestHeaders,
      unredacted,
      paramOverride,
      externalCheckinUrl,
      status,
      isPinned,
      sortOrder,
      globalWeight,
      apiEndpoints,
    } = createBody;
    const normalizedStatus = normalizeSiteStatus(status);
    if (status !== undefined && !normalizedStatus) {
      return reply.code(400).send({ error: 'Invalid site status. Expected active or disabled.' });
    }
    const normalizedProxyUrl = parseSiteProxyUrlInput(proxyUrl);
    if (!normalizedProxyUrl.valid) {
      return reply.code(400).send({ error: 'Invalid proxyUrl. Expected a valid http(s)/socks proxy URL.' });
    }
    const normalizedExternalCheckinUrl = normalizeOptionalExternalCheckinUrl(externalCheckinUrl);
    if (!normalizedExternalCheckinUrl.valid) {
      return reply.code(400).send({ error: 'Invalid externalCheckinUrl. Expected a valid http(s) URL.' });
    }
    const normalizedPinned = normalizePinnedFlag(isPinned);
    if (isPinned !== undefined && normalizedPinned === null) {
      return reply.code(400).send({ error: 'Invalid isPinned value. Expected boolean.' });
    }
    const normalizedSortOrder = normalizeSortOrder(sortOrder);
    if (sortOrder !== undefined && normalizedSortOrder === null) {
      return reply.code(400).send({ error: 'Invalid sortOrder value. Expected non-negative integer.' });
    }
    const normalizedGlobalWeight = normalizeGlobalWeight(globalWeight);
    if (globalWeight !== undefined && normalizedGlobalWeight === null) {
      return reply.code(400).send({ error: 'Invalid globalWeight value. Expected a positive number.' });
    }
    const normalizedCustomHeaders = parseSiteCustomHeadersInput(customHeaders);
    if (!normalizedCustomHeaders.valid) {
      return reply.code(400).send({ error: normalizedCustomHeaders.error || 'Invalid customHeaders.' });
    }
    const normalizedParamOverride = parseSiteParamOverrideInput(paramOverride);
    if (!normalizedParamOverride.valid) {
      return reply.code(400).send({ error: normalizedParamOverride.error || 'Invalid paramOverride.' });
    }
    const normalizedCustomHeadersOverrideRequestHeaders =
      normalizeCustomHeadersOverrideRequestHeadersFlag(customHeadersOverrideRequestHeaders);
    if (
      customHeadersOverrideRequestHeaders !== undefined
      && normalizedCustomHeadersOverrideRequestHeaders === null
    ) {
      return reply.code(400).send({
        error: 'Invalid customHeadersOverrideRequestHeaders value. Expected boolean.',
      });
    }
    const normalizedUnredacted = normalizePinnedFlag(unredacted);
    if (unredacted !== undefined && normalizedUnredacted === null) {
      return reply.code(400).send({ error: 'Invalid unredacted value. Expected boolean.' });
    }
    const normalizedApiEndpoints = normalizeSiteApiEndpointsInput(apiEndpoints);
    if (!normalizedApiEndpoints.valid) {
      return reply.code(400).send({ error: normalizedApiEndpoints.error || 'Invalid apiEndpoints.' });
    }

    const existingSites = await db.select().from(schema.sites).all() as SiteSelectRow[];
    const maxSortOrder = existingSites.reduce((max, site) => Math.max(max, site.sortOrder || 0), -1);
    const analyzedPrimarySiteUrl = analyzePrimarySiteUrl(url);
    const canonicalUrl = analyzedPrimarySiteUrl.persistedUrl;
    let checkinConfig: string | null;
    try { checkinConfig = normalizeSiteCheckinConfig(createBody.checkinConfig, canonicalUrl); }
    catch { return reply.code(400).send({ error: 'Invalid checkinConfig. Check paths, response rules and timezone.' }); }
    const detectionUrl = analyzedPrimarySiteUrl.canonicalUrl || canonicalUrl;
    const canonicalPlatform = normalizeSitePlatform(platform);
    let detectedPlatform = canonicalPlatform;
    if (!detectedPlatform) {
      const detected = await detectSite(detectionUrl, normalizedProxyUrl.proxyUrl ? { proxyUrl: normalizedProxyUrl.proxyUrl } : undefined);
      detectedPlatform = detected?.platform ?? null;
    }
    if (!detectedPlatform) {
      return reply.code(400).send({ error: 'Could not detect platform. Please specify manually.' });
    }
    const conflictingSite = findExistingSiteBinding(existingSites, detectedPlatform, canonicalUrl);
    if (conflictingSite) {
      return sendSiteBindingConflict(reply, detectedPlatform, canonicalUrl);
    }

    let inserted;
    try {
      inserted = await db.transaction(async (tx: typeof db) => {
        const siteInsert = await tx.insert(schema.sites).values({
          name,
          url: canonicalUrl,
          platform: detectedPlatform,
          proxyUrl: normalizedProxyUrl.proxyUrl,
          customHeaders: normalizedCustomHeaders.customHeaders,
          customHeadersOverrideRequestHeaders: normalizedCustomHeadersOverrideRequestHeaders ?? false,
          unredacted: normalizedUnredacted ?? false,
          paramOverride: normalizedParamOverride.paramOverride,
          protocolProfile: typeof (createBody as any).protocolProfile === 'string' ? (createBody as any).protocolProfile : null,
          externalCheckinUrl: normalizedExternalCheckinUrl.url,
          checkinConfig,
          status: normalizedStatus ?? 'active',
          isPinned: normalizedPinned ?? false,
          sortOrder: normalizedSortOrder ?? (maxSortOrder + 1),
          globalWeight: normalizedGlobalWeight ?? 1,
        }).run();
        const siteId = getInsertedRowId(siteInsert);
        if (siteId && normalizedApiEndpoints.present && normalizedApiEndpoints.apiEndpoints.length > 0) {
          await tx.insert(schema.siteApiEndpoints).values(
            normalizedApiEndpoints.apiEndpoints.map((row) => ({
              siteId,
              url: row.url,
              enabled: row.enabled,
              sortOrder: row.sortOrder,
            })),
          ).run();
        }
        return siteInsert;
      });
    } catch (error) {
      if (isSitesPlatformUrlConflict(error)) {
        return sendSiteBindingConflict(reply, detectedPlatform, canonicalUrl);
      }
      throw error;
    }
    const siteId = getInsertedRowId(inserted);
    if (!siteId) {
      return reply.code(500).send({ error: 'Create site failed' });
    }
    const result = await loadSiteWithApiEndpoints(siteId);
    if (!result) {
      return reply.code(500).send({ error: 'Create site failed' });
    }
    invalidateSiteCaches();
    // Connection management site dropdown reads accounts-snapshot.
    await invalidateAccountsSnapshot();
    // New site can affect routing weights; schedule a lightweight probability refresh.
    scheduleRouteDecisionRefresh();
    return result;
  });

  // Update a site
  app.put<{ Params: { id: string }; Body: unknown }>('/api/sites/:id', async (request, reply) => {
    const id = parseInt(request.params.id);
    if (Number.isNaN(id)) {
      return reply.code(400).send({ error: 'Invalid site id' });
    }

    const existingSite = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
    if (!existingSite) {
      return reply.code(404).send({ error: 'Site not found' });
    }

    const parsedBody = parseSiteUpdatePayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ error: parsedBody.error });
    }

    const updates: any = {};
    const body = parsedBody.data as typeof parsedBody.data & { apiEndpoints?: unknown };
    const normalizedStatus = normalizeSiteStatus(body.status);
    if (body.status !== undefined && !normalizedStatus) {
      return reply.code(400).send({ error: 'Invalid site status. Expected active or disabled.' });
    }
    const normalizedProxyUrl = parseSiteProxyUrlInput(body.proxyUrl);
    if (!normalizedProxyUrl.valid) {
      return reply.code(400).send({ error: 'Invalid proxyUrl. Expected a valid http(s)/socks proxy URL.' });
    }
    const normalizedExternalCheckinUrl = normalizeOptionalExternalCheckinUrl(body.externalCheckinUrl);
    if (!normalizedExternalCheckinUrl.valid) {
      return reply.code(400).send({ error: 'Invalid externalCheckinUrl. Expected a valid http(s) URL.' });
    }
    const normalizedPinned = normalizePinnedFlag(body.isPinned);
    if (body.isPinned !== undefined && normalizedPinned === null) {
      return reply.code(400).send({ error: 'Invalid isPinned value. Expected boolean.' });
    }
    const normalizedSortOrder = normalizeSortOrder(body.sortOrder);
    if (body.sortOrder !== undefined && normalizedSortOrder === null) {
      return reply.code(400).send({ error: 'Invalid sortOrder value. Expected non-negative integer.' });
    }
    const normalizedGlobalWeight = normalizeGlobalWeight(body.globalWeight);
    if (body.globalWeight !== undefined && normalizedGlobalWeight === null) {
      return reply.code(400).send({ error: 'Invalid globalWeight value. Expected a positive number.' });
    }
    const normalizedCustomHeaders = parseSiteCustomHeadersInput(body.customHeaders);
    if (!normalizedCustomHeaders.valid) {
      return reply.code(400).send({ error: normalizedCustomHeaders.error || 'Invalid customHeaders.' });
    }
    if (body.paramOverride !== undefined) {
      const normalizedParamOverride = parseSiteParamOverrideInput(body.paramOverride);
      if (!normalizedParamOverride.valid) {
        return reply.code(400).send({ error: normalizedParamOverride.error || 'Invalid paramOverride.' });
      }
    }
    const normalizedCustomHeadersOverrideRequestHeaders =
      normalizeCustomHeadersOverrideRequestHeadersFlag(body.customHeadersOverrideRequestHeaders);
    if (
      body.customHeadersOverrideRequestHeaders !== undefined
      && normalizedCustomHeadersOverrideRequestHeaders === null
    ) {
      return reply.code(400).send({
        error: 'Invalid customHeadersOverrideRequestHeaders value. Expected boolean.',
      });
    }
    const normalizedUnredacted = normalizePinnedFlag(body.unredacted);
    if (body.unredacted !== undefined && normalizedUnredacted === null) {
      return reply.code(400).send({ error: 'Invalid unredacted value. Expected boolean.' });
    }
    const normalizedApiEndpoints = normalizeSiteApiEndpointsInput(body.apiEndpoints);
    if (!normalizedApiEndpoints.valid) {
      return reply.code(400).send({ error: normalizedApiEndpoints.error || 'Invalid apiEndpoints.' });
    }

    const canonicalPlatform = normalizeSitePlatform(body.platform);
    const nextUrl = body.url !== undefined ? normalizeCanonicalSiteUrl(body.url) : existingSite.url;
    const nextPlatform = body.platform !== undefined
      ? canonicalPlatform
      : existingSite.platform;
    if (body.platform !== undefined && !nextPlatform) {
      return reply.code(400).send({ error: 'Invalid platform. Expected non-empty string.' });
    }
    const siteIdentityChanged = nextUrl !== existingSite.url || nextPlatform !== existingSite.platform;
    if (siteIdentityChanged) {
      const siteRows = await db.select({
        id: schema.sites.id,
        url: schema.sites.url,
        platform: schema.sites.platform,
      }).from(schema.sites).all() as SiteIdentityRow[];
      const conflictingSite = findExistingSiteBinding(siteRows, nextPlatform, nextUrl, id);
      if (conflictingSite) {
        return sendSiteBindingConflict(reply, nextPlatform, nextUrl);
      }
    }

    if (body.checkinConfig !== undefined || (body.url !== undefined && existingSite.checkinConfig)) {
      try { updates.checkinConfig = normalizeSiteCheckinConfig(body.checkinConfig === undefined ? existingSite.checkinConfig : body.checkinConfig, nextUrl); }
      catch { return reply.code(400).send({ error: 'Invalid checkinConfig. Check paths, response rules and timezone.' }); }
    }
    if (body.name !== undefined) updates.name = body.name;
    if (body.url !== undefined) updates.url = nextUrl;
    if (body.platform !== undefined) updates.platform = nextPlatform;
    if (normalizedProxyUrl.present) updates.proxyUrl = normalizedProxyUrl.proxyUrl;
    if (normalizedCustomHeaders.present) updates.customHeaders = normalizedCustomHeaders.customHeaders;
    if (body.customHeadersOverrideRequestHeaders !== undefined) {
      updates.customHeadersOverrideRequestHeaders = normalizedCustomHeadersOverrideRequestHeaders;
    }
    if (body.unredacted !== undefined) {
      updates.unredacted = normalizedUnredacted;
    }
    if (body.paramOverride !== undefined) {
      const normalizedParamOverride = parseSiteParamOverrideInput(body.paramOverride);
      updates.paramOverride = normalizedParamOverride.valid ? normalizedParamOverride.paramOverride : null;
    }
    if (typeof (body as any).protocolProfile === 'string' || (body as any).protocolProfile === null) {
      (updates as any).protocolProfile = (body as any).protocolProfile ?? null;
    }
    if (normalizedExternalCheckinUrl.present) updates.externalCheckinUrl = normalizedExternalCheckinUrl.url;
    if (body.status !== undefined) updates.status = normalizedStatus;
    if (body.isPinned !== undefined) updates.isPinned = normalizedPinned;
    if (body.sortOrder !== undefined) updates.sortOrder = normalizedSortOrder;
    if (body.globalWeight !== undefined) updates.globalWeight = normalizedGlobalWeight;
    const weightChanged = body.globalWeight !== undefined;
    updates.updatedAt = new Date().toISOString();
    try {
      await db.transaction(async (tx: typeof db) => {
        await tx.update(schema.sites).set(updates).where(eq(schema.sites.id, id)).run();
        if (normalizedApiEndpoints.present) {
          await tx.delete(schema.siteApiEndpoints)
            .where(eq(schema.siteApiEndpoints.siteId, id))
            .run();
          if (normalizedApiEndpoints.apiEndpoints.length > 0) {
            await tx.insert(schema.siteApiEndpoints).values(
              normalizedApiEndpoints.apiEndpoints.map((row) => ({
                siteId: id,
                url: row.url,
                enabled: row.enabled,
                sortOrder: row.sortOrder,
              })),
            ).run();
          }
        }
      });
    } catch (error) {
      if (isSitesPlatformUrlConflict(error)) {
        return sendSiteBindingConflict(reply, nextPlatform, nextUrl);
      }
      throw error;
    }

    if (body.status !== undefined && normalizedStatus) {
      await applySiteStatusSideEffects(id, existingSite.name, normalizedStatus);
    }

    invalidateSiteCaches(id);
    await invalidateAccountsSnapshot();
    // Global weight change affects routing probabilities; schedule a lightweight refresh.
    if (weightChanged) scheduleRouteDecisionRefresh();

    return await loadSiteWithApiEndpoints(id);
  });

  // Delete a site
  async function deleteSiteAndRelatedData(siteId: number): Promise<void> {
    await db.transaction(async (tx: typeof db) => {
      const accountRows = await tx.select({ id: schema.accounts.id })
        .from(schema.accounts)
        .where(eq(schema.accounts.siteId, siteId))
        .all();
      const accountIds = accountRows.map((row: any) => row.id).filter((id: any) => Number.isFinite(id) && id > 0);

      if (accountIds.length > 0) {
        // Drop this site's usage logs together with the accounts. proxy_logs
        // carries no FK to accounts/sites, so leaving them would orphan the
        // rows (they surface as "unknown account/site" and vanish from any
        // per-site filter). Consistent with the log_cleanup retention policy:
        // logs are ephemeral, not a permanent archive.
        await tx.delete(schema.proxyLogs)
          .where(inArray(schema.proxyLogs.accountId, accountIds))
          .run();

        const tokenRows = await tx.select({ id: schema.accountTokens.id })
          .from(schema.accountTokens)
          .where(inArray(schema.accountTokens.accountId, accountIds))
          .all();
        const tokenIds = tokenRows.map((row: any) => row.id).filter((id: any) => Number.isFinite(id) && id > 0);

        if (tokenIds.length > 0) {
          await tx.delete(schema.tokenModelAvailability)
            .where(inArray(schema.tokenModelAvailability.tokenId, tokenIds))
            .run();
        }

        await tx.delete(schema.routeChannels)
          .where(inArray(schema.routeChannels.accountId, accountIds))
          .run();
        await tx.delete(schema.modelAvailability)
          .where(inArray(schema.modelAvailability.accountId, accountIds))
          .run();
        await tx.delete(schema.checkinLogs)
          .where(inArray(schema.checkinLogs.accountId, accountIds))
          .run();
        await tx.delete(schema.accountTokens)
          .where(inArray(schema.accountTokens.accountId, accountIds))
          .run();
        await tx.delete(schema.accounts)
          .where(inArray(schema.accounts.id, accountIds))
          .run();
      }

      await tx.delete(schema.siteApiEndpoints).where(eq(schema.siteApiEndpoints.siteId, siteId)).run();
      await tx.delete(schema.siteDisabledModels).where(eq(schema.siteDisabledModels.siteId, siteId)).run();
      await tx.delete(schema.siteAnnouncements).where(eq(schema.siteAnnouncements.siteId, siteId)).run();
      await tx.delete(schema.sites).where(eq(schema.sites.id, siteId)).run();
    });
    await rebuildRoutesBestEffort();
    await invalidateAccountsSnapshot();
  }

  app.delete<{ Params: { id: string } }>('/api/sites/:id', async (request, reply) => {
    const id = parseInt(request.params.id);
    if (!Number.isFinite(id) || id <= 0) {
      return reply.code(400).send({ error: 'Invalid site id' });
    }
    const existingSite = await db.select({ id: schema.sites.id })
      .from(schema.sites).where(eq(schema.sites.id, id)).get();
    if (!existingSite) {
      return reply.code(404).send({ error: 'Site not found' });
    }
    await deleteSiteAndRelatedData(id);
    invalidateSiteCaches(id);
    return { success: true };
  });

  app.post<{ Body: unknown }>('/api/sites/batch', async (request, reply) => {
    const parsedBody = parseSiteBatchPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ message: parsedBody.error });
    }

    const ids = normalizeBatchIds(parsedBody.data.ids);
    const action = String(parsedBody.data.action || '').trim();
    if (ids.length === 0) {
      return reply.code(400).send({ message: 'ids is required' });
    }
    if (!['enable', 'disable', 'delete'].includes(action)) {
      return reply.code(400).send({ message: 'Invalid action' });
    }

    const successIds: number[] = [];
    const failedItems: Array<{ id: number; message: string }> = [];

    // Bulk existence check: one query instead of N.
    type SiteRow = typeof schema.sites.$inferSelect;
    const siteRows = await db.select().from(schema.sites)
      .where(inArray(schema.sites.id, ids)).all() as SiteRow[];
    const siteMap = new Map<number, SiteRow>(siteRows.map((s) => [Number(s.id), s]));

    for (const id of ids) {
      const existingSite = siteMap.get(id);
      if (!existingSite) {
        failedItems.push({ id, message: 'Site not found' });
        continue;
      }

      try {
        if (action === 'delete') {
          // deleteSiteAndRelatedData has cascade deletion — keep sequential.
          await deleteSiteAndRelatedData(id);
          invalidateModelPricingCache({ siteId: id });
        } else {
          const nextStatus = action === 'enable' ? 'active' : 'disabled';
          await db.update(schema.sites)
            .set({ status: nextStatus, updatedAt: new Date().toISOString() })
            .where(eq(schema.sites.id, id))
            .run();
          // Per-site cascade side effects (account status, routes) — must stay sequential.
          await applySiteStatusSideEffects(id, existingSite.name, nextStatus);
        }
        successIds.push(id);
      } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        failedItems.push({ id, message: errorMessage || 'Batch operation failed' });
      }
    }

    invalidateSiteCaches();
    await invalidateAccountsSnapshot();
    return {
      success: true,
      successIds,
      failedItems,
    };
  });

  // Get all discovered models for a site (from model_availability and token_model_availability)
  app.get<{ Params: { id: string } }>('/api/sites/:id/available-models', async (request, reply) => {
    const id = parseInt(request.params.id);
    if (Number.isNaN(id)) {
      return reply.code(400).send({ error: 'Invalid site id' });
    }
    const existingSite = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
    if (!existingSite) {
      return reply.code(404).send({ error: 'Site not found' });
    }

    // Get models from model_availability (account-level)
    const accountModels = await db.select({
      accountId: schema.modelAvailability.accountId,
      modelName: schema.modelAvailability.modelName,
    })
      .from(schema.modelAvailability)
      .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
      .where(
        and(
          eq(schema.accounts.siteId, id),
          eq(schema.modelAvailability.available, true),
        ),
      )
      .all() as Array<{ accountId: number; modelName: string }>;

    // Get models from token_model_availability (token-level)
    const tokenModels = await db.select({
      accountId: schema.accounts.id,
      modelName: schema.tokenModelAvailability.modelName,
    })
      .from(schema.tokenModelAvailability)
      .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .where(
        and(
          eq(schema.accounts.siteId, id),
          eq(schema.tokenModelAvailability.available, true),
        ),
      )
      .all() as Array<{ accountId: number; modelName: string }>;

    // The availability flags only record what upstream last advertised. A model
    // can be advertised and still be disabled for this key (probe verdict,
    // operator choice, policy), and the disable list is the authority on "not
    // usable" — so filter by it here. Without this the panel kept listing every
    // model right after a probe had disabled most of them.
    const disabledModelsIndex = await loadSiteDisabledModelsIndex();
    const models = Array.from(new Set(
      [...accountModels, ...tokenModels]
        .filter((row) => !isModelDisabledForSite(disabledModelsIndex, id, row.modelName, row.accountId))
        .map((row) => String(row.modelName || '').trim()),
    )).filter((m) => m.length > 0).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));

    return { siteId: id, models };
  });

  // Detect platform for a URL
  app.post<{ Body: unknown }>('/api/sites/detect', async (request, reply) => {
    const parsedBody = parseSiteDetectPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ error: parsedBody.error });
    }

    // The operator may be probing a site that is only reachable through the
    // proxy they are typing into the form, so detection has to run through it.
    const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
    if (!normalizedProxyUrl.valid) {
      return reply.code(400).send({ error: 'Invalid proxyUrl. Expected a valid http(s)/socks proxy URL.' });
    }
    const result = await detectSite(
      parsedBody.data.url,
      normalizedProxyUrl.proxyUrl ? { proxyUrl: normalizedProxyUrl.proxyUrl } : undefined,
    );
    return result || { error: 'Could not detect platform' };
  });

  // Proxy site favicons and brand icons through the server: keeps the browser
  // on our own origin, works for Cloudflare-protected / internal upstreams, and
  // gives every client one shared server-side cache.
  app.get<{ Querystring: { url?: string; siteId?: string } }>(
    '/api/site-favicon',
    async (request, reply) => {
      const raw = String(request.query.url || '').trim();
      if (!raw) return reply.code(400).send({ error: 'url is required' });

      let parsed: URL;
      try {
        parsed = new URL(raw);
      } catch {
        return reply.code(400).send({ error: 'invalid url' });
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return reply.code(400).send({ error: 'only http/https urls allowed' });
      }

      const origin = parsed.origin;
      // Hosts the admin already configured as sites are trusted: an internal
      // NewAPI deployment is a legitimate target. Everything else keeps the
      // strict private-IP guard so this cannot be abused as an SSRF proxy.
      const siteId = request.query.siteId === undefined ? undefined : Number(request.query.siteId);
      if (siteId !== undefined && (!Number.isSafeInteger(siteId) || siteId <= 0)) {
        return reply.code(400).send({ error: 'invalid site id' });
      }
      const configuredSite = await resolveFaviconSite(origin, siteId);
      if (siteId !== undefined && !configuredSite) {
        return reply.code(404).send({ error: 'site not found for this origin' });
      }

      const result = await lookupSiteFavicon(origin, {
        trustPrivateHost: !!configuredSite,
        proxyUrl: configuredSite?.proxyUrl,
      });
      if (result.status === 'forbidden') {
        return reply.code(403).send({ error: 'private hosts are not allowed' });
      }
      if (result.status === 'not-found') {
        return reply.code(404).send({ error: 'favicon not found' });
      }

      const contentType = result.payload.contentType.toLowerCase().split(';', 1)[0]?.trim() || '';
      if (!contentType.startsWith('image/')) {
        return reply.code(415).send({ error: 'favicon content type is not an image' });
      }
      reply
        .header('Content-Type', contentType)
        .header('Cache-Control', `public, max-age=${ICON_HTTP_MAX_AGE_SECONDS}`)
        .header('X-Favicon-Source', result.payload.source)
        .header('X-Favicon-Cache', result.cache);
      return reply.send(result.payload.buffer);
    },
  );

  app.get<{ Querystring: { icon?: string; theme?: string } }>(
    '/api/brand-icon',
    async (request, reply) => {
      const normalized = normalizeBrandIconRequest(
        String(request.query.icon || ''),
        request.query.theme,
      );
      if (!normalized) return reply.code(400).send({ error: 'invalid icon key' });

      const result = await lookupBrandIcon(normalized.key, normalized.theme);
      if (result.status === 'not-found') {
        return reply.code(404).send({ error: 'brand icon not found' });
      }

      reply
        .header('Content-Type', result.payload.contentType)
        .header('Cache-Control', `public, max-age=${ICON_HTTP_MAX_AGE_SECONDS}`)
        .header('X-Icon-Source', result.payload.source)
        .header('X-Icon-Cache', result.cache);
      return reply.send(result.payload.buffer);
    },
  );
}
