import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { fetch } from 'undici';
import { backgroundErrorSummary, errorMessage } from '../shared/errors.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { tryAutoRelogin } from './accountAutoRelogin.js';
import { AccountUpdateConflictError, lockAccountIdentity } from './accountIdentityTransaction.js';
import { matchesSiteSnapshot, withUnchangedSite, type SiteSnapshot } from './siteWriteScope.js';
import { observeAccountBalance } from './balanceNotificationService.js';
import { db, schema } from '../db/index.js';
import { getAdapter } from './platforms/index.js';
import { usesNewApiAccessToken } from './platforms/newApiProtocol.js';
import { eq } from 'drizzle-orm';
import { appendSessionTokenRebindHint, isTokenExpiredError, NEW_API_INVALID_PROFILE } from './alertRules.js';
import { recordTokenExpired } from './alertService.js';
import { balanceFailureMessage, type BalanceSkipReason } from './failureReasonService.js';
import {
  buildStoredSub2ApiSubscriptionSummary,
  getSub2ApiAuthFromExtraConfig,
  mergeAccountExtraConfig,
  readBoundPlatformUserId,
  resolveProxyUrlFromExtraConfig,
  resolvePlatformUserId,
  isApiKeyConnection,
  hasOauthProvider,
} from './accountExtraConfig.js';
import { extractRuntimeHealth, setAccountRuntimeHealth, type RuntimeHealthInfo } from './accountHealthService.js';
import { updateTodayIncomeSnapshot } from './todayIncomeRewardService.js';
import { resolveApiKeyBalanceSource, type BalanceInfo } from './platforms/base.js';
import { withAccountProxyOverride, withSiteProxyRequestInit } from './siteProxy.js';
import {
  isManagedSub2ApiTokenDue,
  isSub2ApiPlatform,
} from './sub2apiManagedAuth.js';
import { refreshSub2ApiManagedSessionSingleflight } from './sub2apiRefreshSingleflight.js';

function shouldAttemptAutoRelogin(message?: string | null): boolean {
  if (!message) return false;
  if (isTokenExpiredError({ message })) return true;

  const text = message.toLowerCase();
  return (
    text.includes('access token') ||
    text.includes('new-api-user') ||
    text.includes('unauthorized') ||
    text.includes('forbidden') ||
    text.includes('not login') ||
    text.includes('not logged')
  );
}

function shouldReportExpired(message?: string | null): boolean {
  if (!message) return false;
  return isTokenExpiredError({ message });
}

function isUnsupportedCheckinRuntimeHealth(health: RuntimeHealthInfo): boolean {
  if (health.state !== 'degraded') return false;
  if (health.source.toLowerCase() === 'checkin') return true;
  const reason = health.reason.toLowerCase();
  return (
    reason.includes('checkin endpoint not found') ||
    reason.includes('invalid url (post /api/user/checkin)') ||
    (reason.includes('http 404') && reason.includes('/api/user/checkin')) ||
    reason.includes('unsupported checkin endpoint') ||
    reason.includes('签到接口不存在') ||
    reason.includes('签到端点不存在') ||
    reason.includes('不支持签到')
  );
}

const INCOME_LOG_TYPES = [1, 4] as const;
const LOG_PAGE_SIZE = 100;
const LOG_MAX_PAGES = 6;

function supportsTodayIncomeLogFallback(platform?: string | null): boolean {
  return normalizePlatformAlias(platform) === 'new-api';
}

function getTodayUnixSecondsRange(now = new Date()): { start: number; end: number } {
  const startDate = new Date(now);
  startDate.setHours(0, 0, 0, 0);

  const endDate = new Date(now);
  endDate.setHours(23, 59, 59, 999);

  return {
    start: Math.floor(startDate.getTime() / 1000),
    end: Math.floor(endDate.getTime() / 1000),
  };
}

function parsePositiveNumber(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) return value;
  if (typeof value === 'string') {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return 0;
}

function parseIncomeFromContent(content: unknown): number {
  if (typeof content !== 'string') return 0;
  const normalized = content.replace(/,/g, '');
  const match = normalized.match(/[-+]?\d+(?:\.\d+)?/);
  if (!match) return 0;
  const parsed = Number(match[0]);
  if (!Number.isFinite(parsed) || parsed <= 0) return 0;
  return parsed;
}

function extractLogItems(payload: any): Array<{ quota?: unknown; content?: unknown }> {
  if (Array.isArray(payload?.data?.items)) return payload.data.items;
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.data)) return payload.data;
  return [];
}

function extractLogTotal(payload: any): number | null {
  const candidates = [payload?.data?.total, payload?.total];
  for (const value of candidates) {
    if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value;
    if (typeof value === 'string') {
      const parsed = Number.parseInt(value.trim(), 10);
      if (!Number.isNaN(parsed) && parsed >= 0) return parsed;
    }
  }
  return null;
}

async function fetchTodayIncomeFromLogs(params: {
  baseUrl: string;
  accessToken: string;
  quotaPerUnit?: number;
  platformUserId?: number;
}): Promise<number | null> {
  const baseUrl = params.baseUrl.trim();
  const accessToken = params.accessToken.trim();
  if (!baseUrl || !accessToken) return null;

  const { start, end } = getTodayUnixSecondsRange();
  const conversionFactor = parsePositiveNumber(params.quotaPerUnit) || 500_000;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${accessToken}`,
    'Content-Type': 'application/json',
  };
  if (typeof params.platformUserId === 'number' && Number.isFinite(params.platformUserId)) {
    headers['New-Api-User'] = String(Math.trunc(params.platformUserId));
  }

  let hasAnyLogResponse = false;
  let totalIncome = 0;

  for (const logType of INCOME_LOG_TYPES) {
    let page = 1;
    while (page <= LOG_MAX_PAGES) {
      const query = new URLSearchParams({
        p: String(page),
        page_size: String(LOG_PAGE_SIZE),
        type: String(logType),
        token_name: '',
        model_name: '',
        start_timestamp: String(start),
        end_timestamp: String(end),
        group: '',
      });

      try {
        const requestUrl = `${baseUrl}/api/log/self?${query.toString()}`;
        const response = await fetch(requestUrl, await withSiteProxyRequestInit(requestUrl, {
          method: 'GET',
          headers,
        }));
        if (!response.ok) break;

        const payload = await response.json().catch(() => null);
        if (!payload || typeof payload !== 'object') break;
        hasAnyLogResponse = true;

        const items = extractLogItems(payload);
        for (const item of items) {
          const quotaRaw = parsePositiveNumber(item?.quota);
          if (quotaRaw > 0) {
            totalIncome += quotaRaw / conversionFactor;
            continue;
          }
          totalIncome += parseIncomeFromContent(item?.content);
        }

        const total = extractLogTotal(payload);
        if (items.length === 0) break;
        if (total != null && page * LOG_PAGE_SIZE >= total) break;
        page += 1;
      } catch {
        break;
      }
    }
  }

  if (!hasAnyLogResponse) return null;
  return Math.round(totalIncome * 1_000_000) / 1_000_000;
}

// 跳过时保留旧金额供单个查询兼容使用，不能用它推算奖励或报告刷新成功。
type BalanceRefreshResult =
  | (BalanceInfo & { skipped?: false })
  | { skipped: true; reason: BalanceSkipReason; balance: number; used: number; quota: number };

export async function refreshBalance(
  accountId: number,
  expectedIdentityRevision?: number,
  expectedSite?: SiteSnapshot,
): Promise<BalanceRefreshResult | null> {
  const rows = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .all();

  if (rows.length === 0) return null;

  const account = rows[0].accounts;
  const site = rows[0].sites;

  const skipped = (reason: BalanceSkipReason) => ({
    balance: account.balance ?? 0,
    used: account.balanceUsed ?? 0,
    quota: account.quota ?? 0,
    skipped: true as const,
    reason,
  });

  if (expectedIdentityRevision !== undefined && account.identityRevision !== expectedIdentityRevision) {
    return skipped('identity_changed');
  }
  if (expectedSite && !matchesSiteSnapshot(site, expectedSite)) return skipped('identity_changed');
  if (isSiteDisabled(site.status)) {
    await setAccountRuntimeHealth(account.id, {
      expectedIdentityRevision: account.identityRevision,
      state: 'disabled',
      reason: '站点已禁用',
      source: 'balance',
    });
    return skipped('site_disabled');
  }

  const adapter = getAdapter(site.platform);
  if (!adapter) return null;

  const apiKey = isApiKeyConnection(account);
  const apiKeyBalance = resolveApiKeyBalanceSource(adapter, site.url);
  const official = apiKeyBalance === 'official';
  if ((apiKey && !apiKeyBalance) || (official && (!apiKey || hasOauthProvider(account)))) {
    return skipped('proxy_only');
  }

  const storedUserId = usesNewApiAccessToken(site.platform, account.accessToken)
    ? readBoundPlatformUserId(account.extraConfig)
    : resolvePlatformUserId(account.extraConfig, account.username);
  let platformUserId = storedUserId ?? undefined;
  let activeAccessToken = apiKey ? account.apiToken?.trim() ?? '' : account.accessToken;
  if (!activeAccessToken && apiKeyBalance) throw new Error('缺少余额查询凭据');
  let activeExtraConfig = account.extraConfig;
  let balanceInfo: BalanceInfo | null = null;

  const accountProxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);

  if (isSub2ApiPlatform(site.platform)) {
    const managedAuth = getSub2ApiAuthFromExtraConfig(activeExtraConfig);
    if (managedAuth?.refreshToken && isManagedSub2ApiTokenDue(managedAuth.tokenExpiresAt)) {
      try {
        const refreshed = await refreshSub2ApiManagedSessionSingleflight({
          account,
          site,
          currentAccessToken: activeAccessToken,
          currentExtraConfig: activeExtraConfig,
        });
        activeAccessToken = refreshed.accessToken;
        activeExtraConfig = refreshed.extraConfig;
      } catch (error) {
        if (error instanceof AccountUpdateConflictError) return skipped('identity_changed');
        console.warn(`[Balance] 账号 #${accountId} 的会话预刷新失败`, error instanceof Error ? error.name : typeof error);
      }
    }
  }
  const readBalance = async (token: string) => withAccountProxyOverride(accountProxyUrl,
    () => official
      ? adapter.getBalance(site.url, token, platformUserId, site)
      : adapter.getBalance(site.url, token, platformUserId));

  // 站点换址不会推进账号代次。成功和失败都先锁定原站点，再核对账号身份。
  const commitBalanceResult = <T>(write: (database: typeof db, latest: typeof schema.accounts.$inferSelect) => Promise<T>) =>
    withUnchangedSite(site, async (database) => {
      const latest = await lockAccountIdentity(database, account.id, account.identityRevision);
      if (latest.siteId !== site.id) throw new AccountUpdateConflictError('连接身份已变更，请重新读取并验证');
      return write(database, latest);
    }).catch((error: unknown) => {
      if (error instanceof AccountUpdateConflictError) return null;
      throw error;
    });
  const handleBalanceError = async (err: unknown) => {
    if (err instanceof AccountUpdateConflictError) return skipped('identity_changed');
    const message = appendSessionTokenRebindHint(errorMessage(err, '未知错误'));
    const notify = await commitBalanceResult(async (database) => {
      if (apiKeyBalance) throw err;
      // 过期判定需要完整的上游语义，健康记录、事件和通知只用受控原因。
      const detail = balanceFailureMessage(err);
      await setAccountRuntimeHealth(account.id, {
        expectedIdentityRevision: account.identityRevision,
        state: 'unhealthy',
        reason: detail,
        source: 'balance',
      }, database);
      if (shouldReportExpired(message)) return recordTokenExpired(database, {
        accountId: account.id,
        expectedIdentityRevision: account.identityRevision,
        username: account.username,
        siteName: site.name,
        detail,
      });
    });
    if (notify === null) return skipped('identity_changed');
    await notify?.();
    throw new Error(message);
  };

  if (storedUserId === null) return handleBalanceError(new Error(NEW_API_INVALID_PROFILE));
  try {
    balanceInfo = await readBalance(activeAccessToken);
  } catch (err) {
    // 账户余额权限和模型转发是两个独立的判断。既不改健康状态，也不触发登录。
    if (apiKeyBalance) return handleBalanceError(err);
    const message = errorMessage(err, '未知错误');
    const canTryManagedSub2ApiRefresh =
      isSub2ApiPlatform(site.platform)
      && !!getSub2ApiAuthFromExtraConfig(activeExtraConfig)?.refreshToken
      && shouldAttemptAutoRelogin(message);

    if (canTryManagedSub2ApiRefresh) {
      try {
        const refreshed = await refreshSub2ApiManagedSessionSingleflight({
          account,
          site,
          currentAccessToken: activeAccessToken,
          currentExtraConfig: activeExtraConfig,
        });
        activeAccessToken = refreshed.accessToken;
        balanceInfo = await readBalance(activeAccessToken);
      } catch (retryErr) {
        return handleBalanceError(retryErr);
      }
    } else if (shouldAttemptAutoRelogin(message)) {
      let relogin;
      try {
        relogin = await tryAutoRelogin(account, site);
      } catch (error) {
        if (error instanceof AccountUpdateConflictError) return skipped('identity_changed');
        throw error;
      }
      if (relogin) {
        activeAccessToken = relogin.accessToken;
        // 重试使用上游刚确认的用户 ID；余额落库时另读最新配置。
        if (relogin.platformUserId) platformUserId = relogin.platformUserId;
        try {
          balanceInfo = await readBalance(activeAccessToken);
        } catch (retryErr) {
          return handleBalanceError(retryErr);
        }
      } else {
        return handleBalanceError(err);
      }
    } else {
      return handleBalanceError(err);
    }
  }

  if (!balanceInfo) {
    throw new Error('获取余额失败');
  }

  if (
    !(typeof balanceInfo.todayIncome === 'number' && Number.isFinite(balanceInfo.todayIncome)) &&
    supportsTodayIncomeLogFallback(site.platform)
  ) {
    try {
      const fallbackIncome = await withAccountProxyOverride(accountProxyUrl, () => fetchTodayIncomeFromLogs({
        baseUrl: site.url,
        accessToken: activeAccessToken,
        quotaPerUnit: balanceInfo.quotaPerUnit,
        platformUserId,
      }));
      if (typeof fallbackIncome === 'number' && Number.isFinite(fallbackIncome)) {
        balanceInfo.todayIncome = fallbackIncome;
      }
    } catch (error) {
      console.warn(`[Balance] 账号 #${accountId} 的补充收入查询失败`, error instanceof Error ? error.name : typeof error);
    }
  }

  const observedBalance = balanceInfo;
  const saved = await commitBalanceResult(async (database, latest) => {
    let extraConfig = latest.extraConfig;
    if (official) {
      extraConfig = mergeAccountExtraConfig(extraConfig, { balanceConversion: observedBalance.balanceConversion });
    }
    if (typeof observedBalance.todayIncome === 'number' && Number.isFinite(observedBalance.todayIncome)) {
      extraConfig = updateTodayIncomeSnapshot(extraConfig, observedBalance.todayIncome);
    }
    if (observedBalance.subscriptionSummary && isSub2ApiPlatform(site.platform)) {
      extraConfig = mergeAccountExtraConfig(extraConfig, {
        sub2apiSubscription: buildStoredSub2ApiSubscriptionSummary(observedBalance.subscriptionSummary),
      });
    }
    await database.update(schema.accounts).set({
      balance: observedBalance.balance,
      balanceUsed: observedBalance.used,
      quota: observedBalance.quota,
      status: !apiKeyBalance && latest.status === 'expired' ? 'active' : latest.status,
      lastBalanceRefresh: new Date().toISOString(),
      extraConfig,
    }).where(eq(schema.accounts.id, account.id)).run();
    if (!apiKeyBalance) {
      const health = extractRuntimeHealth(extraConfig);
      const preserveCheckin = health && isUnsupportedCheckinRuntimeHealth(health);
      await setAccountRuntimeHealth(account.id, {
        expectedIdentityRevision: account.identityRevision,
        state: preserveCheckin ? 'degraded' : 'healthy',
        reason: preserveCheckin ? health.reason : '余额刷新成功',
        source: preserveCheckin ? health.source : 'balance',
      }, database);
    }
    return { ...latest, extraConfig };
  });
  if (!saved) return skipped('identity_changed');
  try {
    await observeAccountBalance(saved, site.name, observedBalance);
  } catch (error) {
    console.warn('[Balance] 低余额提醒处理失败', backgroundErrorSummary(error));
  }

  return balanceInfo;
}

export async function refreshAllBalances() {
  const rows = await db
    .select()
    .from(schema.accounts)
    .where(eq(schema.accounts.status, 'active'))
    .all();

  const results: Array<{ accountId: number; balance: number | null }> = [];

  await Promise.all(
    rows.map(async (account) => {
      try {
        const info = await refreshBalance(account.id);
        results.push({ accountId: account.id, balance: info && !info.skipped ? info.balance : null });
      } catch (error) {
        console.warn(`[Balance] 批量刷新账号 #${account.id} 的余额失败`, error instanceof Error ? error.name : typeof error);
        results.push({ accountId: account.id, balance: null });
      }
    }),
  );

  return results;
}
