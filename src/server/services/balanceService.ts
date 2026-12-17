import { db, schema } from '../db/index.js';
import { parseSiteCheckinConfig } from '../shared/siteCheckin.js';
import { getAdapter } from './platforms/index.js';
import { eq, or } from 'drizzle-orm';
import { appendSessionTokenRebindHint, isTokenExpiredError } from './alertRules.js';
import { reportTokenExpired, resetTokenExpiredSightings } from './alertService.js';
import {
  buildStoredSub2ApiSubscriptionSummary,
  getAutoReloginConfig,
  getCredentialModeFromExtraConfig,
  getNewApiManagementTokenFromExtraConfig,
  getSub2ApiAuthFromExtraConfig,
  mergeAccountExtraConfig,
  resolveProxyUrlFromExtraConfig,
  resolvePlatformUserId,
} from './accountExtraConfig.js';
import { decryptAccountPassword } from './accountCredentialService.js';
import { extractRuntimeHealth, setAccountRuntimeHealth } from './accountHealthService.js';
import { updateBalanceDeltaIncome, updateTodayIncomeSnapshot } from './todayIncomeRewardService.js';
import type { BalanceInfo } from './platforms/base.js';
import { withAccountProxyOverride, withSiteProxyRequestInit } from './siteProxy.js';
import { withManagementRequestTimeout } from './platforms/upstreamRequestTimeout.js';
import {
  isManagedSub2ApiTokenDue,
  isSub2ApiPlatform,
} from './sub2apiManagedAuth.js';
import { refreshSub2ApiManagedSessionSingleflight } from './sub2apiRefreshSingleflight.js';

const BALANCE_REFRESH_CONCURRENCY = 4;

function isSiteDisabled(status?: string | null): boolean {
  return (status || 'active') === 'disabled';
}

function isApiKeyConnection(account: typeof schema.accounts.$inferSelect): boolean {
  const explicit = getCredentialModeFromExtraConfig(account.extraConfig);
  if (explicit && explicit !== 'auto') return explicit === 'apikey';
  return !(account.accessToken || '').trim();
}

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

function isUnsupportedCheckinRuntimeHealth(health: ReturnType<typeof extractRuntimeHealth>): boolean {
  if (!health || health.state !== 'degraded') return false;
  if ((health.source || '').toLowerCase() === 'checkin') return true;
  const reason = (health.reason || '').toLowerCase();
  return (
    reason.includes('checkin endpoint not found') ||
    reason.includes('invalid url (post /api/user/checkin)') ||
    (reason.includes('http 404') && reason.includes('/api/user/checkin')) ||
    reason.includes('unsupported checkin endpoint')
  );
}

const INCOME_LOG_TYPES = [1, 4] as const;
const LOG_PAGE_SIZE = 100;
const LOG_MAX_PAGES = 6;

function supportsTodayIncomeLogFallback(platform?: string | null): boolean {
  const normalized = (platform || '').toLowerCase();
  return (
    normalized === 'new-api' ||
    normalized === 'one-api'
  );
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

function resolveQuotaConversionFactor(_platform?: string | null): number {
  return 500_000;
}

async function fetchTodayIncomeFromLogs(params: {
  baseUrl: string;
  accessToken: string;
  platform?: string | null;
  platformUserId?: number;
}): Promise<number | null> {
  const baseUrl = params.baseUrl.trim();
  const accessToken = params.accessToken.trim();
  if (!baseUrl || !accessToken) return null;

  const { fetch } = await import('undici');
  const { start, end } = getTodayUnixSecondsRange();
  const conversionFactor = resolveQuotaConversionFactor(params.platform);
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
        const response = await fetch(requestUrl, await withSiteProxyRequestInit(requestUrl, withManagementRequestTimeout({
          method: 'GET',
          headers,
        })));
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

async function tryAutoRelogin(account: any, site: any): Promise<string | null> {
  const adapter = getAdapter(site.platform);
  if (!adapter) return null;

  const relogin = getAutoReloginConfig(account.extraConfig);
  if (!relogin) return null;

  const password = decryptAccountPassword(relogin.passwordCipher);
  if (!password) return null;

  const loginResult = await withAccountProxyOverride(
    resolveProxyUrlFromExtraConfig(account.extraConfig),
    () => adapter.login(site.url, relogin.username, password),
  );
  if (!loginResult.success || !loginResult.accessToken) return null;

  await db.update(schema.accounts)
    .set({
      accessToken: loginResult.accessToken,
      status: account.status === 'expired' ? 'active' : account.status,
      updatedAt: new Date().toISOString(),
    })
    .where(eq(schema.accounts.id, account.id))
    .run();

  return loginResult.accessToken;
}

/**
 * Re-login one account with its stored login credential and persist the new
 * access token. Session-mode accounts only recover when a login credential was
 * saved for them; without one this returns false and the caller must surface
 * the failure instead of retrying forever (2026-09-28: model discovery stayed
 * dead for 18h because nothing ever attempted a re-login).
 */
export async function recoverAccountSession(accountId: number): Promise<boolean> {
  const row = await db.select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!row) return false;
  const refreshed = await tryAutoRelogin(row.accounts, row.sites);
  return typeof refreshed === 'string' && refreshed.length > 0;
}

export async function refreshBalance(accountId: number) {
  const rows = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .all();

  if (rows.length === 0) return null;

  const account = rows[0].accounts;
  const site = rows[0].sites;

  if (isSiteDisabled(site.status)) {
    setAccountRuntimeHealth(account.id, {
      state: 'disabled',
      reason: '站点已禁用',
      source: 'balance',
    });
    return {
      balance: account.balance ?? 0,
      used: account.balanceUsed ?? 0,
      quota: account.quota ?? 0,
      skipped: true,
      reason: 'site_disabled',
    };
  }

  const adapter = getAdapter(site.platform);
  if (!adapter) return null;

  if (isApiKeyConnection(account)) {
    return {
      balance: account.balance ?? 0,
      used: account.balanceUsed ?? 0,
      quota: account.quota ?? 0,
      skipped: true,
      reason: 'proxy_only',
    };
  }

  const platformUserId = resolvePlatformUserId(account.extraConfig, account.username);
  const storedManagementToken = getNewApiManagementTokenFromExtraConfig(account.extraConfig);
  let activeAccessToken = storedManagementToken || account.accessToken;
  let activeExtraConfig = account.extraConfig;
  if (!storedManagementToken && account.accessToken && typeof adapter.issueManagementToken === 'function') {
    try {
      const issuedToken = await withAccountProxyOverride(
        resolveProxyUrlFromExtraConfig(account.extraConfig),
        () => adapter.issueManagementToken!(site.url, account.accessToken, platformUserId),
      );
      if (issuedToken) {
        activeExtraConfig = mergeAccountExtraConfig(account.extraConfig, {
          newApiManagedAuth: {
            managementToken: issuedToken,
            issuedAt: new Date().toISOString(),
          },
        });
        await db.update(schema.accounts)
          .set({ extraConfig: activeExtraConfig, updatedAt: new Date().toISOString() })
          .where(eq(schema.accounts.id, account.id))
          .run();
        activeAccessToken = issuedToken;
      }
    } catch {}
  }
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
      } catch {}
    }
  }
  const readBalance = async (token: string) => withAccountProxyOverride(accountProxyUrl,
    () => adapter.getBalance(site.url, token, platformUserId));
  const handleBalanceError = async (err: any) => {
    const message = appendSessionTokenRebindHint(err?.message || 'unknown error');
    const expired = shouldReportExpired(message);
    setAccountRuntimeHealth(account.id, {
      state: expired ? 'unhealthy' : 'degraded',
      reason: message,
      source: 'balance',
    });
    if (expired) {
      // Pass a live credential check: if the token actually still works the
      // report auto-recovers instead of marking the account expired/pushing.
      await reportTokenExpired({
        accountId: account.id,
        siteId: site.id,
        username: account.username,
        siteName: site.name,
        detail: message,
      }, () => readBalance(activeAccessToken));
    }
    throw new Error(message);
  };

  try {
    balanceInfo = await readBalance(activeAccessToken);
  } catch (err) {
    const errMessage = err instanceof Error ? err.message : String(err);
    const message = errMessage || 'unknown error';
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
        activeExtraConfig = refreshed.extraConfig;
        balanceInfo = await readBalance(activeAccessToken);
      } catch (retryErr: any) {
        await handleBalanceError(retryErr);
      }
    } else if (
      // Stored NewAPI management token (issued from an older session) is stale:
      // re-issue it from the current session access token before giving up.
      storedManagementToken
      && account.accessToken
      && typeof adapter.issueManagementToken === 'function'
      && shouldAttemptAutoRelogin(message)
    ) {
      try {
        const issuedToken = await withAccountProxyOverride(
          accountProxyUrl,
          () => adapter.issueManagementToken!(
            site.url,
            account.accessToken,
            platformUserId,
          ),
        );
        if (issuedToken) {
          activeExtraConfig = mergeAccountExtraConfig(activeExtraConfig, {
            newApiManagedAuth: {
              managementToken: issuedToken,
              issuedAt: new Date().toISOString(),
            },
          });
          await db.update(schema.accounts)
            .set({
              extraConfig: activeExtraConfig,
              updatedAt: new Date().toISOString(),
            })
            .where(eq(schema.accounts.id, account.id))
            .run();
          activeAccessToken = issuedToken;
          balanceInfo = await readBalance(activeAccessToken);
        } else {
          await handleBalanceError(err);
        }
      } catch (retryErr: any) {
        await handleBalanceError(retryErr);
      }
    } else if (shouldAttemptAutoRelogin(message)) {
      const refreshedAccessToken = await tryAutoRelogin(account, site);
      if (refreshedAccessToken) {
        activeAccessToken = refreshedAccessToken;
        try {
          balanceInfo = await readBalance(activeAccessToken);
        } catch (retryErr: any) {
          await handleBalanceError(retryErr);
        }
      } else {
        await handleBalanceError(err);
      }
    } else {
      await handleBalanceError(err);
    }
  }

  if (!balanceInfo) {
    throw new Error('failed to fetch balance');
  }

  if (
    !(typeof balanceInfo.todayIncome === 'number' && Number.isFinite(balanceInfo.todayIncome)) &&
    supportsTodayIncomeLogFallback(site.platform)
  ) {
    try {
      const fallbackIncome = await withAccountProxyOverride(accountProxyUrl, () => fetchTodayIncomeFromLogs({
        baseUrl: site.url,
        accessToken: activeAccessToken,
        platform: site.platform,
        platformUserId,
      }));
      if (typeof fallbackIncome === 'number' && Number.isFinite(fallbackIncome)) {
        balanceInfo.todayIncome = fallbackIncome;
      }
    } catch {}
  }

  let nextExtraConfig = activeExtraConfig;
  if (typeof balanceInfo.todayIncome === 'number' && Number.isFinite(balanceInfo.todayIncome)) {
    nextExtraConfig = updateTodayIncomeSnapshot(nextExtraConfig, balanceInfo.todayIncome);
  }
  // Sub2API panels expose no today's income; usage is usually topped up by
  // redemption codes, so track positive balance changes for display.
  if (isSub2ApiPlatform(site.platform) && typeof balanceInfo.balance === 'number' && Number.isFinite(balanceInfo.balance)) {
    let hasCustomCheckin = false;
    try { hasCustomCheckin = parseSiteCheckinConfig(site.checkinConfig)?.mode === 'custom'; } catch { /* ignore malformed config */ }
    if (!hasCustomCheckin) {
      nextExtraConfig = updateBalanceDeltaIncome(nextExtraConfig, balanceInfo.balance);
    }
  }
  if (balanceInfo.subscriptionSummary && isSub2ApiPlatform(site.platform)) {
    nextExtraConfig = mergeAccountExtraConfig(nextExtraConfig, {
      sub2apiSubscription: buildStoredSub2ApiSubscriptionSummary(balanceInfo.subscriptionSummary),
    });
  }

  const existingRuntimeHealth = extractRuntimeHealth(nextExtraConfig);
  const keepUnsupportedCheckinDegraded = isUnsupportedCheckinRuntimeHealth(existingRuntimeHealth);

  const updates: Record<string, unknown> = {
    balance: balanceInfo.balance,
    balanceUsed: balanceInfo.used,
    quota: balanceInfo.quota,
    status: account.status === 'expired' ? 'active' : account.status,
    lastBalanceRefresh: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  if (nextExtraConfig !== account.extraConfig) {
    updates.extraConfig = nextExtraConfig;
  }

  await db.update(schema.accounts)
    .set(updates)
    .where(eq(schema.accounts.id, accountId))
    .run();

  setAccountRuntimeHealth(account.id, {
    state: keepUnsupportedCheckinDegraded ? 'degraded' : 'healthy',
    reason: keepUnsupportedCheckinDegraded
      ? (existingRuntimeHealth?.reason || '\u7ad9\u70b9\u4e0d\u652f\u6301\u7b7e\u5230\u63a5\u53e3')
      : '\u4f59\u989d\u5237\u65b0\u6210\u529f',
    source: keepUnsupportedCheckinDegraded
      ? (existingRuntimeHealth?.source || 'checkin')
      : 'balance',
  });

  // A successful balance read proves the credential is still valid;
  // clear any pending token-expiry sightings for this account.
  resetTokenExpiredSightings(account.id);

  return balanceInfo;
}

export async function refreshAllBalances() {
  // Include expired accounts so a spurious token-expired flag is re-verified on
  // the next scheduled pass and auto-recovers (status flips back to active in
  // refreshBalance when the credential actually works). Without this, an
  // expired flag could only be cleared by a manual refresh in the UI.
  const rows = await db
    .select()
    .from(schema.accounts)
    .where(or(
      eq(schema.accounts.status, 'active'),
      eq(schema.accounts.status, 'expired'),
    ))
    .all();

  const results = new Array<{ accountId: number; balance: number | null }>(rows.length);
  let nextIndex = 0;
  const workerCount = Math.min(BALANCE_REFRESH_CONCURRENCY, rows.length);

  await Promise.all(Array.from({ length: workerCount }, async () => {
    while (true) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= rows.length) return;
      const account = rows[index] as typeof schema.accounts.$inferSelect;
      try {
        const info = await refreshBalance(account.id);
        results[index] = { accountId: account.id, balance: info?.balance ?? null };
      } catch {
        results[index] = { accountId: account.id, balance: null };
      }
    }
  }));

  return results;
}
