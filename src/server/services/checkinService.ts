import { db, schema } from '../db/index.js';
import { getAdapter } from './platforms/index.js';
import { eq } from 'drizzle-orm';
import { isCloudflareChallenge, isTokenExpiredError } from './alertRules.js';
import { reportTokenExpired } from './alertService.js';
import { refreshBalance } from './balanceService.js';
import { parseCheckinRewardAmount } from './checkinRewardParser.js';
import { isMissingCheckinEndpointMessage } from './platforms/newApiPure.js';
import {
  getAutoReloginConfig,
  getNewApiManagementTokenFromExtraConfig,
  getPlatformUserIdFromExtraConfig,
  guessPlatformUserIdFromUsername,
  mergeAccountExtraConfig,
  resolveProxyUrlFromExtraConfig,
  resolvePlatformUserId,
} from './accountExtraConfig.js';
import { decryptAccountPassword } from './accountCredentialService.js';
import { setAccountRuntimeHealth } from './accountHealthService.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { parseSiteCheckinConfig } from '../shared/siteCheckin.js';
import { runCustomAccountCheckin } from './customAccountCheckinService.js';
import { persistCustomCheckinOutcome } from './customCheckinPersistenceService.js';

type CheckinExecutionStatus = 'success' | 'failed' | 'skipped';

function isSiteDisabled(status?: string | null): boolean {
  return (status || 'active') === 'disabled';
}

function isAlreadyCheckedInMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.trim();
  if (!text) return false;
  const normalized = text.toLowerCase();
  return (
    normalized.includes('already checked in') ||
    normalized.includes('already signed') ||
    normalized.includes('already sign in') ||
    text.includes('\u4eca\u65e5\u5df2\u7b7e\u5230') ||
    text.includes('\u4eca\u5929\u5df2\u7b7e\u5230') ||
    text.includes('\u4eca\u5929\u5df2\u7ecf\u7b7e\u5230') ||
    text.includes('\u4eca\u65e5\u5df2\u7ecf\u7b7e\u5230') ||
    text.includes('\u5df2\u7ecf\u7b7e\u5230') ||
    text.includes('\u5df2\u7b7e\u5230') ||
    text.includes('\u91cd\u590d\u7b7e\u5230') ||
    text.includes('\u7b7e\u5230\u8fc7')
  );
}

function isUnsupportedCheckinMessage(message?: string | null): boolean {
  if (!message) return false;
  if (isMissingCheckinEndpointMessage(message)) return true;
  const text = message.toLowerCase();
  return (
    text.includes('check-in is not supported') ||
    text.includes('checkin is not supported') ||
    text.includes('does not support checkin') ||
    text.includes('not support checkin')
  );
}

function isManualVerificationRequiredMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return (
    text.includes('turnstile token \u4e3a\u7a7a') ||
    (text.includes('turnstile') && (text.includes('token') || text.includes('\u6821\u9a8c') || text.includes('\u9a8c\u8bc1')))
  );
}

function shouldAttemptAutoRelogin(message?: string | null): boolean {
  if (!message) return false;
  if (isTokenExpiredError({ message })) return true;

  const text = message.toLowerCase();
  if (text.includes('new-api-user')) return true;
  if (text.includes('access token')) return true;
  return false;
}

function inferRewardFromBalanceDelta(previousBalance: unknown, latestBalance: unknown): number {
  const before = typeof previousBalance === 'number' && Number.isFinite(previousBalance)
    ? previousBalance
    : null;
  const after = typeof latestBalance === 'number' && Number.isFinite(latestBalance)
    ? latestBalance
    : null;
  if (before == null || after == null) return 0;

  const delta = after - before;
  if (!Number.isFinite(delta) || delta <= 0) return 0;
  return Math.round(delta * 1_000_000) / 1_000_000;
}

/**
 * The single body builder for every check-in notification (scheduled pass and
 * the manual "check in all" task): one counts line, then the non-success rows
 * grouped by reason. Successful accounts are counted, never listed — a wall of
 * names is the noise this replaced, and the panel already shows the full log.
 * No trailing table: it duplicated the site names already present in the
 * reason lines and doubled the message height (user feedback: too long).
 */
export function buildCheckinSummaryMessage(
  results: Array<{ accountId?: number; username?: string | null; site?: string; result?: any }>,
) {
  let success = 0;
  const grouped: Record<'failed' | 'skipped', Map<string, string[]>> = {
    failed: new Map(),
    skipped: new Map(),
  };

  for (const item of results) {
    const result = item?.result;
    if (result && result.success && result.status !== 'skipped' && !result.skipped) {
      success += 1;
      continue;
    }
    const bucket = result?.status === 'skipped' || result?.skipped ? 'skipped' : 'failed';
    const reason = String(result?.message || (bucket === 'skipped' ? '已跳过' : '签到失败')).trim().slice(0, 80);
    const sites = grouped[bucket].get(reason) || [];
    const site = String(item?.site || 'unknown');
    if (!sites.includes(site)) sites.push(site);
    grouped[bucket].set(reason, sites);
  }

  const skipped = [...grouped.skipped.values()].reduce((total, sites) => total + sites.length, 0);
  const failed = [...grouped.failed.values()].reduce((total, sites) => total + sites.length, 0);

  // Layout rule: counts in one plain-text line, then one plain-text line per
  // (label, reason) pair listing its sites (collapsed beyond three). Lines are
  // joined with hard breaks (two trailing spaces) because DingTalk ignores
  // bare \n but respects markdown hard breaks.
  const reasonParts: string[] = [];
  const header = `签到汇总:成功 ${success} / 跳过 ${skipped} / 失败 ${failed}`;
  const renderGroup = (label: string, reasons: Map<string, string[]>) => {
    if (reasons.size === 0) return;
    const entries = [...reasons.entries()].slice(0, 5);
    for (const [reason, sites] of entries) {
      const shown = sites.slice(0, 3).join('、');
      const rest = sites.length > 3 ? `等 ${sites.length} 个站点` : '';
      reasonParts.push(`${label}:${shown}${rest}(${reason})`);
    }
    if (reasons.size > entries.length) reasonParts.push(`${label}:另有 ${reasons.size - entries.length} 类原因,详见签到日志`);
  };

  renderGroup('失败', grouped.failed);
  renderGroup('跳过', grouped.skipped);

  return [header, ...reasonParts].join('  \n');
}

async function tryAutoRelogin(account: any, site: any): Promise<string | null> {
  const adapter = getAdapter(site.platform);
  if (!adapter) return null;

  const relogin = getAutoReloginConfig(account.extraConfig);
  if (!relogin) return null;

  const password = decryptAccountPassword(relogin.passwordCipher);
  if (!password) return null;

  const result = await withAccountProxyOverride(
    resolveProxyUrlFromExtraConfig(account.extraConfig),
    () => adapter.login(site.url, relogin.username, password),
  );
  if (!result.success || !result.accessToken) return null;

  await db.update(schema.accounts)
    .set({
      accessToken: result.accessToken,
      updatedAt: new Date().toISOString(),
      status: account.status === 'expired' ? 'active' : account.status,
    })
    .where(eq(schema.accounts.id, account.id))
    .run();

  return result.accessToken;
}

export async function checkinAccount(accountId: number, options?: {
  skipEvent?: boolean;
  scheduleMode?: 'cron' | 'interval';
  source?: 'scheduled' | 'manual';
}) {
  const existing = accountCheckinInFlight.get(accountId);
  if (existing) return existing;
  const pending = performCheckinAccount(accountId, options).finally(() => {
    if (accountCheckinInFlight.get(accountId) === pending) accountCheckinInFlight.delete(accountId);
  });
  accountCheckinInFlight.set(accountId, pending);
  return pending;
}
const accountCheckinInFlight = new Map<number, Promise<unknown>>();

async function performCheckinAccount(accountId: number, options?: {
  skipEvent?: boolean;
  scheduleMode?: 'cron' | 'interval';
  source?: 'scheduled' | 'manual';
}) {

  const rows = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .all();

  if (rows.length === 0) return { success: false, message: 'account not found' };

  const account = rows[0].accounts;
  const site = rows[0].sites;

  if (isSiteDisabled(site.status)) {
    const createdAt = formatUtcSqlDateTime(new Date());
    setAccountRuntimeHealth(account.id, {
      state: 'disabled',
      reason: '\u7ad9\u70b9\u5df2\u7981\u7528',
      source: 'checkin',
    });
    await db.insert(schema.checkinLogs).values({
      accountId: account.id,
      status: 'skipped',
      message: 'site disabled',
      createdAt,
    }).run();

    if (!options?.skipEvent) {
      await db.insert(schema.events).values({
        type: 'checkin',
        title: 'checkin skipped',
        message: `${account.username || 'ID:' + accountId} @ ${site.name}: site disabled`,
        level: 'info',
        relatedId: accountId,
        relatedType: 'account',
        createdAt,
      }).run();
    }

    return {
      success: true,
      status: 'skipped' as const,
      skipped: true,
      reason: 'site_disabled',
      message: 'site disabled',
    };
  }

  const adapter = getAdapter(site.platform);
  let parsed: ReturnType<typeof parseSiteCheckinConfig>;
  try { parsed = parseSiteCheckinConfig(site.checkinConfig); }
  catch { return { success: false, status: 'failed' as const, message: '已保存的签到配置无效，请在站点签到设置中修正' }; }
  // Sub2API ships no native check-in and its adapter always reports
  // "not supported". Without a saved custom config there is nothing to call, so
  // skip silently instead of writing a failure row on every scheduled pass.
  if (!parsed && String(site.platform || '').toLowerCase() === 'sub2api') {
    return {
      success: false,
      status: 'skipped' as const,
      skipped: true,
      reason: 'unsupported',
      message: '该站点未配置签到接口（Sub2API 无原生签到）',
    };
  }
  if (parsed?.mode === 'disabled') return persistCustomCheckinOutcome(account, site, { success: false, outcome: 'inactive', message: '站点已停用自动签到' }, options);
  if (parsed?.mode === 'custom') {
    const customOutcome = await runCustomAccountCheckin(account, site, parsed, false);
    const persisted = await persistCustomCheckinOutcome(account, site, customOutcome, options);
    // Match native check-in behaviour: after a confirmed claim, refresh the
    // account balance so the site list balance column reflects the change.
    if (customOutcome.outcome === 'claimed' || customOutcome.outcome === 'already_done') {
      try { await refreshBalance(account.id); } catch { /* keep the check-in result */ }
    }
    return persisted;
  }
  if (!adapter) return { success: false, status: 'failed' as const, message: `unsupported platform: ${site.platform}` };

  const storedPlatformUserId = getPlatformUserIdFromExtraConfig(account.extraConfig);
  const guessedPlatformUserId = storedPlatformUserId
    ? undefined
    : guessPlatformUserIdFromUsername(account.username);
  const platformUserId = resolvePlatformUserId(account.extraConfig, account.username);

  const accountProxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
  // Check-in can require the original login session even when a derived
  // management token is valid for balance reads. Never substitute that token
  // for an available session; keep it only for legacy rows without one.
  let activeAccessToken = account.accessToken || getNewApiManagementTokenFromExtraConfig(account.extraConfig) || '';
  let result = await withAccountProxyOverride(accountProxyUrl,
    () => adapter.checkin(site.url, activeAccessToken, platformUserId));

  if (!result.success && shouldAttemptAutoRelogin(result.message)) {
    const refreshedAccessToken = await tryAutoRelogin(account, site);
    if (refreshedAccessToken) {
      activeAccessToken = refreshedAccessToken;
      result = await withAccountProxyOverride(accountProxyUrl,
        () => adapter.checkin(site.url, activeAccessToken, platformUserId));
    }
  }

  const isCloudflare = isCloudflareChallenge(result.message);
  const alreadyCheckedIn = isAlreadyCheckedInMessage(result.message);
  const unsupportedCheckin = isUnsupportedCheckinMessage(result.message);
  const manualVerificationRequired = isManualVerificationRequiredMessage(result.message);
  const manualVerificationMessage = '\u7ad9\u70b9\u5f00\u542f\u4e86 Turnstile \u6821\u9a8c\uff0c\u9700\u8981\u4eba\u5de5\u7b7e\u5230';
  const logMessage = manualVerificationRequired ? manualVerificationMessage : result.message;
  const effectiveSuccess = result.success || alreadyCheckedIn || unsupportedCheckin || manualVerificationRequired;
  const shouldRefreshBalance = result.success || alreadyCheckedIn;
  const directCheckinSuccess = result.success && !alreadyCheckedIn && !unsupportedCheckin;
  const shouldAdvanceLastCheckinAt = directCheckinSuccess || (alreadyCheckedIn && options?.scheduleMode !== 'interval');
  const normalizedStatus: CheckinExecutionStatus = effectiveSuccess
    ? ((unsupportedCheckin || manualVerificationRequired) ? 'skipped' : 'success')
    : 'failed';
  let logReward = result.reward;
  let rewardDetails: string | null = null;
  let refreshedBalanceInfo: Awaited<ReturnType<typeof refreshBalance>> | null = null;

  if (effectiveSuccess) {
    const healthState = (unsupportedCheckin || manualVerificationRequired) ? 'degraded' : 'healthy';
    const healthReason = unsupportedCheckin
      ? '\u7ad9\u70b9\u4e0d\u652f\u6301\u7b7e\u5230\u63a5\u53e3'
      : manualVerificationRequired
        ? manualVerificationMessage
      : (alreadyCheckedIn ? '\u4eca\u65e5\u5df2\u7b7e\u5230' : (result.message || '\u7b7e\u5230\u6210\u529f'));
    setAccountRuntimeHealth(account.id, {
      state: healthState,
      reason: healthReason,
      source: 'checkin',
    });

    const updates: Record<string, unknown> = {};
    if (shouldAdvanceLastCheckinAt) {
      updates.lastCheckinAt = new Date().toISOString();
    }
    if (!storedPlatformUserId && guessedPlatformUserId) {
      updates.extraConfig = mergeAccountExtraConfig(account.extraConfig, {
        platformUserId: guessedPlatformUserId,
      });
    }
    if (account.status === 'expired') {
      updates.status = 'active';
      updates.updatedAt = new Date().toISOString();
    }

    if (Object.keys(updates).length > 0) {
      await db.update(schema.accounts)
        .set(updates)
        .where(eq(schema.accounts.id, accountId))
        .run();
    }

    if (shouldRefreshBalance) {
      try {
        refreshedBalanceInfo = await refreshBalance(account.id);
      } catch {}
    }

    let parsedReward = parseCheckinRewardAmount(logReward) || parseCheckinRewardAmount(result.message);
    if (directCheckinSuccess && parsedReward <= 0) {
      const inferredReward = inferRewardFromBalanceDelta(account.balance, refreshedBalanceInfo?.balance);
      if (inferredReward > 0) {
        logReward = inferredReward.toString();
        parsedReward = inferredReward;
      }
    }
    if (directCheckinSuccess) {
      rewardDetails = JSON.stringify({ outcome: 'claimed', rawAmount: parsedReward > 0 ? parsedReward : null, unit: 'credit', normalizedAmount: parsedReward, aggregatable: parsedReward > 0 });
    }
  }

  const createdAt = formatUtcSqlDateTime(new Date());
  await db.insert(schema.checkinLogs).values({
    accountId: account.id,
    status: normalizedStatus,
    message: logMessage,
    reward: logReward,
    rewardDetails,
    createdAt,
  }).run();

  if (!options?.skipEvent) {
    await db.insert(schema.events).values({
      type: 'checkin',
      title: effectiveSuccess
        ? (normalizedStatus === 'skipped' ? 'checkin skipped' : 'checkin success')
        : (isCloudflare ? 'checkin failed (cloudflare challenge)' : 'checkin failed'),
      message: `${account.username || 'ID:' + accountId} @ ${site.name}: ${logMessage}`,
      level: effectiveSuccess ? 'info' : 'error',
      relatedId: accountId,
      relatedType: 'account',
      createdAt,
    }).run();
  }

  if (!effectiveSuccess) {
      // Only mark truly unhealthy for confirmed credential failures.
      // Transient issues (timeout, 5xx, network, Cloudflare) should degrade,
      // not mark the account as permanently dead — many sites recover on the
      // next scheduled checkin.
      const healthState = isTokenExpiredError({ message: result.message })
        ? 'unhealthy'
        : 'degraded';
      setAccountRuntimeHealth(account.id, {
        state: healthState,
        reason: result.message || '签到失败',
        source: 'checkin',
      });
    if (isTokenExpiredError({ message: result.message })) {
      await reportTokenExpired({
        accountId: account.id,
        siteId: site.id,
        username: account.username,
        siteName: site.name,
        detail: result.message,
      });
    }
  }

  return {
    ...result,
    success: effectiveSuccess,
    status: normalizedStatus,
    ...(normalizedStatus === 'skipped' ? { skipped: true } : {}),
  };
}

export async function checkinAll(
  options?: { accountIds?: number[]; scheduleMode?: 'cron' | 'interval'; source?: 'scheduled' | 'manual' },
): Promise<CheckinTaskResultItem[]> {
  const rows = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    // Disabling a connection only removes it from routing; the account keeps
    // checking in on schedule. Only the per-account check-in switch and the
    // site's own status decide whether a check-in runs.
    .where(eq(schema.accounts.checkinEnabled, true))
    .all();

  const scopedAccountIds = options?.accountIds ? new Set(options.accountIds) : null;
  const results: CheckinTaskResultItem[] = [];

  const grouped = new Map<number, typeof rows>();
  for (const row of rows) {
    if (scopedAccountIds && !scopedAccountIds.has(row.accounts.id)) continue;
    const siteId = row.sites.id;
    if (!grouped.has(siteId)) grouped.set(siteId, []);
    grouped.get(siteId)!.push(row);
  }

  const promises = Array.from(grouped.entries()).map(async ([_, siteRows]) => {
    for (const row of siteRows) {
      const r = await checkinAccount(row.accounts.id, {
        skipEvent: true,
        scheduleMode: options?.scheduleMode,
        source: options?.source ?? 'scheduled',
      });
      results.push({
        accountId: row.accounts.id,
        username: row.accounts.username,
        site: row.sites.name,
        result: r as CheckinTaskResultItem['result'],
      });
    }
  });

  await Promise.all(promises);

  return results;
}

/**
 * One entry of the `checkinAll` result list. The `result` payload is a
 * CheckinResult augmented by `checkinAccount` with `status`, `skipped`,
 * `reason` and other site-specific fields.
 */
export type CheckinTaskResultItem = {
  accountId: number;
  username: string | null;
  site: string;
  result: {
    success: boolean;
    message?: string;
    status?: string;
    skipped?: boolean;
    reason?: string;
    reward?: string;
    [key: string]: unknown;
  };
};
