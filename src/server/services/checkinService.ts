import { db, schema } from '../db/index.js';
import { getAdapter } from './platforms/index.js';
import type { CheckinResult, PlatformAdapter } from './platforms/base.js';
import { runPresetCheckin, parseCheckinDetection, type PresetExecution } from './checkinPresets/index.js';
import { detectSiteCheckin, hasCheckinSession } from './checkinDetectionService.js';
import { checkinDetectionLabels } from '../../shared/checkinDetection.js';
import { refreshSub2ApiManagedSessionSingleflight } from './sub2apiRefreshSingleflight.js';
import { eq, and } from 'drizzle-orm';
import { sendNotification } from './notifyService.js';
import { isCloudflareChallenge, isTokenExpiredError } from './alertRules.js';
import { reportTokenExpired } from './alertService.js';
import { refreshBalance } from './balanceService.js';
import { parseCheckinRewardAmount } from './checkinRewardParser.js';
import {
  getAutoReloginConfig,
  getSub2ApiAuthFromExtraConfig,
  getPlatformUserIdFromExtraConfig,
  guessPlatformUserIdFromUsername,
  mergeAccountExtraConfig,
  resolveProxyUrlFromExtraConfig,
  resolvePlatformUserId,
} from './accountExtraConfig.js';
import { decryptAccountPassword } from './accountCredentialService.js';
import { setAccountRuntimeHealth, type RuntimeHealthState } from './accountHealthService.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { withAccountProxyOverride } from './siteProxy.js';

type CheckinOutcome = {
  result: CheckinResult;
  logMessage: string;
  health: { state: RuntimeHealthState; reason: string };
  presetLog?: Pick<typeof schema.checkinLogs.$inferInsert, 'presetId' | 'rewardKind' | 'verificationState'>;
  refreshedBalance?: number;
} & (
  | { kind: 'disabled'; status: 'skipped' }
  | { kind: 'failed'; status: 'failed'; cloudflare: boolean; tokenExpired: boolean; detectionBlocked?: boolean }
  | {
    kind: 'claimed' | 'already_claimed' | 'unsupported' | 'manual_verification_required'
      | 'preset_disabled' | 'not_eligible' | 'preset_pending';
    status: 'success' | 'skipped';
    refreshBalance: boolean;
    advanceLastCheckinAt: boolean;
    inferReward: boolean;
    updateLegacyAccount: boolean;
  }
);

const REWARD_BALANCE_MAX_AGE_MS = 5 * 60_000;
const MANUAL_CHECKIN_MESSAGE = '站点开启了 Turnstile 校验，需要人工签到';

/** Describe a disabled site without making an upstream request. */
function disabledCheckinOutcome(): CheckinOutcome {
  const message = 'site disabled';
  return {
    kind: 'disabled',
    status: 'skipped',
    result: { success: true, message },
    logMessage: message,
    health: { state: 'disabled', reason: '站点已禁用' },
  };
}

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
  const text = message.toLowerCase();
  return (
    text.includes('invalid url (post /api/user/checkin)') ||
    (text.includes('http 404') && text.includes('/api/user/checkin')) ||
    text.includes('checkin endpoint not found') ||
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

/** Translate a legacy adapter reply into a check-in outcome and its side effects. */
function classifyLegacyCheckin(
  result: CheckinResult,
  scheduleMode?: 'cron' | 'interval',
): CheckinOutcome {
  const { message } = result;
  // Preserve the legacy first check, including errors for malformed adapter messages.
  const cloudflare = isCloudflareChallenge(message);
  const alreadyClaimed = isAlreadyCheckedInMessage(message);
  const unsupported = isUnsupportedCheckinMessage(message);
  const manual = isManualVerificationRequiredMessage(message);
  if (!result.success && !alreadyClaimed && !unsupported && !manual) {
    return {
      kind: 'failed',
      status: 'failed',
      result,
      logMessage: message,
      health: { state: 'unhealthy', reason: message || '签到失败' },
      cloudflare,
      tokenExpired: isTokenExpiredError({ message }),
    };
  }

  // Legacy messages can match multiple signals. Skip reasons take priority
  // for status and health, but must not change the old timing/reward rules.
  const kind = unsupported ? 'unsupported'
    : manual ? 'manual_verification_required'
      : alreadyClaimed ? 'already_claimed' : 'claimed';
  const directClaim = result.success && !alreadyClaimed && !unsupported;
  const skipped = unsupported || manual;
  const healthReason = unsupported ? '站点不支持签到接口'
    : manual ? MANUAL_CHECKIN_MESSAGE
      : alreadyClaimed ? '今日已签到' : (message || '签到成功');
  return {
    kind,
    status: skipped ? 'skipped' : 'success',
    result,
    logMessage: manual && !alreadyClaimed ? MANUAL_CHECKIN_MESSAGE : (alreadyClaimed ? '今日已签到' : message),
    health: { state: skipped ? 'degraded' : 'healthy', reason: healthReason },
    refreshBalance: result.success || alreadyClaimed,
    advanceLastCheckinAt: directClaim || (alreadyClaimed && scheduleMode !== 'interval'),
    inferReward: directClaim,
    updateLegacyAccount: true,
  };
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
 * Result of a successful automatic re-login.
 *
 * The access token alone is not enough: the login may also have reported the
 * authoritative `platformUserId`. Callers need it for the retry that follows,
 * and they need the merged `extraConfig` so their own later
 * `mergeAccountExtraConfig(account.extraConfig, ...)` writes do not put the
 * pre-login copy back and undo what was just persisted.
 */
type AutoReloginResult = {
  accessToken: string;
  platformUserId?: number;
  extraConfig?: string;
};

type CheckinAccountRecord = typeof schema.accounts.$inferSelect;
type CheckinSiteRecord = typeof schema.sites.$inferSelect;

async function tryAutoRelogin(
  account: CheckinAccountRecord,
  site: CheckinSiteRecord,
  adapter: PlatformAdapter,
): Promise<AutoReloginResult | null> {
  const relogin = getAutoReloginConfig(account.extraConfig);
  if (!relogin) return null;

  const password = decryptAccountPassword(relogin.passwordCipher);
  if (!password) return null;

  const result = await withAccountProxyOverride(
    resolveProxyUrlFromExtraConfig(account.extraConfig),
    () => adapter.login(site.url, relogin.username, password),
  );
  if (!result.success || !result.accessToken) return null;

  // Re-read after the network request: account settings may have changed while
  // login was in flight, and merging into the original snapshot would overwrite
  // those newer fields when the whole extraConfig value is persisted.
  const latestAccount = result.platformUserId
    ? await db.select({ extraConfig: schema.accounts.extraConfig })
      .from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get()
    : undefined;
  const reloginExtraConfig = result.platformUserId
    ? mergeAccountExtraConfig(
      latestAccount ? latestAccount.extraConfig : account.extraConfig,
      { platformUserId: result.platformUserId },
    )
    : undefined;

  await db.update(schema.accounts)
    .set({
      accessToken: result.accessToken,
      ...(reloginExtraConfig ? { extraConfig: reloginExtraConfig } : {}),
      updatedAt: new Date().toISOString(),
      status: account.status === 'expired' ? 'active' : account.status,
    })
    .where(eq(schema.accounts.id, account.id))
    .run();

  return {
    accessToken: result.accessToken,
    platformUserId: result.platformUserId,
    extraConfig: reloginExtraConfig,
  };
}

/** Run the adapter's check-in, retrying once if automatic re-login succeeds. */
async function runLegacyCheckin(account: CheckinAccountRecord, site: CheckinSiteRecord, adapter: PlatformAdapter) {
  let platformUserId = resolvePlatformUserId(account.extraConfig, account.username);

  const accountProxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
  let activeAccessToken = account.accessToken;
  let result = await withAccountProxyOverride(accountProxyUrl,
    () => adapter.checkin(site.url, activeAccessToken, platformUserId));

  if (!result.success && shouldAttemptAutoRelogin(result.message)) {
    const relogin = await tryAutoRelogin(account, site, adapter);
    if (relogin) {
      activeAccessToken = relogin.accessToken;
      // Adopt whatever the re-login reported before retrying, and refresh our
      // in-memory copy of extraConfig — the merge writes further down start from
      // `account.extraConfig`, so leaving the stale copy here would overwrite the
      // id tryAutoRelogin() just persisted.
      if (relogin.platformUserId) platformUserId = relogin.platformUserId;
      if (relogin.extraConfig) account.extraConfig = relogin.extraConfig;
      result = await withAccountProxyOverride(accountProxyUrl,
        () => adapter.checkin(site.url, activeAccessToken, platformUserId));
    }
  }

  return result;
}

/** Resolve the site's explicit setting and map the preset result without legacy text heuristics. */
async function resolvePresetOutcome(
  account: CheckinAccountRecord,
  site: CheckinSiteRecord,
  platform: string,
  scheduleMode?: 'cron' | 'interval',
): Promise<CheckinOutcome> {
  let setting = site.checkinPreset ?? 'auto';
  let execution: PresetExecution | { kind: 'preset_pending'; message: string };
  let attemptedPreset = false;
  let detectionBlocked = false;
  if (!hasCheckinSession(account)) {
    execution = { kind: 'not_eligible', message: '签到检测需要登录：签到需要会话凭据' };
  } else {
    let currentAccount = account;
    let refreshAttempted = false;
    const refreshSession = async (rejectedToken: string) => {
      if (refreshAttempted) return null;
      refreshAttempted = true;
      const latestSite = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
      if (!latestSite || latestSite.status === 'disabled' || latestSite.url !== site.url || latestSite.platform !== site.platform) return null;
      const latest = await readCurrentAccount();
      if (!latest) return null;
      // A background refresh may already have rotated this account's session.
      if (latest.accessToken.trim().replace(/^bearer\s+/i, '') !== rejectedToken.trim().replace(/^bearer\s+/i, '')) {
        currentAccount = latest;
        return latest.accessToken;
      }
      if (!getSub2ApiAuthFromExtraConfig(latest.extraConfig)?.refreshToken) return null;
      try {
        const refreshed = await refreshSub2ApiManagedSessionSingleflight({
          account: latest, site: latestSite, currentAccessToken: latest.accessToken, currentExtraConfig: latest.extraConfig,
        });
        currentAccount = { ...latest, ...refreshed };
        return refreshed.accessToken;
      } catch { return null; }
    };
    const readCurrentAccount = async (): Promise<CheckinAccountRecord | undefined> => {
      const latest = await db.select().from(schema.accounts).where(and(
        eq(schema.accounts.id, account.id), eq(schema.accounts.siteId, site.id),
      )).get();
      return latest && latest.status !== 'disabled' && hasCheckinSession(latest) ? latest : undefined;
    };
    let pending: typeof execution | undefined;
    if (setting === 'auto') {
      const detected = await detectSiteCheckin(site.id, { accountId: account.id, refreshSession });
      // A site edit during a probe must never authorize a claim on an obsolete target or setting.
      const latest = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
      if (!latest || latest.url !== site.url || latest.platform !== site.platform
        || latest.checkinPreset !== setting || latest.status === 'disabled') {
        pending = { kind: 'preset_pending', message: '签到检测期间站点设置已变更，请重试' };
      } else if (!detected.success) {
        pending = { kind: 'preset_pending', message: `签到检测未完成：${detected.error}` };
      } else if (detected.detection.state === 'matched') {
        setting = detected.detection.presetId;
      } else {
        detectionBlocked = detected.detection.state === 'blocked';
        pending = { kind: detectionBlocked ? 'failed' : 'preset_pending',
          message: checkinDetectionLabels[detected.detection.state] };
      }
    }
    attemptedPreset = !pending;
    const run = async (): Promise<PresetExecution> => {
      const latestAccount = await readCurrentAccount();
      if (!latestAccount) return { kind: 'preset_pending', message: '签到账号设置已变更，请重试' };
      currentAccount = latestAccount;
      const accountProxyUrl = resolveProxyUrlFromExtraConfig(currentAccount.extraConfig);
      return runPresetCheckin({
        presetId: setting, platform, site, accessToken: currentAccount.accessToken, accountProxyUrl,
        refreshSession,
        async canSubmitClaim() {
          const authorized = await db.select().from(schema.accounts)
            .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
            .where(and(eq(schema.accounts.id, account.id), eq(schema.sites.id, site.id))).get();
          const latest: CheckinSiteRecord | undefined = authorized?.sites;
          const credential: CheckinAccountRecord | undefined = authorized?.accounts;
          if (!latest || latest.status === 'disabled' || latest.url !== site.url || latest.platform !== site.platform
            || latest.checkinPreset !== site.checkinPreset || latest.proxyUrl !== site.proxyUrl
            || latest.useSystemProxy !== site.useSystemProxy || latest.customHeaders !== site.customHeaders
            || latest.customHeadersOverrideRequestHeaders !== site.customHeadersOverrideRequestHeaders
            || !credential || credential.status === 'disabled' || !hasCheckinSession(credential)
            || credential.accessToken !== currentAccount.accessToken
            || resolveProxyUrlFromExtraConfig(credential.extraConfig) !== accountProxyUrl
            || ((!!scheduleMode || account.checkinEnabled) && !credential.checkinEnabled)) return false;
          if (latest.checkinPreset !== 'auto') return latest.checkinPreset === setting;
          const detection = parseCheckinDetection(latest.checkinDetection, latest.platform);
          return detection?.state === 'matched' && detection.presetId === setting;
        },
      });
    };
    execution = pending ?? await run();
    // Only a pre-claim mismatch can re-enter the engine; claim failures never do.
    if ('failureCode' in execution && execution.failureCode === 'preset_mismatch' && site.checkinPreset === 'auto') {
      const redetected = await detectSiteCheckin(site.id, { force: true, accountId: account.id, refreshSession });
      const latest = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
      if (latest && latest.url === site.url && latest.platform === site.platform
        && latest.checkinPreset === 'auto' && latest.status !== 'disabled' && redetected.success) {
        if (redetected.detection.state === 'matched') {
          setting = redetected.detection.presetId;
          execution = await run();
        } else {
          const state = redetected.detection.state;
          detectionBlocked = state === 'blocked';
          attemptedPreset = false;
          execution = { kind: detectionBlocked ? 'failed' : 'preset_pending', message: checkinDetectionLabels[state] };
        }
      }
    }
  }

  const { kind, message } = execution;
  const presetLog = attemptedPreset ? {
    presetId: setting,
    rewardKind: 'rewardKind' in execution ? execution.rewardKind : undefined,
    verificationState: 'verificationState' in execution ? execution.verificationState : undefined,
  } : undefined;
  if (kind === 'failed') {
    return {
      kind,
      status: 'failed',
      result: { success: false, message, ...('failureCode' in execution && execution.failureCode ? { reason: execution.failureCode } : {}) },
      logMessage: message,
      health: { state: 'unhealthy', reason: message },
      cloudflare: false,
      tokenExpired: false,
      detectionBlocked,
      presetLog,
    };
  }

  const success = kind === 'claimed' || kind === 'already_claimed';
  return {
    kind: kind === 'disabled' ? 'preset_disabled' : kind,
    status: success ? 'success' : 'skipped',
    result: { success: true, message, ...(execution.kind === 'claimed' ? { reward: String(execution.reward) } : {}) },
    logMessage: message,
    health: { state: presetLog?.verificationState === 'unverified' ? 'degraded' : success ? 'healthy' : 'degraded',
      reason: presetLog?.verificationState === 'unverified' ? '奖励未验证' : success ? '签到正常' : message },
    presetLog,
    refreshedBalance: 'refreshedBalance' in execution ? execution.refreshedBalance : undefined,
    // Preset balance reads are origin-pinned; do not use legacy refresh or reward heuristics.
    refreshBalance: false,
    advanceLastCheckinAt: kind === 'claimed' || (kind === 'already_claimed' && scheduleMode !== 'interval'),
    inferReward: false,
    updateLegacyAccount: false,
  };
}

export async function checkinAccount(accountId: number, options?: { skipEvent?: boolean; scheduleMode?: 'cron' | 'interval' }) {
  const rows = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .all();

  if (rows.length === 0) return { success: false, message: 'account not found' };

  const { accounts: account, sites: site } = rows[0];
  let outcome: CheckinOutcome;
  if (isSiteDisabled(site.status)) {
    outcome = disabledCheckinOutcome();
  } else {
    const adapter = getAdapter(site.platform);
    if (!adapter) return { success: false, status: 'failed' as const, message: `unsupported platform: ${site.platform}` };

    if (!adapter.supportsCheckinPresets) {
      outcome = classifyLegacyCheckin(await runLegacyCheckin(account, site, adapter), options?.scheduleMode);
    } else if (site.checkinPreset === 'none') {
      const message = '该站点已关闭签到';
      outcome = {
        kind: 'preset_disabled',
        status: 'skipped',
        result: { success: true, message },
        logMessage: message,
        health: { state: 'degraded', reason: message },
        refreshBalance: false,
        advanceLastCheckinAt: false,
        inferReward: false,
        updateLegacyAccount: false,
      };
    } else {
      outcome = await resolvePresetOutcome(account, site, adapter.platformName, options?.scheduleMode);
    }
  }

  const { result, logMessage, status } = outcome;
  // Keep the legacy timestamp for disabled sites: capture it before the health update.
  const disabledCreatedAt = outcome.kind === 'disabled' ? formatUtcSqlDateTime(new Date()) : undefined;
  let logReward = result.reward;
  if (outcome.kind !== 'failed') {
    setAccountRuntimeHealth(account.id, { ...outcome.health, source: 'checkin' });
  }

  if (outcome.kind !== 'failed' && outcome.kind !== 'disabled') {
    const updates: Record<string, unknown> = {};
    if (outcome.refreshedBalance !== undefined) {
      updates.balance = outcome.refreshedBalance;
      updates.quota = outcome.refreshedBalance;
      updates.lastBalanceRefresh = new Date().toISOString();
    }
    if (outcome.advanceLastCheckinAt) {
      updates.lastCheckinAt = new Date().toISOString();
    }
    if (outcome.updateLegacyAccount) {
      // A re-login may already have persisted the authoritative id.
      if (!getPlatformUserIdFromExtraConfig(account.extraConfig)) {
        const guessedPlatformUserId = guessPlatformUserIdFromUsername(account.username);
        if (guessedPlatformUserId) {
          updates.extraConfig = mergeAccountExtraConfig(account.extraConfig, {
            platformUserId: guessedPlatformUserId,
          });
        }
      }
      if (account.status === 'expired') {
        updates.status = 'active';
        updates.updatedAt = new Date().toISOString();
      }
    }

    if (Object.keys(updates).length > 0) {
      await db.update(schema.accounts)
        .set(updates)
        .where(eq(schema.accounts.id, accountId))
        .run();
    }

    let refreshedBalanceInfo: Awaited<ReturnType<typeof refreshBalance>> | null = null;
    if (outcome.refreshBalance) {
      try {
        refreshedBalanceInfo = await refreshBalance(account.id);
      } catch {}
    }

    if (outcome.inferReward && !(parseCheckinRewardAmount(logReward) || parseCheckinRewardAmount(result.message))) {
      const balanceAge = Date.now() - Date.parse(account.lastBalanceRefresh ?? '');
      const inferredReward = balanceAge >= 0 && balanceAge <= REWARD_BALANCE_MAX_AGE_MS
        ? inferRewardFromBalanceDelta(account.balance, refreshedBalanceInfo?.balance)
        : 0;
      if (inferredReward > 0) logReward = inferredReward.toString();
    }
  }

  const createdAt = disabledCreatedAt ?? formatUtcSqlDateTime(new Date());
  const success = status !== 'failed';
  const label = `${account.username || 'ID:' + accountId} @ ${site.name}`;
  await db.insert(schema.checkinLogs).values({
    accountId: account.id,
    status,
    message: logMessage,
    reward: logReward,
    ...outcome.presetLog,
    createdAt,
  }).run();

  if (!options?.skipEvent) {
    await db.insert(schema.events).values({
      type: 'checkin',
      title: outcome.kind === 'failed' && outcome.cloudflare
        ? 'checkin failed (cloudflare challenge)' : `checkin ${status}`,
      message: `${label}: ${logMessage}`,
      level: success ? 'info' : 'error',
      relatedId: accountId,
      relatedType: 'account',
      createdAt,
    }).run();
  }

  if (outcome.presetLog?.verificationState === 'unverified') {
    await sendNotification('签到奖励未验证', `${label}：${outcome.presetLog.presetId} 报告奖励 ${logReward}，未确认余额增加`, 'warning');
  }

  if (outcome.kind === 'failed') {
    setAccountRuntimeHealth(account.id, { ...outcome.health, source: 'checkin' });
    if (outcome.tokenExpired) {
      await reportTokenExpired({
        accountId: account.id,
        username: account.username,
        siteName: site.name,
        detail: result.message,
      });
    }

    const message = `${label}: ${result.message}`;
    if (outcome.cloudflare) {
      await sendNotification('Cloudflare challenge', message, 'warning');
    }
    if (!outcome.detectionBlocked) await sendNotification('checkin failed', message, 'error');
  }

  return {
    ...result,
    success,
    status,
    ...(status === 'skipped' ? { skipped: true } : {}),
    ...(outcome.kind === 'disabled' ? { reason: 'site_disabled' } : {}),
  };
}

export async function checkinAll(options?: { accountIds?: number[]; scheduleMode?: 'cron' | 'interval' }) {
  const rows = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(
      and(
        eq(schema.accounts.checkinEnabled, true),
        eq(schema.accounts.status, 'active'),
      ),
    )
    .all();

  const scopedAccountIds = options?.accountIds ? new Set(options.accountIds) : null;
  const results: Array<{ accountId: number; username: string | null; site: string; result: Awaited<ReturnType<typeof checkinAccount>> }> = [];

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
      });
      results.push({
        accountId: row.accounts.id,
        username: row.accounts.username,
        site: row.sites.name,
        result: r,
      });
    }
  });

  await Promise.all(promises);
  if (results.length > 0) {
    const success = results.filter(({ result }) => 'status' in result && result.status === 'success').length;
    const skipped = results.filter(({ result }) => 'status' in result && result.status === 'skipped').length;
    const failed = results.length - success - skipped;
    try {
    await db.insert(schema.events).values({
      type: 'checkin',
      title: 'checkin summary',
      message: `签到批次完成：总计 ${results.length}，成功 ${success}，跳过 ${skipped}，失败 ${failed}`,
      level: failed > 0 ? 'warning' : 'info',
      relatedType: 'account',
      createdAt: formatUtcSqlDateTime(new Date()),
    }).run();
    } catch { console.warn('[checkin] summary event persistence failed'); }
  }
  return results;
}
