import { createHmac, randomBytes } from 'node:crypto';
import type { CheckinRetryTarget } from '../../shared/checkinAdminContracts.js';
import { canRetryCheckin, checkinLogIdentity } from './checkinLogService.js';
import { AccountUpdateConflictError } from './accountIdentityTransaction.js';
import { hideCredentialEchoes } from './credentialDisplayText.js';
import { tryAutoRelogin } from './accountAutoRelogin.js';
import { backgroundErrorSummary } from '../shared/errors.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { db, schema } from '../db/index.js';
import { insertEvent } from './eventStore.js';
import { matchesSiteSnapshot, withUnchangedSite } from './siteWriteScope.js';
import { captureProxySourceSnapshot } from './proxySourceSnapshot.js';
import { getAdapter } from './platforms/index.js';
import { usesNewApiAccessToken } from './platforms/newApiProtocol.js';
import type { CheckinResult, PlatformAdapter } from './platforms/base.js';
import { runPresetCheckin, parseCheckinDetection, type PresetExecution } from './checkinPresets/index.js';
import { detectSiteCheckin, hasCheckinSession } from './checkinDetectionService.js';
import { checkinDetectionLabels } from '../../shared/checkinDetection.js';
import { refreshSub2ApiManagedSessionSingleflight } from './sub2apiRefreshSingleflight.js';
import { eq, and, inArray, sql } from 'drizzle-orm';
import { sendNotification } from './notifyService.js';
import {
  isAlreadyCheckedInMessage,
  isCloudflareChallenge,
  isCloudflareTunnelError,
  checkinVerificationKind,
  isCheckinUserMismatch,
  MANUAL_CHECKIN_MESSAGES,
  isTokenExpiredError,
  isUnsupportedCheckinMessage,
} from './alertRules.js';
import { recordTokenExpired } from './alertService.js';
import { refreshBalance } from './balanceService.js';
import { readCheckinMessageReward, readCheckinRewardAmount } from './checkinRewardParser.js';
import {
  getSub2ApiAuthFromExtraConfig,
  getPlatformUserIdFromExtraConfig,
  guessPlatformUserIdFromUsername,
  mergeAccountExtraConfig,
  readBoundPlatformUserId,
  resolveProxyUrlFromExtraConfig,
  resolvePlatformUserId,
} from './accountExtraConfig.js';
import { setAccountRuntimeHealth, type RuntimeHealthState } from './accountHealthService.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { normalizeSiteUrl, withAccountProxyOverride } from './siteProxy.js';

const SESSION_CHANGED_MESSAGE = '签到期间站点或账号设置已变更，请重试';
type CheckinHealth = { state: RuntimeHealthState; reason: string };
type CheckinOutcome = {
  result: CheckinResult & { reason?: string };
  logMessage: string;
  presetLog?: Pick<typeof schema.checkinLogs.$inferInsert, 'presetId' | 'rewardKind' | 'verificationState'>;
  refreshedBalance?: number;
} & (
  | { kind: 'disabled'; status: 'skipped'; health: CheckinHealth }
  | { kind: 'session_changed'; status: 'failed' | 'success' }
  | { kind: 'failed'; status: 'failed'; health: CheckinHealth; cloudflare: boolean; tokenExpired: boolean; detectionBlocked?: boolean }
  | {
    kind: 'claimed' | 'already_claimed' | 'unsupported' | 'manual_verification_required'
      | 'preset_disabled' | 'not_eligible' | 'preset_pending';
    status: 'success' | 'skipped';
    health: CheckinHealth;
    refreshBalance: boolean;
    advanceLastCheckinAt: boolean;
    inferReward: boolean;
    updateLegacyAccount: boolean;
    credentialVerified?: boolean;
  }
);

const REWARD_BALANCE_MAX_AGE_MS = 5 * 60_000;

/** Describe a disabled site without making an upstream request. */
function disabledCheckinOutcome(): CheckinOutcome {
  const message = '站点已禁用';
  return {
    kind: 'disabled',
    status: 'skipped',
    result: { success: true, message },
    logMessage: message,
    health: { state: 'disabled', reason: '站点已禁用' },
  };
}

/** Translate a legacy adapter reply into a check-in outcome and its side effects. */
function classifyLegacyCheckin(
  { claimState, ...result }: CheckinResult,
  scheduleMode?: 'cron' | 'interval',
): CheckinOutcome {
  const { message } = result;
  // Preserve the legacy first check, including errors for malformed adapter messages.
  const cloudflare = isCloudflareChallenge(message);
  const alreadyClaimed = isAlreadyCheckedInMessage(message, claimState ? 'confirmed' : 'legacy');
  const tokenExpired = !result.success && isTokenExpiredError({ message });
  // 凭据失效、被 Cloudflare 拦下或站点隧道不通时要提醒用户处理，不能因为消息里提到不支持签到就跳过。
  const unsupported = !result.success && !tokenExpired && !cloudflare
    && !isCloudflareTunnelError(message) && isUnsupportedCheckinMessage(message);
  const verification = checkinVerificationKind(message);
  const manual = verification && (!result.success || verification === 'Turnstile')
    ? MANUAL_CHECKIN_MESSAGES[verification] : undefined;
  if (!result.success && !alreadyClaimed && !unsupported && !manual) {
    return {
      kind: 'failed',
      status: 'failed',
      result: claimState === 'unconfirmed' ? { ...result, reason: 'unconfirmed' } : result,
      logMessage: message,
      health: { state: 'unhealthy', reason: message || '签到失败' },
      cloudflare,
      tokenExpired,
    };
  }

  // Legacy messages can match multiple signals. Skip reasons take priority
  // for status and health, but must not change the old timing/reward rules.
  const kind = unsupported ? 'unsupported'
    : manual ? 'manual_verification_required'
      : alreadyClaimed ? 'already_claimed' : 'claimed';
  const directClaim = result.success && !alreadyClaimed && !unsupported;
  const skipped = unsupported || !!manual;
  const healthReason = unsupported ? (message === '站点未开启签到' ? message : '站点不支持签到接口')
    : manual ?? (alreadyClaimed ? '今日已签到' : (message || '签到成功'));
  return {
    kind,
    status: skipped ? 'skipped' : 'success',
    result,
    logMessage: manual && !alreadyClaimed ? manual : (alreadyClaimed ? '今日已签到' : message),
    health: { state: skipped ? 'degraded' : 'healthy', reason: healthReason },
    refreshBalance: result.success || alreadyClaimed,
    advanceLastCheckinAt: directClaim || (alreadyClaimed && scheduleMode !== 'interval'),
    inferReward: directClaim && claimState !== 'confirmed_by_status',
    updateLegacyAccount: true,
    // 跳过签到不能证明凭据有效，只有签到成功或今天已签到才能恢复过期的连接。
    credentialVerified: result.success || alreadyClaimed,
  };
}

function shouldAttemptAutoRelogin(message?: string | null): boolean {
  if (!message || isCheckinUserMismatch(message) || checkinVerificationKind(message)) return false;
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

type CheckinAccountRecord = typeof schema.accounts.$inferSelect;
type CheckinSiteRecord = typeof schema.sites.$inferSelect;
function checkinRedactor(account: CheckinAccountRecord, activeAccessToken?: string) {
  return hideCredentialEchoes(account.accessToken, account.apiToken, activeAccessToken,
    getSub2ApiAuthFromExtraConfig(account.extraConfig)?.refreshToken);
}

function checkinDisplayNames(account: CheckinAccountRecord, site: CheckinSiteRecord) {
  const hide = checkinRedactor(account);
  return { username: account.username && hide(account.username), siteName: hide(site.name) };
}

type CheckinOptions = {
  skipEvent?: boolean;
  scheduleMode?: 'cron' | 'interval';
  trigger?: 'manual' | 'batch';
  expectedTarget?: string | null;
  retryTarget?: CheckinRetryTarget;
};
function checkinTrigger(options?: CheckinOptions) {
  // 旧调用只传 scheduleMode 表示定时任务，单连接路由显式声明手动触发。
  return options?.trigger ?? (options?.scheduleMode ? 'batch' : 'manual');
}
type CheckinAttempt = {
  trigger: 'manual' | 'batch';
  retryTarget?: CheckinRetryTarget;
  scheduleMode?: CheckinOptions['scheduleMode'];
  claimPermitted?: boolean;
  blockedBy?: ClaimContext;
};
type ClaimContext = { account: CheckinAccountRecord; site: CheckinSiteRecord };
type CheckinReceipt = CheckinOutcome['result'] & {
  status: CheckinOutcome['status'];
  skipped?: boolean;
};
type AccountCheckinEvent = {
  accountId: number;
  identityRevision: number;
  success: boolean;
  title: string;
  message: string;
  createdAt: string;
};
type CheckinTask = Promise<{
  receipt: CheckinReceipt;
  blockedBy?: ClaimContext;
  notSubmitted?: boolean;
  notifications?: Promise<void>;
  deferredEvent?: AccountCheckinEvent;
  eventWrite?: Promise<void>;
}>;
type PendingClaim = { accountId: number; task: CheckinTask };
type BoundCheckin = {
  userId: number | undefined;
  reserveClaim: () => boolean;
  shared?: PendingClaim;
};

function claimSettings(site: CheckinSiteRecord, accessToken: string, accountProxyUrl: string | null) {
  return [site.checkinPreset, site.proxyUrl, site.useSystemProxy, site.customHeaders,
    site.customHeadersOverrideRequestHeaders, accessToken, accountProxyUrl];
}

function matchesClaimSettings(
  current: ClaimContext, site: CheckinSiteRecord, accessToken: string, accountProxyUrl: string | null,
) {
  const expected = claimSettings(site, accessToken, accountProxyUrl);
  return claimSettings(current.site, current.account.accessToken, resolveProxyUrlFromExtraConfig(current.account.extraConfig))
    .every((value, index) => value === expected[index]);
}

// 任务可被查询。会话、代理和请求头只参与进程内比较，不能出现在去重键里。
const checkinTargetSecret = randomBytes(32);
function checkinTargetKeys(account: CheckinAccountRecord, site: CheckinSiteRecord) {
  const digest = (fields: unknown[]) => createHmac('sha256', checkinTargetSecret).update(JSON.stringify(fields)).digest('hex');
  const identityKey = digest([
    account.id, account.identityRevision, site.id, site.platform, site.url,
    usesNewApiAccessToken(site.platform, account.accessToken) && readBoundPlatformUserId(account.extraConfig),
  ]);
  const key = digest([
    identityKey, account.status === 'disabled', account.checkinEnabled, site.status,
    ...claimSettings(site, account.accessToken, resolveProxyUrlFromExtraConfig(account.extraConfig)),
  ]);
  return { identityKey, key };
}

type TargetSource = { accounts: CheckinAccountRecord; sites: CheckinSiteRecord; retryTarget?: CheckinRetryTarget };

// 一次联查得到历史和实际要执行的身份，避免先检查旧日志、再按账号编号取到新身份。
async function readRetrySources(targets: CheckinRetryTarget[]): Promise<TargetSource[]> {
  const byLog = new Map(targets.map(target => [target.logId, target]));
  const rows: Array<TargetSource & { log: typeof schema.checkinLogs.$inferSelect }> = await db
    .select({ log: schema.checkinLogs, accounts: schema.accounts, sites: schema.sites })
    .from(schema.checkinLogs)
    .innerJoin(schema.accounts, eq(schema.checkinLogs.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(inArray(schema.checkinLogs.id, [...byLog.keys()])).orderBy(schema.accounts.id).all();
  return rows.flatMap(({ log, accounts, sites }) => {
    const retryTarget = byLog.get(log.id);
    if (!retryTarget || retryTarget.accountId !== accounts.id || retryTarget.identityRevision !== accounts.identityRevision
      || !canRetryCheckin(log, checkinLogIdentity(log.identitySnapshot), accounts, sites)) return [];
    return [{ accounts, sites, retryTarget }];
  });
}

function staleRetry(): CheckinReceipt {
  return { success: false, status: 'skipped', skipped: true, reason: 'stale_retry', message: '这条记录已无法重试，请刷新核实' };
}

/** 状态读取可能跨越一次换绑或设置变更，提交前统一复核当前连接和站点。 */
async function canSubmitCheckin(
  account: CheckinAccountRecord,
  site: CheckinSiteRecord,
  accessToken: string,
  accountProxyUrl: string | null,
  attempt: CheckinAttempt,
  checkTarget?: (current: ClaimContext) => boolean,
) {
  const authorized = attempt.retryTarget ? (await readRetrySources([attempt.retryTarget]))[0] : await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(eq(schema.accounts.id, account.id), eq(schema.sites.id, site.id))).get();
  const latest: CheckinSiteRecord | undefined = authorized?.sites;
  const credential: CheckinAccountRecord | undefined = authorized?.accounts;
  // 未请求许可与明确拦截不同。适配器可能多次询问，一旦放行过，后续拦截就不能再证明未提交。
  attempt.claimPermitted ??= false;
  if (!latest || latest.status === 'disabled' || !matchesSiteSnapshot(latest, site)
    || !credential || credential.identityRevision !== account.identityRevision
    || credential.status === 'disabled' || !hasCheckinSession(credential)) return false;
  const current = { site: latest, account: credential };
  if (!matchesClaimSettings(current, site, accessToken, accountProxyUrl)
    || (!credential.checkinEnabled && (attempt.trigger === 'batch' || account.checkinEnabled))
    || (checkTarget && !checkTarget(current))) {
    if (!attempt.claimPermitted) attempt.blockedBy = current;
    return false;
  }
  attempt.claimPermitted = true;
  attempt.blockedBy = undefined;
  return true;
}

/** 只使用已绑定的 ID，回执不明确时不自动重登再提交。 */
async function runBoundCheckin(
  account: CheckinAccountRecord,
  site: CheckinSiteRecord,
  adapter: PlatformAdapter,
  bound: BoundCheckin,
  attempt: CheckinAttempt,
) {
  const { userId } = bound;
  const accountProxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
  const canSubmitClaim = () => canSubmitCheckin(account, site, account.accessToken, accountProxyUrl, attempt,
    current => readBoundPlatformUserId(current.account.extraConfig) === userId && bound.reserveClaim());
  return withAccountProxyOverride(accountProxyUrl, () => adapter.checkin(site.url, account.accessToken, userId, canSubmitClaim));
}

/** Run the adapter's check-in, retrying once if automatic re-login succeeds. */
async function runLegacyCheckin(
  account: CheckinAccountRecord,
  site: CheckinSiteRecord,
  adapter: PlatformAdapter,
  attempt: CheckinAttempt,
) {
  let platformUserId = resolvePlatformUserId(account.extraConfig, account.username);

  const accountProxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
  let activeAccessToken = account.accessToken;
  // 旧会话同样先读状态再提交。重登会更换凭据，两次都要在实际提交前按当前会话复核。
  const canSubmitClaim = () => canSubmitCheckin(account, site, activeAccessToken, accountProxyUrl, attempt);
  const checkin = () => withAccountProxyOverride(accountProxyUrl,
    () => adapter.checkin(site.url, activeAccessToken, platformUserId, canSubmitClaim));
  let result = await checkin();

  if (!result.success && (!result.claimState || result.claimState === 'not_accepted') && shouldAttemptAutoRelogin(result.message)) {
    const relogin = await tryAutoRelogin(account, site, adapter);
    if (relogin) {
      activeAccessToken = relogin.accessToken;
      // Adopt whatever the re-login reported before retrying, and refresh our
      // in-memory copy of extraConfig — the merge writes further down start from
      // `account.extraConfig`, so leaving the stale copy here would overwrite the
      // id tryAutoRelogin() just persisted.
      if (relogin.platformUserId) platformUserId = relogin.platformUserId;
      if (relogin.extraConfig) account.extraConfig = relogin.extraConfig;
      result = await checkin();
    }
  }

  return { result, activeAccessToken };
}

/** Resolve the site's explicit setting and map the preset result without legacy text heuristics. */
async function resolvePresetOutcome(
  account: CheckinAccountRecord,
  site: CheckinSiteRecord,
  platform: string,
  attempt: CheckinAttempt,
): Promise<CheckinOutcome> {
  let setting = site.checkinPreset;
  let execution: PresetExecution | { kind: 'preset_pending'; message: string };
  let attemptedPreset = false;
  let detectionBlocked = false;
  let sessionConflict: AccountUpdateConflictError | undefined;
  if (!hasCheckinSession(account)) {
    execution = { kind: 'not_eligible', message: '签到检测需要登录：签到需要会话凭据' };
  } else {
    let currentAccount = account;
    let refreshAttempted = false;
    const refreshSession = async (rejectedToken: string) => {
      if (refreshAttempted) return null;
      refreshAttempted = true;
      const latestSite = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
      if (!latestSite || !matchesSiteSnapshot(latestSite, site)) {
        sessionConflict = new AccountUpdateConflictError(SESSION_CHANGED_MESSAGE);
        throw sessionConflict;
      }
      if (latestSite.status === 'disabled') return null;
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
      } catch (error) {
        if (error instanceof AccountUpdateConflictError) {
          sessionConflict = error;
          throw error;
        }
        console.warn(`[checkin] 账号 #${account.id} 的会话刷新失败`, backgroundErrorSummary(error));
        return null;
      }
    };
    const readCurrentAccount = async (): Promise<CheckinAccountRecord | undefined> => {
      const latest = await db.select().from(schema.accounts).where(and(
        eq(schema.accounts.id, account.id), eq(schema.accounts.siteId, site.id), eq(schema.accounts.identityRevision, account.identityRevision),
      )).get();
      return latest && latest.status !== 'disabled' && hasCheckinSession(latest) ? latest : undefined;
    };
    let pending: typeof execution | undefined;
    if (setting === 'auto') {
      const detected = await detectSiteCheckin(site.id, { accountId: account.id, expectedIdentityRevision: account.identityRevision, refreshSession });
      // A site edit during a probe must never authorize a claim on an obsolete target or setting.
      const latest = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
      if (!latest || !matchesSiteSnapshot(latest, site)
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
      const matchesPreset = ({ site: latest }: ClaimContext) => {
        if (sessionConflict) return false;
        if (latest.checkinPreset !== 'auto') return latest.checkinPreset === setting;
        const detection = parseCheckinDetection(latest.checkinDetection, latest.platform);
        return detection?.state === 'matched' && detection.presetId === setting;
      };
      return runPresetCheckin({
        presetId: setting, platform, site, accessToken: currentAccount.accessToken, accountProxyUrl,
        refreshSession,
        canSubmitClaim: () => canSubmitCheckin(account, site, currentAccount.accessToken, accountProxyUrl, attempt, matchesPreset),
      });
    };
    execution = pending ?? await run();
    // Only a pre-claim mismatch can re-enter the engine; claim failures never do.
    if ('failureCode' in execution && execution.failureCode === 'preset_mismatch' && site.checkinPreset === 'auto') {
      const redetected = await detectSiteCheckin(site.id, { force: true, accountId: account.id, expectedIdentityRevision: account.identityRevision, refreshSession });
      const latest = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
      if (latest && matchesSiteSnapshot(latest, site)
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
  const success = kind === 'claimed' || kind === 'already_claimed';
  if (sessionConflict && !success) throw sessionConflict;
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

  const receipt = {
    result: { success: true, message, ...(execution.kind === 'claimed' ? { reward: String(execution.reward) } : {}) },
    logMessage: message,
    presetLog,
  };
  // 领取已确认，核验期间的冲突只影响连接写入，不能撤销原身份的回执。
  if (sessionConflict) return { ...receipt, kind: 'session_changed', status: 'success' };
  return {
    ...receipt,
    kind: kind === 'disabled' ? 'preset_disabled' : kind,
    status: success ? 'success' : 'skipped',
    health: { state: presetLog?.verificationState === 'unverified' ? 'degraded' : success ? 'healthy' : 'degraded',
      reason: presetLog?.verificationState === 'unverified' ? '奖励未验证' : success ? '签到正常' : message },
    refreshedBalance: 'refreshedBalance' in execution ? execution.refreshedBalance : undefined,
    // Preset balance reads are origin-pinned; do not use legacy refresh or reward heuristics.
    refreshBalance: false,
    advanceLastCheckinAt: kind === 'claimed' || (kind === 'already_claimed' && attempt.scheduleMode !== 'interval'),
    inferReward: false,
    updateLegacyAccount: false,
  };
}

function sharedCheckinReceipt({ receipt }: Awaited<CheckinTask>): CheckinResult {
  if (receipt.status === 'success') return { success: true, message: '今日已签到', reward: '0' };
  if (receipt.status === 'skipped') return { success: false, message: receipt.message };
  return { success: false, claimState: 'unconfirmed', message: '未确认签到成功' };
}

const pendingCheckins = new Map<string, CheckinTask>();
type ClaimGroup = {
  participants: number;
  owner?: PendingClaim;
};
const pendingClaims = new Map<string, ClaimGroup>();

async function writeAccountCheckinEvent({ accountId, identityRevision, success, title, message, createdAt }: AccountCheckinEvent) {
  await insertEvent(db, {
    type: 'checkin', title, message, level: success ? 'info' : 'error',
    relatedType: 'account', createdAt,
    relatedId: sql`(select ${schema.accounts.id} from ${schema.accounts} where ${and(
      eq(schema.accounts.id, accountId), eq(schema.accounts.identityRevision, identityRevision),
    )})`,
  });
}

export async function checkinAccount(accountId: number, options?: CheckinOptions & { claim?: CheckinBatchClaim }) {
  const claim = options?.claim ?? {};
  // 排队期间原记录可能已经失效，不能直接拿同账号正在执行或已完成的回执。
  if (options?.retryTarget && claim.task && !(await readRetrySources([options.retryTarget])).length) return staleRetry();
  // 设置可能已改回原值。同一身份的后续请求依次核对，只有确认前一次未提交才重新执行。
  const run = () => checkinWithSubmissionState(accountId, options);
  claim.task = claim.task?.then(async previous => {
    if (!previous.notSubmitted) return previous;
    await previous.notifications;
    return run();
  }) ?? run();
  const completed = await claim.task;
  // 手动请求即使在账号锁释放后加入批次，也只补记一次原身份的事件。
  if (!options?.skipEvent && completed.deferredEvent) {
    completed.eventWrite ??= writeAccountCheckinEvent(completed.deferredEvent);
  }
  await Promise.all([completed.eventWrite, completed.notifications]);
  return completed.receipt;
}

async function checkinWithSubmissionState(accountId: number, options?: CheckinOptions): CheckinTask {
  const rows = options?.retryTarget ? await readRetrySources([options.retryTarget]) : await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .all();

  if (rows.length === 0) return { notSubmitted: true, receipt: options?.retryTarget ? staleRetry()
    : { success: false, status: 'failed', message: '没有找到这个连接，请刷新页面' } };

  const { accounts: account, sites: site } = rows[0];
  // 批次内同站连接串行执行，轮到这条连接时可能已经换绑。旧任务不能改用新身份签到。
  if (account.status === 'disabled' || (options?.trigger === 'batch' && (account.status !== 'active' || !account.checkinEnabled))
    || (options?.expectedTarget !== undefined && options.expectedTarget !== checkinTargetKeys(account, site).key)) {
    return { notSubmitted: true, receipt: { success: true, status: 'skipped', skipped: true, message: '签到已跳过' } };
  }
  const first = checkinOnce(account, site, options);
  let completed = await first.task;
  // 仅允许已读到新配置的调用在旧锁释放后重新核对。普通失败和上游回执都不能证明未提交。
  const blocked = completed.blockedBy;
  if (first.joined && blocked && blocked.account.identityRevision === account.identityRevision && matchesSiteSnapshot(blocked.site, site)
    && blocked.account.checkinEnabled === account.checkinEnabled && (account.checkinEnabled || checkinTrigger(options) === 'manual')
    && matchesClaimSettings(blocked, site, account.accessToken, resolveProxyUrlFromExtraConfig(account.extraConfig))) {
    await completed.notifications;
    completed = await checkinOnce(account, site, options).task;
  }
  return completed;
}

// 日志落库后立即把事件交给手动调用者。通知仍属于同一次签到，结束前继续共用原锁。
function shareCheckin(key: string, run: CheckinTask, onRelease?: () => void): CheckinTask {
  const release = () => {
    pendingCheckins.delete(key);
    onRelease?.();
  };
  const task = run.then((completed) => {
    if (completed.notifications) completed.notifications = completed.notifications.finally(release);
    else release();
    return completed;
  }, (error) => {
    release();
    throw error;
  });
  pendingCheckins.set(key, task);
  return task;
}

function checkinOnce(account: CheckinAccountRecord, site: CheckinSiteRecord, options?: CheckinOptions): { task: CheckinTask; joined: boolean } {
  const accountId = account.id;
  if (!usesNewApiAccessToken(site.platform, account.accessToken)) {
    // 预设和旧面板没有跨连接的领取凭据。只合并同一连接、同一身份的重叠操作。
    const key = JSON.stringify([account.id, account.identityRevision, site.id, site.platform, site.url]);
    const pending = pendingCheckins.get(key);
    if (pending) return { task: pending, joined: true };
    return { task: shareCheckin(key, runAccountCheckin(account, site, options)), joined: false };
  }

  // 手动和自动签到可能重叠。共享整个操作，避免重复提交、记录奖励或发出通知。
  const userId = readBoundPlatformUserId(account.extraConfig) ?? undefined;
  const claimKey = JSON.stringify([site.id, userId, normalizeSiteUrl(site.url)]);
  const key = `${account.id}:${account.identityRevision}:${claimKey}`;
  const pending = pendingCheckins.get(key);
  if (pending) return { task: pending, joined: true };

  // 换令牌也会递增代次。仅在原请求已核实上游身份并进入提交阶段后，才允许同账号跨代次合并。
  const group: ClaimGroup = pendingClaims.get(claimKey) ?? { participants: 0 };
  if (group.owner?.accountId === accountId) return { task: group.owner.task, joined: true };
  group.participants++;
  pendingClaims.set(claimKey, group);
  const bound: BoundCheckin = {
    userId,
    reserveClaim() {
      if (!userId) return false;
      // 不同连接即使保存了同一 ID 也要各自通过身份核对，再共享重叠的提交。
      if (group.owner) {
        // 已放行的适配器再次询问时，不能等待自己的回执。
        if (group.owner.task !== task) bound.shared = group.owner;
        return false;
      }
      group.owner = { accountId, task };
      return true;
    },
  };
  const task = shareCheckin(key, runAccountCheckin(account, site, options, bound), () => {
    // 已经在读状态的请求仍持有本组回执。提交结束后发起的新请求必须重新查询。
    group.participants--;
    if ((group.participants === 0 || group.owner?.task === task) && pendingClaims.get(claimKey) === group) {
      pendingClaims.delete(claimKey);
    }
  });
  return { task, joined: false };
}

/** 先锁站点，再由健康写入锁定原身份。未提交返回 null，回执仍由调用方独立保存。 */
async function commitCheckinResult(account: CheckinAccountRecord, site: CheckinSiteRecord, outcome: CheckinOutcome) {
  if (outcome.kind === 'session_changed') return null;
  return withUnchangedSite(site, async (tx) => {
    const saved = await setAccountRuntimeHealth(account.id, {
      ...outcome.health, source: 'checkin', expectedIdentityRevision: account.identityRevision, expectedSiteId: site.id,
    }, tx);
    if (!saved) return null;
    if (outcome.kind === 'disabled') return;
    if (outcome.kind === 'failed') {
      if (!outcome.tokenExpired) return;
      return recordTokenExpired(tx, {
        accountId: account.id,
        expectedIdentityRevision: account.identityRevision,
        ...checkinDisplayNames(account, site),
        detail: outcome.result.message,
      });
    }

    const updates: Partial<typeof schema.accounts.$inferInsert> = {};
    if (outcome.refreshedBalance !== undefined) {
      updates.balance = outcome.refreshedBalance;
      updates.quota = outcome.refreshedBalance;
      updates.lastBalanceRefresh = new Date().toISOString();
    }
    if (outcome.advanceLastCheckinAt) updates.lastCheckinAt = new Date().toISOString();
    if (outcome.updateLegacyAccount) {
      // 重登和健康写入都可能更新配置，合并时使用事务中的最新值。
      const latest = await tx.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      if (!latest) throw new AccountUpdateConflictError('账号不存在');
      if (!getPlatformUserIdFromExtraConfig(latest.extraConfig)) {
        const platformUserId = guessPlatformUserIdFromUsername(account.username);
        if (platformUserId) updates.extraConfig = mergeAccountExtraConfig(latest.extraConfig, { platformUserId });
      }
      if (outcome.credentialVerified && latest.status === 'expired') {
        updates.status = 'active';
        updates.updatedAt = new Date().toISOString();
      }
    }
    if (Object.keys(updates).length > 0) {
      await tx.update(schema.accounts).set(updates).where(eq(schema.accounts.id, account.id)).run();
    }
  }).catch((error: unknown) => {
    if (!(error instanceof AccountUpdateConflictError)) {
      console.warn(`[checkin] 账号 #${account.id} 的签到状态保存失败`, backgroundErrorSummary(error));
    }
    return null;
  });
}

async function runAccountCheckin(account: CheckinAccountRecord, site: CheckinSiteRecord, options?: CheckinOptions, boundCheckin?: BoundCheckin): CheckinTask {
  const accountId = account.id;
  const attempt: CheckinAttempt = { trigger: checkinTrigger(options), scheduleMode: options?.scheduleMode, retryTarget: options?.retryTarget };
  const { username, siteName } = checkinDisplayNames(account, site);
  const identitySnapshot = JSON.stringify({
    ...captureProxySourceSnapshot({ account, site, token: null }),
    accountId: account.id,
    accountName: username,
    siteName,
  });
  let activeAccessToken = account.accessToken;
  let outcome: CheckinOutcome;
  try {
    if (isSiteDisabled(site.status)) {
      outcome = disabledCheckinOutcome();
    } else {
      const adapter = getAdapter(site.platform);
      if (!adapter) return { receipt: { success: false, status: 'failed', message: `不支持的平台：${site.platform}` } };

      if (!adapter.supportsCheckinPresets) {
        let result: CheckinResult;
        if (boundCheckin) {
          result = await runBoundCheckin(account, site, adapter, boundCheckin, attempt);
        } else {
          ({ result, activeAccessToken } = await runLegacyCheckin(account, site, adapter, attempt));
        }
        const shared = boundCheckin?.shared;
        if (shared?.accountId === accountId) return shared.task;
        // 不同连接分别更新状态与重试记录，共享的奖励只记在实际提交的连接上。
        outcome = classifyLegacyCheckin(shared ? sharedCheckinReceipt(await shared.task) : result, options?.scheduleMode);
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
        outcome = await resolvePresetOutcome(account, site, adapter.platformName, attempt);
      }
    }
  } catch (error) {
    if (!(error instanceof AccountUpdateConflictError)) throw error;
    outcome = {
      kind: 'session_changed',
      status: 'failed',
      result: { success: false, message: SESSION_CHANGED_MESSAGE },
      logMessage: SESSION_CHANGED_MESSAGE,
    };
  }

  // 另一连接已占用领取资格时，本连接虽未获放行，也必须保留共享回执，不能重发。
  const claimReserved = boundCheckin?.shared ? true : attempt.claimPermitted;
  // 未请求许可时只认本地跳过和领取前的预设状态，不能从适配器文案或重试记录失效推断未提交。
  const notSubmitted = claimReserved === undefined
    ? outcome.kind === 'disabled' || outcome.kind === 'preset_disabled'
      || outcome.kind === 'preset_pending' || outcome.kind === 'not_eligible'
    : !claimReserved;
  // 上游可能只读状态就返回“今日已签到”，这条路径不会经过提交许可。已放行的领取保留原身份的真实回执。
  if (attempt.retryTarget && !claimReserved && !(await readRetrySources([attempt.retryTarget])).length) {
    return { notSubmitted, receipt: staleRetry() };
  }
  const { result, status } = outcome;
  // 先从原始奖励字段取数，明确的零也要保留。脱敏只影响展示，不能让汇总改读消息里的天数。
  let logReward = readCheckinRewardAmount(result.reward);
  const messageReward = logReward === undefined && outcome.kind === 'claimed' && !outcome.presetLog
    ? readCheckinMessageReward(outcome.logMessage) : undefined;
  const hide = checkinRedactor(account, activeAccessToken);
  const logMessage = hide(outcome.logMessage);
  // 旧客户端只读消息中的第一个数字。它可能是日期或天数，甚至恰好等于被脱敏的奖励。
  if (messageReward !== undefined && (logMessage !== outcome.logMessage || readCheckinRewardAmount(logMessage) !== messageReward)) {
    logReward = messageReward;
  }
  result.message = hide(result.message);
  if (result.reward) result.reward = hide(result.reward);
  if ('health' in outcome) outcome.health.reason = hide(outcome.health.reason);
  // Keep the legacy timestamp for disabled sites: capture it before the health update.
  const disabledCreatedAt = outcome.kind === 'disabled' ? formatUtcSqlDateTime(new Date()) : undefined;
  const notifyExpired = await commitCheckinResult(account, site, outcome);
  const applied = notifyExpired !== null;
  if (applied && 'refreshBalance' in outcome && outcome.refreshBalance) {
    let refreshedBalanceInfo: Awaited<ReturnType<typeof refreshBalance>> | null = null;
    try {
      refreshedBalanceInfo = await refreshBalance(account.id, account.identityRevision, site);
    } catch (error) {
      console.warn(`[checkin] 账号 #${account.id} 签到后的余额刷新失败`, backgroundErrorSummary(error));
    }

    if (outcome.inferReward && refreshedBalanceInfo && !refreshedBalanceInfo.skipped
      && logReward === undefined && readCheckinRewardAmount(result.message) === undefined) {
      const balanceAge = Date.now() - Date.parse(account.lastBalanceRefresh ?? '');
      const inferredReward = balanceAge >= 0 && balanceAge <= REWARD_BALANCE_MAX_AGE_MS
        ? inferRewardFromBalanceDelta(account.balance, refreshedBalanceInfo.balance)
        : 0;
      if (inferredReward > 0) logReward = inferredReward;
    }
  }

  const createdAt = disabledCreatedAt ?? formatUtcSqlDateTime(new Date());
  const success = status !== 'failed';
  const label = `${username || 'ID:' + accountId} @ ${siteName}`;
  await db.insert(schema.checkinLogs).values({
    // 领取或后续刷新期间连接都可能被删除。插入时再关联仍存在的账号，始终保留发起时的快照。
    accountId: sql`(select ${schema.accounts.id} from ${schema.accounts} where ${eq(schema.accounts.id, accountId)})`,
    identitySnapshot,
    status,
    message: logMessage,
    reward: logReward?.toString(),
    ...outcome.presetLog,
    createdAt,
  }).run();

  const event: AccountCheckinEvent = {
    accountId, identityRevision: account.identityRevision, success, createdAt,
    title: outcome.kind === 'failed' && outcome.cloudflare
      ? '签到失败，被 Cloudflare 验证拦下'
      : status === 'success' ? '签到成功' : status === 'skipped' ? '跳过签到' : '签到失败',
    message: `${label}: ${logMessage}`,
  };
  if (!options?.skipEvent) await writeAccountCheckinEvent(event);

  const notify = async () => {
    if (applied && outcome.presetLog?.verificationState === 'unverified') {
      await sendNotification('签到奖励未验证', `${label}：${outcome.presetLog.presetId} 报告奖励 ${result.reward}，未确认余额增加`, 'warning');
    }

    if (applied && outcome.kind === 'failed') {
      await notifyExpired?.();
      const message = `${label}: ${result.message}`;
      if (outcome.cloudflare) {
        await sendNotification('触发 Cloudflare 验证', message, 'warning');
      }
      if (!outcome.detectionBlocked) await sendNotification('签到失败', message, 'error');
    }
  };

  return {
    receipt: {
      ...result,
      success,
      status,
      ...(status === 'skipped' ? { skipped: true } : {}),
      ...(outcome.kind === 'disabled' ? { reason: 'site_disabled' } : {}),
    },
    blockedBy: notSubmitted ? attempt.blockedBy : undefined,
    notSubmitted,
    notifications: notify().catch((error: unknown) => {
      console.warn(`[checkin] 账号 #${accountId} 的签到通知发送失败`, backgroundErrorSummary(error));
    }),
    deferredEvent: options?.skipEvent ? event : undefined,
  };
}

export async function readCheckinTargets(scope: { accountId?: number; accountIds?: number[]; retryTargets?: CheckinRetryTarget[] }) {
  const rows: TargetSource[] = scope.retryTargets ? await readRetrySources(scope.retryTargets) : await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(scope.accountId !== undefined ? eq(schema.accounts.id, scope.accountId) : and(
      eq(schema.accounts.checkinEnabled, true),
      eq(schema.accounts.status, 'active'),
      scope.accountIds && inArray(schema.accounts.id, scope.accountIds),
    ))
    .orderBy(schema.accounts.id)
    .all();
  return rows.map(({ accounts: account, sites: site, retryTarget }) => ({
    accountId: account.id, siteId: site.id, retryTarget, ...checkinTargetKeys(account, site), ...checkinDisplayNames(account, site),
  }));
}

type CheckinTarget = Awaited<ReturnType<typeof readCheckinTargets>>[number];
type CheckinBatchClaim = { task?: CheckinTask };
type CheckinBatchMember = CheckinTarget & { claim: CheckinBatchClaim };
type ActiveClaim = CheckinBatchClaim & { users: number };
const activeClaims = new Map<string, ActiveClaim>();

// 在同站排队前登记所有身份。管理端与定时批次都结束后才释放回执，避免后来者重复领取。
export async function withCheckinClaims<T>(targets: CheckinTarget[], run: (members: CheckinBatchMember[]) => Promise<T>) {
  const members = targets.map(target => {
    const claim: ActiveClaim = activeClaims.get(target.identityKey) ?? { users: 0 };
    claim.users++;
    activeClaims.set(target.identityKey, claim);
    return { ...target, claim };
  });
  try {
    return await run(members);
  } finally {
    for (const { identityKey, claim } of members) {
      if (--claim.users === 0) activeClaims.delete(identityKey);
    }
  }
}

export async function checkinAll(options?: { accountIds?: number[]; scheduleMode?: 'cron' | 'interval' }) {
  const targets = await readCheckinTargets({ accountIds: options?.accountIds });
  return withCheckinClaims(targets, members => runCheckinBatch(members, options?.scheduleMode));
}

export function summarizeCheckinResults(rows: readonly { result: CheckinReceipt }[]) {
  const summary = { total: rows.length, success: 0, skipped: 0, failed: 0 };
  for (const { result } of rows) summary[result.status]++;
  return summary;
}

export function checkinBatchMessage(summary: ReturnType<typeof summarizeCheckinResults>) {
  return `签到批次完成：总计 ${summary.total}，成功 ${summary.success}，跳过 ${summary.skipped}，失败 ${summary.failed}`;
}

export async function runCheckinBatch(members: CheckinBatchMember[], scheduleMode?: CheckinOptions['scheduleMode'], retryTargets?: CheckinRetryTarget[]) {
  const results: Array<{ accountId: number; username: string | null; site: string; result: Awaited<ReturnType<typeof checkinAccount>> }> = [];
  if (retryTargets) {
    const eligible = new Set(members.map(member => member.accountId));
    for (const { accountId } of retryTargets) {
      if (!eligible.has(accountId)) results.push({ accountId, username: null, site: '', result: staleRetry() });
    }
  }

  const grouped = new Map<number, typeof members>();
  for (const row of members) {
    const siteId = row.siteId;
    const group = grouped.get(siteId);
    if (group) group.push(row);
    else grouped.set(siteId, [row]);
  }

  await Promise.all(Array.from(grouped.values(), async (siteRows) => {
    for (const row of siteRows) {
      // 抛错不能证明未提交。只转换本批次的回执，保留共享任务的拒绝状态。
      const result = await checkinAccount(row.accountId, {
        trigger: 'batch', skipEvent: true, scheduleMode, expectedTarget: row.key, claim: row.claim, retryTarget: row.retryTarget,
      }).catch((): CheckinReceipt => ({ success: false, status: 'failed', reason: 'unconfirmed', message: '未确认签到成功' }));
      results.push({ accountId: row.accountId, username: row.username, site: row.siteName, result });
    }
  }));

  if (results.length > 0) {
    const summary = summarizeCheckinResults(results);
    try {
      await insertEvent(db, {
        type: 'checkin',
        title: '签到汇总',
        message: checkinBatchMessage(summary),
        level: summary.failed > 0 ? 'warning' : 'info',
        relatedType: 'account',
        createdAt: formatUtcSqlDateTime(new Date()),
      });
    } catch { console.warn('[checkin] summary event persistence failed'); }
  }
  return results;
}
