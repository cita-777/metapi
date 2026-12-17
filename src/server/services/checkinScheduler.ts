import cron from 'node-cron';
import type { ScheduledTask } from 'node-cron';
import { eq } from 'drizzle-orm';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { recoverAccountSession, refreshAllBalances } from './balanceService.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { buildCheckinSummaryMessage, checkinAll } from './checkinService.js';
import * as routeRefreshWorkflow from './routeRefreshWorkflow.js';
import { sendNotification } from './notifyService.js';
import { attemptPlatformHttpSelfHeal, notePlatformHttpHealthy } from './platformHttpSelfHeal.js';
import { buildDailySummaryNotification, collectDailySummaryMetrics } from './dailySummaryService.js';
import { cleanupConfiguredLogs } from './logCleanupService.js';
import { startModelsDevPriceSync, stopModelsDevPriceSync } from './modelPriceCatalogService.js';
import { normalizeLogCleanupRetentionDays } from '../shared/logCleanupRetentionDays.js';
import { startSiteCheckinScheduler, stopSiteCheckinScheduler } from './siteCheckinScheduler.js';
import { checkinClock, parseSiteCheckinConfig } from '../shared/siteCheckin.js';

export type CheckinScheduleMode = 'cron' | 'interval';

let checkinTask: ScheduledTask | null = null;
let checkinIntervalTimer: ReturnType<typeof setInterval> | null = null;
let balanceTask: ScheduledTask | null = null;
let modelRefreshTask: ScheduledTask | null = null;
let dailySummaryTask: ScheduledTask | null = null;
let logCleanupTask: ScheduledTask | null = null;
const intervalAttemptByAccount = new Map<number, number>();
let checkinPassInFlight: Promise<void> | null = null;
let checkinPassStartedAtMs = 0;
let balancePassInFlight: Promise<void> | null = null;
let modelRefreshPassInFlight: Promise<void> | null = null;
let balancePassStartedAtMs = 0;
let modelRefreshPassStartedAtMs = 0;
let checkinCronPassInFlight: Promise<void> | null = null;
let checkinCronPassStartedAtMs = 0;

// A pass can wedge on an unbounded upstream call. Past this age the guard no
// longer counts the hung pass as "running" and the next tick starts a fresh
// one (the stale pass keeps draining in the background). Without this, one
// wedged pass silently disabled refreshes for 15h+ (2026-09-12).
const PASS_STALE_AFTER_MS = 20 * 60_000;

/**
 * A wedged pass cannot be cancelled, so the stale unlock may orphan at most
 * this many full sweeps per task kind before it starts refusing new ones. A
 * permanently unreachable upstream (e.g. a hung solver fetch) would otherwise
 * stack one additional full scan every 20 minutes, forever.
 */
const MAX_ORPHANED_PASSES_PER_KIND = 2;
const orphanedPassesByKind = new Map<string, number>();

/** True when the wedged pass may be replaced; false past the orphan cap. */
function shouldOrphanStalePass(kind: string): boolean {
  const count = orphanedPassesByKind.get(kind) ?? 0;
  if (count >= MAX_ORPHANED_PASSES_PER_KIND) {
    console.warn(`[Scheduler] ${kind}: stale pass not replaced (${count} orphaned passes still draining)`);
    return false;
  }
  orphanedPassesByKind.set(kind, count + 1);
  return true;
}

function releaseOrphanedPass(kind: string): void {
  const count = orphanedPassesByKind.get(kind) ?? 0;
  orphanedPassesByKind.set(kind, Math.max(0, count - 1));
}

/** Track a replaced pass so the orphan counter drops when it eventually ends. */
function trackOrphanedPass(kind: string, pass: Promise<unknown>): void {
  void pass.catch(() => undefined).finally(() => releaseOrphanedPass(kind));
}

const DAILY_SUMMARY_DEFAULT_CRON = '58 23 * * *';
const LOG_CLEANUP_DEFAULT_CRON = '0 6 * * *';
const CHECKIN_INTERVAL_POLL_MS = 60_000;

async function resolveJsonSetting<T>(
  settingKey: string,
  isValid: (value: unknown) => value is T,
  fallback: T,
): Promise<T> {
  try {
    const row = await db.select().from(schema.settings).where(eq(schema.settings.key, settingKey)).get();
    if (row?.value) {
      const parsed = JSON.parse(row.value);
      if (isValid(parsed)) {
        return parsed;
      }
    }
  } catch {}
  return fallback;
}

async function resolveCronSetting(settingKey: string, fallback: string): Promise<string> {
  return resolveJsonSetting(settingKey, (value): value is string => typeof value === 'string' && cron.validate(value), fallback);
}

async function resolveBooleanSetting(settingKey: string, fallback: boolean): Promise<boolean> {
  return resolveJsonSetting(settingKey, (value): value is boolean => typeof value === 'boolean', fallback);
}

async function resolvePositiveIntegerSetting(settingKey: string, fallback: number): Promise<number> {
  return resolveJsonSetting(
    settingKey,
    (value): value is number => typeof value === 'number' && Number.isFinite(value) && value >= 1,
    fallback,
  );
}


function summarizeCheckinRun(results: Array<{ result?: any }>) {
  let success = 0;
  let skipped = 0;
  let failed = 0;
  for (const item of results) {
    const status = item?.result?.status;
    if (status === 'skipped' || item?.result?.skipped) {
      skipped += 1;
      continue;
    }
    if (item?.result?.success) success += 1;
    else failed += 1;
  }
  return { total: results.length, success, skipped, failed };
}

export function buildCheckinSummaryNotification(results: Array<{ accountId?: number; username?: string; site?: string; result?: any }>) {
  const summary = summarizeCheckinRun(results);
  const title = summary.failed > 0
    ? `签到完成（成功${summary.success}/失败${summary.failed}）`
    : `签到完成（成功${summary.success}）`;
  return {
    title,
    message: buildCheckinSummaryMessage(results),
    level: (summary.failed > 0 ? 'warning' : 'info') as 'info' | 'warning',
    summary,
  };
}


async function notifyCheckinSummary(results: Array<{ accountId?: number; username?: string; site?: string; result?: any }>) {
  const notification = buildCheckinSummaryNotification(results);
  try {
    await sendNotification(notification.title, notification.message, notification.level, {
      // full-run summary should always attempt delivery once
      bypassThrottle: true,
    });
  } catch (error) {
    console.warn('[Scheduler] Check-in notification failed:', (error as Error)?.message || error);
  }
  return notification;
}

function createCheckinTask(cronExpr: string) {
  return cron.schedule(cronExpr, () => {
    // Same single-flight + stale-unlock contract as the balance / model-refresh
    // cron passes: a wedged check-in run must not stack a second full sweep,
    // but past PASS_STALE_AFTER_MS the guard stops counting it as running.
    if (checkinCronPassInFlight && Date.now() - checkinCronPassStartedAtMs < PASS_STALE_AFTER_MS) {
      console.log('[Scheduler] Check-in skipped: previous pass is still running');
      return checkinCronPassInFlight;
    }
    if (checkinCronPassInFlight) {
      if (!shouldOrphanStalePass('check-in (cron)')) return checkinCronPassInFlight;
      trackOrphanedPass('check-in (cron)', checkinCronPassInFlight);
      console.log('[Scheduler] Check-in stale (previous pass wedged); starting a fresh pass');
    }
    checkinCronPassStartedAtMs = Date.now();
    const pass = (async () => {
      console.log(`[Scheduler] Running check-in at ${new Date().toISOString()}`);
      try {
        const results = await checkinAll({ scheduleMode: 'cron', source: 'scheduled' });
        const notification = await notifyCheckinSummary(results as any);
        console.log(
          `[Scheduler] Check-in complete: ${notification.summary.success} success, ${notification.summary.skipped} skipped, ${notification.summary.failed} failed`,
        );
      } catch (err) {
        console.error('[Scheduler] Check-in error:', err);
        try {
          await sendNotification(
            '定时签到失败',
            `定时签到任务异常：${err instanceof Error ? err.message : String(err)}`,
            'error',
            { bypassThrottle: true },
          );
        } catch {}
      }
    })();
    const trackedPass = pass.finally(() => {
      if (checkinCronPassInFlight === trackedPass) checkinCronPassInFlight = null;
    });
    checkinCronPassInFlight = trackedPass;
    return trackedPass;
  });
}

type IntervalCheckinCandidate = {
  id: number;
  lastCheckinAt?: string | null;
};

export function selectDueIntervalCheckinAccountIds(
  rows: IntervalCheckinCandidate[],
  intervalHours: number,
  now = new Date(),
  attemptState = intervalAttemptByAccount,
) {
  const nowMs = now.getTime();
  const intervalMs = Math.max(1, intervalHours) * 60 * 60 * 1000;

  return rows
    .filter((row) => {
      const lastCheckinMs = row.lastCheckinAt ? Date.parse(row.lastCheckinAt) : Number.NaN;
      const lastAttemptMs = attemptState.get(row.id);
      if (Number.isFinite(lastCheckinMs)) {
        if (nowMs - lastCheckinMs < intervalMs) return false;
        if (typeof lastAttemptMs === 'number' && lastAttemptMs >= lastCheckinMs && nowMs - lastAttemptMs < intervalMs) {
          return false;
        }
        return true;
      }
      if (typeof lastAttemptMs === 'number' && nowMs - lastAttemptMs < intervalMs) return false;
      return true;
    })
    .map((row) => row.id);
}

async function runIntervalCheckinPass(now = new Date()) {
  // Same single-flight + stale-unlock contract as the cron pass: overlapping
  // polls share the in-flight pass, but past PASS_STALE_AFTER_MS a wedged pass
  // stops counting as running and the next poll starts a fresh one (the wedged
  // pass keeps draining in the background). Without this, one hung checkinAll
  // silently disabled interval check-ins forever.
  if (checkinPassInFlight && Date.now() - checkinPassStartedAtMs < PASS_STALE_AFTER_MS) {
    return checkinPassInFlight;
  }
  if (checkinPassInFlight) {
    if (!shouldOrphanStalePass('check-in (interval)')) return checkinPassInFlight;
    trackOrphanedPass('check-in (interval)', checkinPassInFlight);
    console.log('[Scheduler] Interval check-in stale (previous pass wedged); starting a fresh pass');
  }
  checkinPassStartedAtMs = Date.now();
  const pass = executeIntervalCheckinPass(now);
  const tracked = pass.finally(() => {
    if (checkinPassInFlight === tracked) checkinPassInFlight = null;
  });
  checkinPassInFlight = tracked;
  return tracked;
}

async function executeIntervalCheckinPass(now = new Date()) {
  let rows: any[];
  try {
    rows = await db
      .select()
      .from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .all();
  } catch (err) {
    // The account load used to sit outside any try scope: a failed read made
    // the whole pass a silent unhandled rejection. Surface it like every
    // other interval-check-in failure instead.
    console.error('[Scheduler] Interval check-in account load error:', err);
    try {
      await sendNotification(
        '间隔签到失败',
        `间隔签到任务异常：${err instanceof Error ? err.message : String(err)}`,
        'error',
        { bypassThrottle: true },
      );
    } catch {}
    return;
  }

  const dueAccountIds = selectDueIntervalCheckinAccountIds(
    rows
      .filter((row: any) => row.accounts?.checkinEnabled === true && row.sites?.status !== 'disabled')
      .map((row: any) => ({ id: row.accounts.id, lastCheckinAt: row.accounts.lastCheckinAt }))
      .filter((candidate: any) => {
        const row = rows.find((item: any) => item.accounts?.id === candidate.id);
        if (!row?.sites?.checkinConfig) return true;
        try {
        const parsed = parseSiteCheckinConfig(row.sites.checkinConfig);
        if (parsed?.mode !== 'custom' || parsed.schedule.mode !== 'daily') return true;
        const clock = checkinClock(now, parsed.schedule.timeZone);
        if (clock.time < parsed.schedule.at) return false;
        if (candidate.lastCheckinAt && Number.isFinite(Date.parse(candidate.lastCheckinAt)) && checkinClock(new Date(candidate.lastCheckinAt), parsed.schedule.timeZone).day === clock.day) return false;
        return true;
        } catch { return true; }
      }),
    config.checkinIntervalHours,
    now,
  );

  if (dueAccountIds.length === 0) return;

  try {
    const results = await checkinAll({
      accountIds: dueAccountIds,
      scheduleMode: 'interval',
      source: 'scheduled',
    });
    const nowMs = now.getTime();
    for (const item of results) {
      intervalAttemptByAccount.set(item.accountId, nowMs);
    }
    const notification = await notifyCheckinSummary(results as any);
    console.log(
      `[Scheduler] Interval check-in complete: ${notification.summary.success} success, ${notification.summary.skipped} skipped, ${notification.summary.failed} failed`,
    );
  } catch (err) {
    console.error('[Scheduler] Interval check-in error:', err);
    try {
      await sendNotification(
        '间隔签到失败',
        `间隔签到任务异常：${err instanceof Error ? err.message : String(err)}`,
        'error',
        { bypassThrottle: true },
      );
    } catch {}
  }
}

function stopCheckinSchedule() {
  checkinTask?.stop();
  checkinTask = null;
  if (checkinIntervalTimer) {
    clearInterval(checkinIntervalTimer);
    checkinIntervalTimer = null;
  }
}

function startCheckinSchedule() {
  stopCheckinSchedule();
  if (config.checkinScheduleMode === 'interval') {
    checkinIntervalTimer = setInterval(() => {
      void runIntervalCheckinPass();
    }, CHECKIN_INTERVAL_POLL_MS);
    return;
  }
  checkinTask = createCheckinTask(config.checkinCron);
}

function createBalanceTask(cronExpr: string) {
  return cron.schedule(cronExpr, () => {
    if (balancePassInFlight && Date.now() - balancePassStartedAtMs < PASS_STALE_AFTER_MS) {
      console.log('[Scheduler] Balance refresh skipped: previous pass is still running');
      return balancePassInFlight;
    }
    if (balancePassInFlight) {
      if (!shouldOrphanStalePass('balance refresh')) return balancePassInFlight;
      trackOrphanedPass('balance refresh', balancePassInFlight);
      console.log('[Scheduler] Balance refresh stale (previous pass wedged); starting a fresh pass');
    }
    balancePassStartedAtMs = Date.now();
    const pass = (async () => {
      console.log(`[Scheduler] Refreshing balances at ${new Date().toISOString()}`);
      try {
        await refreshAllBalances();
        console.log('[Scheduler] Balance refresh complete');
      } catch (err) {
        console.error('[Scheduler] Balance refresh error:', err);
      }
    })();
    const trackedPass = pass.finally(() => {
      if (balancePassInFlight === trackedPass) balancePassInFlight = null;
    });
    balancePassInFlight = trackedPass;
    return trackedPass;
  });
}


/**
 * Model discovery failing silently is how an 18h outage went unnoticed
 * (2026-09-28). Two consecutive failed passes for the same account now trigger a
 * session re-login attempt (when the failure was an auth failure) and, if the
 * account still cannot refresh, one status event naming the reason. The event is
 * rate-limited per account so a permanently broken account cannot flood the
 * events table.
 */
const MODEL_REFRESH_FAILURE_EVENT_THRESHOLD = 2;
const MODEL_REFRESH_FAILURE_EVENT_COOLDOWN_MS = 6 * 60 * 60_000;
const modelRefreshFailureStreaks = new Map<number, number>();
const modelRefreshFailureEventAtMs = new Map<number, number>();

// A connect-class refresh failure means the upstream connection (not the
// credential) is the problem: rebuild the outbound pool instead of waiting
// for a manual restart (2026-10-05: four days of timeouts cleared only by a
// restart). The rebuild itself throttles through platformHttpSelfHeal; this
// event is cooldown-limited so a long outage cannot flood the events table.
const SELF_HEAL_EVENT_COOLDOWN_MS = 6 * 60 * 60_000;
let selfHealEventAtMs = 0;

function isConnectClassRefreshFailure(item: any): boolean {
  if (item?.status !== 'failed') return false;
  if (String(item?.errorCode || '').toLowerCase() === 'timeout') return true;
  const text = `${item?.errorMessage || ''} ${item?.message || ''} ${item?.error || ''}`.toLowerCase();
  return /timed out|timeout|aborted|fetch failed|econn|socket hang|network/.test(text);
}

function describeRefreshFailure(item: any): string {
  return String(item?.errorMessage || item?.message || item?.error || item?.errorCode || 'unknown')
    .replace(/\s+/g, ' ').trim().slice(0, 160);
}

async function reportPlatformSelfHeal(reason: string): Promise<void> {
  const healed = attemptPlatformHttpSelfHeal(reason.slice(0, 200));
  if (!healed) return;
  const nowMs = Date.now();
  if (nowMs - selfHealEventAtMs < SELF_HEAL_EVENT_COOLDOWN_MS) return;
  selfHealEventAtMs = nowMs;
  await db.insert(schema.events).values({
    type: 'status',
    title: '上游连接自愈',
    message: `检测到上游连接异常（${reason.slice(0, 180)}），已自动重建出站连接池（第 ${healed.attempt} 次，问题持续会退避重试）。`,
    level: 'warning',
    createdAt: formatUtcSqlDateTime(new Date()),
  }).run();
}

async function handleFailedModelRefreshes(refresh: Array<any>): Promise<void> {
  const failures = refresh.filter((item) => item?.status === 'failed' && typeof item?.accountId === 'number');
  const failedAccountIds = new Set(failures.map((item) => item.accountId));
  for (const accountId of [...modelRefreshFailureStreaks.keys()]) {
    if (!failedAccountIds.has(accountId)) modelRefreshFailureStreaks.delete(accountId);
  }

  for (const item of failures) {
    const streak = (modelRefreshFailureStreaks.get(item.accountId) ?? 0) + 1;
    modelRefreshFailureStreaks.set(item.accountId, streak);
    const authFailure = item.errorCode === 'unauthorized';
    let recovered = false;
    if (authFailure) {
      recovered = await recoverAccountSession(item.accountId).catch(() => false);
      if (recovered) {
        modelRefreshFailureStreaks.delete(item.accountId);
        modelRefreshFailureEventAtMs.delete(item.accountId);
        console.log(`[Scheduler] Recovered the session for account ${item.accountId} after ${streak} failed model refresh pass(es)`);
        continue;
      }
    }
    if (streak < MODEL_REFRESH_FAILURE_EVENT_THRESHOLD) continue;
    const nowMs = Date.now();
    const lastEventAtMs = modelRefreshFailureEventAtMs.get(item.accountId) ?? 0;
    if (nowMs - lastEventAtMs < MODEL_REFRESH_FAILURE_EVENT_COOLDOWN_MS) continue;
    modelRefreshFailureEventAtMs.set(item.accountId, nowMs);
    const detail = String(item.errorMessage || item.errorCode || 'unknown').replace(/\s+/g, ' ').slice(0, 200);
    const recoveryNote = authFailure
      ? '；自动重登失败（该账号没有保存登录凭据，无法自动恢复）'
      : '';
    await db.insert(schema.events).values({
      type: 'status',
      title: '模型刷新连续失败',
      message: `账号 #${item.accountId} 连续 ${streak} 次刷新模型失败：${detail}${recoveryNote}`,
      level: 'error',
      relatedType: 'account',
      relatedId: item.accountId,
      createdAt: formatUtcSqlDateTime(new Date()),
    }).run();
  }

  const connectFailures = failures.filter(isConnectClassRefreshFailure);
  if (connectFailures.length > 0) {
    const sample = connectFailures[0];
    await reportPlatformSelfHeal(
      `模型刷新连接失败（${connectFailures.length} 个账号，如 #${sample?.accountId ?? '?'}：${describeRefreshFailure(sample)}）`,
    );
  }
}

function createModelRefreshTask(cronExpr: string) {
  return cron.schedule(cronExpr, async () => {
    if (modelRefreshPassInFlight && Date.now() - modelRefreshPassStartedAtMs < PASS_STALE_AFTER_MS) {
      console.log('[Scheduler] Model refresh skipped: previous pass is still running');
      return modelRefreshPassInFlight;
    }
    if (modelRefreshPassInFlight) {
      if (!shouldOrphanStalePass('model refresh')) return modelRefreshPassInFlight;
      trackOrphanedPass('model refresh', modelRefreshPassInFlight);
      console.log('[Scheduler] Model refresh stale (previous pass wedged); starting a fresh pass');
    }
    modelRefreshPassStartedAtMs = Date.now();
    const pass = (async () => {
      console.log(`[Scheduler] Refreshing models at ${new Date().toISOString()}`);
      try {
        const outcome = await routeRefreshWorkflow.refreshModelsAndRebuildRoutesWithSchedulerBound();
        if (!outcome.completed) {
          console.warn('[Scheduler] Model refresh did not complete within the scheduler bound; keeping existing route state');
          await reportPlatformSelfHeal('模型刷新未在调度边界内完成（疑似上游连接卡死）');
          return;
        }
        const result = outcome.result;
        const refresh = Array.isArray(result?.refresh) ? result.refresh : [];
        const succeeded = refresh.filter((item: any) => item?.status === 'success').length;
        const failed = refresh.filter((item: any) => item?.status === 'failed').length;
        if (refresh.length > 0 && failed === 0) {
          notePlatformHttpHealthy();
        }
        const rebuild = result?.rebuild;
        const firstFailure = refresh.find((item: any) => item?.status === 'failed') as any;
        const failureDetail = String(firstFailure?.message || firstFailure?.error || '')
          .trim().replace(/\s+/g, ' ').slice(0, 200);
        const summary = [
          `accounts=${refresh.length} ok=${succeeded} failed=${failed}`,
          `createdRoutes=${rebuild?.createdRoutes ?? 0} removedRoutes=${rebuild?.removedRoutes ?? 0}`,
          `createdChannels=${rebuild?.createdChannels ?? 0} removedChannels=${rebuild?.removedChannels ?? 0}`,
        ].join(' ');
        console.log(`[Scheduler] Model refresh complete: ${summary}${failureDetail ? ` failedReason=${failureDetail}` : ''}`);
        await handleFailedModelRefreshes(refresh);
      } catch (err) {
        console.error('[Scheduler] Model refresh error:', err);
      }
    })();
    const trackedPass = pass.finally(() => {
      if (modelRefreshPassInFlight === trackedPass) modelRefreshPassInFlight = null;
    });
    modelRefreshPassInFlight = trackedPass;
    return trackedPass;
  });
}

function createDailySummaryTask(cronExpr: string) {
  return cron.schedule(cronExpr, async () => {
    console.log(`[Scheduler] Sending daily summary at ${new Date().toISOString()}`);
    try {
      const metrics = await collectDailySummaryMetrics();
      const { title, message } = buildDailySummaryNotification(metrics);
      await sendNotification(title, message, 'info', {
        bypassThrottle: true,
        requireChannel: true,
        throwOnFailure: true,
      });
      console.log(`[Scheduler] Daily summary sent: ${title}`);
    } catch (err) {
      console.error('[Scheduler] Daily summary error:', err);
    }
  });
}

function createLogCleanupTask(cronExpr: string) {
  return cron.schedule(cronExpr, async () => {
    if (!config.logCleanupConfigured) {
      console.log('[Scheduler] Log cleanup skipped: legacy fallback mode is active');
      return;
    }
    console.log(`[Scheduler] Running log cleanup at ${new Date().toISOString()}`);
    try {
      const result = await cleanupConfiguredLogs();
      if (!result.enabled) {
        console.log('[Scheduler] Log cleanup skipped: no log target enabled');
        return;
      }
      console.log(
        `[Scheduler] Log cleanup complete: usage=${result.usageLogsDeleted}, program=${result.programLogsDeleted}, cutoff=${result.cutoffUtc}`,
      );
    } catch (err) {
      console.error('[Scheduler] Log cleanup error:', err);
    }
  });
}

export async function startScheduler() {
  const activeCheckinCron = await resolveCronSetting('checkin_cron', config.checkinCron);
  const activeCheckinScheduleMode = await resolveJsonSetting<CheckinScheduleMode>(
    'checkin_schedule_mode',
    (value): value is CheckinScheduleMode => value === 'cron' || value === 'interval',
    config.checkinScheduleMode as CheckinScheduleMode,
  );
  const activeCheckinIntervalHours = await resolvePositiveIntegerSetting(
    'checkin_interval_hours',
    config.checkinIntervalHours,
  );
  const activeBalanceCron = await resolveCronSetting('balance_refresh_cron', config.balanceRefreshCron);
  const activeModelRefreshCron = await resolveCronSetting('model_refresh_cron', config.modelRefreshCron);
  const activeDailySummaryCron = await resolveCronSetting('daily_summary_cron', DAILY_SUMMARY_DEFAULT_CRON);
  const activeLogCleanupCron = await resolveCronSetting('log_cleanup_cron', config.logCleanupCron || LOG_CLEANUP_DEFAULT_CRON);
  const activeLogCleanupUsageLogsEnabled = await resolveBooleanSetting(
    'log_cleanup_usage_logs_enabled',
    config.logCleanupUsageLogsEnabled,
  );
  const activeLogCleanupProgramLogsEnabled = await resolveBooleanSetting(
    'log_cleanup_program_logs_enabled',
    config.logCleanupProgramLogsEnabled,
  );
  const activeLogCleanupRetentionDays = await resolvePositiveIntegerSetting(
    'log_cleanup_retention_days',
    normalizeLogCleanupRetentionDays(config.logCleanupRetentionDays),
  );
  config.checkinCron = activeCheckinCron;
  config.checkinScheduleMode = activeCheckinScheduleMode;
  config.checkinIntervalHours = Math.min(24, Math.max(1, activeCheckinIntervalHours));
  config.balanceRefreshCron = activeBalanceCron;
  config.modelRefreshCron = activeModelRefreshCron;
  config.logCleanupCron = activeLogCleanupCron;
  config.logCleanupUsageLogsEnabled = activeLogCleanupUsageLogsEnabled;
  config.logCleanupProgramLogsEnabled = activeLogCleanupProgramLogsEnabled;
  config.logCleanupRetentionDays = activeLogCleanupRetentionDays;

  stopCheckinSchedule();
  balanceTask?.stop();
  modelRefreshTask?.stop();
  dailySummaryTask?.stop();
  logCleanupTask?.stop();
  startCheckinSchedule();
  startSiteCheckinScheduler();
  balanceTask = createBalanceTask(activeBalanceCron);
  modelRefreshTask = createModelRefreshTask(activeModelRefreshCron);
  dailySummaryTask = createDailySummaryTask(activeDailySummaryCron);
  logCleanupTask = createLogCleanupTask(activeLogCleanupCron);
  startModelsDevPriceSync();

  console.log(`[Scheduler] Check-in schedule: ${config.checkinScheduleMode} (${config.checkinScheduleMode === 'cron' ? activeCheckinCron : `${config.checkinIntervalHours}h`})`);
  console.log(`[Scheduler] Balance refresh cron: ${activeBalanceCron}`);
  console.log(`[Scheduler] Model refresh cron: ${activeModelRefreshCron}`);
  console.log(`[Scheduler] Daily summary cron: ${activeDailySummaryCron}`);
  console.log(
    `[Scheduler] Log cleanup cron: ${activeLogCleanupCron} (configured=${config.logCleanupConfigured}, usage=${activeLogCleanupUsageLogsEnabled}, program=${activeLogCleanupProgramLogsEnabled}, retentionDays=${activeLogCleanupRetentionDays})`,
  );
}

export function updateCheckinCron(cronExpr: string) {
  updateCheckinSchedule({
    mode: 'cron',
    cronExpr,
    intervalHours: config.checkinIntervalHours,
  });
}

export function updateCheckinSchedule(input: {
  mode: CheckinScheduleMode;
  cronExpr?: string;
  intervalHours?: number;
}) {
  const nextMode = input.mode;
  if (nextMode !== 'cron' && nextMode !== 'interval') {
    throw new Error(`Invalid checkin schedule mode: ${String(nextMode)}`);
  }

  const nextCronExpr = input.cronExpr ?? config.checkinCron;
  if (!cron.validate(nextCronExpr)) throw new Error(`Invalid cron: ${nextCronExpr}`);

  const nextIntervalHours = input.intervalHours ?? config.checkinIntervalHours;
  if (!Number.isFinite(nextIntervalHours) || nextIntervalHours < 1 || nextIntervalHours > 24) {
    throw new Error(`Invalid interval hours: ${String(nextIntervalHours)}`);
  }

  config.checkinScheduleMode = nextMode;
  config.checkinCron = nextCronExpr;
  config.checkinIntervalHours = Math.trunc(nextIntervalHours);
  startCheckinSchedule();
}

export function updateBalanceRefreshCron(cronExpr: string) {
  if (!cron.validate(cronExpr)) throw new Error(`Invalid cron: ${cronExpr}`);
  config.balanceRefreshCron = cronExpr;
  balanceTask?.stop();
  balanceTask = createBalanceTask(cronExpr);
}

export function updateLogCleanupSettings(input: {
  cronExpr?: string;
  usageLogsEnabled?: boolean;
  programLogsEnabled?: boolean;
  retentionDays?: number;
}) {
  const cronExpr = input.cronExpr ?? config.logCleanupCron;
  if (!cron.validate(cronExpr)) throw new Error(`Invalid cron: ${cronExpr}`);

  const retentionDays = normalizeLogCleanupRetentionDays(input.retentionDays ?? config.logCleanupRetentionDays);

  config.logCleanupCron = cronExpr;
  if (input.usageLogsEnabled !== undefined) config.logCleanupUsageLogsEnabled = !!input.usageLogsEnabled;
  if (input.programLogsEnabled !== undefined) config.logCleanupProgramLogsEnabled = !!input.programLogsEnabled;
  config.logCleanupRetentionDays = retentionDays;

  logCleanupTask?.stop();
  logCleanupTask = createLogCleanupTask(cronExpr);
}

/**
 * Tear down every timer this module owns: check-in (cron or interval), balance
 * refresh, daily summary, log cleanup, and the models.dev price sync task
 * started alongside them. Wired into the Fastify `onClose` hook so a hot
 * reload/desktop restart does not leak scheduled work.
 */
export function stopScheduler() {
  stopCheckinSchedule();
  stopSiteCheckinScheduler();
  balanceTask?.stop();
  modelRefreshTask?.stop();
  dailySummaryTask?.stop();
  logCleanupTask?.stop();
  balanceTask = null;
  modelRefreshTask = null;
  dailySummaryTask = null;
  logCleanupTask = null;
  stopModelsDevPriceSync();
}

export function __resetCheckinSchedulerForTests() {
  stopCheckinSchedule();
  stopSiteCheckinScheduler();
  balanceTask?.stop();
  modelRefreshTask?.stop();
  dailySummaryTask?.stop();
  logCleanupTask?.stop();
  balanceTask = null;
  modelRefreshTask = null;
  dailySummaryTask = null;
  logCleanupTask = null;
  intervalAttemptByAccount.clear();
  checkinPassInFlight = null;
  checkinPassStartedAtMs = 0;
  balancePassInFlight = null;
  modelRefreshPassInFlight = null;
  selfHealEventAtMs = 0;
}
