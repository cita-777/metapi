import { and, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { parseSiteCheckinConfig, checkinClock, type CustomCheckinConfig } from '../shared/siteCheckin.js';
import { checkinAll } from './checkinService.js';
import { sendNotification } from './notifyService.js';
import { buildCheckinSummaryMessage } from './checkinService.js';
import { hasUncertainDailyClaimToday } from './customCheckinPersistenceService.js';

const POLL_MS = 30_000;
let timer: ReturnType<typeof setInterval> | null = null;
let pass: Promise<void> | null = null;
function shouldAttemptToday(config: CustomCheckinConfig, lastCheckinAt: string | null, now: Date): boolean {
  if (config.schedule.mode !== 'daily') return false;
  const clock = checkinClock(now, config.schedule.timeZone);
  if (clock.time < config.schedule.at) return false;
  if (lastCheckinAt && Number.isFinite(Date.parse(lastCheckinAt)) && checkinClock(new Date(lastCheckinAt), config.schedule.timeZone).day === clock.day) return false;
  return true;
}
export async function executeSiteCheckinSchedulePass(now = new Date()) {
  const rows = await db.select().from(schema.accounts).innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(eq(schema.accounts.checkinEnabled, true), eq(schema.sites.status, 'active'))).all();
  const dueRows = rows.filter((row: any) => {
    if (!row.accounts.checkinEnabled || row.sites.status === 'disabled') return false;
    try {
      const config = parseSiteCheckinConfig(row.sites.checkinConfig);
      return config?.mode === 'custom' && shouldAttemptToday(config, row.accounts.lastCheckinAt, now);
    } catch { return false; }
  });
  const eligibleRows: any[] = [];
  for (const row of dueRows) {
    const config = parseSiteCheckinConfig(row.sites.checkinConfig);
    if (config?.mode !== 'custom' || config.schedule.mode !== 'daily') continue;
    if (await hasUncertainDailyClaimToday(row.accounts.id, config.schedule.timeZone, now)) continue;
    eligibleRows.push(row);
  }
  const accountIds = eligibleRows.map((row) => row.accounts.id);
  if (!accountIds.length) return { due: 0, checked: 0 };
  const results = await checkinAll({ accountIds, scheduleMode: 'cron', source: 'scheduled' });
  try {
    const failed = results.some((item) => !item.result.success && item.result.status !== 'skipped');
    await sendNotification(failed ? '自定义签到完成（有失败）' : '自定义签到完成', buildCheckinSummaryMessage(results), failed ? 'warning' : 'info', { bypassThrottle: true });
  } catch {}
  return { due: accountIds.length, checked: results.length };
}
async function runPass() {
  if (pass) return pass;
  pass = executeSiteCheckinSchedulePass().then(() => undefined).catch((error) => {
    console.warn(`[Scheduler] Site custom check-in pass failed: ${error instanceof Error ? error.message : 'unknown error'}`);
  }).finally(() => { pass = null; });
  return pass;
}
export function startSiteCheckinScheduler(intervalMs = POLL_MS) {
  stopSiteCheckinScheduler();
  void runPass();
  timer = setInterval(() => { void runPass(); }, Math.max(5_000, intervalMs));
  timer.unref?.();
  return { enabled: true, intervalMs: Math.max(5_000, intervalMs) };
}
export function stopSiteCheckinScheduler() {
  if (timer) clearInterval(timer);
  timer = null;
}
export function __resetSiteCheckinSchedulerForTests() { stopSiteCheckinScheduler(); pass = null; }
export { shouldAttemptToday as __shouldAttemptTodayForTests };
