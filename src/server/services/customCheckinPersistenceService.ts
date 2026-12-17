import { db, schema } from '../db/index.js';
import { and, desc, eq, gte } from 'drizzle-orm';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { setAccountRuntimeHealth } from './accountHealthService.js';
import { checkinClock, parseSiteCheckinConfig, type CustomCheckinResult } from '../shared/siteCheckin.js';

const uncertainClaimDayByAccount = new Map<number, string>();
function parseStoredUtc(value: string): Date {
  return /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d/.test(value) ? new Date(`${value.replace(' ', 'T')}Z`) : new Date(value);
}
function isUncertainRewardDetails(value: unknown): boolean {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return (value as Record<string, unknown>).outcome === 'claim_uncertain';
  }
  if (typeof value !== 'string') return false;
  try {
    const parsed: unknown = JSON.parse(value);
    return !!parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      && (parsed as Record<string, unknown>).outcome === 'claim_uncertain';
  } catch { return false; }
}
export function rememberUncertainDailyClaim(accountId: number, timeZone: string, now = new Date()) {
  uncertainClaimDayByAccount.set(accountId, checkinClock(now, timeZone).day);
}
export async function hasUncertainDailyClaimToday(accountId: number, timeZone: string, now = new Date()): Promise<boolean> {
  const day = checkinClock(now, timeZone).day;
  if (uncertainClaimDayByAccount.get(accountId) === day) return true;
  uncertainClaimDayByAccount.delete(accountId);
  const since = formatUtcSqlDateTime(new Date(now.getTime() - 48 * 60 * 60_000));
  const logs = await db.select({ createdAt: schema.checkinLogs.createdAt, rewardDetails: schema.checkinLogs.rewardDetails })
    .from(schema.checkinLogs)
    .where(and(eq(schema.checkinLogs.accountId, accountId), gte(schema.checkinLogs.createdAt, since)))
    .orderBy(desc(schema.checkinLogs.createdAt)).limit(20).all();
  for (const log of logs) {
    if (!isUncertainRewardDetails(log.rewardDetails)) continue;
    const parsedAt = parseStoredUtc(String(log.createdAt || ''));
    if (!Number.isFinite(parsedAt.getTime()) || checkinClock(parsedAt, timeZone).day !== day) continue;
    uncertainClaimDayByAccount.set(accountId, day);
    return true;
  }
  return false;
}
export function __resetUncertainClaimsForTests() { uncertainClaimDayByAccount.clear(); }


export async function persistCustomCheckinOutcome(
  account: typeof schema.accounts.$inferSelect,
  site: typeof schema.sites.$inferSelect,
  outcome: CustomCheckinResult,
  options?: { skipEvent?: boolean; scheduleMode?: 'cron' | 'interval' },
) {
  const claimed = outcome.outcome === 'claimed';
  const claimUncertain = outcome.outcome === 'claim_uncertain';
  const alreadyDone = outcome.outcome === 'already_done';
  const success = claimed || alreadyDone;
  const skipped = ['inactive', 'not_due', 'ready'].includes(outcome.outcome);
  const status = success ? 'success' : claimUncertain ? 'failed' : skipped ? 'skipped' : 'failed';
  if (success) {
    setAccountRuntimeHealth(account.id, { state: 'healthy', reason: outcome.message, source: 'checkin' });
    if (claimed || (alreadyDone && options?.scheduleMode !== 'interval')) {
      await db.update(schema.accounts).set({ lastCheckinAt: new Date().toISOString(), updatedAt: new Date().toISOString() }).where(eq(schema.accounts.id, account.id)).run();
    }
  } else if (skipped) {
    setAccountRuntimeHealth(account.id, { state: 'degraded', reason: outcome.message, source: 'checkin' });
  }
  if (claimUncertain) {
    try {
      const config = parseSiteCheckinConfig(site.checkinConfig);
      if (config?.mode === 'custom' && config.schedule.mode === 'daily') rememberUncertainDailyClaim(account.id, config.schedule.timeZone);
    } catch {}
  }
  const createdAt = formatUtcSqlDateTime(new Date());
  await db.insert(schema.checkinLogs).values({
    accountId: account.id, status, message: outcome.message,
    reward: claimed ? outcome.reward : null,
    rewardDetails: claimUncertain ? JSON.stringify({ outcome: 'claim_uncertain' }) : claimed ? JSON.stringify({ outcome: outcome.outcome, rawAmount: outcome.rawReward ?? null, unit: outcome.rewardUnit ?? null, normalizedAmount: outcome.rewardUnit === 'USD' || outcome.rewardUnit === 'CNY' ? Number(outcome.reward) || 0 : 0, aggregatable: outcome.rewardAggregatable === true, streak: outcome.streak ?? null }) : null,
    createdAt,
  }).run();
  if (!options?.skipEvent) {
    await db.insert(schema.events).values({ type: 'checkin', title: success ? 'checkin success' : status === 'skipped' ? 'checkin skipped' : 'checkin failed', message: `${account.username || 'ID:' + account.id} @ ${site.name}: ${outcome.message}`, level: success || skipped ? 'info' : 'error', relatedId: account.id, relatedType: 'account', createdAt }).run();
  }
  return { ...outcome, success, status, ...(skipped ? { skipped: true } : {}) };
}
