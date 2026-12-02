import { and, asc, desc, eq, gte, isNull, lt, ne, or, sql } from 'drizzle-orm';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { extractRuntimeHealth } from './accountHealthService.js';
import { getLocalDayRangeUtc, formatLocalDate, toLocalDayKeyFromStoredUtc } from './localTimeService.js';
import { sendNotification } from './notifyService.js';

const reminderSettingKey = 'manual_checkin_last_reminder_date';
const manualReasonPrefix = '人工签到：';
const legacyManualMessages = new Set(['站点开启了 Turnstile 校验，需要人工签到', '签到需要人工验证']);

type CheckinCandidate = {
  accountId: number;
  username: string | null;
  extraConfig: string | null;
  siteId: number;
  siteName: string;
  siteUrl: string;
  externalCheckinUrl: string | null;
  platform: string;
  checkinPreset: string;
  latestStatus: string | null;
  latestMessage: string | null;
};

function isWaiting(row: CheckinCandidate, day: string): boolean {
  if (row.checkinPreset === 'none' && normalizePlatformAlias(row.platform) === 'sub2api') return false;
  if (row.latestStatus !== null) {
    return row.latestStatus === 'skipped' && !!row.latestMessage
      && (row.latestMessage.startsWith(manualReasonPrefix) || legacyManualMessages.has(row.latestMessage));
  }
  const health = extractRuntimeHealth(row.extraConfig);
  return health?.source === 'checkin' && health.reason.startsWith(manualReasonPrefix)
    && toLocalDayKeyFromStoredUtc(health.checkedAt) === day;
}

function notificationUrl(value: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    url.username = '';
    url.password = '';
    return url.href;
  } catch {
    return null;
  }
}

function singleLine(value: string): string {
  return value.replace(/[\r\n]+/g, ' ').trim();
}

async function collectWaitingAccounts(now: Date): Promise<CheckinCandidate[]> {
  const { accounts, sites, checkinLogs } = schema;
  const { startUtc, endUtc } = getLocalDayRangeUtc(now);
  const latestLogId = db.select({ id: checkinLogs.id })
    .from(checkinLogs)
    .where(and(eq(checkinLogs.accountId, accounts.id), gte(checkinLogs.createdAt, startUtc), lt(checkinLogs.createdAt, endUtc)))
    .orderBy(desc(checkinLogs.createdAt), desc(checkinLogs.id))
    .limit(1);

  const rows: CheckinCandidate[] = await db.select({
    accountId: accounts.id,
    username: accounts.username,
    extraConfig: accounts.extraConfig,
    siteId: sites.id,
    siteName: sites.name,
    siteUrl: sites.url,
    externalCheckinUrl: sites.externalCheckinUrl,
    platform: sites.platform,
    checkinPreset: sites.checkinPreset,
    latestStatus: checkinLogs.status,
    latestMessage: checkinLogs.message,
  }).from(accounts)
    .innerJoin(sites, eq(accounts.siteId, sites.id))
    .leftJoin(checkinLogs, eq(checkinLogs.id, sql`(${latestLogId})`))
    .where(and(eq(accounts.checkinEnabled, true), eq(accounts.status, 'active'), ne(sites.status, 'disabled')))
    .orderBy(asc(sites.id), asc(accounts.id))
    .all();
  return rows.filter((row) => isWaiting(row, formatLocalDate(now)));
}

async function claimDailyReminder(day: string): Promise<boolean> {
  const { settings } = schema;
  const initial = db.insert(settings).values({ key: reminderSettingKey, value: null });
  if (runtimeDbDialect === 'mysql') {
    await initial.onDuplicateKeyUpdate({ set: { key: sql`${settings.key}` } }).run();
  } else {
    await initial.onConflictDoNothing({ target: settings.key }).run();
  }

  // One compare/exchange, independent of the process. Older runs cannot replace a newer date.
  const value = JSON.stringify(day);
  const result = await db.update(settings).set({ value })
    .where(and(eq(settings.key, reminderSettingKey), or(isNull(settings.value), lt(settings.value, value))))
    .run();
  return result.changes > 0;
}

/** Send at most one scheduled reminder per local calendar day, across runs and restarts. */
export async function sendDailyManualCheckinReminder(now = new Date()): Promise<void> {
  const waiting = await collectWaitingAccounts(now);
  if (waiting.length === 0) return;

  const day = formatLocalDate(now);
  if (!await claimDailyReminder(day)) return;

  const bySite = new Map<number, { name: string; url: string | null; accounts: string[] }>();
  for (const row of waiting) {
    let site = bySite.get(row.siteId);
    if (!site) {
      site = {
        name: singleLine(row.siteName),
        url: notificationUrl(row.externalCheckinUrl) ?? notificationUrl(row.siteUrl),
        accounts: [],
      };
      bySite.set(row.siteId, site);
    }
    site.accounts.push(singleLine(row.username ?? '') || `ID:${row.accountId}`);
  }

  // Plain HTTP(S) links work with text-only notification channels such as Telegram.
  const lines = [...bySite.values()].flatMap(({ name, accounts, url }) => [
    `- ${name}：${accounts.join('、')}`,
    ...(url ? [url] : []),
  ]);
  // Keep the claim on uncertain delivery; release it only if no channel delivered.
  const delivery = await sendNotification(`人工签到提醒（${day}）`, ['以下账号需要人工签到：', ...lines].join('\n'), 'info', { bypassThrottle: true });
  if (delivery.succeeded === 0) {
    await db.update(schema.settings).set({ value: null }).where(and(
      eq(schema.settings.key, reminderSettingKey), eq(schema.settings.value, JSON.stringify(day)),
    )).run();
  }
}
