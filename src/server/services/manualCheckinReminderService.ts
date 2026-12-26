import { and, asc, desc, eq, gte, isNull, lt, ne, or, sql } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { extractRuntimeHealth } from './accountHealthService.js';
import { getLocalDayRangeUtc, toLocalDayKeyFromStoredUtc } from './localTimeService.js';
import { sendNotification } from './notifyService.js';
import { checkinVerificationKind } from './alertRules.js';
import { getAdapter } from './platforms/index.js';

const reminderSettingKey = 'manual_checkin_last_reminder_date';
const manualReasonPrefix = '人工签到：';
// Leave headroom for the title and timestamps on shorter text channels such as WeCom.
const reminderBodyMaxBytes = 1700;
const siteNameMaxBytes = 120;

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

function isManualReason(message: string): boolean {
  return message.startsWith(manualReasonPrefix) || message === '签到需要人工验证' || !!checkinVerificationKind(message);
}

function isWaiting(row: CheckinCandidate, day: string): boolean {
  if (row.checkinPreset === 'none' && getAdapter(row.platform)?.supportsCheckinPresets) return false;
  if (row.latestStatus !== null) {
    return row.latestStatus === 'skipped' && !!row.latestMessage
      && isManualReason(row.latestMessage);
  }
  const health = extractRuntimeHealth(row.extraConfig);
  return health?.source === 'checkin' && isManualReason(health.reason)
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

async function collectWaitingAccounts({ localDay, startUtc, endUtc }: ReturnType<typeof getLocalDayRangeUtc>): Promise<CheckinCandidate[]> {
  const { accounts, sites, checkinLogs } = schema;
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
  return rows.filter((row) => isWaiting(row, localDay));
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

type ReminderSite = { heading: string; url: string | null; accounts: string[] };

function buildReminderBody(waiting: CheckinCandidate[]): string {
  const bySite = new Map<number, ReminderSite>();
  for (const row of waiting) {
    let site = bySite.get(row.siteId);
    if (!site) {
      const name = singleLine(row.siteName);
      const label = name && Buffer.byteLength(name) <= siteNameMaxBytes ? name : `站点 ID:${row.siteId}`;
      site = {
        heading: `- ${label}`,
        url: notificationUrl(row.externalCheckinUrl) ?? notificationUrl(row.siteUrl),
        accounts: [],
      };
      bySite.set(row.siteId, site);
    }
    const name = singleLine(row.username ?? '') || `ID:${row.accountId}`;
    const verification = checkinVerificationKind(row.latestMessage ?? extractRuntimeHealth(row.extraConfig)?.reason);
    site.accounts.push(verification ? `${name}（${verification}）` : name);
  }

  const heading = '以下账号需要人工签到：';
  const omitted = (sites: number, accounts: number) => `已省略 ${sites} 个站点、${accounts} 个账号`;
  let remaining = reminderBodyMaxBytes - Buffer.byteLength(`${heading}\n${omitted(bySite.size, waiting.length)}`);
  const included: Array<{ site: ReminderSite; accounts: string[] }> = [];
  let omittedAccounts = waiting.length;

  // Reserve complete site headings and plain, clickable URLs before including any account names.
  const sites = [...bySite.values()].sort((a, b) => Number(!!b.url) - Number(!!a.url));
  for (const site of sites) {
    const bytes = Buffer.byteLength(`\n${site.heading}${site.url ? `\n${site.url}` : ''}`);
    if (bytes > remaining) continue;
    remaining -= bytes;
    included.push({ site, accounts: [] });
  }
  for (const { site, accounts } of included) {
    for (const account of site.accounts) {
      const bytes = Buffer.byteLength(`${accounts.length ? '、' : '：'}${account}`);
      if (bytes > remaining) continue;
      remaining -= bytes;
      accounts.push(account);
      omittedAccounts--;
    }
  }

  const lines = included.flatMap(({ site, accounts }) => [
    `${site.heading}${accounts.length ? `：${accounts.join('、')}` : ''}`,
    ...(site.url ? [site.url] : []),
  ]);
  const omittedSites = bySite.size - included.length;
  if (omittedSites || omittedAccounts) lines.push(omitted(omittedSites, omittedAccounts));
  return [heading, ...lines].join('\n');
}

/** Send at most one scheduled reminder per local calendar day, across runs and restarts. */
export async function sendDailyManualCheckinReminder(now = new Date()): Promise<void> {
  const range = getLocalDayRangeUtc(now);
  const waiting = await collectWaitingAccounts(range);
  if (waiting.length === 0) return;

  const day = range.localDay;
  if (!await claimDailyReminder(day)) return;

  // Keep the claim on uncertain delivery; release it only if no channel delivered.
  const delivery = await sendNotification(`人工签到提醒（${day}）`, buildReminderBody(waiting), 'info', { bypassThrottle: true });
  if (delivery.succeeded === 0) {
    await db.update(schema.settings).set({ value: null }).where(and(
      eq(schema.settings.key, reminderSettingKey), eq(schema.settings.value, JSON.stringify(day)),
    )).run();
  }
}
