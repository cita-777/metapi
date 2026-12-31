import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { formatUtcSqlDateTime } from './localTimeService.js';

const notify = vi.hoisted(() => vi.fn());
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));

const today = new Date(2026, 11, 2, 12);
const tomorrow = new Date(2026, 11, 3, 12);
const previousDay = new Date(2026, 11, 1, 12);
const manualReason = '人工签到：签到需要人工验证';
const legacyTurnstileMessage = '站点开启了 Turnstile 校验，需要人工签到';

describe('daily Manual check-in reminder', () => {
  let database: typeof import('../db/index.js');
  let sendReminder: typeof import('./manualCheckinReminderService.js').sendDailyManualCheckinReminder;

  beforeAll(async () => {
    database = await migrateTestDb();
    ({ sendDailyManualCheckinReminder: sendReminder } = await import('./manualCheckinReminderService.js'));
  });

  beforeEach(async () => {
    const { db, schema } = database;
    await db.delete(schema.sites).run();
    await db.delete(schema.settings).where(eq(schema.settings.key, 'manual_checkin_last_reminder_date')).run();
    notify.mockReset().mockResolvedValue({ succeeded: 1 });
  });

  async function addSite(name: string, options: Partial<typeof database.schema.sites.$inferInsert> = {}) {
    const { db, schema } = database;
    return db.insert(schema.sites).values({
      name, url: `https://${name}.example.invalid`, platform: 'sub2api', ...options,
    }).returning().get();
  }

  async function addAccount(siteId: number, username: string, options: Partial<typeof database.schema.accounts.$inferInsert> = {}) {
    const { db, schema } = database;
    return db.insert(schema.accounts).values({ siteId, username, accessToken: 'fixture', ...options }).returning().get();
  }

  async function log(accountId: number, message = manualReason, status = 'skipped', time = today) {
    const { db, schema } = database;
    await db.insert(schema.checkinLogs).values({ accountId, message, status, createdAt: formatUtcSqlDateTime(time) }).run();
  }

  it('lists only currently waiting accounts with one clickable URL per site', async () => {
    const sub2api = await addSite('sub2api', { externalCheckinUrl: 'https://sub2api.example.invalid/human' });
    const newApi = await addSite('new-api', { platform: 'new-api' });
    const disabledSite = await addSite('disabled', { status: 'disabled' });
    const optedOut = await addSite('opted-out', { checkinPreset: 'none' });
    await log((await addAccount(sub2api.id, 'manual-a')).id);
    await log((await addAccount(sub2api.id, 'manual-b')).id, '签到需要人工验证');
    await log((await addAccount(newApi.id, 'legacy-turnstile')).id, legacyTurnstileMessage);
    await log((await addAccount(newApi.id, 'daily-pow')).id, '人工签到：需要 PoW 工作量证明');
    await log((await addAccount(newApi.id, 'excluded-powered')).id, 'powered by example');
    await log((await addAccount(disabledSite.id, 'excluded-site')).id);
    await log((await addAccount(optedOut.id, 'excluded-opted-out-site')).id);
    await log((await addAccount(sub2api.id, 'excluded-opted-out', { checkinEnabled: false })).id);
    await log((await addAccount(sub2api.id, 'excluded-expired', { status: 'expired' })).id);
    await log((await addAccount(sub2api.id, 'excluded-yesterday')).id, manualReason, 'skipped', previousDay);
    await log((await addAccount(sub2api.id, 'excluded-unrelated')).id, '签到功能未开启');
    const resolved = await addAccount(sub2api.id, 'excluded-resolved', {
      extraConfig: JSON.stringify({ runtimeHealth: { state: 'degraded', source: 'checkin', reason: manualReason, checkedAt: today.toISOString() } }),
    });
    await log(resolved.id);
    await log(resolved.id, '今日已签到', 'success');
    await addAccount(sub2api.id, 'health-manual', {
      extraConfig: JSON.stringify({ runtimeHealth: { state: 'degraded', source: 'checkin', reason: manualReason, checkedAt: today.toISOString() } }),
    });
    await addAccount(sub2api.id, 'excluded-other-health', {
      extraConfig: JSON.stringify({ runtimeHealth: { state: 'degraded', source: 'balance', reason: manualReason, checkedAt: today.toISOString() } }),
    });

    await sendReminder(today);

    expect(notify).toHaveBeenCalledTimes(1);
    const [title, message, level] = notify.mock.calls[0];
    expect(title).toMatch(/人工签到/);
    expect(level).toBe('info');
    expect(message).toContain('manual-a');
    expect(message).toContain('manual-b');
    expect(message).toContain('legacy-turnstile（Turnstile）');
    expect(message).toContain('daily-pow（PoW）');
    expect(message).toContain('health-manual');
    expect(message).toContain('https://new-api.example.invalid');
    expect(message.match(/https:\/\/sub2api\.example\.invalid\/human/g)).toHaveLength(1);
    expect(message).not.toContain('excluded-');
  });

  it.each([
    'https://panel.example/#/checkin?token=private',
    'https://panel.example/#/daily%5Fsess-private',
    'https://panel.example/#!/checkin?tab=daily_AIzaPrivate',
  ])('提醒保留签到导航，不能把历史链接中的凭据带到通知里（%#）', async (externalCheckinUrl) => {
    const link = 'https://panel.example/#/checkin?tab=daily';
    const panel = await addSite('panel', { externalCheckinUrl: link });
    const legacy = await addSite('legacy', { externalCheckinUrl });
    await log((await addAccount(panel.id, 'a')).id);
    await log((await addAccount(legacy.id, 'b')).id);
    await sendReminder(today);
    const message = notify.mock.calls[0][1];
    expect(message.split('\n')).toContain(link);
    expect(message.split('\n')).toContain('https://legacy.example.invalid/');
    expect(message).not.toMatch(/private/i);
  });

  it('reserves room for site links before account names and reports the omitted totals', async () => {
    const busy = await addSite('busy', { externalCheckinUrl: 'https://busy.example.invalid/human' });
    const later = await addSite('later');
    for (let index = 0; index < 30; index++) {
      await log((await addAccount(busy.id, `账户-${index}-${'名'.repeat(100)}`)).id);
    }
    await log((await addAccount(later.id, 'later-account')).id);

    await sendReminder(today);

    expect(notify).toHaveBeenCalledTimes(1);
    const message: string = notify.mock.calls[0][1];
    expect(Buffer.byteLength(message, 'utf8')).toBeLessThanOrEqual(1700);
    expect(message.split('\n')).toContain('https://busy.example.invalid/human');
    expect(message.split('\n')).toContain('https://later.example.invalid/');
    const shownAccounts = (message.match(/账户-\d+-/g)?.length ?? 0) + Number(message.includes('later-account'));
    expect(shownAccounts).toBeGreaterThan(0);
    expect(shownAccounts).toBeLessThan(31);
    expect(message).toContain(`已省略 0 个站点、${31 - shownAccounts} 个账号`);
  });

  it('keeps whole URLs, skips sites they cannot fit for, and counts their accounts', async () => {
    const tooLong = await addSite('too-long', { externalCheckinUrl: `https://too-long.example.invalid/${'x'.repeat(2000)}` });
    const fits = await addSite('fits');
    await log((await addAccount(tooLong.id, 'omitted-account')).id);
    await log((await addAccount(fits.id, 'visible-account')).id);

    await sendReminder(today);

    const message: string = notify.mock.calls[0][1];
    expect(message.split('\n')).toContain('https://fits.example.invalid/');
    expect(message).toContain('visible-account');
    expect(message).not.toContain('too-long.example.invalid');
    expect(message).not.toContain('omitted-account');
    expect(message).toContain('已省略 1 个站点、1 个账号');
  });

  it.each([
    ['a 23-hour day', 'America/New_York', '2026-03-09T03:59:59Z', '2026-03-09T04:00:00Z'],
    ['a 25-hour day', 'America/New_York', '2026-11-02T04:59:59Z', '2026-11-02T05:00:00Z'],
    ['a day with no local midnight', 'America/Sao_Paulo', '2018-11-05T01:59:59Z', '2018-11-05T02:00:00Z'],
  ])('uses the next calendar midnight after %s', async (_description, tz, beforeMidnight, midnight) => {
    const previousTz = process.env.TZ;
    vi.stubEnv('TZ', tz);
    try {
      const site = await addSite('manual');
      const account = await addAccount(site.id, 'waiting');
      const now = new Date(beforeMidnight);
      await log(account.id, manualReason, 'skipped', now);
      await log(account.id, '今日已签到', 'success', new Date(midnight));

      await sendReminder(now);

      expect(notify).toHaveBeenCalledTimes(1);
      expect(notify.mock.calls[0][1]).toContain('waiting');
    } finally {
      vi.stubEnv('TZ', previousTz);
    }
  });

  it('has one database winner across concurrent runs and retains the date after reopening the database', async () => {
    const site = await addSite('manual');
    const account = await addAccount(site.id, 'waiting');
    await log(account.id);

    await Promise.all([sendReminder(today), sendReminder(today), sendReminder(today)]);
    expect(notify).toHaveBeenCalledTimes(1);
    const { db, schema } = database;
    const setting = await getRequiredRow(db.select().from(schema.settings)
      .where(eq(schema.settings.key, 'manual_checkin_last_reminder_date')));
    expect(parseStoredJson(setting.value)).toBe('2026-12-02');

    await database.switchRuntimeDatabase('sqlite', '');
    await sendReminder(today);
    expect(notify).toHaveBeenCalledTimes(1);

    await log(account.id, manualReason, 'skipped', tomorrow);
    await sendReminder(tomorrow);
    await sendReminder(today);
    expect(notify).toHaveBeenCalledTimes(2);
  });

  it('回执丢失时保留当天提醒记录', async () => {
    const site = await addSite('manual');
    await log((await addAccount(site.id, 'waiting')).id);
    notify.mockResolvedValueOnce({ succeeded: 0, failedChannels: ['webhook'], unconfirmedChannels: ['webhook'] });
    await sendReminder(today);
    await database.switchRuntimeDatabase('sqlite', '');
    await sendReminder(today);
    expect(notify).toHaveBeenCalledOnce();
  });

  it('can retry on the same day when no notification channel delivered', async () => {
    const site = await addSite('manual');
    await log((await addAccount(site.id, 'waiting')).id);
    notify.mockResolvedValueOnce({ succeeded: 0 });
    await sendReminder(today);
    await sendReminder(today);
    await sendReminder(today);
    expect(notify).toHaveBeenCalledTimes(2);
  });

  it('does not consume the daily slot when no one is waiting', async () => {
    const site = await addSite('manual');
    const account = await addAccount(site.id, 'waiting');
    await sendReminder(today);
    expect(notify).not.toHaveBeenCalled();
    await log(account.id);
    await sendReminder(today);
    expect(notify).toHaveBeenCalledTimes(1);
  });
});
