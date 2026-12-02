import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { DailySummaryMetrics } from './dailySummaryService.js';
import { formatUtcSqlDateTime, getLocalDayRangeUtc } from './localTimeService.js';

describe('dailySummaryService', () => {
  let dataDir: string;
  let database: typeof import('../db/index.js');
  let summaries: typeof import('./dailySummaryService.js');

  beforeAll(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'metapi-daily-summary-'));
    vi.stubEnv('DATA_DIR', dataDir);
    vi.stubEnv('DB_TYPE', 'sqlite');
    vi.stubEnv('DB_URL', '');
    await import('../db/migrate.js');
    database = await import('../db/index.js');
    summaries = await import('./dailySummaryService.js');
  });

  afterAll(async () => {
    await database?.closeDbConnections();
    vi.unstubAllEnvs();
    if (dataDir) await rm(dataDir, { recursive: true, force: true });
  });

  it('builds readable daily summary notification text', () => {
    const metrics: DailySummaryMetrics = {
      localDay: '2026-02-27',
      generatedAtLocal: '2026-02-27 23:58:00',
      timeZone: 'Asia/Shanghai',
      totalAccounts: 10,
      activeAccounts: 8,
      lowBalanceAccounts: 2,
      checkinTotal: 7,
      checkinSuccess: 5,
      checkinSkipped: 1,
      checkinFailed: 1,
      proxyTotal: 120,
      proxySuccess: 114,
      proxyFailed: 6,
      proxyTotalTokens: 987654,
      todaySpend: 12.345678,
      todayReward: 3.210987,
      checkinRewardsBySite: [],
    };

    const { title, message } = summaries.buildDailySummaryNotification(metrics);
    expect(title).toBe('每日总结 2026-02-27');
    expect(message).toContain('生成时间: 2026-02-27 23:58:00 (Asia/Shanghai)');
    expect(message).toContain('签到统计: 总计 7 | 成功 5 | 跳过 1 | 失败 1');
    expect(message).toContain('代理统计: 总计 120 | 成功 114 | 失败 6');
    expect(message).toContain('费用统计: 支出 $12.345678 | 奖励 $3.210987 | 净值 $-9.134691');
    expect(message).not.toContain('各站点签到奖励');
  });

  it('groups successful rewards by site and kind while keeping the balance-only total and legacy fallback', async () => {
    const { db, schema } = database;
    const { buildDailySummaryNotification, collectDailySummaryMetrics } = summaries;
    const [north, south, disabled] = await db.insert(schema.sites).values([
      { name: '北站', url: 'https://north.example.test', platform: 'sub2api' },
      { name: '南站', url: 'https://south.example.test', platform: 'sub2api' },
      { name: '停用站', url: 'https://disabled.example.test', platform: 'sub2api', status: 'disabled' },
    ]).returning().all();
    const [northAccount, northOtherAccount, southAccount, legacyAccount, disabledAccount] = await db.insert(schema.accounts).values([
      { siteId: north.id, accessToken: '' },
      { siteId: north.id, accessToken: '' },
      { siteId: south.id, accessToken: '', extraConfig: JSON.stringify({ todayIncomeSnapshot: { day: '2026-02-27', latest: 99 } }) },
      { siteId: south.id, accessToken: '', extraConfig: JSON.stringify({ todayIncomeSnapshot: { day: '2026-02-27', latest: 1.75 } }) },
      { siteId: disabled.id, accessToken: '' },
    ]).returning().all();
    const now = new Date(2026, 1, 27, 12);
    const createdAt = formatUtcSqlDateTime(now);
    const { endUtc } = getLocalDayRangeUtc(now);
    await db.insert(schema.checkinLogs).values([
      { createdAt, accountId: northAccount.id, status: 'success', rewardKind: 'balance', reward: '2.5', verificationState: 'verified' },
      { createdAt, accountId: northAccount.id, status: 'success', rewardKind: 'balance', reward: '99', verificationState: 'unverified' },
      { createdAt, accountId: northAccount.id, status: 'success', rewardKind: 'points', reward: '20' },
      { createdAt, accountId: northOtherAccount.id, status: 'success', rewardKind: 'points', reward: '5' },
      { createdAt, accountId: northAccount.id, status: 'success', rewardKind: 'expiring', reward: '4' },
      { createdAt, accountId: southAccount.id, status: 'success', rewardKind: 'points', reward: '7' },
      { createdAt, accountId: southAccount.id, status: 'success', rewardKind: 'welfare', reward: '8' },
      { createdAt, accountId: southAccount.id, status: 'success', rewardKind: 'points', message: '本轮已签到（12:00 重置）' },
      { createdAt, accountId: southAccount.id, status: 'success', presetId: 'sub2api-chatflows-period', rewardKind: 'balance', message: '本轮已签到' },
      { createdAt, accountId: legacyAccount.id, status: 'success', message: '签到奖励 1' },
      { createdAt, accountId: legacyAccount.id, status: 'success', message: '签到成功' },
      { createdAt, accountId: southAccount.id, status: 'failed', rewardKind: 'welfare', reward: '90' },
      { createdAt, accountId: southAccount.id, status: 'skipped', rewardKind: 'expiring', reward: '90' },
      { createdAt, accountId: disabledAccount.id, status: 'success', rewardKind: 'balance', reward: '90' },
      { createdAt: endUtc, accountId: northAccount.id, status: 'success', rewardKind: 'balance', reward: '90' },
    ]).run();

    const metrics = await collectDailySummaryMetrics(now);
    expect(metrics.todayReward).toBe(4.25);
    expect(metrics.checkinRewardsBySite).toEqual([
      { siteId: north.id, siteName: '北站', rewards: { balance: 2.5, points: 25, expiring: 4 } },
      { siteId: south.id, siteName: '南站', rewards: { balance: 1.75, points: 7, welfare: 8 } },
    ]);
    const { message } = buildDailySummaryNotification(metrics);
    expect(message).toContain('北站: 余额 $2.500000 | 积分 25 | 限时额度 4');
    expect(message).toContain('南站: 余额 $1.750000 | 积分 7 | 福利钱包 8');
    expect(message).toContain('费用统计: 支出 $0.000000 | 奖励 $4.250000 | 净值 $4.250000');
  });
});
