import { and, eq, gte, lt } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { getLocalDayRangeUtc, formatLocalDateTime, getResolvedTimeZone } from './localTimeService.js';
import { resolveCheckinRewardAmount } from './checkinRewardParser.js';
import { estimateRewardWithTodayIncomeFallback } from './todayIncomeRewardService.js';
import { getProxyLogBaseSelectFields } from './proxyLogStore.js';

export type DailySummaryMetrics = {
  localDay: string;
  generatedAtLocal: string;
  timeZone: string;
  totalAccounts: number;
  activeAccounts: number;
  lowBalanceAccounts: number;
  checkinTotal: number;
  checkinSuccess: number;
  checkinSkipped: number;
  checkinFailed: number;
  proxyTotal: number;
  proxySuccess: number;
  proxyFailed: number;
  proxyTotalTokens: number;
  todaySpend: number;
  todayReward: number;
};

function round6(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

/**
 * Site-level checkin stats (same rule as dashboard):
 * one site counts once per day; success/skipped win over failed retries.
 */
export function summarizeSiteCheckinOutcomes(
  rows: Array<{ siteId: number; status: string | null | undefined }>,
): { total: number; success: number; failed: number } {
  const siteCheckinOutcome = new Map<number, 'success' | 'failed'>();

  for (const row of rows) {
    const siteId = Number(row.siteId);
    if (!Number.isFinite(siteId) || siteId <= 0) continue;

    const status = String(row.status || '');
    const isSuccessLike = status === 'success' || status === 'skipped';
    const prev = siteCheckinOutcome.get(siteId);

    if (isSuccessLike) {
      siteCheckinOutcome.set(siteId, 'success');
    } else if (status === 'failed' && prev !== 'success') {
      siteCheckinOutcome.set(siteId, 'failed');
    } else if (!prev) {
      siteCheckinOutcome.set(siteId, 'failed');
    }
  }

  let success = 0;
  let failed = 0;
  for (const outcome of siteCheckinOutcome.values()) {
    if (outcome === 'success') success += 1;
    else failed += 1;
  }

  return {
    total: siteCheckinOutcome.size,
    success,
    failed,
  };
}

export function estimateDailyCheckinReward(input: {
  day: string;
  accounts: Array<{ id: number; extraConfig?: string | Record<string, unknown> | null }>;
  logs: Array<{ accountId: number; status?: string | null; reward?: unknown; message?: unknown; rewardDetails?: unknown }>;
}): number {
  const rewardByAccount: Record<number, number> = {};
  const successCountByAccount: Record<number, number> = {};
  const parsedRewardCountByAccount: Record<number, number> = {};
  const suppressIncomeFallbackByAccount: Record<number, boolean> = {};
  for (const log of input.logs) {
    if (log.status !== 'success') continue;
    successCountByAccount[log.accountId] = (successCountByAccount[log.accountId] || 0) + 1;
    if (log.rewardDetails) suppressIncomeFallbackByAccount[log.accountId] = true;
    const reward = resolveCheckinRewardAmount(log);
    if (reward.amount <= 0) continue;
    rewardByAccount[log.accountId] = (rewardByAccount[log.accountId] || 0) + reward.amount;
    parsedRewardCountByAccount[log.accountId] = (parsedRewardCountByAccount[log.accountId] || 0) + 1;
  }
  return input.accounts.reduce((sum, account) => sum + estimateRewardWithTodayIncomeFallback({
    day: input.day,
    successCount: successCountByAccount[account.id] || 0,
    parsedRewardCount: parsedRewardCountByAccount[account.id] || 0,
    rewardSum: rewardByAccount[account.id] || 0,
    suppressIncomeFallback: suppressIncomeFallbackByAccount[account.id] || false,
    extraConfig: account.extraConfig,
  }), 0);
}

export async function collectDailySummaryMetrics(now = new Date()): Promise<DailySummaryMetrics> {
  const proxyLogBaseFields = getProxyLogBaseSelectFields();
  const { localDay, startUtc, endUtc } = getLocalDayRangeUtc(now);

  const accountRows = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.sites.status, 'active'))
    .all();
  const accounts = accountRows.map((row: any) => row.accounts);

  const activeAccounts = accounts.filter((account: any) => account.status === 'active').length;
  const lowBalanceAccounts = accounts.filter((account: any) => (account.balance || 0) < 1).length;

  const todayCheckinRows = await db.select().from(schema.checkinLogs)
    .innerJoin(schema.accounts, eq(schema.checkinLogs.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      gte(schema.checkinLogs.createdAt, startUtc),
      lt(schema.checkinLogs.createdAt, endUtc),
      eq(schema.sites.status, 'active'),
    ))
    .all();

  const siteCheckin = summarizeSiteCheckinOutcomes(
    todayCheckinRows.map((row: any) => ({
      siteId: row.sites.id,
      status: row.checkin_logs.status,
    })),
  );

  // Attempt-level skipped count is retained only for reward/debug context;
  // published summary uses site-level totals (checkinSkipped is always 0 there).
  const checkinSkipped = 0;

  const todayProxyRows = await db.select({
    proxy_logs: proxyLogBaseFields,
    accounts: schema.accounts,
    sites: schema.sites,
  }).from(schema.proxyLogs)
    .leftJoin(schema.accounts, eq(schema.proxyLogs.accountId, schema.accounts.id))
    .leftJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      gte(schema.proxyLogs.createdAt, startUtc),
      lt(schema.proxyLogs.createdAt, endUtc),
      eq(schema.sites.status, 'active'),
    ))
    .all();
  const todayProxyLogs = todayProxyRows.map((row: any) => row.proxy_logs);
  const proxySuccess = todayProxyLogs.filter((log: any) => log.status === 'success').length;
  const proxyFailed = todayProxyLogs.filter((log: any) => log.status === 'failed').length;
  const proxyTotalTokens = todayProxyLogs.reduce((sum: any, log: any) => sum + (log.totalTokens || 0), 0);
  const todaySpend = todayProxyLogs.reduce((sum: any, log: any) => sum + (typeof log.estimatedCost === 'number' ? log.estimatedCost : 0), 0);

  const todayReward = estimateDailyCheckinReward({
    day: localDay,
    accounts,
    logs: todayCheckinRows.map((row: any) => ({
      accountId: row.accounts.id,
      status: row.checkin_logs.status,
      reward: row.checkin_logs.reward,
      message: row.checkin_logs.message,
      rewardDetails: row.checkin_logs.rewardDetails,
    })),
  });

  return {
    localDay,
    generatedAtLocal: formatLocalDateTime(now),
    timeZone: getResolvedTimeZone(),
    totalAccounts: accounts.length,
    activeAccounts,
    lowBalanceAccounts,
    checkinTotal: siteCheckin.total,
    checkinSuccess: siteCheckin.success,
    checkinSkipped,
    checkinFailed: siteCheckin.failed,
    proxyTotal: todayProxyLogs.length,
    proxySuccess,
    proxyFailed,
    proxyTotalTokens,
    todaySpend: round6(todaySpend),
    todayReward: round6(todayReward),
  };
}

export function buildDailySummaryNotification(metrics: DailySummaryMetrics): { title: string; message: string } {
  const net = round6(metrics.todayReward - metrics.todaySpend);
  const title = `每日总结 ${metrics.localDay}`;
  const fmtMoney = (value: number) => (value < 0
    ? `-$${Math.abs(value).toFixed(6)}`
    : `$${value.toFixed(6)}`);
  // One line per dimension, joined with hard breaks (two trailing spaces):
  // DingTalk ignores bare \n. The earlier 14-row narrow table was accurate but
  // too tall for IM cards (user feedback); counts stay grouped per dimension.
  const message = [
    `账号 ${metrics.totalAccounts} · 活跃 ${metrics.activeAccounts} · 低余额 ${metrics.lowBalanceAccounts}`,
    `签到 ${metrics.checkinTotal} · 成功 ${metrics.checkinSuccess} · 失败 ${metrics.checkinFailed}`,
    `代理 ${metrics.proxyTotal} · 成功 ${metrics.proxySuccess} · 失败 ${metrics.proxyFailed}`,
    `资源 ${metrics.proxyTotalTokens.toLocaleString()} tokens`,
    `费用 支出 ${fmtMoney(metrics.todaySpend)} · 奖励 ${fmtMoney(metrics.todayReward)} · 净值 ${fmtMoney(net)}`,
  ].join('  \n');
  return { title, message };
}
