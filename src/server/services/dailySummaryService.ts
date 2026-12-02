import { and, eq, gte, lt } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { getLocalDayRangeUtc, formatLocalDateTime, getResolvedTimeZone } from './localTimeService.js';
import { parseCheckinRewardAmount } from './checkinRewardParser.js';
import { estimateRewardWithTodayIncomeFallback } from './todayIncomeRewardService.js';
import { getProxyLogBaseSelectFields } from './proxyLogStore.js';

type RewardKind = NonNullable<typeof schema.checkinLogs.$inferSelect.rewardKind>;

type SiteCheckinRewards = {
  siteId: number;
  siteName: string;
  rewards: Partial<Record<RewardKind, number>>;
};

const rewardKindLabels: Record<RewardKind, string> = {
  balance: '余额',
  points: '积分',
  welfare: '福利钱包',
  expiring: '限时额度',
};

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
  checkinRewardsBySite: SiteCheckinRewards[];
};

function round6(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

export async function collectDailySummaryMetrics(now = new Date()): Promise<DailySummaryMetrics> {
  const proxyLogBaseFields = getProxyLogBaseSelectFields();
  const { localDay, startUtc, endUtc } = getLocalDayRangeUtc(now);

  const accountRows = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.sites.status, 'active'))
    .all();
  const accounts = accountRows.map((row) => row.accounts);

  const activeAccounts = accounts.filter((account) => account.status === 'active').length;
  const lowBalanceAccounts = accounts.filter((account) => (account.balance || 0) < 1).length;

  const todayCheckinRows = await db.select().from(schema.checkinLogs)
    .innerJoin(schema.accounts, eq(schema.checkinLogs.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      gte(schema.checkinLogs.createdAt, startUtc),
      lt(schema.checkinLogs.createdAt, endUtc),
      eq(schema.sites.status, 'active'),
    ))
    .all();
  const todayCheckins = todayCheckinRows.map((row) => row.checkin_logs);
  const checkinSkipped = todayCheckins.filter((checkin) => checkin.status === 'skipped').length;
  const checkinFailed = todayCheckins.filter((checkin) => checkin.status === 'failed').length;
  const checkinSuccess = todayCheckins.length - checkinSkipped - checkinFailed;

  const balanceByAccount = new Map<number, { rewardSum: number; successCount: number; parsedRewardCount: number }>();
  const rewardsBySite = new Map<number, SiteCheckinRewards>();
  function addSiteReward(site: { id: number; name: string }, kind: RewardKind, amount: number) {
    if (amount <= 0) return;
    let group = rewardsBySite.get(site.id);
    if (!group) {
      group = { siteId: site.id, siteName: site.name, rewards: {} };
      rewardsBySite.set(site.id, group);
    }
    group.rewards[kind] = (group.rewards[kind] ?? 0) + amount;
  }

  for (const { checkin_logs: checkin, accounts: account, sites: site } of todayCheckinRows) {
    if (checkin.status !== 'success') continue;
    const legacy = checkin.rewardKind == null && checkin.presetId == null;
    // Presets store an explicit amount. Their messages (e.g. reset times) are not reward data.
    const reward = parseCheckinRewardAmount(checkin.reward)
      || (legacy ? parseCheckinRewardAmount(checkin.message) : 0);
    const kind = legacy ? 'balance' : checkin.rewardKind;
    if (kind === 'points' || kind === 'welfare' || kind === 'expiring') {
      addSiteReward(site, kind, reward);
    } else if (kind === 'balance') {
      const balance = balanceByAccount.get(account.id) ?? { rewardSum: 0, successCount: 0, parsedRewardCount: 0 };
      balance.rewardSum += reward;
      // Only historical logs can opt into today-income fallback. A preset duplicate
      // has no new reward and must not pull a snapshot into the balance total.
      if (legacy) {
        balance.successCount++;
        if (reward > 0) balance.parsedRewardCount++;
      }
      balanceByAccount.set(account.id, balance);
    }
  }

  let todayReward = 0;
  for (const { accounts: account, sites: site } of accountRows) {
    const balance = balanceByAccount.get(account.id);
    if (!balance) continue;
    const reward = estimateRewardWithTodayIncomeFallback({
      day: localDay,
      ...balance,
      extraConfig: account.extraConfig,
    });
    addSiteReward(site, 'balance', reward);
    todayReward += reward;
  }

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
  const todayProxyLogs = todayProxyRows.map((row) => row.proxy_logs);
  const proxySuccess = todayProxyLogs.filter((log) => log.status === 'success').length;
  const proxyFailed = todayProxyLogs.filter((log) => log.status === 'failed').length;
  const proxyTotalTokens = todayProxyLogs.reduce((sum, log) => sum + (log.totalTokens || 0), 0);
  const todaySpend = todayProxyLogs.reduce((sum, log) => sum + (typeof log.estimatedCost === 'number' ? log.estimatedCost : 0), 0);

  return {
    localDay,
    generatedAtLocal: formatLocalDateTime(now),
    timeZone: getResolvedTimeZone(),
    totalAccounts: accounts.length,
    activeAccounts,
    lowBalanceAccounts,
    checkinTotal: todayCheckins.length,
    checkinSuccess: Math.max(0, checkinSuccess),
    checkinSkipped,
    checkinFailed,
    proxyTotal: todayProxyLogs.length,
    proxySuccess,
    proxyFailed,
    proxyTotalTokens,
    todaySpend: round6(todaySpend),
    todayReward: round6(todayReward),
    checkinRewardsBySite: [...rewardsBySite.values()].sort((a, b) => a.siteId - b.siteId),
  };
}

export function buildDailySummaryNotification(metrics: DailySummaryMetrics): { title: string; message: string } {
  const net = round6(metrics.todayReward - metrics.todaySpend);
  const title = `每日总结 ${metrics.localDay}`;
  const siteRewardLines = metrics.checkinRewardsBySite.map(({ siteName, rewards }) => {
    const kinds = (Object.keys(rewardKindLabels) as RewardKind[]).flatMap((kind) => {
      const amount = rewards[kind];
      if (amount == null) return [];
      return `${rewardKindLabels[kind]} ${kind === 'balance' ? `$${amount.toFixed(6)}` : round6(amount)}`;
    });
    return `${siteName}: ${kinds.join(' | ')}`;
  });
  const message = [
    `日期: ${metrics.localDay}`,
    `生成时间: ${metrics.generatedAtLocal} (${metrics.timeZone})`,
    '',
    `账号概览: 总计 ${metrics.totalAccounts} | 活跃 ${metrics.activeAccounts} | 低余额(<$1) ${metrics.lowBalanceAccounts}`,
    `签到统计: 总计 ${metrics.checkinTotal} | 成功 ${metrics.checkinSuccess} | 跳过 ${metrics.checkinSkipped} | 失败 ${metrics.checkinFailed}`,
    `代理统计: 总计 ${metrics.proxyTotal} | 成功 ${metrics.proxySuccess} | 失败 ${metrics.proxyFailed} | Tokens ${metrics.proxyTotalTokens.toLocaleString()}`,
    `费用统计: 支出 $${metrics.todaySpend.toFixed(6)} | 奖励 $${metrics.todayReward.toFixed(6)} | 净值 $${net.toFixed(6)}`,
    ...(siteRewardLines.length > 0 ? ['', '各站点签到奖励:', ...siteRewardLines] : []),
  ].join('\n');
  return { title, message };
}
