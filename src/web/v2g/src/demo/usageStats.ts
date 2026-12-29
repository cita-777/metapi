import type { DemoDataset } from './dataset';
import type { ManagementDownstreamKey, ManagementSite } from '../../../../shared/managementResources';
import type { DownstreamApiKeyTrendResponse, InsightLog } from '../../../api';
import type { SiteAvailability, SiteTrendDay, WeeklyModel } from '../pages/dashboard/DashboardHistory';
import { createDemoClock, DAY, type DemoClock } from './clock';

const HOUR = DAY / 24;
const micro = (value: number) => Math.round(value * 1_000_000) / 1_000_000;
const percent = (part: number, total: number) => (total > 0 ? Math.round((part / total) * 1000) / 10 : null);
const timeOf = (row: InsightLog) => Date.parse(row.createdAt ?? '');

interface Totals { calls: number; success: number; tokens: number; spend: number; latency: number }

/** 与服务端一致：换过通道才成功的请求不算一次成功。 */
function totalsOf(rows: readonly InsightLog[]): Totals {
  const totals: Totals = { calls: 0, success: 0, tokens: 0, spend: 0, latency: 0 };
  for (const row of rows) {
    totals.calls += 1;
    totals.success += row.status === 'success' ? 1 : 0;
    totals.tokens += row.totalTokens ?? 0;
    totals.spend += row.estimatedCost ?? 0;
    totals.latency += row.latencyMs ?? 0;
  }
  return totals;
}

function groupBy<T, K>(rows: readonly T[], keyOf: (row: T) => K): Map<K, T[]> {
  const groups = new Map<K, T[]>();
  for (const row of rows) {
    const key = keyOf(row);
    const group = groups.get(key);
    if (group) group.push(row);
    else groups.set(key, [row]);
  }
  return groups;
}

export function dashboardSummary({ clock, accounts, checkins, logs }: DemoDataset) {
  const active = accounts.filter(account => account.status === 'active' && account.site.status === 'active');
  const today = clock.startOfDay(clock.now);
  const checks = checkins().filter(row => Date.parse(row.createdAt ?? '') >= today);
  const failed = checks.filter(row => row.status === 'failed').length;
  const daily = totalsOf(logs().filter(row => timeOf(row) >= today));
  const recent = logs().filter(row => timeOf(row) >= clock.now - DAY);
  const { calls, success, tokens } = totalsOf(recent);
  const minute = totalsOf(recent.filter(row => timeOf(row) >= clock.now - 60_000));
  return {
    generatedAt: clock.iso(clock.now), activeAccounts: active.length, totalAccounts: accounts.length,
    totalBalance: micro(active.reduce((sum, row) => sum + (row.balance ?? 0), 0)),
    totalUsed: micro(active.reduce((sum, row) => sum + (row.balanceUsed ?? 0), 0)),
    todaySpend: micro(daily.spend), todayReward: micro(checks.reduce((sum, row) => sum + Number(row.reward ?? 0), 0)),
    todayCheckin: { total: checks.length, success: checks.length - failed, failed },
    proxy24h: { total: calls, success, failed: recent.filter(row => row.status === 'failed').length, totalTokens: tokens },
    performance: { windowSeconds: 60, requestsPerMinute: minute.calls, tokensPerMinute: minute.tokens },
  };
}

/** 近 24 小时的站点可用性和近 7 天的模型排行。 */
export function dashboardHistory(sites: readonly ManagementSite[], logs: readonly InsightLog[], clock: DemoClock) {
  const start = clock.startOfHour(clock.now) - 23 * HOUR;
  const recent = groupBy(logs.filter((row) => timeOf(row) >= start), (row) => row.siteId);
  const siteAvailability: SiteAvailability[] = sites.map((site) => {
    const rows = recent.get(site.id) ?? [];
    const total = totalsOf(rows);
    const hours = groupBy(rows, (row) => Math.floor((timeOf(row) - start) / HOUR));
    return {
      siteId: site.id, siteName: site.name, totalRequests: total.calls,
      availabilityPercent: percent(total.success, total.calls),
      averageLatencyMs: total.calls > 0 ? Math.round(total.latency / total.calls) : null,
      buckets: Array.from({ length: 24 }, (_, index) => {
        const { calls, success } = totalsOf(hours.get(index) ?? []);
        return {
          startUtc: clock.iso(start + index * HOUR), totalRequests: calls, successCount: success,
          availabilityPercent: percent(success, calls),
        };
      }),
    };
  });
  const week = daysBack(7, clock);
  const weekly = logs.filter((row) => timeOf(row) >= week);
  const callRanking = [...groupBy(weekly, (row) => row.modelActual ?? 'unknown')].map(([model, rows]) => {
    const { calls, success, spend, tokens, latency } = totalsOf(rows);
    return {
      model, calls, spend: micro(spend), tokens, avgLatencyMs: Math.round(latency / calls),
      successRate: percent(success, calls) ?? 0,
    } satisfies WeeklyModel & Record<string, unknown>;
  }).sort((left, right) => right.calls - left.calls);
  return { generatedAt: clock.iso(clock.now), siteAvailability, modelAnalysis: { callRanking } };
}

/** 含今天在内最近几天的起点。 */
function daysBack(days: number, clock: DemoClock): number {
  const today = clock.startOfDay(clock.now);
  // 加半天再取零点，不受夏令时影响。
  return clock.startOfDay(today - (days - 1) * DAY + DAY / 2);
}

/** 各站点每天的消耗和调用次数，没有调用的日期不返回。 */
export function siteTrend(logs: readonly InsightLog[], days: number, clock: DemoClock): SiteTrendDay[] {
  const since = daysBack(Math.max(1, Math.trunc(days) || 7), clock);
  return [...groupBy(logs.filter((row) => timeOf(row) >= since), (row) => clock.dayOf(timeOf(row)))]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([date, rows]) => ({
      date,
      sites: Object.fromEntries([...groupBy(rows, (row) => row.siteName ?? 'unknown')].map(([name, siteRows]) => {
        const { spend, calls } = totalsOf(siteRows);
        return [name, { spend: micro(spend), calls }];
      })),
    }));
}

const placeholderKey = (id: number) => `sk-demo-placeholder-key-000${id}`;
const maskKey = (value: string) => `${value.slice(0, 4)}****${value.slice(-4)}`;

export function demoKeys(logs: readonly InsightLog[], clock: DemoClock): ManagementDownstreamKey[] {
  const used = groupBy(logs, (row) => row.downstreamApiKeyId);
  const ago = (days: number) => clock.iso(clock.now - days * DAY);
  const key = (id: number, name: string, value: Partial<ManagementDownstreamKey>): ManagementDownstreamKey => {
    const rows = used.get(id) ?? [];
    const total = totalsOf(rows);
    return {
      id, name, keyMasked: maskKey(placeholderKey(id)), description: null, groupName: null, tags: [], enabled: true,
      expiresAt: null, maxCost: null, usedCost: micro(total.spend), maxRequests: null, usedRequests: total.calls,
      supportedModels: [], allowedRouteIds: [], siteWeightMultipliers: {}, excludedSiteIds: [], excludedCredentialRefs: [],
      lastUsedAt: rows[0]?.createdAt ?? null, createdAt: ago(400 - id), updatedAt: ago(20 + id), ...value,
    };
  };
  // 额度比已用的多出一截，取整到千。
  const budget = (id: number, share: number) => Math.ceil(totalsOf(used.get(id) ?? []).spend / share / 1000) * 1000;
  return [
    key(1, '桌面客户端', { groupName: '日常', tags: ['客户端'], description: '演示用的主要密钥', maxCost: budget(1, 0.6) }),
    key(2, '自动化脚本', { groupName: '日常', tags: ['脚本', '定时任务'], allowedRouteIds: [1, 2, 3], maxRequests: 1500, expiresAt: clock.iso(clock.now + 45 * DAY) }),
    key(3, '压力测试', { groupName: '测试', tags: ['脚本'], supportedModels: ['nebula-chat-*'], excludedSiteIds: [9] }),
    key(4, '跨区协作团队 Shared-Workspace-AP-East-0123456789-0123456789', { groupName: '协作团队', tags: ['客户端', '长期使用'], siteWeightMultipliers: { 7: 2 } }),
    key(5, '旧版脚本', { groupName: '日常', tags: ['脚本'], enabled: false }),
    key(6, '短期试用', { tags: ['试用'], maxCost: 10, expiresAt: ago(3) }),
  ];
}

export const downstreamKeyValue = (key: ManagementDownstreamKey) => ({ success: true, key: placeholderKey(key.id) });

type KeyRange = DownstreamApiKeyTrendResponse['range'];
const rangeOf = (params: URLSearchParams): KeyRange => {
  const range = params.get('range');
  return range === '7d' || range === 'all' ? range : '24h';
};

function rowsIn(logs: readonly InsightLog[], keyId: number, range: KeyRange, now: number) {
  const since = range === 'all' ? -Infinity : now - (range === '7d' ? 7 : 1) * DAY;
  return logs.filter((row) => row.downstreamApiKeyId === keyId && timeOf(row) >= since);
}

function keyUsage(rows: readonly InsightLog[]) {
  const { calls, success, tokens, spend } = totalsOf(rows);
  return {
    totalRequests: calls, successRequests: success, failedRequests: calls - success,
    successRate: percent(success, calls), totalTokens: tokens, totalCost: micro(spend),
  };
}

export function keyOverview(key: ManagementDownstreamKey, logs: readonly InsightLog[], now: number) {
  const usage = (range: KeyRange) => keyUsage(rowsIn(logs, key.id, range, now));
  return { success: true, item: key, usage: { last24h: usage('24h'), last7d: usage('7d'), all: usage('all') } };
}

function clockFor(timezone: string | null, clock: DemoClock): DemoClock {
  if (!timezone || timezone === clock.timezone) return clock;
  try {
    return createDemoClock(clock.now, timezone);
  } catch {
    return clock;
  }
}

/** 没有调用的时段不返回，由页面补齐。 */
export function keyTrend(
  key: ManagementDownstreamKey,
  logs: readonly InsightLog[],
  params: URLSearchParams,
  clock: DemoClock,
): DownstreamApiKeyTrendResponse {
  const range = rangeOf(params);
  const zoned = clockFor(params.get('timeZone'), clock);
  const startOf = range === 'all' ? zoned.startOfDay : zoned.startOfHour;
  return {
    success: true, range, item: { id: key.id, name: key.name },
    bucketSeconds: range === 'all' ? 86_400 : 3600, timeZone: zoned.timezone,
    buckets: [...groupBy(rowsIn(logs, key.id, range, clock.now), (row) => startOf(timeOf(row)))]
      .sort(([left], [right]) => left - right)
      .map(([start, rows]) => ({ startUtc: clock.iso(start), ...keyUsage(rows) })),
  };
}

export function keySummary(
  keys: readonly ManagementDownstreamKey[],
  logs: readonly InsightLog[],
  params: URLSearchParams,
  now: number,
) {
  const range = rangeOf(params);
  const requested = params.get('status');
  const status = requested === 'enabled' || requested === 'disabled' ? requested : 'all';
  const search = params.get('search')?.trim() ?? '';
  const items = keys.filter((key) =>
    (status === 'all' || key.enabled === (status === 'enabled')) &&
    (!search || `${key.name} ${key.description ?? ''}`.toLowerCase().includes(search.toLowerCase())),
  ).sort((left, right) => right.id - left.id);
  return {
    success: true, range, status, search,
    items: items.map((key) => {
      const rows = rowsIn(logs, key.id, range, now);
      return { ...key, rangeUsage: {
        ...keyUsage(rows),
        unknownTokensRequests: rows.filter((row) => row.totalTokens == null).length,
        unknownCostRequests: rows.filter((row) => row.estimatedCost == null).length,
        usageUnavailable: false,
      } };
    }),
  };
}
