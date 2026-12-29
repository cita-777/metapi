import type { InsightLog, InsightLogQuery, InsightLogsResponse } from '../../../../api';
import { generatedAt, sample, type Scenario } from './scenarios';

// slot 选择样本组：默认按 6 组循环，演示数据按站点指定。
export function usageLog(scenario: Scenario, index: number, slot = index % 6): InsightLog {
  const item = sample(scenario, slot);
  const failed = index % 5 === 4;
  const prompt = Math.floor(item.tokens * 0.75);
  return {
    id: index + 1, createdAt: generatedAt, routeId: 1, channelId: 1, accountId: 1,
    downstreamApiKeyId: null, modelRequested: item.model, modelActual: item.model,
    status: failed ? 'failed' : 'success', httpStatus: failed ? 503 : 200,
    latencyMs: 1200, firstByteLatencyMs: 240, isStream: true,
    promptTokens: prompt, completionTokens: item.tokens - prompt, totalTokens: item.tokens,
    estimatedCost: index % 2 ? item.unitPrice : item.amount, retryCount: 0,
    accessType: 'account', terminationReason: failed ? 'upstream_error' : 'completed',
    siteId: slot + 1, siteName: item.site, platform: 'openai', username: '样本连接',
    errorMessage: failed ? '模拟上游暂不可用' : null, usageSource: 'upstream', clientFamily: null,
  };
}

const sum = (values: number[]) => values.reduce((total, value) => total + value, 0);
const known = (rows: InsightLog[], key: 'latencyMs' | 'totalTokens' | 'estimatedCost') =>
  rows.map(row => row[key]).filter((value): value is number => value !== null);
const count = (rows: InsightLog[], match: (row: InsightLog) => boolean) => rows.filter(match).length;
const countStatuses = (rows: InsightLog[]) => ({
  successCount: count(rows, row => row.status === 'success'),
  failedCount: count(rows, row => row.status === 'failed'),
  retriedCount: count(rows, row => row.status === 'retried'),
  clientAbortCount: count(rows, row => row.terminationReason === 'client_abort'),
});

// 列表、汇总和导出使用同一份筛选及截止范围。
export function listUsageLogs(
  logs: readonly InsightLog[],
  params: InsightLogQuery,
  now = Date.parse(generatedAt),
): InsightLogsResponse {
  const { limit = 50, offset = 0, ...filter } = params;
  const { status, accessType, terminationReason, siteId, accountId, downstreamApiKeyId, clientFamily, from } = filter;
  const search = filter.search?.trim().toLowerCase();
  const maxId = Math.min(filter.maxId ?? Infinity, logs.reduce((max, row) => Math.max(max, row.id), 0));
  const to = new Date(Math.min(filter.to ? Date.parse(filter.to) : Infinity, now + 1)).toISOString();
  const scope = logs.filter(row => {
    const time = Date.parse(row.createdAt ?? '');
    return row.id <= maxId && (!search || [row.modelRequested, row.modelActual, row.errorMessage, row.username, row.clientFamily]
      .some(text => text?.toLowerCase().includes(search))) &&
      (!accessType || row.accessType === accessType) &&
      (!siteId || row.siteId === Number(siteId)) &&
      (!accountId || row.accountId === Number(accountId)) &&
      (!downstreamApiKeyId || row.downstreamApiKeyId === Number(downstreamApiKeyId)) &&
      (!filter.clientAppId || row.clientAppId === filter.clientAppId) &&
      (!clientFamily || row.clientFamily === clientFamily) &&
      (!from || time >= Date.parse(from)) &&
      (time < Date.parse(to));
  });
  const statusCounts = countStatuses(scope);
  const filtered = (status && status !== 'all') || terminationReason
    ? scope.filter(row => (!status || status === 'all' || row.status === status) &&
        (!terminationReason || row.terminationReason === terminationReason))
    : scope;
  const items = filtered.slice(offset, offset + limit);
  const latency = known(filtered, 'latencyMs');
  const tokens = known(filtered, 'totalTokens');
  const costs = known(filtered, 'estimatedCost');
  return {
    items, total: filtered.length, limit, offset, statusCounts,
    snapshot: { ...filter, maxId, to, timezone: filter.timezone ?? 'UTC' },
    summary: {
      totalCount: filtered.length,
      ...(filtered === scope ? statusCounts : countStatuses(filtered)),
      unknownAccessCount: count(filtered, row => row.accessType === 'unknown'),
      averageLatencyMs: latency.length ? sum(latency) / latency.length : null,
      tokenSamples: tokens.length, costSamples: costs.length, latencySamples: latency.length,
      currency: 'USD',
      unknownCostCount: filtered.length - costs.length, unknownTokenCount: filtered.length - tokens.length,
      knownTokens: tokens.length ? sum(tokens) : null, knownCostUsd: costs.length ? sum(costs) : null,
      totalTokens: tokens.length && tokens.length === filtered.length ? sum(tokens) : null,
      estimatedCost: costs.length && costs.length === filtered.length ? sum(costs) : null,
    },
  };
}
