import type { InsightLog, InsightLogsResponse } from '../../../../api';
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

// 筛选与汇总口径对齐服务端 /api/stats/proxy-logs：summary 统计筛选后的全部行，items 只取当前页。
export function listUsageLogs(
  logs: readonly InsightLog[],
  params: URLSearchParams,
  now = generatedAt,
): InsightLogsResponse {
  const limit = Number(params.get('limit') ?? 50);
  const offset = Number(params.get('offset') ?? 0);
  const { status, accessType, terminationReason, siteId, accountId, downstreamApiKeyId, clientFamily, from, to } = Object.fromEntries(params);
  const search = params.get('search')?.trim();
  const filtered = logs.filter(row => {
    const time = Date.parse(row.createdAt ?? '');
    return (!search || [row.modelRequested, row.modelActual, row.errorMessage, row.username, row.clientFamily]
      .some(text => text?.includes(search))) &&
      (!status || status === 'all' || row.status === status) &&
      (!accessType || row.accessType === accessType) &&
      (!terminationReason || row.terminationReason === terminationReason) &&
      (!siteId || row.siteId === Number(siteId)) &&
      (!accountId || row.accountId === Number(accountId)) &&
      (!downstreamApiKeyId || row.downstreamApiKeyId === Number(downstreamApiKeyId)) &&
      (!clientFamily || row.clientFamily === clientFamily) &&
      (!from || time >= Date.parse(from)) &&
      (!to || time < Date.parse(to));
  });
  const items = filtered.slice(offset, offset + limit);
  const latency = known(filtered, 'latencyMs');
  const tokens = known(filtered, 'totalTokens');
  const costs = known(filtered, 'estimatedCost');
  return {
    items, total: filtered.length, generatedAt: now,
    summary: {
      totalCount: filtered.length,
      successCount: count(filtered, row => row.status === 'success'),
      failedCount: count(filtered, row => row.status === 'failed'),
      retriedCount: count(filtered, row => row.status === 'retried'),
      clientAbortCount: count(filtered, row => row.terminationReason === 'client_abort'),
      unknownAccessCount: count(filtered, row => row.accessType === 'unknown'),
      averageLatencyMs: latency.length ? sum(latency) / latency.length : null,
      tokenSamples: tokens.length, costSamples: costs.length, latencySamples: latency.length,
      totalTokens: sum(tokens), estimatedCost: sum(costs),
    },
    export: { limit, returned: items.length, complete: items.length === filtered.length },
  };
}
