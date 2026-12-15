import type { InsightLog, InsightLogsResponse } from '../../../api';
import { mockRequests } from './transport';
import { settings } from './settings';
import { generatedAt, sample, type Scenario } from './scenarios';

function log(scenario: Scenario, index: number): InsightLog {
  const item = sample(scenario, index % 6);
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
    siteId: index % 6 + 1, siteName: item.site, platform: 'openai', username: '样本连接',
    errorMessage: failed ? '模拟上游暂不可用' : null, usageSource: 'upstream', clientFamily: null,
  };
}

export function usage(scenario: Scenario) {
  const logs = Array.from({ length: scenario === 'Empty' ? 0 : 120 }, (_, i) => log(scenario, i));
  const path = '/api/stats/proxy-logs';
  function list(params: URLSearchParams): InsightLogsResponse {
    const limit = Number(params.get('limit') ?? 50);
    const offset = Number(params.get('offset') ?? 0);
    const { search, status, accessType, terminationReason } = Object.fromEntries(params);
    const filtered = logs.filter(row =>
      (!search || [row.modelRequested, row.username, row.errorMessage].some(text => text?.includes(search))) &&
      (!status || status === 'all' || row.status === status) &&
      (!accessType || row.accessType === accessType) &&
      (!terminationReason || row.terminationReason === terminationReason)
    );
    const total = filtered.length;
    const items = filtered.slice(offset, offset + limit);
    const failedCount = filtered.filter(row => row.status === 'failed').length;
    return {
      items, total, generatedAt,
      summary: {
        totalCount: total, successCount: total - failedCount, failedCount, retriedCount: 0,
        clientAbortCount: 0, unknownAccessCount: 0, averageLatencyMs: total ? 1200 : null,
        tokenSamples: total, costSamples: total, latencySamples: total,
        totalTokens: filtered.reduce((sum, row) => sum + (row.totalTokens ?? 0), 0),
        estimatedCost: filtered.reduce((sum, row) => sum + (row.estimatedCost ?? 0), 0),
      },
      export: { limit, returned: items.length, complete: items.length === total },
    };
  }
  mockRequests({
    [path]: list,
    ...Object.fromEntries(logs.map(row => [`${path}/${row.id}`, () => row])),
    '/api/accounts': () => ({ generatedAt, accounts: [] }),
    '/api/sites': () => [],
    '/api/settings/runtime': () => settings,
    '/api/stats/proxy-debug/traces': () => ({ items: [], total: 0 }),
  }, path, scenario, '使用日志读取失败');
}
