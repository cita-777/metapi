import { describe, expect, it } from 'vitest';
import { aggregateRoutingInsights } from './routingInsightAggregation.js';
import type { DashboardInsightResponse, DashboardInsightSample } from './routingInsights.js';

function sample(patch: Partial<DashboardInsightSample> = {}): DashboardInsightSample {
  return { id: 1, createdAt: '2026-12-07 11:59:30', modelActual: 'gpt-4.1', modelRequested: 'alias', status: 'success', latencyMs: 100, promptTokens: 2, completionTokens: 3, totalTokens: 5, estimatedCost: 0.25, accessType: 'account', terminationReason: 'completed', siteId: 4, siteName: 'Historical', platform: 'new-api', accountId: 2, vendor: 'OpenAI', ...patch };
}
function facts(samples: DashboardInsightSample[], complete = true): DashboardInsightResponse {
  return { generatedAt: '2026-12-07T12:00:00Z', timezone: 'Asia/Shanghai', scope: 'all', window: { from: '2026-12-05T12:00:00Z', to: '2026-12-07T12:00:00Z' }, coverage: { from: complete ? '2026-12-05T12:00:00Z' : null, to: '2026-12-07T12:00:00Z', complete, unknownAccessCount: 0, missingUsageCount: 0, reason: [], rowBudget: 20000 }, samples, scopeCounts: { all: samples.length, account: samples.length, oauth: 0, unknown: 0 }, calendar: { projectedThrough: null, complete, days: [] } };
}

describe('routing insights chart aggregation', () => {
  it('preserves rolling/prior/minute/local-day windows, missing metrics and historical identities', () => {
    const result = aggregateRoutingInsights(facts([
      sample(),
      sample({ id: 2, createdAt: '2026-12-06 20:00:00', status: 'failed', latencyMs: 35000, estimatedCost: null, totalTokens: null, terminationReason: 'timeout' }),
      sample({ id: 3, createdAt: '2026-12-06 13:00:00', latencyMs: 0, vendor: 'unknown', platform: null, siteId: null, siteName: null }),
      sample({ id: 4, createdAt: '2026-12-06 10:00:00', estimatedCost: 1, totalTokens: 10, latencyMs: 500 }),
    ]));
    expect(result.totals).toMatchObject({ calls24h: 3, failed24h: 1, tokens24h: 10, spend24h: 0.5, allCalls: 4, allSpend: 1.5, dayCalls: 2, daySpend: 0.25, rpm: 1, tpm: 5, latency: 50 });
    expect(result.deltas).toMatchObject({ spend: -0.5, tokens: 0 });
    expect(result.latency).toMatchObject({ p50Ms: 0, p95Ms: 100, okLatenciesPrev: [500], timeoutCount: 1 });
    expect(result.accounts['2']).toBe(11700);
    expect(result.recentFailures.map((row) => row.id)).toEqual([2]);
    expect(result.spendTree).toEqual([{ key: 'OpenAI', name: 'OpenAI', children: [{ key: 'OpenAI:gpt-4.1', name: 'gpt-4.1', value: 0.25 }] }]);
    expect(result.alluvialFlows.outcome.paths.reduce((sum, row) => sum + row.value, 0)).toBe(3);
    expect(result.alluvialFlows.spend.paths.reduce((sum, row) => sum + row.value, 0)).toBe(0.5);
    expect(result.latency.spectrum.reduce((sum, row) => sum + row.count, 0)).toBe(4);
    expect(result.latency.spectrum.reduce((sum, row) => sum + row.errors, 0)).toBe(1);
    expect(result.modelShareParts).toEqual([{ id: 'OpenAI', label: 'OpenAI', value: 2 }, { id: '未知厂商', label: '未知厂商', value: 1 }]);
  });

  it('preserves null versus zero after JSON transport and bounds recent failures', () => {
    const missing = JSON.parse(JSON.stringify(aggregateRoutingInsights(facts([], false))));
    const collected = JSON.parse(JSON.stringify(aggregateRoutingInsights(facts([]))));
    expect(missing.totals).toMatchObject({ spend24h: null, tokens24h: null, calls24h: null, rpm: null });
    expect(collected.totals).toMatchObject({ spend24h: 0, tokens24h: 0, calls24h: 0, rpm: 0 });
    expect(missing.deltas).toEqual({});
    expect(missing.latency.p50Ms).toBeNull();
    const zeros = aggregateRoutingInsights(facts([sample({ totalTokens: 0, estimatedCost: 0, latencyMs: 0 })]));
    expect(zeros.totals).toMatchObject({ spend24h: 0, tokens24h: 0, latency: 0 });
    const failures = aggregateRoutingInsights(facts(Array.from({ length: 12 }, (_, id) => sample({ id, status: 'failed', createdAt: `2026-12-07 11:59:${String(id).padStart(2, '0')}` }))));
    expect(failures.recentFailures.map((row) => row.id)).toEqual([11, 10, 9, 8, 7, 6]);
  });

  it('keeps a 20,000-attempt chart payload below 500 KB with exact histogram values', () => {
    const rows = Array.from({ length: 20000 }, (_, id) => sample({ id, createdAt: new Date(Date.parse('2026-12-05T12:00:00Z') + id * 8640).toISOString(), modelActual: `model-${id % 30}`, vendor: `vendor-${id % 7}`, accountId: id % 20, latencyMs: id % 35001 }));
    const input = facts(rows);
    const aggregates = aggregateRoutingInsights(input);
    const wire = JSON.stringify({ ...input, samples: [], aggregates });
    expect(Buffer.byteLength(wire)).toBeLessThan(500_000);
    expect(aggregates.totals.allCalls).toBe(20000);
    expect(aggregates.latency.okLatenciesRecent.length + aggregates.latency.okLatenciesPrev.length).toBe(20000);
    expect(aggregates.latency.spectrum.reduce((sum, row) => sum + row.histogram.reduce((total, count) => total + count, 0), 0)).toBe(20000);
  });
});
