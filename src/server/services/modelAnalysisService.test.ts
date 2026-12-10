import { describe, expect, it } from 'vitest';
import { buildModelAnalysisFromDailyUsage } from './modelAnalysisService.js';
import { formatLocalDate } from './localTimeService.js';

const DAY_MS = 24 * 60 * 60 * 1000;

describe('buildModelAnalysisFromDailyUsage', () => {
  it('keeps every model in the paginated ranking while limiting chart series', () => {
    const now = new Date('2026-02-24T12:00:00Z');
    const daily = Array.from({ length: 12 }, (_, i) => ({
      localDay: formatLocalDate(now), model: `model-${i}`,
      totalCalls: 1, successCalls: 1, totalLatencyMs: 10, totalTokens: (i + 1) * 100, totalSpend: 0.1,
    }));
    const result = buildModelAnalysisFromDailyUsage(daily, { now, days: 1 });
    expect(result.callRanking).toHaveLength(12);
    expect(result.callRanking.find((row) => row.model === 'model-11')?.tokens).toBe(1200);
    expect(result.callRanking.reduce((sum, row) => sum + row.tokens, 0)).toBe(result.totals.tokens);
    expect(result.spendDistribution).toHaveLength(10);
    expect(result.callsDistribution).toHaveLength(10);
  });

  it('aggregates spend/calls data in a rolling day window', () => {
    const now = new Date('2026-02-24T12:00:00.000Z');
    const daily = [
      { localDay: formatLocalDate(new Date('2026-02-24T02:00:00Z')), model: 'gpt-4o',
        totalCalls: 2, successCalls: 1, totalLatencyMs: 2000, totalTokens: 1300, totalSpend: 1.5 },
      { localDay: formatLocalDate(new Date('2026-02-23T08:00:00Z')), model: 'claude-3-5-sonnet',
        totalCalls: 1, successCalls: 1, totalLatencyMs: 500, totalTokens: 2000, totalSpend: 2 },
      { localDay: formatLocalDate(new Date('2026-02-19T10:00:00Z')), model: 'gpt-4.1-mini',
        totalCalls: 1, successCalls: 1, totalLatencyMs: 200, totalTokens: 120, totalSpend: 0.08 },
    ];
    const result = buildModelAnalysisFromDailyUsage(daily, { now, days: 3 });

    const endDay = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0, 0);
    const startDay = new Date(endDay.getTime() - 2 * DAY_MS);
    const dayKeys = Array.from({ length: 3 }, (_, index) =>
      formatLocalDate(new Date(startDay.getTime() + index * DAY_MS)),
    );
    const daySet = new Set(dayKeys);
    const spendByDay = new Map<string, number>(dayKeys.map((key) => [key, 0]));
    for (const row of daily) {
      if (!daySet.has(row.localDay)) continue;
      spendByDay.set(row.localDay, (spendByDay.get(row.localDay) ?? 0) + row.totalSpend);
    }

    expect(result.window).toEqual({
      start: dayKeys[0],
      end: dayKeys[dayKeys.length - 1],
      days: 3,
    });
    expect(result.totals.calls).toBe(3);
    expect(result.totals.tokens).toBe(3300);
    expect(result.totals.spend).toBe(3.5);
    expect(result.spendTrend).toEqual(dayKeys.map((day) => ({
      day,
      spend: spendByDay.get(day) ?? 0,
    })));
    expect(result.callRanking[0]).toMatchObject({
      model: 'gpt-4o',
      calls: 2,
      successRate: 50,
    });
  });

  it('normalizes unknown model names and invalid numbers', () => {
    const now = new Date('2026-02-24T12:00:00.000Z');
    const result = buildModelAnalysisFromDailyUsage([
      { localDay: formatLocalDate(now), model: '', totalCalls: 1, successCalls: 1,
        totalLatencyMs: NaN, totalTokens: NaN, totalSpend: NaN },
      { localDay: 'invalid-date', model: 'gpt-4o', totalCalls: 1, successCalls: 1,
        totalLatencyMs: 10, totalTokens: 10, totalSpend: 1 },
    ], { now, days: 1 });

    expect(result.totals).toEqual({
      calls: 1,
      tokens: 0,
      spend: 0,
    });
    expect(result.callsDistribution[0]).toMatchObject({
      model: 'unknown',
      calls: 1,
      share: 100,
    });
  });
});
