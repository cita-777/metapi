import { aggregateRoutingInsights, INSIGHT_SPECTRUM_SCALE } from '../../../../../shared/routingInsights';
import { bucketize } from '@/components/liquid-charts/liquid/charts/signal/spectrum-data';
import { expect, it } from 'vitest';
import {
  calculateDashboardHealthScore,
  dashboardHealthHeadline,
  formatTimeSpan,
  spendDecimals,
  DASHBOARD_HEALTH_FORMULA_VERSION,
  projectDashboard,
  type DashboardResources,
} from './dashboardPresentation';

function fixture(): DashboardResources {
  return {
    accounts: [],
    models: [],
    sites: [],
    routes: [],
    decisions: {},
    insights: {
      generatedAt: '2026-12-07T12:00:00Z',
      timezone: 'UTC',
      scope: 'all',
      window: { from: '2026-12-05T12:00:00Z', to: '2026-12-07T12:00:00Z' },
      coverage: {
        from: '2026-12-01T00:00:00Z',
        to: '2026-12-07T12:00:00Z',
        complete: true,
        unknownAccessCount: 0,
        missingUsageCount: 0,
        reason: [],
        rowBudget: 20000,
      },
      samples: [],
      calendar: {
        projectedThrough: null,
        complete: true,
        days: [{ date: '2026-12-07', calls: 0, spend: 0, tokens: 0, complete: true }],
      },
      scopeCounts: { all: 0, account: 0, oauth: 0, unknown: 0 },
    },
  };
}
it('uses independent rolling, prior-day, minute and natural-day windows without invented values', () => {
  const data = fixture();
  const sample = {
    id: 1,
    createdAt: '2026-12-07 11:59:30',
    modelActual: 'gpt-4.1',
    modelRequested: 'alias',
    status: 'success',
    latencyMs: 100,
    promptTokens: 1,
    completionTokens: 2,
    totalTokens: 3,
    estimatedCost: 0.01,
    accessType: 'account' as const,
    terminationReason: 'completed' as const,
    siteId: 4,
    siteName: 'Historical',
    platform: 'new-api',
    accountId: 2,
    vendor: 'OpenAI',
  };
  data.insights.samples = [
    sample,
    {
      ...sample,
      id: 2,
      createdAt: '2026-12-06 20:00:00',
      totalTokens: null,
      estimatedCost: null,
      latencyMs: 200,
    },
    {
      ...sample,
      id: 3,
      createdAt: '2026-12-06 10:00:00',
      totalTokens: 10,
      estimatedCost: 0.1,
      latencyMs: 500,
    },
  ];
  const projected = projectDashboard(data);
  expect(projected.corbel).toMatchObject({
    calls24h: 2,
    tokens24h: 3,
    spend24h: 0.01,
    rpm: 1,
    tpm: 3,
    tokensDelta: -0.7,
  });
  expect(projected.liquid.dailyModelHierarchy.totalCalls).toBe(1);
  expect(projected.liquid.latencyAnalytics).toMatchObject({
    p50Ms: 100,
    p95Ms: 200,
    okLatenciesPrev: [500],
  });
  expect(
    projected.liquid.alluvialFlows.outcome.paths.reduce((sum, path) => sum + path.value, 0),
  ).toBe(2);
  expect(
    projected.liquid.alluvialFlows.spend.paths.reduce((sum, path) => sum + path.value, 0),
  ).toBe(0.01);
  expect(
    projected.corbel.hourlyBuckets.reduce(
      (sum, bucket) => sum + (Number.isFinite(bucket.spend) ? bucket.spend : 0),
      0,
    ),
  ).toBe(0.01);
});
it('keeps uncollected idle windows unknown and collected zeros explicit', () => {
  const data = fixture();
  expect(projectDashboard(data).corbel).toMatchObject({
    calls24h: 0,
    tokens24h: 0,
    spend24h: 0,
    rpm: 0,
    tpm: 0,
  });
  data.insights.coverage.complete = false;
  data.insights.coverage.from = null;
  data.insights.calendar.days[0] = {
    date: '2026-12-07',
    calls: null,
    spend: null,
    tokens: null,
    complete: false,
  };
  const result = projectDashboard(data);
  expect(result.corbel.calls24h).toBeNaN();
  expect(result.corbel.healthScore).toBeNaN();
  expect(result.corbel.spendDelta).toBeUndefined();
  expect(result.corbel.spendSpark).toEqual([]);
  expect(result.liquid.usageCalendar.days[0]?.spend).toBeNull();
});
it('versions the health formula and leaves absent latency or connection samples unknown', () => {
  expect(DASHBOARD_HEALTH_FORMULA_VERSION).toBe(1);
  expect(calculateDashboardHealthScore(100, 0, 4, 4)).toBe(100);
  expect(calculateDashboardHealthScore(50, 10000, 1, 2)).toBe(40);
  expect(calculateDashboardHealthScore(0, 0, 0, 2)).toBe(20);
  expect(calculateDashboardHealthScore(100, Number.NaN, 4, 4)).toBeNaN();
  expect(calculateDashboardHealthScore(100, 10, 0, 0)).toBeNaN();
});

it('adapts JSON aggregates without changing zero, missing values or resource counts', () => {
  for (const complete of [true, false]) {
    const data = fixture();
    data.insights.coverage.complete = complete;
    data.insights.coverage.from = complete ? data.insights.window.from : null;
    const before = projectDashboard(data);
    const aggregates = aggregateRoutingInsights(data.insights);
    const compact = JSON.parse(JSON.stringify({ ...data.insights, samples: [], aggregates }));
    expect(projectDashboard({ ...data, insights: compact })).toEqual(before);
    expect(projectDashboard({ accounts: [], sites: [], insights: compact, summary: { totalModels: 17, totalRoutes: 8, readyRoutes: 3, siteModelCounts: {}, hasCalls: true } }).corbel).toMatchObject({ totalModels: 17, totalRoutes: 8, readyRoutes: 3 });
  }
});
it('uses the identical spectrum bins and exact percentile convention as the chart', () => {
  const data = fixture();
  const times = [0, 1, 3599999, 3600000, 47 * 3600000, 48 * 3600000];
  const latencies = [0, 120, 35000, 50000, 250, 100];
  const start = Date.parse(data.insights.window.from);
  const rows = times.map((time, index) => ({ time: start + time, latency: latencies[index]!, error: index % 2 === 0 }));
  data.insights.samples = rows.map((row, id) => ({ id, createdAt: new Date(row.time).toISOString(), modelActual: null, modelRequested: null, status: row.error ? 'failed' : 'success', latencyMs: row.latency, promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null, accessType: 'unknown', terminationReason: 'unknown', siteId: null, siteName: null, platform: null, accountId: null, vendor: 'unknown' }));
  expect(projectDashboard(data).liquid.latencyAnalytics.spectrum).toEqual(bucketize(rows, { start, width: 3600000, count: 48, scale: INSIGHT_SPECTRUM_SCALE }));
});

it.each<[string, Parameters<typeof dashboardHealthHeadline>, string]>([
  ['没有足够的调用', [Number.NaN, 99, 100, 1, 1], '近 24 小时没有足够的调用'],
  ['80 分起算平稳', [80, 70, 9000, 1, 9], '运行平稳'],
  ['成功率扣分最多', [50, 40, 500, 9, 10], '成功率偏低'],
  ['响应扣分最多', [70, 95, 12_000, 10, 10], '响应偏慢'],
  ['连接扣分最多', [70, 98, 500, 1, 10], '有连接不可用'],
])('健康结论：%s', (_name, args, expected) => {
  expect(dashboardHealthHeadline(...args)).toBe(expected);
});

it.each([
  [[], 2],
  [[0, Number.NaN], 2],
  [[12.5, 0.001], 2],
  [[0.1], 2],
  [[0.05], 3],
  [[0.0004], 5],
  [[0.00000001], 6],
])('金额 %j 用 %i 位小数', (values, digits) => {
  expect(spendDecimals(values)).toBe(digits);
});

it('趋势的时间段换成本地的月日和时分，跨天时两端都带日期', () => {
  const at = (day: number, hour: number) => new Date(2026, 11, day, hour, 24).toISOString();
  expect(formatTimeSpan(`${at(22, 21)} – ${at(22, 22)}`)).toBe('12/22 21:24–22:24');
  expect(formatTimeSpan(`${at(22, 23)} – ${at(23, 0)}`)).toBe('12/22 23:24 – 12/23 00:24');
  expect(formatTimeSpan('12/22 23时')).toBe('12/22 23时');
});
